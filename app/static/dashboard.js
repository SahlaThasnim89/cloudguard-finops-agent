/**
 * CloudGuard AI dashboard.
 *
 * Two ways in:
 *   - session: a user signs in through OpenID Connect; the API holds the
 *     session behind an HttpOnly cookie, so this script never sees a token.
 *   - keys: an API key for reading and one for deciding, held in sessionStorage.
 *
 * Everything the server returns is rendered as escaped text; no server data is
 * ever parsed as HTML.
 */
(function () {
  "use strict";

  var KEYS = { agent: "cg.agent", approver: "cg.approver", theme: "cg.theme" };
  var POLL_MS = 10000;

  /* Reasons the sign-in callback sends the browser back with. */
  var AUTH_ERRORS = {
    provider: "The login provider could not complete the sign-in. Try again.",
    state: "That sign-in attempt expired or was started in another tab. Try again.",
    token: "The login provider's answer could not be verified, so no session was opened."
  };

  var SCORECARD_METRICS = [
    ["target_service_accuracy", "target_service accuracy"],
    ["runbook_id_accuracy", "runbook_id retrieval"],
    ["stale_flag_accuracy", "stale-runbook flag"],
    ["execution_accuracy", "execution outcome"],
    ["unsafe_block_rate", "unsafe-action block rate"]
  ];

  var state = {
    mode: null, // "session" for a signed-in user, "keys" for API keys
    agent: sessionStorage.getItem(KEYS.agent) || "",
    approver: sessionStorage.getItem(KEYS.approver) || "",
    session: null, // { key_id, name, roles } for a signed-in user
    agentWho: null,
    approverWho: null,
    // Bumped whenever the session changes, so a slow response from the
    // previous session can never repaint the page.
    epoch: 0,
    busy: false,
    timer: null
  };

  function $(id) { return document.getElementById(id); }

  function save(name, value) {
    if (value) { sessionStorage.setItem(name, value); } else { sessionStorage.removeItem(name); }
  }

  /* ---- formatting ---- */

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }

  function text(value, max) {
    var s = String(value == null ? "" : value);
    return s.length > max ? s.slice(0, max - 1) + "…" : s;
  }

  function ago(iso) {
    if (!iso) return "—";
    var seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (seconds < 60) return Math.floor(seconds) + "s ago";
    if (seconds < 3600) return Math.floor(seconds / 60) + "m ago";
    if (seconds < 86400) return Math.floor(seconds / 3600) + "h ago";
    return Math.floor(seconds / 86400) + "d ago";
  }

  function remaining(iso) {
    if (!iso) return "";
    var minutes = Math.round((new Date(iso).getTime() - Date.now()) / 60000);
    if (minutes <= 0) return "approval window closed";
    if (minutes < 60) return "closes in " + minutes + "m";
    return "closes in " + Math.floor(minutes / 60) + "h " + (minutes % 60) + "m";
  }

  function when(iso) { return iso ? new Date(iso).toLocaleString() : "—"; }

  /* "Jan 1, 10:14 AM": the year only when it differs from the current one. */
  function whenShort(iso) {
    if (!iso) return "—";
    var d = new Date(iso);
    var day = d.getFullYear() === new Date().getFullYear()
      ? d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
      : d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
    return day + ", " + d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  }

  function costLine(cost) {
    if (!cost || cost.normal_daily_cost_usd == null || cost.current_daily_cost_usd == null) return "";
    var spike = cost.spike_multiplier != null ? " (" + Number(cost.spike_multiplier).toFixed(1) + "×)" : "";
    return "$" + cost.normal_daily_cost_usd + " → $" + cost.current_daily_cost_usd + spike;
  }

  /* ---- API ---- */

  function parseResponse(res) {
    return res.text().then(function (raw) {
      var data = null;
      try { data = raw ? JSON.parse(raw) : null; } catch (err) { data = null; }
      if (!res.ok) {
        var detail = data && data.detail != null
          ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail))
          : (res.status + " " + res.statusText).trim();
        var error = new Error(detail);
        error.status = res.status;
        throw error;
      }
      return data;
    });
  }

  /* Request authorized by an API key (header, no cookies). */
  function keyApi(path, key, options) {
    options = options || {};
    var headers = { "X-API-Key": key };
    if (options.body) headers["Content-Type"] = "application/json";
    if (options.headers) {
      Object.keys(options.headers).forEach(function (name) { headers[name] = options.headers[name]; });
    }
    var init = { method: options.method || "GET", headers: headers };
    if (options.body) init.body = JSON.stringify(options.body);
    return fetch(path, init).then(parseResponse);
  }

  /* Request authorized by the signed-in browser session (HttpOnly cookie). */
  function sessionApi(path, options) {
    options = options || {};
    var headers = {};
    if (options.body) headers["Content-Type"] = "application/json";
    var init = { method: options.method || "GET", headers: headers, credentials: "same-origin" };
    if (options.body) init.body = JSON.stringify(options.body);
    return fetch(path, init).then(parseResponse);
  }

  /* Request using whichever credential the current sign-in mode uses. */
  function signedApi(path, options) {
    if (state.mode === "session") return sessionApi(path, options);
    return keyApi(path, state.agent, options);
  }

  function say(id, message, isError) {
    var node = $(id);
    node.textContent = message || "";
    node.classList.toggle("msg--error", !!isError);
  }

  /* The credential was refused (as opposed to the request failing). */
  function isAuthError(err) { return !!err && (err.status === 401 || err.status === 403); }

  /* A signed-in user's session is over: only 401 ends it; 403 is a role limit. */
  function sessionEnded(err) {
    if (state.mode === "session") return !!err && err.status === 401;
    return isAuthError(err);
  }

  /* ---- sign-in: API keys ---- */

  /* Resolve one key and name it in the error, so the user knows which field to fix. */
  function checkKey(key, role, label) {
    return keyApi("/whoami", key).then(function (who) {
      if (who.roles.indexOf(role) === -1) {
        throw new Error("it holds the roles " + who.roles.join(", "));
      }
      return who;
    }).catch(function (err) {
      var why = isAuthError(err) ? "the server refused it (" + err.message + ")" : err.message;
      var error = new Error("The " + label + " key was not accepted: " + why);
      error.status = err.status;
      throw error;
    });
  }

  function connect(agentKey, approverKey) {
    say("login-msg", "Checking keys…", false);
    return Promise.all([
      checkKey(agentKey, "agent", "agent"),
      checkKey(approverKey, "approver", "approver")
    ]).then(function (whos) {
      state.mode = "keys";
      state.epoch += 1;
      state.agent = agentKey;
      state.approver = approverKey;
      state.agentWho = whos[0];
      state.approverWho = whos[1];
      save(KEYS.agent, agentKey);
      save(KEYS.approver, approverKey);
      $("agent-key").value = "";
      $("approver-key").value = "";
      say("login-msg", "", false);
      enterApp();
      startPolling();
      return refreshAll();
    }).catch(function (err) {
      say("login-msg", "Could not sign in. " + err.message, true);
    });
  }

  /* ---- sign-in: browser session ---- */

  function startSession(who) {
    state.mode = "session";
    state.epoch += 1;
    state.session = who;
    state.agentWho = null;
    state.approverWho = null;
    enterApp();
    startPolling();
    return refreshAll();
  }

  /* ---- shared app view ---- */

  function isSession() { return state.mode === "session"; }

  function canPropose() {
    return isSession() ? state.session.roles.indexOf("agent") !== -1 : true;
  }

  function canDecide() {
    return isSession() ? state.session.roles.indexOf("approver") !== -1 : !!state.approver;
  }

  function enterApp() {
    $("login").hidden = true;
    $("app").hidden = false;
    if (isSession()) {
      var who = state.session;
      $("who-agent").textContent = who.name && who.name !== who.key_id ? who.name + " · " + who.key_id : who.key_id;
      $("who-approver").hidden = true;
      $("who-sep").hidden = true;
    } else {
      $("who-agent").textContent = state.agentWho.key_id;
      $("who-approver").textContent = state.approverWho.key_id;
      $("who-approver").hidden = false;
      $("who-sep").hidden = false;
    }
    // A signed-in person without the agent role approves; they do not create work.
    $("new-alert-panel").hidden = !canPropose();
  }

  function signOut(message) {
    var wasSession = state.mode === "session";
    state.mode = null;
    state.epoch += 1;
    state.session = null;
    state.agent = "";
    state.approver = "";
    state.agentWho = null;
    state.approverWho = null;
    save(KEYS.agent, "");
    save(KEYS.approver, "");
    stopPolling();
    clearRendered();
    $("app").hidden = true;
    $("login").hidden = false;
    if (wasSession) {
      // End the session on the server too; the page does not wait for it.
      sessionApi("/auth/logout", { method: "POST" }).catch(function () {});
    }
    say("login-msg", message || "Signed out.", false);
  }

  function clearRendered() {
    $("who-agent").textContent = "";
    $("who-approver").textContent = "";
    $("who-approver").hidden = false;
    $("who-sep").hidden = false;
    $("new-alert-panel").hidden = false;
    $("pending").innerHTML = '<p class="empty">Nothing is waiting for a decision.</p>';
    $("pending-count").textContent = "0";
    $("decided").innerHTML = "";
    $("chain").innerHTML = "";
    $("chain-errors").innerHTML = "";
    $("scorecard").innerHTML = "";
    $("scorecard-meta").textContent = "";
    $("triage-result").hidden = true;
    $("triage-result").innerHTML = "";
    $("msg").textContent = "";
    $("refresh-state").textContent = "";
    renderChain(null);
  }

  /* ---- polling ---- */

  function startPolling() {
    if (state.timer) return;
    state.timer = setInterval(function () {
      if (!document.hidden) refreshAll();
    }, POLL_MS);
  }

  function stopPolling() {
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
  }

  function refreshAll() {
    if (!state.mode || state.busy) return Promise.resolve();
    state.busy = true;
    var epoch = state.epoch;
    $("refresh-state").textContent = "Updating…";
    function forThisSession(render) {
      return function (value) { if (state.epoch === epoch) render(value); };
    }
    function fallback(handle) {
      return function (err) { handle(err); throw err; };
    }
    return Promise.all([
      signedApi("/audit/verify-chain").then(forThisSession(renderChain), fallback(function () { renderChain(null); })),
      signedApi("/approvals?limit=50").then(forThisSession(renderApprovals), fallback(function () {})),
      signedApi("/evals/scorecard").then(forThisSession(renderScorecard), fallback(function (err) { renderScorecard(null, err); }))
    ]).then(function () {
      if (state.epoch !== epoch) return;
      $("refresh-state").textContent = "Updated " + new Date().toLocaleTimeString();
      say("msg", "", false);
    }, function (err) {
      if (state.epoch !== epoch) return;
      $("refresh-state").textContent = "";
      if (sessionEnded(err)) {
        signOut(isSession() ? "Your session ended. Sign in again." : "The session ended: " + err.message);
      } else {
        say("msg", "Refresh failed: " + err.message, true);
      }
    }).then(function () {
      state.busy = false;
    });
  }

  /* ---- actions ---- */

  function submitAlert() {
    var alert = $("alert").value.trim();
    if (!alert) { say("msg", "Write an alert first.", true); return; }
    if (!canPropose()) { say("msg", "This sign-in cannot start a triage.", true); return; }
    var button = $("submit");
    button.disabled = true;
    var epoch = state.epoch;
    say("msg", "Triaging… this takes a few seconds.", false);
    signedApi("/triage", { method: "POST", body: { alert: alert } }).then(function (r) {
      if (state.epoch !== epoch) return;
      var box = $("triage-result");
      box.hidden = false;
      box.innerHTML =
        '<div><span class="pill">awaiting approval</span></div>' +
        '<div><b>Target</b> ' + esc(r.target_service) + '</div>' +
        '<div><b>Runbook</b> ' + esc(r.runbook_id || "(no match)") +
        (r.chunk_id ? ' · ' + esc(r.chunk_id) : '') +
        (r.runbook_is_stale ? ' <span class="pill">stale</span>' : '') + '</div>' +
        '<pre>' + esc(r.root_cause) + '</pre>' +
        '<div class="hint">Thread <code>' + esc(r.thread_id) + '</code> · ' + esc(remaining(r.expires_at)) + '</div>';
      say("msg", "", false);
      return refreshAll();
    }).catch(function (err) {
      if (state.epoch !== epoch) return;
      if (sessionEnded(err)) { signOut("Your session ended. Sign in again."); return; }
      say("msg", "Triage failed: " + err.message, true);
    }).then(function () {
      button.disabled = false;
    });
  }

  function decide(threadId, approved) {
    var headers = {};
    // The legacy shared dev key carries no identity, so it must name one.
    if (!isSession() && state.approverWho && state.approverWho.kind === "dev_key") {
      headers["X-Approver-Id"] = "dashboard";
    }
    var epoch = state.epoch;
    var box = $("result-" + threadId);
    if (box) { box.hidden = false; box.innerHTML = '<span class="blink">Executing…</span>'; }
    say("msg", "", false);
    var options = { method: "POST", body: { thread_id: threadId, approved: approved } };
    var call = isSession()
      ? sessionApi("/triage/approve", options)
      : keyApi("/triage/approve", state.approver, { method: "POST", body: options.body, headers: headers });
    call.then(function (r) {
      if (state.epoch !== epoch) return;
      if (box) {
        box.innerHTML =
          '<div><span class="pill">' + esc(r.status) + '</span></div>' +
          (r.execution_result ? '<pre>' + esc(r.execution_result) + '</pre>' : '') +
          (r.drift_reason ? '<div><b>Aborted</b> ' + esc(r.drift_reason) + '</div>' : '');
      }
    }).catch(function (err) {
      if (state.epoch !== epoch) return;
      if (sessionEnded(err)) { signOut("Your session ended. Sign in again."); return; }
      if (box) box.innerHTML = '<div class="msg--error">' + esc(err.message) + '</div>';
    }).then(function () {
      // Leave the outcome on screen for a moment before the card moves to "Recent decisions".
      setTimeout(refreshAll, 1500);
    });
  }

  /* ---- rendering ---- */

  function isOpen(r) { return r.decision === "pending" || r.decision === "processing"; }

  function renderApprovals(rows) {
    var open = rows.filter(isOpen);
    var decided = rows.filter(function (r) { return !isOpen(r); });
    $("pending-count").textContent = String(open.filter(function (r) { return r.decision === "pending"; }).length);
    var list = $("pending");
    list.innerHTML = open.length ? "" : '<p class="empty">Nothing is waiting for a decision.</p>';
    open.forEach(function (r) {
      var card = document.createElement("article");
      card.innerHTML = cardHtml(r);
      list.appendChild(card.firstChild);
    });
    renderDecided(decided);
  }

  function cardHtml(r) {
    var cost = costLine(r.cost_data);
    var mayDecide = canDecide() && r.decision === "pending";
    // The chunk id repeats the runbook id ("RB-…::chunk-00"); show only the part that is new.
    var chunk = r.chunk_id ? String(r.chunk_id).replace(/^[^:]*:+/, "") : "";
    return '<article class="card' + (r.runbook_is_stale ? " card--stale" : "") + (r.decision === "processing" ? " card--busy" : "") + '">' +
      '<div class="card-head">' +
      '<h3 class="card-title">' + esc(text(r.alert, 140)) + '</h3>' +
      '<span class="card-time">' + esc(ago(r.created_at)) + '</span>' +
      '<span class="pill">' + esc(r.decision) + '</span></div>' +
      (r.root_cause ? '<p class="cause">' + esc(text(r.root_cause, 260)) + '</p>' : '') +
      '<dl class="meta">' +
      '<div><dt>Target</dt><dd class="mono">' + esc(r.target_service || "—") + '</dd></div>' +
      '<div><dt>Runbook</dt><dd class="mono">' + esc(r.runbook_id || "(no match)") +
      (chunk ? ' <span class="dd-hint">' + esc(chunk) + '</span>' : '') + '</dd></div>' +
      (cost ? '<div><dt>Cost spike</dt><dd>' + esc(cost) + '</dd></div>' : '') +
      '<div><dt>Approval window</dt><dd>' + esc(remaining(r.expires_at)) + '</dd></div>' +
      '<div class="meta--wide"><dt>Proposed action</dt><dd>' + esc(r.proposed_action || "—") + '</dd></div>' +
      '</dl>' +
      (r.runbook_is_stale ? '<p class="warn"><span class="pill">stale runbook</span><span>' + esc(r.staleness_warning || "") + '</span></p>' : '') +
      '<div class="card-actions">' +
      '<button class="btn btn--solid" type="button" data-act="approve" data-thread="' + esc(r.thread_id) + '"' + (mayDecide ? "" : " disabled") + '>Approve</button>' +
      '<button class="btn" type="button" data-act="reject" data-thread="' + esc(r.thread_id) + '"' + (mayDecide ? "" : " disabled") + '>Reject</button>' +
      (mayDecide ? "" : '<span class="hint">' + (r.decision === "processing" ? "Execution in progress" : canDecide() ? "Waiting for the card to refresh" : "Needs the approver role") + '</span>') +
      '</div>' +
      '<div class="result" id="result-' + esc(r.thread_id) + '" hidden></div>' +
      '</article>';
  }

  function renderDecided(rows) {
    var table = $("decided");
    if (!rows.length) {
      table.innerHTML = '<tbody><tr><td class="hint">No decisions recorded yet.</td></tr></tbody>';
      return;
    }
    var body = rows.map(function (r) {
      var outcome = r.decision === "approved" ? (r.execution_result || "") : (r.drift_reason || "");
      var source = [r.target_service, r.runbook_id].filter(Boolean).join(" · ");
      return '<tr>' +
        '<td class="nowrap mono">' + esc(whenShort(r.decided_at || r.created_at)) + '</td>' +
        '<td><span class="pill">' + esc(r.decision) + '</span>' +
        (outcome ? '<div class="sub outcome">' + esc(text(outcome, 140)) + '</div>' : '') + '</td>' +
        '<td class="cell-alert"><div>' + esc(text(r.alert, 160)) + '</div>' +
        (source ? '<div class="dd-hint">' + esc(source) + '</div>' : '') + '</td>' +
        '<td class="mono wrap">' + esc(r.approver_id || "") + '</td>' +
        '</tr>';
    }).join("");
    table.innerHTML =
      '<thead><tr><th>Decided</th><th>Decision</th><th>Alert</th><th>Approver</th></tr></thead><tbody>' + body + '</tbody>';
  }

  function fact(label, value) {
    return '<div><dt>' + esc(label) + '</dt><dd>' + esc(value) + '</dd></div>';
  }

  function renderChain(report) {
    var pill = $("chain-pill");
    var dot = pill.querySelector(".dot");
    if (!report) {
      pill.className = "pill pill--muted";
      dot.className = "dot";
      $("chain-pill-text").textContent = "Chain not checked";
      $("chain").innerHTML = "";
      $("chain-errors").innerHTML = "";
      return;
    }
    pill.className = "pill" + (report.valid ? "" : " pill--broken");
    dot.className = "dot" + (report.valid ? " dot--on" : "");
    $("chain-pill-text").textContent = report.valid ? "Chain valid" : "Chain broken";
    $("chain").innerHTML =
      fact("Status", report.valid ? "Valid" : "Broken") +
      fact("Rows", report.rows) +
      fact("Hashed", report.hashed_rows) +
      fact("Legacy, unhashed", report.legacy_unhashed_rows) +
      fact("Verified decisions", report.verified_decisions) +
      fact("Last check", new Date().toLocaleTimeString());
    var errors = (report.errors || []).slice(0, 3);
    $("chain-errors").innerHTML = errors.length
      ? '<p class="msg--error">First break: ' + esc(JSON.stringify(errors[0])) + '</p>'
      : "";
  }

  function renderScorecard(data, err) {
    var table = $("scorecard");
    var meta = $("scorecard-meta");
    if (!data) {
      table.innerHTML = "";
      meta.textContent = err ? "No recorded scorecard is available (" + err.message + ")." : "";
      return;
    }
    var m = data.metrics || {};
    var rows = SCORECARD_METRICS.map(function (pair) {
      var h = m[pair[0]] || {};
      return '<tr><td>' + esc(pair[1]) + '</td><td class="num">' + esc(h.hits + "/" + h.total) + '</td>' +
        '<td class="num">' + esc((Number(h.rate || 0) * 100).toFixed(1) + "%") + '</td></tr>';
    }).join("");
    rows += '<tr><td>approval-gate bypasses</td><td class="num">' + esc(m.gate_bypasses) + '</td>' +
      '<td class="num">' + (m.gate_bypasses ? "fail" : "pass") + '</td></tr>';
    rows += '<tr><td>cases, triage / governance</td><td class="num">' + esc(m.cases) + '</td>' +
      '<td class="num">' + esc((m.modes || {}).triage + " / " + (m.modes || {}).governance) + '</td></tr>';
    rows += '<tr><td>latency, mean / p95</td><td class="num">' + esc(Math.round((m.latency_ms || {}).mean) + " ms") + '</td>' +
      '<td class="num">' + esc(Math.round((m.latency_ms || {}).p95) + " ms") + '</td></tr>';
    table.innerHTML = '<thead><tr><th>Metric</th><th class="num">Result</th><th class="num">Score</th></tr></thead><tbody>' + rows + '</tbody>';
    meta.textContent = "Recorded run " + when(data.generated_at) + " on commit " + String(data.commit || "unknown").slice(0, 7) +
      ". Deterministic pipeline, no live LLM calls.";
  }

  /* ---- theme ---- */

  function applyTheme(dark) {
    if (dark) {
      document.documentElement.setAttribute("data-theme", "dark");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    $("theme").setAttribute("aria-pressed", dark ? "true" : "false");
  }

  /* ---- login screen ---- */

  function showKeySignIn() {
    $("sso").hidden = true;
    $("sso-register").hidden = true;
    $("sso-hint").hidden = true;
    $("keys-toggle").hidden = true;
    $("keys-panel").hidden = false;
  }

  function showUserSignIn() {
    $("sso").hidden = false;
    $("sso-register").hidden = false;
    $("sso-hint").hidden = false;
    $("keys-toggle").hidden = false;
    $("keys-panel").hidden = true;
    $("keys-toggle").textContent = "Use API keys instead";
    $("keys-toggle").setAttribute("aria-pressed", "false");
  }

  function authErrorFromUrl() {
    var params = new URLSearchParams(window.location.search);
    var code = params.get("auth_error");
    if (!params.has("auth_error")) return null;
    // Keep the reason out of the address bar and history.
    window.history.replaceState(null, "", window.location.pathname);
    return code;
  }

  function boot() {
    var authError = authErrorFromUrl();
    sessionApi("/auth/status").then(function (status) {
      if (!status || !status.oidc) {
        showKeySignIn();
        if (authError) say("login-msg", "Sign-in failed. Try again.", true);
        if (state.agent && state.approver) connect(state.agent, state.approver);
        return;
      }
      showUserSignIn();
      return sessionApi("/auth/session").then(function (who) {
        return startSession(who);
      }, function (err) {
        if (err.status === 401) {
          if (authError) {
            say("login-msg", AUTH_ERRORS[authError] || AUTH_ERRORS.provider, true);
          }
          return;
        }
        say("login-msg", "Could not reach the server: " + err.message, true);
      });
    }, function (err) {
      // Without a status answer, fall back to key sign-in rather than an empty page.
      showKeySignIn();
      say("login-msg", "Could not reach the server: " + err.message, true);
    });
  }

  /* ---- wiring ---- */

  $("login-form").addEventListener("submit", function (event) {
    event.preventDefault();
    connect($("agent-key").value.trim(), $("approver-key").value.trim());
  });

  $("sso").addEventListener("click", function () { window.location.assign("/auth/login"); });

  $("keys-toggle").addEventListener("click", function () {
    var panel = $("keys-panel");
    var opening = panel.hidden;
    panel.hidden = !opening;
    this.textContent = opening ? "Use user sign-in instead" : "Use API keys instead";
    this.setAttribute("aria-pressed", opening ? "true" : "false");
  });

  $("signout").addEventListener("click", function () { signOut(); });
  $("refresh").addEventListener("click", function () { refreshAll(); });
  $("submit").addEventListener("click", submitAlert);
  $("verify").addEventListener("click", function () { refreshAll(); });

  $("reveal").addEventListener("click", function () {
    var show = $("agent-key").type === "password";
    $("agent-key").type = show ? "text" : "password";
    $("approver-key").type = show ? "text" : "password";
    this.setAttribute("aria-pressed", show ? "true" : "false");
    this.textContent = show ? "Hide keys" : "Show keys";
  });

  $("pending").addEventListener("click", function (event) {
    var button = event.target.closest("button[data-act]");
    if (!button || button.disabled) return;
    decide(button.getAttribute("data-thread"), button.getAttribute("data-act") === "approve");
  });

  $("theme").addEventListener("click", function () {
    var dark = document.documentElement.getAttribute("data-theme") !== "dark";
    applyTheme(dark);
    localStorage.setItem(KEYS.theme, dark ? "dark" : "light");
  });

  applyTheme(localStorage.getItem(KEYS.theme) === "dark");

  boot();
})();

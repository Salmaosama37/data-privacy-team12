"use strict";
const $ = id => document.getElementById(id);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const f1 = x => (x === null || x === undefined) ? "-" : Number(x).toFixed(1);
const f2 = x => Number(x).toFixed(2);
const pct = x => f2(x) + "%";

let ME = null, CSRF = "", baseline = null, POLICY = null, NOTIFY = {};

// ------------------------------------------------------------ http
async function api(url, method = "GET", body) {
  const opt = { method, headers: {}, credentials: "same-origin" };
  if (method !== "GET") {
    opt.headers["Content-Type"] = "application/json";
    opt.headers["X-CSRF-Token"] = CSRF;
    opt.body = JSON.stringify(body || {});
  }
  const r = await fetch(url, opt);
  let j = {};
  try { j = await r.json(); } catch (_) { /* not json */ }
  if (r.status === 401 && ME && !url.startsWith("/auth/")) { showLogin("Session ended, please sign in again."); }
  if (!r.ok) { const e = new Error(j.error || ("HTTP " + r.status)); e.status = r.status; throw e; }
  return j;
}
function msg(id, text, kind) { const s = $(id); s.textContent = text || ""; s.className = "status" + (kind ? " " + kind : ""); }
const can = p => ME && ME.permissions.includes(p);
function show(id) { ["view-login", "view-mfa", "view-password", "view-app"].forEach(v => $(v).classList.toggle("hidden", v !== id)); }

// ------------------------------------------------------------ auth
function showLogin(text) {
  ME = null; CSRF = ""; $("whoami").classList.add("hidden");
  show("view-login"); msg("lg-msg", text || "", text ? "err" : "");
}
$("form-login").addEventListener("submit", async e => {
  e.preventDefault();
  try {
    const r = await api("/auth/login", "POST", { username: $("lg-user").value, password: $("lg-pass").value });
    $("lg-pass").value = "";
    $("mfa-setup").classList.toggle("hidden", r.next !== "mfa_setup");
    if (r.next === "mfa_setup") {
      $("mfa-secret").textContent = r.secret.replace(/(.{4})/g, "$1 ").trim();
      $("mfa-uri").textContent = r.otpauth_uri;
    }
    show("view-mfa"); $("mfa-code").value = ""; $("mfa-code").focus(); msg("mfa-msg", "");
  } catch (err) { msg("lg-msg", err.message, "err"); }
});
$("form-mfa").addEventListener("submit", async e => {
  e.preventDefault();
  try { enterApp(await api("/auth/mfa", "POST", { code: $("mfa-code").value })); }
  catch (err) { msg("mfa-msg", err.message, "err"); if (err.status === 401 && /again/.test(err.message)) showLogin(err.message); }
});
$("btn-logout").addEventListener("click", async () => { try { await api("/auth/logout", "POST"); } catch (_) {} showLogin(); });
$("btn-pw").addEventListener("click", () => { show("view-password"); msg("pw-msg", ""); });
$("form-pw").addEventListener("submit", async e => {
  e.preventDefault();
  try {
    await api("/auth/password", "POST", { old: $("pw-old").value, new: $("pw-new").value });
    $("pw-old").value = $("pw-new").value = "";
    showLogin(); msg("lg-msg", "Password changed. Sign in with the new password.", "ok");
  } catch (err) { msg("pw-msg", err.message, "err"); }
});

function enterApp(me) {
  ME = me; CSRF = me.csrf;
  $("who-name").textContent = me.username;
  $("who-role").textContent = me.role;
  $("who-tls").textContent = me.tls ? "HTTPS" : "HTTP (no TLS)";
  $("who-tls").className = "badge " + (me.tls ? "okb" : "warnb");
  $("whoami").classList.remove("hidden");
  if (me.must_change_password) { show("view-password"); msg("pw-msg", "Your account needs a new password before you continue.", "err"); return; }
  show("view-app");
  document.querySelectorAll("[data-perm]").forEach(el => el.classList.toggle("hidden", !can(el.dataset.perm)));
  document.querySelectorAll("[data-role]").forEach(el => el.classList.toggle("hidden", el.dataset.role !== me.role));
  $("internal-wrap").classList.toggle("hidden", !can("data.view_internal"));
  const first = [...document.querySelectorAll("#tabs [data-tab]")].find(b => !b.classList.contains("hidden"));
  openTab(first.dataset.tab);
  loadPolicy();
  if (can("attack.run")) loadDatasets();
}
document.querySelectorAll("#tabs [data-tab]").forEach(b => b.addEventListener("click", () => openTab(b.dataset.tab)));
function openTab(name) {
  document.querySelectorAll(".tab").forEach(t => t.classList.toggle("hidden", t.id !== "tab-" + name));
  document.querySelectorAll("#tabs [data-tab]").forEach(b => b.classList.toggle("active", b.dataset.tab === name));
  msg("global-status", "");
  if (name === "releases") loadReleases();
  if (name === "incidents") { loadReleases(); loadIncidents(); }
  if (name === "admin") { loadUsers(); loadAudit(); }
}

// ------------------------------------------------------------ lab
async function loadDatasets() {
  try {
    const ds = await api("/api/datasets");
    $("dataset").innerHTML = ds.map(d => {
      const st = Object.values(d.files).includes("encrypted") ? " [encrypted at rest]" : (d.available ? " [plaintext]" : " [missing: download it]");
      return "<option value='" + esc(d.key) + "'" + (d.available ? "" : " disabled") + ">" + esc(d.title + st) + "</option>";
    }).join("");
  } catch (err) { msg("global-status", err.message, "err"); }
}
function gridTable(el, t) {
  if (!t || !t.rows) { $(el).innerHTML = ""; return; }
  $(el).innerHTML = "<tr>" + t.columns.map(c => "<th>" + esc(c) + "</th>").join("") + "</tr>" +
    t.rows.map(r => "<tr>" + r.map(v => "<td>" + esc(v) + "</td>").join("") + "</tr>").join("");
}
function table(el, rows) {
  if (!rows || !rows.length) { $(el).innerHTML = ""; return; }
  const cols = Object.keys(rows[0]);
  $(el).innerHTML = "<tr>" + cols.map(c => "<th>" + esc(c) + "</th>").join("") + "</tr>" +
    rows.map(r => "<tr>" + cols.map(c => "<td>" + esc(r[c]) + "</td>").join("") + "</tr>").join("");
}
$("btn-prepare").addEventListener("click", async () => {
  msg("global-status", "Preparing data...");
  try {
    const r = await api("/api/prepare", "POST", { dataset: $("dataset").value, seed: +$("seed").value });
    $("prepare-out").innerHTML =
      "<b>" + esc(r.dataset_title) + "</b>: raw rows " + r.raw_rows + " &rarr; cleaned <b>" + r.cleaned_rows +
      "</b> | released <b>" + r.released_rows + "</b> | attacker register <b>" + r.auxiliary_rows +
      "</b> | in both <b>" + r.overlap_rows + "</b><br>Quasi-identifiers: " + esc(r.quasi_identifiers.join(", ")) +
      " | sensitive: <b>" + esc(r.sensitive) + "</b><br>Unique quasi-identifier combinations: <b>" +
      f1(r.unique_qi_combinations_share) + "%</b> of released rows | majority-class accuracy " +
      f1(r.majority_baseline_accuracy) + "% | generalisation lattice: " + r.lattice_size + " nodes";
    $("masking").classList.remove("hidden");
    gridTable("tbl-internal", r.internal_preview);
    gridTable("tbl-masked", r.release_preview);
    const l = $("l"); l.innerHTML = "<option value='1'>1 (off)</option>";
    for (let i = 2; i <= r.sensitive_values.length; i++) l.innerHTML += "<option value='" + i + "'>" + i + "</option>";
    ["btn-before", "btn-after", "btn-sweep"].forEach(i => $(i).disabled = false);
    baseline = null; $("b-exact").textContent = $("b-exp").textContent = "-"; $("b-list").innerHTML = "";
    msg("global-status", "Data ready. Run the attack on the masked-only release.", "ok");
  } catch (err) { msg("global-status", err.message, "err"); }
});

function settings() {
  return { k: Math.max(1, +$("k-num").value || 1), l: +$("l").value, t: $("t").value,
           max_suppress: +$("s-range").value };
}
function items(r) {
  return [["Correct exact matches", r.correct + " of " + r.claims + " claims (precision " + f1(r.precision) + "%)"],
          ["Highest individual risk", pct(r.max_risk)],
          ["Homogeneity exposure", pct(r.attribute_exposure)],
          ["Attribute inference", f1(r.inference_accuracy) + "% (baseline " + f1(r.inference_baseline) + "%)"],
          ["Classifier accuracy", f1(r.accuracy) + "%"],
          ["Aggregate query error", f2(r.query_error) + " pp"],
          ["Information loss", f1(r.info_loss) + "%"],
          ["Records suppressed", f1(r.suppression_share) + "%"],
          ["Groups / smallest group", r.classes + " / " + r.min_class],
          ["Max distance to overall distribution", f2(r.max_emd)]];
}
function fillList(id, r) {
  $(id).innerHTML = items(r).map(([a, b]) => "<li><span>" + esc(a) + "</span><b>" + esc(b) + "</b></li>").join("");
}
$("btn-before").addEventListener("click", runBefore);
async function runBefore() {
  msg("global-status", "Running the attack on the masked-only release...");
  try {
    baseline = await api("/api/evaluate", "POST", { k: 1, l: 1, t: "off", max_suppress: 0 });
    $("b-exact").textContent = pct(baseline.reid_rate);
    $("b-exp").textContent = pct(baseline.expected_reid);
    fillList("b-list", baseline);
    msg("global-status", "Baseline recorded: masking alone leaves people re-identifiable.", "ok");
  } catch (err) { msg("global-status", err.message, "err"); }
}
let pending = 0;
$("btn-after").addEventListener("click", runAfter);
async function runAfter() {
  const s = settings(), my = ++pending;
  msg("global-status", "Anonymising (k=" + s.k + ", l=" + s.l + ", t=" + s.t + ") and re-running the identical attack...");
  try {
    if (!baseline) await runBefore();
    const r = await api("/api/evaluate", "POST", s);
    if (my !== pending) return;                       // a newer request is on its way
    $("a-title").textContent = "k=" + r.k + ", l=" + r.l + ", t=" + (r.t === null ? "off" : r.t);
    $("a-exact").textContent = pct(r.reid_rate);
    $("a-exp").textContent = pct(r.expected_reid);
    fillList("a-list", r);
    $("a-node").innerHTML = "<b>Generalisation chosen</b> (node " + r.nodes_checked + " of " + r.lattice_size + "): " +
      Object.entries(r.node_names).map(([q, n]) => esc(q) + " = " + esc(n)).join(" &middot; ");
    const dl = $("dl-candidate");
    dl.href = "/api/candidate.csv?k=" + r.k + "&l=" + r.l + "&t=" + (r.t === null ? "off" : r.t) + "&max_suppress=" + s.max_suppress;
    dl.classList.remove("hidden");
    msg("global-status", "Done.", "ok");
  } catch (err) { msg("global-status", err.message, "err"); }
}
let timer = null;
function liveUpdate() {
  if (!$("live").checked || $("btn-after").disabled) return;
  clearTimeout(timer); timer = setTimeout(runAfter, 350);
}
$("k-range").addEventListener("input", () => { $("k-num").value = $("k-range").value; liveUpdate(); });
$("k-num").addEventListener("input", () => { $("k-range").value = Math.min(100, +$("k-num").value || 1); liveUpdate(); });
$("s-range").addEventListener("input", () => { $("s-val").textContent = $("s-range").value + "%"; liveUpdate(); });
["l", "t"].forEach(id => $(id).addEventListener("change", liveUpdate));

// ---- charts (plain SVG, no external libraries)
const COLORS = ["#c0392b", "#2e86c1", "#d68910", "#7d3c98", "#1e8449"];
// fit=true: axis fitted to the data (for accuracy, where 0 hides the change)
function chart(id, xs, series, fit) {
  const W = 360, H = 210, m = { l: 40, r: 22, t: 22, b: 26 };
  const all = series.flatMap(s => s.ys);
  let lo = 0, hi = Math.max(...all, 1) * 1.1;
  if (fit) {
    const a = Math.min(...all), b = Math.max(...all), pad = Math.max((b - a) * 0.2, 0.5);
    lo = Math.max(0, a - pad); hi = b + pad;
  }
  const iw = W - m.l - m.r, ih = H - m.t - m.b;
  const X = i => m.l + (xs.length === 1 ? iw / 2 : iw * i / (xs.length - 1));
  const Y = v => m.t + ih - ih * (v - lo) / (hi - lo);
  let s = "<svg viewBox='0 0 " + W + " " + H + "' width='100%' role='img'>";
  for (let t = 0; t <= 4; t++) {
    const v = lo + (hi - lo) * t / 4;
    s += "<line x1='" + m.l + "' x2='" + (W - m.r) + "' y1='" + Y(v) + "' y2='" + Y(v) + "' class='grid'/>" +
         "<text x='" + (m.l - 4) + "' y='" + (Y(v) + 4) + "' text-anchor='end'>" + v.toFixed(hi - lo < 10 ? 1 : 0) + "</text>";
  }
  xs.forEach((x, i) => s += "<text x='" + X(i) + "' y='" + (H - 8) + "' text-anchor='middle'>k=" + x + "</text>");
  series.forEach((se, j) => {
    const c = COLORS[j % COLORS.length];
    s += "<polyline fill='none' stroke='" + c + "' stroke-width='2.5' points='" + se.ys.map((v, i) => X(i) + "," + Y(v)).join(" ") + "'/>";
    se.ys.forEach((v, i) => s += "<circle cx='" + X(i) + "' cy='" + Y(v) + "' r='3.5' fill='" + c + "'><title>" + esc(se.name) + ": " + f2(v) + "</title></circle>");
    s += "<rect x='" + (m.l + j * 120) + "' y='4' width='10' height='10' fill='" + c + "'/><text x='" + (m.l + 14 + j * 120) + "' y='13'>" + esc(se.name) + "</text>";
  });
  $(id).innerHTML = s + "</svg>";
}
$("btn-sweep").addEventListener("click", async () => {
  const s = settings();
  const ks = $("sweep-ks").value.split(/[ ,]+/).map(Number).filter(x => x >= 1);
  msg("global-status", "Running sweep...");
  try {
    const rows = await api("/api/sweep", "POST", { ks, l: s.l, t: s.t, max_suppress: s.max_suppress });
    const xs = rows.map(r => r.k), col = k => rows.map(r => r[k]);
    chart("ch-reid", xs, [{ name: "exact", ys: col("reid_rate") }, { name: "expected", ys: col("expected_reid") }]);
    chart("ch-attr", xs, [{ name: "homogeneity", ys: col("attribute_exposure") }, { name: "inference", ys: col("inference_accuracy") }, { name: "baseline", ys: col("inference_baseline") }]);
    chart("ch-acc", xs, [{ name: "accuracy (axis not from 0)", ys: col("accuracy") }], true);
    chart("ch-q", xs, [{ name: "query error", ys: col("query_error") }]);
    chart("ch-loss", xs, [{ name: "info loss", ys: col("info_loss") }, { name: "suppressed", ys: col("suppression_share") }]);
    table("tbl-sweep", rows.map(r => ({ k: r.k, l: r.l, t: r.t === null ? "off" : r.t, "exact re-ID %": f2(r.reid_rate),
      "expected re-ID %": f2(r.expected_reid), "max risk %": f1(r.max_risk), "homogeneity %": f2(r.attribute_exposure),
      "inference %": f1(r.inference_accuracy), "accuracy %": f1(r.accuracy), "query err pp": f2(r.query_error),
      "info loss %": f1(r.info_loss), "suppressed %": f1(r.suppression_share), rows: r.released_rows })));
    msg("global-status", "Sweep complete.", "ok");
  } catch (err) { msg("global-status", err.message, "err"); }
});

// ------------------------------------------------------------ releases
async function loadPolicy() {
  try {
    const p = await api("/api/policy"); POLICY = p.policy; NOTIFY = p.notify_parties;
    $("policy-text").textContent = "k ≥ " + POLICY.min_k + ", l ≥ " + POLICY.min_l +
      ", exact re-identification = 0%, expected re-identification ≤ " + POLICY.max_expected_reid_pct + "%.";
  } catch (_) { /* researcher etc. */ }
}
let RELEASES = [];
async function loadReleases() {
  try {
    RELEASES = await api("/api/releases");
    $("tbl-releases").innerHTML = "<tr><th>ID</th><th>Dataset</th><th>Status</th><th>Settings</th><th>Expected re-ID</th><th>Accuracy</th><th>Created</th><th></th></tr>" +
      RELEASES.map(r => "<tr><td>" + esc(r.id) + "</td><td>" + esc(r.dataset) + "</td><td><span class='badge st-" + esc(r.status) + "'>" + esc(r.status) +
        "</span></td><td>k=" + esc(r.params.k) + " l=" + esc(r.params.l) + " t=" + esc(r.params.t === null ? "off" : r.params.t) +
        "</td><td>" + pct(r.metrics.expected_reid) + "</td><td>" + f1(r.metrics.accuracy) + "%</td><td>" + esc(r.created_at.replace("T", " ").slice(0, 16)) +
        " by " + esc(r.created_by) + "</td><td>" +
        "<a class='link' href='/api/releases/" + encodeURIComponent(r.id) + "/download'>download</a>" +
        (can("release.withdraw") && r.status === "published" ? " <button class='ghost small' data-withdraw='" + esc(r.id) + "'>withdraw</button>" : "") +
        "</td></tr>").join("");
    $("inc-release").innerHTML = RELEASES.filter(r => r.status === "published")
      .map(r => "<option value='" + esc(r.id) + "'>" + esc(r.id + " (" + r.dataset + ", k=" + r.params.k + ")") + "</option>").join("");
  } catch (err) { msg("global-status", err.message, "err"); }
}
$("tbl-releases").addEventListener("click", async e => {
  const id = e.target.dataset && e.target.dataset.withdraw;
  if (!id) return;
  try { await api("/api/releases/" + encodeURIComponent(id) + "/withdraw", "POST", { reason: "manual withdrawal" }); loadReleases(); }
  catch (err) { msg("global-status", err.message, "err"); }
});
$("btn-publish").addEventListener("click", async () => {
  try {
    const r = await api("/api/releases", "POST", settings());
    msg("publish-msg", "Published " + r.id + ".", "ok"); loadReleases();
  } catch (err) { msg("publish-msg", err.message, "err"); }
});
$("btn-forbidden").addEventListener("click", async () => {
  try { await api("/api/evaluate", "POST", { k: 1 }); msg("forbidden-msg", "Unexpected: the server allowed it!", "err"); }
  catch (err) { msg("forbidden-msg", "Blocked by the server (HTTP " + err.status + "): " + err.message, "ok"); }
});

// ------------------------------------------------------------ incidents
$("btn-incident").addEventListener("click", async () => {
  try {
    const inc = await api("/api/incidents", "POST", { release_id: $("inc-release").value, severity: $("inc-sev").value, description: $("inc-desc").value });
    msg("inc-msg", inc.id + " opened. Release " + inc.release_id + " withdrawn.", "ok"); $("inc-desc").value = "";
    loadReleases(); loadIncidents();
  } catch (err) { msg("inc-msg", err.message, "err"); }
});
const STEPS = ["contained", "assessed", "notified", "strengthened", "closed"];
async function loadIncidents() {
  let incs = [];
  try { incs = await api("/api/incidents"); } catch (err) { msg("inc-msg", err.message, "err"); return; }
  $("incidents").innerHTML = incs.map(i => {
    const done = STEPS.indexOf(i.status), id = esc(i.id);
    const steps = STEPS.map((s, n) => "<li class='" + (n <= done ? "done" : "") + "'>" + s + "</li>").join("");
    let body = "<p><b>" + id + "</b> &middot; release " + esc(i.release_id) + " &middot; severity " + esc(i.severity) +
      " &middot; opened " + esc(i.opened_at.replace("T", " ").slice(0, 16)) + " by " + esc(i.opened_by) +
      "<br>" + esc(i.description) + "<br><span class='muted'>Notify regulator by " + esc(i.notify_deadline.replace("T", " ").slice(0, 16)) +
      " UTC (72 h) &middot; people who downloaded it: " + esc((i.recipients || []).join(", ") || "none") + "</span></p>";
    if (i.assessment) {
      const a = i.assessment;
      body += "<table><tr><th>Attacker</th><th>exact re-ID</th><th>expected re-ID</th><th>max risk</th><th>homogeneity</th><th>inference</th></tr>" +
        Object.entries(a).map(([k, v]) => "<tr><td>" + esc(k.replace("_", " ")) + "</td><td>" + pct(v.reid_rate) + "</td><td>" + pct(v.expected_reid) +
          "</td><td>" + pct(v.max_risk) + "</td><td>" + pct(v.attribute_exposure) + "</td><td>" + f1(v.inference_accuracy) + "% (base " + f1(v.inference_baseline) + "%)</td></tr>").join("") + "</table>";
    }
    if (i.status !== "closed") {
      body += "<div class='row'>";
      body += "<button data-act='assess' data-id='" + id + "'>2. Assess (re-run attack + stronger attacker)</button></div>";
      body += "<div class='row'>" + Object.entries(NOTIFY).map(([k, v]) =>
        "<label class='inline'><input type='checkbox' data-party='" + esc(k) + "' data-for='" + id + "'" + (i.notifications[k] ? " checked disabled" : "") + "> " + esc(v) + "</label>").join("") +
        "<button data-act='notify' data-id='" + id + "'>3. Record notifications</button></div>";
      const sg = i.suggestion || { k: 10, l: 2, t: 0.3 };
      if (i.new_release_id) body += "<p class='muted'>4. Re-released as " + esc(i.new_release_id) + "</p>";
      else body += "<div class='row'>k <input type='number' class='narrowin' id='sk-" + id + "' value='" + esc(sg.k) + "'> l <input type='number' class='narrowin' id='sl-" + id + "' value='" + esc(sg.l) + "'>" +
        " t <input class='narrowin' id='st-" + id + "' value='" + esc(sg.t === null ? "off" : sg.t) + "'>" +
        "<button data-act='strengthen' data-id='" + id + "'>4. Strengthen and re-release</button></div>";
      body += "<div class='row'><input class='grow' id='ll-" + id + "' placeholder='Lessons learned (required to close)'>" +
        "<button data-act='close' data-id='" + id + "'>5. Close</button></div>";
    } else {
      body += "<p><b>Lessons learned:</b> " + esc(i.lessons) + "</p>";
    }
    body += "<details><summary>Timeline (" + i.timeline.length + ")</summary><ul class='timeline'>" +
      i.timeline.map(t => "<li>" + esc(t.ts.replace("T", " ").slice(0, 19)) + " &middot; <b>" + esc(t.step) + "</b> by " + esc(t.by) + ": " + esc(t.detail) + "</li>").join("") + "</ul></details>";
    return "<section class='card'><ol class='steps'>" + steps + "</ol>" + body + "</section>";
  }).join("");
}
$("incidents").addEventListener("click", async e => {
  const act = e.target.dataset && e.target.dataset.act, id = e.target.dataset && e.target.dataset.id;
  if (!act) return;
  e.target.disabled = true;
  try {
    if (act === "assess") { msg("inc-msg", "Re-running the attacks..."); await api("/api/incidents/" + id + "/assess", "POST"); }
    if (act === "notify") {
      const parties = [...document.querySelectorAll("input[data-for='" + id + "']:checked:not(:disabled)")].map(x => x.dataset.party);
      await api("/api/incidents/" + id + "/notify", "POST", { parties });
    }
    if (act === "strengthen") {
      await api("/api/incidents/" + id + "/strengthen", "POST", { k: +$("sk-" + id).value, l: +$("sl-" + id).value, t: $("st-" + id).value, max_suppress: 5 });
      loadReleases();
    }
    if (act === "close") await api("/api/incidents/" + id + "/close", "POST", { lessons: $("ll-" + id).value });
    msg("inc-msg", "Step recorded.", "ok");
  } catch (err) { msg("inc-msg", err.message, "err"); }
  loadIncidents();
});

// ------------------------------------------------------------ admin
async function loadUsers() {
  try {
    const r = await api("/api/admin/users");
    $("nu-role").innerHTML = r.roles.map(x => "<option>" + esc(x) + "</option>").join("");
    $("tbl-users").innerHTML = "<tr><th>User</th><th>Role</th><th>MFA</th><th>Status</th><th></th></tr>" +
      r.users.map(u => "<tr><td>" + esc(u.username) + "</td><td>" + esc(u.role) + "</td><td>" + (u.mfa_enrolled ? "enrolled" : "not yet") +
        "</td><td>" + (u.disabled ? "disabled" : u.locked ? "locked" : "active") + "</td><td>" +
        (u.disabled ? "<button class='ghost small' data-u='" + esc(u.username) + "' data-a='enable'>enable</button>"
                    : "<button class='ghost small' data-u='" + esc(u.username) + "' data-a='disable'>disable</button>") +
        " <button class='ghost small' data-u='" + esc(u.username) + "' data-a='reset-mfa'>reset MFA</button></td></tr>").join("");
  } catch (err) { msg("nu-msg", err.message, "err"); }
}
$("tbl-users").addEventListener("click", async e => {
  const u = e.target.dataset && e.target.dataset.u, a = e.target.dataset && e.target.dataset.a;
  if (!u) return;
  try { await api("/api/admin/users/" + encodeURIComponent(u) + "/" + a, "POST"); loadUsers(); msg("nu-msg", a + " done for " + u, "ok"); }
  catch (err) { msg("nu-msg", err.message, "err"); }
});
$("btn-newuser").addEventListener("click", async () => {
  try {
    const r = await api("/api/admin/users", "POST", { username: $("nu-name").value, role: $("nu-role").value });
    msg("nu-msg", "Created " + r.username + ". Temporary password (shown once): " + r.temporary_password, "ok"); loadUsers();
  } catch (err) { msg("nu-msg", err.message, "err"); }
});
async function loadAudit() {
  try {
    const rows = await api("/api/admin/audit?n=300&prefix=" + encodeURIComponent($("audit-filter").value));
    $("tbl-audit").innerHTML = "<tr><th>Time (UTC)</th><th>User</th><th>Role</th><th>Action</th><th>Outcome</th><th>Detail</th><th>IP</th></tr>" +
      rows.map(r => "<tr class='" + (r.outcome === "ok" ? "" : "warnrow") + "'><td>" + esc(r.ts.replace("T", " ").slice(0, 19)) + "</td><td>" + esc(r.user) +
        "</td><td>" + esc(r.role) + "</td><td>" + esc(r.action) + "</td><td>" + esc(r.outcome) + "</td><td><code>" +
        esc(JSON.stringify(r.detail)) + "</code></td><td>" + esc(r.ip) + "</td></tr>").join("");
  } catch (err) { msg("verify-msg", err.message, "err"); }
}
$("btn-audit").addEventListener("click", loadAudit);
$("audit-filter").addEventListener("change", loadAudit);
$("btn-verify").addEventListener("click", async () => {
  try {
    const r = await api("/api/admin/audit/verify");
    msg("verify-msg", r.ok ? "Intact: all " + r.lines + " entries verified." : "TAMPERED: chain breaks at line " + r.first_bad_line + ".", r.ok ? "ok" : "err");
    loadAudit();
  } catch (err) { msg("verify-msg", err.message, "err"); }
});

// ------------------------------------------------------------ start
(async () => { try { enterApp(await api("/auth/me")); } catch (_) { showLogin(); } })();

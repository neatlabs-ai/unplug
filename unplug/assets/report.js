(function () {
  "use strict";
  var D = JSON.parse(document.getElementById("unplug-data").textContent);
  var M = D.meta || {}, S = D.summary || {}, DEV = D.devices || [], L = D.verdict_labels || {};
  var main = document.getElementById("main");
  var ORDER = { likely: 0, suspicious: 1, review: 2, allowed: 3, clean: 4 };

  // ---------- tiny DOM helper: strings always become text nodes, never HTML
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "style") el.style.cssText = v; // CSSOM, allowed under the hash-pinned CSP
      else if (k === "text") el.textContent = v;
      else if (k.indexOf("on") === 0) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    var kids = Array.prototype.slice.call(arguments, 2).flat(Infinity);
    kids.forEach(function (c) {
      if (c === null || c === undefined || c === false) return;
      el.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
    });
    return el;
  }
  function t16(s) { return s ? String(s).slice(0, 16).replace("T", " ") : "-"; }
  function plural(n, a, b) { return n + " " + (n === 1 ? a : (b || a + "s")); }
  function vt(v) { return h("span", { class: "vt " + v, text: L[v] || v }); }
  function th(list) { return h("thead", null, h("tr", null, list.map(function (t) { return h("th", { text: t }); }))); }
  function copyBtn(getText, label) {
    return h("button", { class: "btn", type: "button", onclick: function (ev) {
      var t = getText(), b = ev.currentTarget;
      var done = function () { b.textContent = "Copied"; setTimeout(function () { b.textContent = label || "Copy"; }, 1400); };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(t).then(done, function () { fallback(t); done(); });
      else { fallback(t); done(); }
    } }, label || "Copy");
  }
  function fallback(t) { var ta = h("textarea"); ta.value = t; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch (e) {} ta.remove(); }
  function saveBtn(getText, name, label) {
    return h("button", { class: "btn", type: "button", onclick: function () {
      var blob = new Blob([getText()], { type: "text/plain;charset=utf-8" });
      var a = h("a", { href: URL.createObjectURL(blob), download: name });
      document.body.appendChild(a); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
    } }, label || "Download");
  }
  var tip = h("div", { class: "tip", hidden: true }); document.body.appendChild(tip);
  function hover(el, text) {
    el.addEventListener("mousemove", function (e) { tip.textContent = text; tip.hidden = false; tip.style.left = (e.clientX + 12) + "px"; tip.style.top = (e.clientY + 12) + "px"; });
    el.addEventListener("mouseleave", function () { tip.hidden = true; });
  }

  // ---------- header
  var tlp = document.getElementById("tlp");
  tlp.textContent = (M.classification || "TLP:AMBER") + (M.redacted
    ? "  ·  SHARE-SAFE COPY: users, tenants, your device names and your IPs replaced with aliases. Attacker indicators kept."
    : "  ·  CONTAINS USER NAMES, DEVICE NAMES AND IPS: share the share-safe copy outside your team");
  if (M.redacted) tlp.className = "tlp green";
  document.getElementById("subtitle").textContent = (M.title || "Hunt") + " · " + t16(M.generated) + " UTC · v" + M.version;
  document.title = "UNPLUG · " + (M.title || "report");
  var right = document.getElementById("topright");
  if (M.exports && M.exports.length) {
    var list = h("div", { class: "dd-list", hidden: true });
    M.exports.forEach(function (f) { list.appendChild(h("a", { class: "dd-item", href: f.href }, h("b", { text: f.label }), h("span", { text: f.desc }))); });
    var dd = h("div", { class: "dd" }, h("button", { class: "btn primary", type: "button", "aria-haspopup": "true", onclick: function (e) { e.stopPropagation(); list.hidden = !list.hidden; } }, "Export ▾"), list);
    document.addEventListener("click", function () { list.hidden = true; });
    right.appendChild(dd);
  }
  if (M.share_href) right.appendChild(h("a", { class: "btn", href: M.share_href, title: "Same report with users, tenants and your IPs replaced by aliases" }, M.redacted ? "Full view" : "Share-safe view"));
  if (M.home) right.appendChild(h("a", { class: "btn", href: M.home }, "New hunt"));

  // ---------- tabs
  var flagged = DEV.filter(function (d) { return ORDER[d.verdict] <= 2; });
  var TABS = [["overview", "Overview"], ["devices", "Devices", DEV.length], ["users", "Accounts", (D.users || []).length], ["fix", "Fix"],
              ["prevent", "Prevent"], ["hunt", "Hunt"], ["data", "Data"], ["method", "Method"]];
  var tabsEl = document.getElementById("tabs"), sections = {};
  TABS.forEach(function (t) {
    var b = h("button", { type: "button", role: "tab", "aria-selected": "false", "data-tab": t[0], onclick: function () { show(t[0]); } }, t[1], t[2] !== undefined ? h("span", { class: "count", text: String(t[2]) }) : null);
    tabsEl.appendChild(b);
    sections[t[0]] = h("section", { id: "tab-" + t[0], hidden: true });
    main.appendChild(sections[t[0]]);
  });
  var built = {};
  function show(id, arg) {
    Object.keys(sections).forEach(function (k) { sections[k].hidden = k !== id; });
    Array.prototype.forEach.call(tabsEl.children, function (b) { b.setAttribute("aria-selected", b.getAttribute("data-tab") === id ? "true" : "false"); });
    if (!built[id]) { BUILD[id](sections[id]); built[id] = true; }
    if (id === "devices" && arg) selectDevice(arg);
    try { history.replaceState(null, "", "#" + id + (arg ? ":" + arg : "")); } catch (e) {}
    window.scrollTo(0, 0);
  }

  // ---------- overview
  function overview(sec) {
    var hit = S.likely + S.suspicious, cls = S.likely ? "bad" : (hit || S.orphans ? "warn" : "ok");
    var head = hit ? plural(S.likely, "device") + " look attacker-registered" + (S.suspicious ? "; " + S.suspicious + " more suspicious" : "")
      : S.orphans ? plural(S.orphans, "account") + " handed a registration token to another address"
      : "No rogue devices in the data you provided";
    var sub = hit || S.orphans
      ? "Someone approved a device code, then a script elsewhere registered a device in your Entra ID and got a long-lived token tied to it. A password reset alone leaves that token working. Follow the steps below in order."
      : (S.checks_ran < S.checks_total ? "Some checks couldn't run - see 'Fill the gaps' below before you call it clean." : "All checks ran. Keep the prevention steps in place; this campaign is active.");
    sec.appendChild(h("div", { class: "verdict " + cls, style: "margin-bottom:16px" }, h("h1", { text: head }), h("p", { class: "muted", style: "margin:4px 0 0", text: sub })));
    var tiles = [[S.likely, "likely rogue devices", "crit"], [S.suspicious, "suspicious", "high"], [S.review, "worth a look", "med"],
                 [S.users_affected, "accounts involved", "info"], [S.orphans, "token, no device on record", S.orphans ? "high" : "info"],
                 [S.device_code_users, "accounts using device-code sign-in", "info"]];
    sec.appendChild(h("div", { class: "grid g3", style: "margin-bottom:16px" }, tiles.map(function (t) {
      return h("div", { class: "tile " + t[2] }, h("div", { class: "bar" }), h("div", { class: "v", text: String(t[0]) }), h("div", { class: "k", text: t[1] }));
    })));
    var steps = h("ol", { class: "steps" }, (D.next_steps || []).map(function (s) { return h("li", null, h("div", null, h("b", { text: s.title }), h("p", { text: s.text }))); }));
    var right = h("div", { class: "card" }, h("h2", { text: "Checks" }), h("div", null, (D.coverage || []).map(function (c) {
      return h("div", { class: "check" }, h("span", { class: c.ran ? "ok" : "no", text: c.ran ? "✓" : "✗", "aria-label": c.ran ? "ran" : "did not run" }),
        h("div", null, h("div", { text: c.check }), c.ran ? null : h("div", { class: "small muted", text: "Needs: " + c.needs })));
    })));
    sec.appendChild(h("div", { class: "split" }, h("div", { class: "card" }, h("h2", { text: "What to do, in order" }), steps), right));
    if (flagged.length) {
      var tb = h("tbody");
      flagged.forEach(function (d) {
        tb.appendChild(h("tr", { class: "row", tabindex: "0", onclick: function () { show("devices", d.key); }, onkeydown: function (e) { if (e.key === "Enter") show("devices", d.key); } },
          h("td", null, vt(d.verdict)), h("td", { class: "score", text: String(d.score) }), h("td", { class: "mono", text: d.name || "(no name)" }),
          h("td", { class: "small", text: d.people.join(", ") || "-" }), h("td", { class: "small", text: t16(d.registered) }),
          h("td", { class: "small", text: d.activity.touched.join(", ") || "-" })));
      });
      sec.appendChild(h("div", { class: "card", style: "overflow:auto" }, h("h2", { text: "Flagged devices" }),
        h("table", null, th(["Verdict", "Score", "Device", "Accounts", "Registered (UTC)", "Reached"]), tb)));
    }
    var reg = (D.tenant_signals || {}).windows_registrations_by_day || [];
    if (reg.length) {
      var byDay = {}; reg.forEach(function (r) { byDay[r[0]] = r[1]; });
      var end = new Date(reg[reg.length - 1][0] + "T00:00:00Z"), days = [];
      for (var i = 59; i >= 0; i--) { var dd = new Date(end.getTime() - i * 86400000).toISOString().slice(0, 10); days.push([dd, byDay[dd] || 0]); }
      var max = Math.max(1, Math.max.apply(null, days.map(function (r) { return r[1]; })));
      var bars = h("div", { class: "bars", role: "img", "aria-label": "Windows device registrations per day, last 60 days" });
      days.forEach(function (r) { var b = h("div", { class: r[1] ? null : "zero", style: "height:" + (r[1] ? Math.max(4, Math.round(r[1] / max * 100)) : 2) + "%" }); hover(b, r[0] + ": " + plural(r[1], "Windows registration")); bars.appendChild(b); });
      sec.appendChild(h("div", { class: "card" }, h("h2", { text: "Windows device registrations, last 60 days of your data" }),
        h("p", { class: "small muted", text: "Peak " + plural(max, "registration") + " in a day. A spike you can't explain (no hardware refresh, no new starters) is worth a look." }),
        bars, h("div", { class: "small faint", style: "display:flex;justify-content:space-between;margin-top:4px" }, h("span", { text: days[0][0] }), h("span", { text: days[59][0] }))));
    }
  }

  // ---------- devices
  var filt = { q: "", v: "flagged" }, devBody, detailEl, selKey = null;
  function devices(sec) {
    var search = h("input", { type: "search", placeholder: "Search name, account, build, ID…", "aria-label": "Search devices", oninput: function (e) { filt.q = e.target.value.toLowerCase(); renderDev(); } });
    var chips = [["flagged", "Flagged (" + flagged.length + ")"], ["likely", "Likely"], ["suspicious", "Suspicious"], ["review", "Worth a look"], ["allowed", "Allowlisted"], ["all", "All (" + DEV.length + ")"]];
    var chipEls = chips.map(function (c) {
      return h("button", { type: "button", class: "chip", "aria-pressed": c[0] === filt.v ? "true" : "false", onclick: function (e) {
        filt.v = c[0]; chipEls.forEach(function (x) { x.setAttribute("aria-pressed", "false"); }); e.currentTarget.setAttribute("aria-pressed", "true"); renderDev();
      } }, c[1]);
    });
    sec.appendChild(h("div", { class: "toolbar" }, search, chipEls));
    devBody = h("tbody");
    detailEl = h("div", { class: "card detail" }, h("div", { class: "empty", text: "Pick a device to see why it scored what it did." }));
    sec.appendChild(h("div", { class: "split" }, h("div", { class: "card", style: "overflow:auto" },
      h("table", null, th(["Verdict", "Score", "Device", "Accounts", "Registered"]), devBody)), detailEl));
    if (!flagged.length) { filt.v = "all"; chipEls[chipEls.length - 1].click(); } else renderDev();
  }
  function renderDev() {
    devBody.textContent = "";
    var rows = DEV.filter(function (d) {
      if (filt.v === "flagged" && ORDER[d.verdict] > 2) return false;
      if (filt.v !== "flagged" && filt.v !== "all" && d.verdict !== filt.v) return false;
      if (!filt.q) return true;
      return [d.name, d.os_version, d.object_id, d.device_id, d.people.join(" "), d.tenant].join(" ").toLowerCase().indexOf(filt.q) >= 0;
    });
    rows.slice(0, 1500).forEach(function (d) {
      var tr = h("tr", { class: "row" + (d.key === selKey ? " sel" : ""), tabindex: "0", onclick: function () { selectDevice(d.key); }, onkeydown: function (e) { if (e.key === "Enter") selectDevice(d.key); } },
        h("td", null, vt(d.verdict)), h("td", { class: "score", text: String(d.score) }),
        h("td", null, h("div", { text: d.name || "(no name)" }), h("div", { class: "faint small", text: (d.os_version || "no build") + (d.from_audit_only ? " · audit log only" : "") })),
        h("td", { class: "small" }, d.people.length ? d.people.map(function (u) { var i = u.indexOf("@"); return i > 0 ? h("div", null, u.slice(0, i), h("wbr"), u.slice(i)) : h("div", { text: u }); }) : "-"), h("td", { class: "small", text: t16(d.registered) }));
      tr.dataset.key = d.key;
      devBody.appendChild(tr);
    });
    if (!rows.length) devBody.appendChild(h("tr", null, h("td", { colspan: "5" }, h("div", { class: "empty", text: "Nothing matches." }))));
    else if (rows.length > 1500) devBody.appendChild(h("tr", null, h("td", { colspan: "5", class: "muted small", text: "Showing 1,500 of " + rows.length + ". Search to narrow, or use the CSV/Excel export." })));
  }
  function selectDevice(key) {
    var d = DEV.filter(function (x) { return x.key === key; })[0]; if (!d) return;
    selKey = key;
    Array.prototype.forEach.call(devBody.children, function (tr) { tr.classList.toggle("sel", tr.dataset && tr.dataset.key === key); });
    detailEl.textContent = "";
    detailEl.appendChild(h("div", { style: "display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap" },
      h("h2", { class: "mono", style: "margin:0;word-break:break-all", text: d.name || "(no name)" }), vt(d.verdict)));
    detailEl.appendChild(h("div", { class: "meter " + d.verdict, title: d.score + " of 100" }, h("i", { style: "width:" + d.score + "%" })));
    detailEl.appendChild(h("div", { class: "small muted", style: "margin:4px 0 12px", text: "Score " + d.score + " of 100 · " + (d.from_audit_only ? "seen only in the audit log (not in the device list - may already be deleted, or the list is older)" : (d.trust || "unknown") + " device") }));
    if (d.allowed_reason) detailEl.appendChild(h("div", { class: "callout", text: "Allowlist: " + d.allowed_reason }));
    var kv = h("dl", { class: "kv" });
    [["Accounts", d.people.join(", ") || "-"], ["OS", (d.os || "-") + " " + (d.os_version || "")], ["Registered", t16(d.registered) + " UTC"], ["Last seen", t16(d.last_seen)],
     ["Hardware ID", d.has_hwid ? "yes" : "no"], ["Managed / compliant", (d.managed === null ? "?" : d.managed ? "yes" : "no") + " / " + (d.compliant === null ? "?" : d.compliant ? "yes" : "no")],
     ["Make / model", (d.manufacturer || "-") + " / " + (d.model || "-")], ["Object ID", d.object_id || "-"], ["Device ID", d.device_id || "-"],
     d.tenant ? ["Tenant", d.tenant] : null, ["From file", d.source || "-"]].forEach(function (r) { if (!r) return; kv.appendChild(h("dt", { text: r[0] })); kv.appendChild(h("dd", { class: /ID$/.test(r[0]) ? "mono" : null, text: String(r[1]) })); });
    detailEl.appendChild(kv);
    detailEl.appendChild(h("h3", { style: "margin-top:16px", text: "Why this score" }));
    if (!d.indicators.length) detailEl.appendChild(h("p", { class: "muted small", text: "No indicator matched." }));
    d.indicators.forEach(function (i) {
      var w = i.weight, cls = w < 0 ? "neg" : w >= 40 ? "hi" : w >= 15 ? "mid" : "lo";
      var ev = (i.evidence || []).slice(0, 3).map(function (e) { return h("div", { class: "ev", text: t16(e.time) + "  " + e.what + "  " + (e.ip || "") + (e.ua ? "  " + e.ua : "") }); });
      detailEl.appendChild(h("div", { class: "ind" }, h("div", { class: "w " + cls, text: (w > 0 ? "+" : "") + w }), h("div", null, h("div", { class: "t", text: i.title }), h("p", { text: i.detail }), ev)));
    });
    var a = d.activity || {};
    if (a.signins) {
      detailEl.appendChild(h("h3", { style: "margin-top:16px", text: "What it did afterwards" }));
      detailEl.appendChild(h("p", { class: "small", text: plural(a.signins, "sign-in") + " from this device between " + t16(a.first) + " and " + t16(a.last) + " UTC." }));
      detailEl.appendChild(h("div", null, (a.resources || []).map(function (r) { return h("span", { class: "pill", text: r[0] + " ×" + r[1] }); })));
    }
    if ((d.timeline || []).length) {
      detailEl.appendChild(h("h3", { style: "margin-top:16px", text: "Timeline (UTC)" }));
      detailEl.appendChild(h("ul", { class: "tl" }, d.timeline.map(function (e) {
        var att = /Scripted|Registration Service|50199|from this device/.test(e.what), reg = /registered|Audit/.test(e.what);
        return h("li", { class: att ? "att" : reg ? "reg" : null }, h("div", { class: "when", text: t16(e.time) }), h("div", { text: e.what }),
          h("div", { class: "meta", text: [e.user, e.ip, e.app, e.ua].filter(Boolean).join(" · ") }));
      })));
    }
    if (!M.redacted && ORDER[d.verdict] <= 2 && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(d.object_id || "")) {
      var safeUsers = d.people.filter(function (u) { return /^[A-Za-z0-9._%+#-]+@[A-Za-z0-9.-]+$/.test(u); });
      var cmd = "# Saves evidence, then deletes the device and revokes the users' sessions. Review first.\nConnect-MgGraph -Scopes 'Device.ReadWrite.All','User.RevokeSessions.All' -NoWelcome\n" +
        "Invoke-MgGraphRequest GET 'https://graph.microsoft.com/v1.0/devices/" + d.object_id + "' | ConvertTo-Json -Depth 8 | Out-File 'evidence-" + d.object_id + ".json'\n" +
        "Invoke-MgGraphRequest DELETE 'https://graph.microsoft.com/v1.0/devices/" + d.object_id + "'\n" +
        safeUsers.map(function (u) { return "Invoke-MgGraphRequest POST 'https://graph.microsoft.com/v1.0/users/" + encodeURIComponent(u).replace(/'/g, "''") + "/revokeSignInSessions'"; }).join("\n") +
        (safeUsers.length ? "\n# Then reset each user's password and check their MFA methods and inbox rules." : "");
      detailEl.appendChild(h("h3", { style: "margin-top:16px", text: "Pull just this one" }));
      detailEl.appendChild(h("p", { class: "small muted", text: "Or use the full script on the Fix tab, which asks before each change." }));
      detailEl.appendChild(h("pre", { class: "code", text: cmd }));
      detailEl.appendChild(h("div", { style: "margin-top:8px" }, copyBtn(function () { return cmd; })));
    }
    if (window.innerWidth < 980) detailEl.scrollIntoView({ behavior: "smooth" });
  }

  // ---------- users
  function users(sec) {
    var U = D.users || [], O = D.orphans || [];
    if (O.length) {
      sec.appendChild(h("div", { class: "card" }, h("h2", { text: "Registration tokens with no device on record (" + O.length + ")" }),
        h("p", { class: "small muted", text: "These accounts approved a device code, and minutes later a token for the Device Registration Service was redeemed from another address - but no matching device was in your data. Pull a fresh device list: the device may have been registered after your export, or already removed. Revoke these accounts' sessions either way." }),
        O.map(function (o) { return h("div", { class: "ind" }, h("div", { class: "w hi", text: "!" }), h("div", null, h("div", { class: "t", text: o.user }), h("p", { text: o.detail }))); })));
    }
    var tb = h("tbody");
    U.forEach(function (u) {
      tb.appendChild(h("tr", null, h("td", null, vt(u.worst)), h("td", { class: "mono", text: u.user }),
        h("td", null, u.devices.map(function (x) { return h("a", { href: "#devices:" + x.key, style: "display:block", onclick: function (e) { e.preventDefault(); show("devices", x.key); }, text: x.name + " (" + x.score + ")" }); })),
        h("td", { text: String(u.device_code_signins) }), h("td", { text: String(u.scripted_signins) }), h("td", { text: u.orphan ? "yes" : "" }),
        h("td", { class: "small mono", text: u.ips.slice(0, 6).join(", ") + (u.ips.length > 6 ? " +" + (u.ips.length - 6) : "") })));
    });
    sec.appendChild(h("div", { class: "card", style: "overflow:auto" }, h("h2", { text: "Accounts" }),
      h("p", { class: "small muted", text: "Accounts that own or use a flagged device, used device-code sign-in, or used a scripted client." }),
      U.length ? h("table", null, th(["Worst", "Account", "Devices", "Device-code", "Scripted", "Token, no device", "IPs"]), tb) : h("div", { class: "empty", text: "No accounts of interest in this data." })));
  }

  // ---------- fix
  function fix(sec) {
    var R = D.remediation || {};
    sec.appendChild(h("div", { class: "card" }, h("h2", { text: "Why the order matters" }),
      h("ol", { class: "steps" },
        h("li", null, h("div", null, h("b", { text: "Delete the device" }), h("p", { text: "The attacker's token is bound to the device they registered. Deleting it is what actually cuts them off." }))),
        h("li", null, h("div", null, h("b", { text: "Revoke the account's sessions" }), h("p", { text: "Kills refresh tokens already issued, including any the attacker grabbed before you deleted the device." }))),
        h("li", null, h("div", null, h("b", { text: "Reset credentials and clean up" }), h("p", { text: "New password, remove MFA methods and devices the person doesn't recognise, check inbox and forwarding rules." }))))));
    if (M.redacted) { sec.appendChild(h("div", { class: "empty", text: "Remediation scripts aren't included in share-safe copies because they name your users and devices. Open the full report." })); return; }
    var scripts = R.powershell ? [["", R.powershell]] : Object.keys(R.powershell_by_tenant || {}).map(function (k) { return [k, R.powershell_by_tenant[k]]; });
    sec.appendChild(h("div", { class: "card" }, h("h2", { text: "The script" }),
      h("p", { class: "small", text: "It does nothing until you add -Execute. Each change asks you to type YES. It saves each device's details to an evidence file before deleting it. It only needs the Microsoft.Graph.Authentication module." }),
      h("pre", { class: "code", text: "Install-Module Microsoft.Graph.Authentication -Scope CurrentUser   # once\n.\\unplug-remediate.ps1                 # dry run: shows what it would do\n.\\unplug-remediate.ps1 -Execute        # asks before each change\n# If Windows blocks it: Unblock-File .\\unplug-remediate.ps1" })));
    scripts.forEach(function (s) {
      sec.appendChild(h("div", { class: "card" }, h("div", { style: "display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap" },
        h("h2", { style: "margin:0", text: s[0] ? "Tenant: " + s[0] : "unplug-remediate.ps1" }),
        h("div", { style: "display:flex;gap:8px" }, copyBtn(function () { return s[1]; }), saveBtn(function () { return "﻿" + s[1]; }, "unplug-remediate" + (s[0] ? "-" + s[0].replace(/[^\w.-]+/g, "_") : "") + ".ps1"))),
        h("pre", { class: "code", text: s[1] })));
    });
  }

  // ---------- prevent
  function prevent(sec) {
    sec.appendChild(h("p", { class: "muted", text: "These stop the next one. The first is the big one: almost nobody needs device-code sign-in." }));
    sec.appendChild(h("div", { class: "grid g2" }, ((D.remediation || {}).prevent || []).map(function (p, i) {
      return h("div", { class: "card" }, h("h2", { text: (i + 1) + ". " + p.title }), h("ol", { class: "small", style: "padding-left:18px;margin:0" }, p.steps.map(function (s) { return h("li", { text: s }); })),
        p.note ? h("p", { class: "small muted", style: "margin-bottom:0", text: p.note }) : null);
    })));
    var apps = (D.tenant_signals || {}).device_code_apps || [];
    if (apps.length) sec.appendChild(h("div", { class: "card" }, h("h2", { text: "Who uses device code today (exclusions to consider)" }),
      h("table", null, th(["App", "Device-code sign-ins"]), h("tbody", null, apps.map(function (a) { return h("tr", null, h("td", { text: a[0] }), h("td", { text: String(a[1]) })); }))),
      h("p", { class: "small muted", text: "Meeting-room devices and some command-line tools use it legitimately. Exclude those specific accounts, not everyone." })));
  }

  // ---------- hunt
  function hunt(sec) {
    var R = D.remediation || {}, T = D.tenant_signals || {};
    [["Sentinel / Log Analytics (KQL)", R.kql, "unplug-hunt.kql", "Run these across your whole log history, not just what you exported."],
     ["Quick check with Graph PowerShell", R.graph, "unplug-quick-check.ps1", "Read-only. Lists devices that report the ROADtools build or campaign names."]].forEach(function (x) {
      if (!x[1]) return;
      sec.appendChild(h("div", { class: "card" }, h("div", { style: "display:flex;justify-content:space-between;gap:8px;align-items:center;flex-wrap:wrap" }, h("h2", { style: "margin:0", text: x[0] }),
        h("div", { style: "display:flex;gap:8px" }, copyBtn(function () { return x[1]; }), saveBtn(function () { return x[1]; }, x[2]))), h("p", { class: "small muted", text: x[3] }), h("pre", { class: "code", text: x[1] })));
    });
    var ua = T.scripted_user_agents || [];
    if (ua.length) sec.appendChild(h("div", { class: "card" }, h("h2", { text: "Scripted clients seen in your sign-ins" }),
      h("table", null, th(["User agent", "Sign-ins"]), h("tbody", null, ua.map(function (a) { return h("tr", null, h("td", { class: "mono", text: a[0] }), h("td", { text: String(a[1]) })); })))));
    if (M.attacker_ips_kept && M.attacker_ips_kept.length) sec.appendChild(h("div", { class: "card" }, h("h2", { text: "Attacker-side addresses kept in this copy" }),
      h("p", { class: "small muted", text: "Addresses that redeemed registration tokens, ran scripted sign-ins or used a flagged device. Check them against your other logs and share with peers." }),
      h("div", null, M.attacker_ips_kept.map(function (ip) { return h("span", { class: "pill", text: ip }); }))));
  }

  // ---------- data
  function data(sec) {
    var F = M.files || [];
    sec.appendChild(h("div", { class: "card", style: "overflow:auto" }, h("h2", { text: "Files read" }),
      h("table", null, th(["File", "Kind", "Rows", "Format", "From", "To", "Note"]), h("tbody", null, F.map(function (f) {
        return h("tr", null, h("td", { class: "mono", text: f.file }), h("td", { text: f.kind }), h("td", { text: String(f.rows) }), h("td", { text: f.format }),
          h("td", { class: "small", text: t16(f.from) }), h("td", { class: "small", text: t16(f.to) }), h("td", { class: "small muted", text: f.note || "" }));
      })))));
    var W = M.window || {};
    sec.appendChild(h("div", { class: "card" }, h("h2", { text: "Time covered" }), h("dl", { class: "kv" },
      ["devices", "audits", "signins"].map(function (k) { var w = W[k] || []; return [h("dt", { text: { devices: "Device registrations", audits: "Audit log", signins: "Sign-in logs" }[k] }), h("dd", { text: w[0] ? t16(w[0]) + " → " + t16(w[1]) + " UTC" : "not provided" })]; })),
      h("p", { class: "small muted", text: "Sign-in logs are kept 7 days on free tenants and 30 days with Entra ID P1/P2. Anything older than your logs can't be seen here." })));
  }

  // ---------- method
  function method(sec) {
    var tb = h("tbody", null, (D.method || []).map(function (m) { return h("tr", null, h("td", { class: "mono", text: m[0] }), h("td", { class: "score", text: (m[1] > 0 ? "+" : "") + m[1] }), h("td", { class: "small", text: m[2] })); }));
    sec.appendChild(h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h2", { text: "How UNPLUG decides" }),
        h("p", { class: "small", text: "Every device gets points for each trait it shares with devices registered in the November 2026 device-code phishing campaign, and loses points for traits of a real corporate machine. 70+ is likely rogue, 40-69 suspicious, 20-39 worth a look." }),
        h("p", { class: "small", text: "The strongest signals are the hand-off (an account approves a device code, then a script at a different address redeems a registration token minutes later) and attacker-tool fingerprints (the ROADtools build, the MH-<hex> and GraphSpy names, python-requests user agents)." }),
        h("p", { class: "small muted", text: "Limits: UNPLUG only sees the exports you give it. Indicators come from public reporting and will drift as attackers change tools. A high score is a lead for a person to confirm, not proof; a low score isn't a clean bill of health if checks didn't run." }),
        h("p", { class: "small muted", text: "Privacy: UNPLUG runs on your computer and sends nothing anywhere. The share-safe copy replaces users, tenants, your device names and your IPs with aliases, and keeps attacker indicators." })),
      h("div", { class: "card", style: "overflow:auto" }, h("h2", { text: "Indicators and points" }), h("table", null, th(["Indicator", "Points", "Meaning"]), tb))));
    sec.appendChild(h("div", { class: "card small muted", text: "Generated " + M.generated + " · UNPLUG v" + M.version + " · " + plural(S.signins || 0, "sign-in") + ", " + plural(S.audits || 0, "audit event") + ", " + plural(S.devices || 0, "device") + " read." }));
  }

  var BUILD = { overview: overview, devices: devices, users: users, fix: fix, prevent: prevent, hunt: hunt, data: data, method: method };
  document.getElementById("foot").textContent = "UNPLUG v" + M.version + " · open source (MIT) · github.com/neatlabs-ai/unplug · Findings are leads to confirm, not proof.";
  var hash = (location.hash || "").replace("#", "").split(":");
  if (hash[0] && sections[hash[0]]) show(hash[0], hash.slice(1).join(":")); else show("overview");
})();

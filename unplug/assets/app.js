(function () {
  "use strict";
  var S = JSON.parse(document.getElementById("state").textContent);
  var main = document.getElementById("main");
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "text") el.textContent = v;
      else if (k === "style") el.style.cssText = v;
      else if (k === "value") el.value = v;
      else if (k.indexOf("on") === 0) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    Array.prototype.slice.call(arguments, 2).flat(Infinity).forEach(function (c) {
      if (c === null || c === undefined || c === false) return;
      el.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
    });
    return el;
  }
  function csrf() { return h("input", { type: "hidden", name: "csrf", value: S.csrf }); }
  function code(cmd) {
    return h("div", { class: "code" }, h("code", { text: cmd }), h("button", { class: "copy", type: "button", onclick: function (e) {
      var b = e.currentTarget; var done = function () { b.textContent = "Copied"; setTimeout(function () { b.textContent = "Copy"; }, 1200); };
      if (navigator.clipboard) navigator.clipboard.writeText(cmd).then(done, done); else done();
    } }, "Copy"));
  }
  function size(n) { return n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB"; }
  function guess(name) {
    var n = name.toLowerCase();
    if (/\.zip$/.test(n)) return ["zip", "archive"];
    if (/sign.?in|signin|interactive/.test(n)) return ["signins", "sign-ins"];
    if (/audit/.test(n)) return ["audit", "audit log"];
    if (/device/.test(n)) return ["devices", "devices"];
    return ["", "auto-detect"];
  }

  // header
  var TABS = [["hunt", "/", "Hunt"], ["help", "/help", "Get your data"]];
  var tabs = document.getElementById("tabs");
  TABS.forEach(function (t) { tabs.appendChild(h("a", { href: t[1], class: S.view === t[0] ? "active" : "" }, t[2])); });
  var errBox = h("div", { class: "error", role: "alert", hidden: !S.error, text: S.error || "" });
  main.appendChild(errBox);

  // ---------------------------------------------------------------- side panel
  function side() {
    var col = h("div");
    col.appendChild(h("div", { class: "card demo" }, h("h2", { text: "New here? Try the demo" }),
      h("p", { class: "small muted", text: "Builds a fake tenant with three planted rogue devices, a hidden token hand-off and a few look-alikes that should NOT be flagged, then opens the report. Nothing leaves your machine." }),
      h("form", { method: "post", action: "/demo" }, csrf(), h("button", { class: "btn primary", type: "submit" }, "Run the demo"))));
    var runs = h("div", { class: "card" }, h("div", { style: "display:flex;justify-content:space-between;align-items:center" }, h("h2", { style: "margin:0", text: "Results this session" }),
      S.runs.length ? h("form", { method: "post", action: "/clear" }, csrf(), h("button", { class: "btn small", type: "submit" }, "Clear all")) : null));
    S.jobs.forEach(function (j) { runs.appendChild(h("div", { class: "run" }, h("div", { class: "run-top" }, h("span", { class: "run-title", text: j.title })), h("div", { class: "small muted", text: j.stage }), h("div", { class: "run-links" }, h("a", { class: "btn small", href: "/job/" + j.id }, "Watch")))); });
    if (!S.runs.length && !S.jobs.length) runs.appendChild(h("p", { class: "small muted", text: "Nothing yet. Results stay in memory on this computer and disappear when you close UNPLUG." }));
    S.runs.forEach(function (r) {
      runs.appendChild(h("div", { class: "run " + r.level }, h("div", { class: "run-top" }, h("span", { class: "run-title", text: r.title }), h("span", { class: "faint small", text: r.created })),
        h("div", { class: "small muted", text: r.headline }),
        h("div", { class: "run-links" }, h("a", { class: "btn small", href: "/report/" + r.id }, "Open report"), h("a", { class: "btn small", href: "/report/" + r.id + "?mode=share" }, "Share-safe"))));
    });
    col.appendChild(runs);
    col.appendChild(h("div", { class: "card" }, h("h2", { text: "Safe by design" }), h("ul", { class: "tight" },
      h("li", { text: "Reads exports you already have. It never signs in to your tenant and never changes anything." }),
      h("li", { text: "Runs on this computer only (127.0.0.1); the link in your terminal carries a one-time key." }),
      h("li", { text: "Uploads are deleted as soon as they're read; results live in memory until you close it." }),
      h("li", { text: "The clean-up script it writes is a dry run until you add -Execute, and asks before every change." }),
      h("li", { text: "Share-safe copies swap users, tenants, your device names and your IPs for aliases, and keep attacker indicators." }))));
    return col;
  }

  // ---------------------------------------------------------------- hunt
  function hunt() {
    main.appendChild(h("h1", { text: "Did a device-code phish leave a device behind?" }));
    main.appendChild(h("p", { class: "lead", text: "In the November 2026 campaign, people typed a code at microsoft.com/devicelogin and an attacker's script registered a device in their Entra ID. That device keeps access after a password reset. Drop your exports here and UNPLUG finds those devices, explains each one and writes the clean-up for you." }));
    var input = h("input", { type: "file", name: "files", multiple: true, accept: ".csv,.json,.jsonl,.tsv,.txt,.zip", id: "files" });
    var list = h("div", { class: "files" });
    var have = { devices: h("div", null, h("b", { text: "Devices" }), "All devices list"), audit: h("div", null, h("b", { text: "Audit log" }), "Device registrations"),
                 signins: h("div", null, h("b", { text: "Sign-in logs" }), "Interactive + non-interactive") };
    var drop = h("label", { class: "drop", for: "files" }, h("b", { text: "Drop export files here, or click to choose" }),
      h("span", { class: "small muted", text: "CSV or JSON from the Entra admin center, Graph or Sentinel, or a .zip of them. Up to " + S.max_upload_mb + " MB." }), input);
    function render() {
      list.textContent = "";
      var kinds = {};
      Array.prototype.forEach.call(input.files, function (f) {
        var g = guess(f.name); kinds[g[0]] = true;
        list.appendChild(h("div", { class: "file" }, h("span", { class: "nm", text: f.name }), h("span", { class: "kind " + g[0], text: g[1] }), h("span", { class: "faint", text: size(f.size) })));
      });
      Object.keys(have).forEach(function (k) { have[k].classList.toggle("have", !!kinds[k] || !!kinds.zip); });
    }
    input.addEventListener("change", render);
    ["dragenter", "dragover"].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add("over"); }); });
    ["dragleave", "drop"].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove("over"); }); });
    drop.addEventListener("drop", function (e) { if (e.dataTransfer && e.dataTransfer.files.length) { input.files = e.dataTransfer.files; render(); } });
    var bar = h("div", { class: "progress", hidden: true }, h("div"));
    var status = h("div", { class: "small muted", hidden: true });
    var submit = h("button", { class: "btn primary", type: "submit" }, "Hunt");
    var form = h("form", { method: "post", action: "/hunt", enctype: "multipart/form-data" }, csrf(),
      h("div", { class: "zone" }, h("div", { class: "zone-head" }, h("span", { class: "step", text: "1" }), h("div", null, h("h2", { text: "Your exports" }),
        h("div", { class: "small muted" }, "The more of these you add, the more checks can run. Don't have them yet? ", h("a", { href: "/help", text: "Here's how to get them (5 minutes)" }), "."))),
        drop, list, h("div", { class: "need" }, have.devices, have.audit, have.signins)),
      h("div", { class: "zone" }, h("div", { class: "zone-head" }, h("span", { class: "step", text: "2" }), h("h2", { text: "Label it (optional)" })),
        h("div", { class: "two" }, h("label", { class: "f" }, "Report title", h("input", { type: "text", name: "title", maxlength: "90", placeholder: "e.g. Contoso - Dec 2026 hunt" })),
          h("label", { class: "f" }, "Tenant label", h("input", { type: "text", name: "tenant", maxlength: "80", placeholder: "e.g. contoso (for MSPs)" })))),
      h("div", { class: "zone" }, h("div", { class: "zone-head" }, h("span", { class: "step", text: "3" }), h("div", null, h("h2", { text: "Allowlist (optional)" }),
        h("div", { class: "small muted", text: "Devices you've already checked. One device ID per line, optional # reason. IDs work best: a name on its own never hides a device that looks rogue." }))),
        h("input", { type: "file", name: "allowlist", accept: ".txt,.json,.csv" })),
      h("div", { class: "actions" }, submit, h("span", { class: "small faint", text: "Nothing is uploaded anywhere: the files go from your browser to UNPLUG on this computer." })), bar, status);
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      if (!input.files.length) { errBox.textContent = "Add at least one export file first."; errBox.hidden = false; return; }
      errBox.hidden = true; submit.disabled = true; submit.textContent = "Uploading…"; bar.hidden = false; status.hidden = false;
      var xhr = new XMLHttpRequest();
      xhr.open("POST", "/hunt");
      xhr.setRequestHeader("X-CSRF", S.csrf);
      xhr.upload.onprogress = function (ev) { if (ev.lengthComputable) { var p = Math.round(ev.loaded / ev.total * 100); bar.firstChild.style.width = p + "%"; status.textContent = "Handing files to UNPLUG on this computer: " + p + "%"; } };
      xhr.onload = function () {
        if (/\/job\//.test(xhr.responseURL || "") || /\/report\//.test(xhr.responseURL || "")) { location.href = xhr.responseURL; return; }
        var msg = "Something went wrong (" + xhr.status + ").";
        try { var doc = new DOMParser().parseFromString(xhr.responseText, "text/html"); var st = doc.getElementById("state"); if (st) msg = JSON.parse(st.textContent).error || msg; else if (xhr.responseText.length < 400) msg = xhr.responseText; } catch (x) {}
        errBox.textContent = msg; errBox.hidden = false; submit.disabled = false; submit.textContent = "Hunt"; bar.hidden = true; status.hidden = true; window.scrollTo(0, 0);
      };
      xhr.onerror = function () { errBox.textContent = "Couldn't reach UNPLUG. Is it still running in the terminal?"; errBox.hidden = false; submit.disabled = false; submit.textContent = "Hunt"; };
      xhr.send(new FormData(form));
    });
    main.appendChild(h("div", { class: "layout" }, h("div", { class: "card" }, form), side()));
  }

  // ---------------------------------------------------------------- help
  function help() {
    main.appendChild(h("h1", { text: "Get your data" }));
    main.appendChild(h("p", { class: "lead", text: "UNPLUG reads three exports: your device list, the audit log and the sign-in logs. Read-only roles are enough (Global Reader or Security Reader). Sign-in logs are kept 7 days on free tenants and 30 days with Entra ID P1/P2, so export soon." }));
    var left = h("div");
    left.appendChild(h("div", { class: "card" }, h("h2", { text: "Option A - the script (recommended)" }),
      h("p", { class: "small muted", text: "Read-only. Pulls exactly what UNPLUG needs (including the hardware IDs the portal leaves out) into a folder you then drop here or point the command line at." }),
      h("ol", { class: "how" },
        h("li", null, h("a", { href: "/download/export-script", text: "Download Export-UnplugData.ps1" }), " and read it first: it only uses GET requests."),
        h("li", null, "Install the Graph module once:", code("Install-Module Microsoft.Graph.Authentication -Scope CurrentUser")),
        h("li", null, "Run it (sign in when asked; a Global Reader account works):", code(".\\Export-UnplugData.ps1 -Days 30"),
          h("div", { class: "small muted", text: "Windows blocking it? Unblock-File .\\Export-UnplugData.ps1 first. MSPs: add -TenantId <id> per customer." })),
        h("li", { text: "Zip the unplug-export folder it creates and drop the zip on the Hunt page." }))));
    left.appendChild(h("div", { class: "card" }, h("h2", { text: "Option B - click through the Entra admin center" }),
      h("ol", { class: "how" },
        h("li", { text: "Devices > All devices > Download devices. (The download leaves out hardware IDs, so that one check runs with less detail.)" }),
        h("li", { text: "Monitoring & health > Audit logs. Set Date to the last 30 days and Category to Device, then Download (CSV or JSON)." }),
        h("li", { text: "Monitoring & health > Sign-in logs > User sign-ins (interactive). Last 30 days > Download > JSON." }),
        h("li", { text: "Same page, User sign-ins (non-interactive) tab > Download > JSON. This is where the attacker's script shows up, so don't skip it." }),
        h("li", { text: "Drop all four files on the Hunt page." })),
      h("p", { class: "note", text: "The portal caps how many rows one download holds. For a large tenant, filter by date in chunks or use the script." })));
    left.appendChild(h("div", { class: "card" }, h("h2", { text: "Option C - Sentinel / Log Analytics" }),
      h("p", { class: "small muted", text: "Export SigninLogs, AADNonInteractiveUserSignInLogs and AuditLogs results as CSV, and Graph's devices list as JSON. Each report also includes a KQL hunt pack you can run across your whole history." })));
    var right = h("div");
    right.appendChild(h("div", { class: "card" }, h("h2", { text: "Command line" }),
      h("p", { class: "small muted", text: "Same engine, for big exports, scheduled runs and MSPs (one folder per tenant)." }),
      code("unplug hunt .\\unplug-export"), code("unplug hunt .\\customers\\* --per-tenant --share-safe -o reports"), code("unplug export-script")));
    right.appendChild(h("div", { class: "card" }, h("h2", { text: "What it looks for" }), h("ul", { class: "tight" },
      h("li", { text: "Devices reporting Windows build 10.0.19041.928 (ROADtools' default) or other builds seen in the campaign." }),
      h("li", { text: "Names like MH-51FB898341CEA47A (MH- plus 16 hex) and GraphSpy-Device." }),
      h("li", { text: "A device-code sign-in followed minutes later by a Device Registration Service token from a different IP." }),
      h("li", { text: "python-requests and node user agents, and Authentication Broker 50199 interrupts." }),
      h("li", { text: "No hardware ID, no make/model, not managed - and it gives points back for real corporate devices." }))));
    main.appendChild(h("div", { class: "layout" }, left, right));
  }

  // ---------------------------------------------------------------- job
  function job() {
    var stage = h("div", { class: "stage", text: "Starting…" }), err = h("div", { class: "error", hidden: true });
    main.appendChild(h("div", { class: "card", style: "max-width:720px" }, h("h1", { text: S.job_title }), h("div", { class: "spinner", "aria-hidden": "true" }), stage,
      h("p", { class: "small muted", text: "Everything runs on this computer. Large sign-in exports can take a minute." }), err, h("a", { class: "btn", href: "/" }, "Back")));
    function poll() {
      fetch("/job/" + S.job_id + "/status", { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (j) {
        stage.textContent = j.stage + " · " + j.elapsed + " s";
        if (j.status === "done") { location.href = "/report/" + j.run; return; }
        if (j.status === "error") { err.textContent = j.error; err.hidden = false; main.querySelector(".spinner").hidden = true; return; }
        setTimeout(poll, 600);
      }).catch(function () { setTimeout(poll, 1500); });
    }
    poll();
  }

  ({ hunt: hunt, help: help, job: job }[S.view] || hunt)();
})();

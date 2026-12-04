(function () {
  "use strict";
  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  // ---- theme -------------------------------------------------------------
  $$("[data-theme-toggle]").forEach(function (button) {
    button.addEventListener("click", function () {
      var next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
      document.documentElement.dataset.theme = next;
      try { localStorage.setItem("nasst-theme", next); } catch (e) { /* ignore */ }
    });
  });

  // ---- mobile menu -------------------------------------------------------
  var rail = $("#rail");
  $$("[data-menu]").forEach(function (button) {
    button.addEventListener("click", function () { rail && rail.classList.toggle("open"); });
  });
  document.addEventListener("click", function (event) {
    if (rail && rail.classList.contains("open") && !rail.contains(event.target) && !event.target.closest("[data-menu]")) {
      rail.classList.remove("open");
    }
  });

  // ---- show times in the viewer's own time zone --------------------------
  $$("time[datetime]").forEach(function (node) {
    var date = new Date(node.getAttribute("datetime"));
    if (isNaN(date)) return;
    var dateOnly = node.dataset.format === "date";
    var options = dateOnly ? { year: "numeric", month: "short", day: "numeric" }
      : { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" };
    node.textContent = date.toLocaleString(undefined, options);
    node.title = date.toISOString().replace("T", " ").slice(0, 19) + " UTC";
  });

  // ---- confirmations -----------------------------------------------------
  document.addEventListener("submit", function (event) {
    var message = event.target.getAttribute("data-confirm");
    if (message && !window.confirm(message)) event.preventDefault();
  });

  // ---- dialogs -----------------------------------------------------------
  $$("[data-open-dialog]").forEach(function (button) {
    button.addEventListener("click", function () {
      var dialog = document.getElementById(button.dataset.openDialog);
      if (!dialog) return;
      $$("[data-fill]", dialog).forEach(function (field) {
        var value = button.dataset[field.dataset.fill];
        if (value === undefined) return;
        if (field.type === "checkbox") field.checked = value === "1";
        else if ("value" in field) field.value = value;
        else field.textContent = value;
      });
      dialog.showModal();
    });
  });
  $$("[data-close-dialog]").forEach(function (button) {
    button.addEventListener("click", function () { button.closest("dialog").close(); });
  });

  // ---- fields that appear only for one choice ----------------------------
  function syncReveal(control) {
    var target = document.getElementById(control.dataset.reveal);
    if (!target) return;
    var show = control.type === "checkbox" ? control.checked : control.value === control.dataset.revealValue;
    target.classList.toggle("hidden", !show);
    $$("input", target).forEach(function (input) { input.disabled = !show; });
  }
  $$("[data-reveal]").forEach(function (control) {
    control.addEventListener("change", function () { syncReveal(control); });
    syncReveal(control);
  });

  // ---- filters submit themselves -----------------------------------------
  $$("form[data-auto] select").forEach(function (select) {
    select.addEventListener("change", function () { select.form.submit(); });
  });

  // ---- live password checklist -------------------------------------------
  $$("[data-password-rules]").forEach(function (list) {
    var input = document.getElementById(list.dataset.passwordRules);
    if (!input) return;
    var tests = {
      length: function (v) { return v.length >= 12; },
      upper: function (v) { return /[A-Z]/.test(v); },
      lower: function (v) { return /[a-z]/.test(v); },
      digit: function (v) { return /\d/.test(v); },
      symbol: function (v) { return /[^A-Za-z0-9]/.test(v); }
    };
    input.addEventListener("input", function () {
      $$("li", list).forEach(function (item) {
        var test = tests[item.dataset.rule];
        item.classList.toggle("ok", !!test && test(input.value));
      });
    });
  });

  // ---- copy to clipboard -------------------------------------------------
  $$("[data-copy]").forEach(function (button) {
    button.addEventListener("click", function () {
      var source = document.getElementById(button.dataset.copy);
      if (!source || !navigator.clipboard) return;
      navigator.clipboard.writeText(source.innerText.trim()).then(function () {
        var label = $("span", button);
        if (label) { var old = label.textContent; label.textContent = "Copied"; setTimeout(function () { label.textContent = old; }, 1600); }
      });
    });
  });
  $$("[data-print]").forEach(function (button) {
    button.addEventListener("click", function () { window.print(); });
  });

  // ---- live scan progress ------------------------------------------------
  var live = $("[data-scan-status]");
  if (live) {
    var bar = $("progress", live), text = $("[data-message]", live), percent = $("[data-percent]", live);
    var elapsed = $("[data-elapsed]", live), started = Date.now(), failures = 0;
    var tick = setInterval(function () {
      var seconds = Math.floor((Date.now() - started) / 1000);
      if (elapsed) elapsed.textContent = Math.floor(seconds / 60) + ":" + ("0" + (seconds % 60)).slice(-2);
    }, 1000);
    var poll = function () {
      fetch(live.dataset.scanStatus, { headers: { "X-Requested-With": "fetch", "Accept": "application/json" }, credentials: "same-origin" })
        .then(function (response) {
          if (response.status === 401) { window.location.reload(); throw new Error("signed out"); }
          return response.json();
        })
        .then(function (data) {
          failures = 0;
          if (data.status === "queued" || data.status === "running") {
            if (bar) bar.value = data.progress;
            if (percent) percent.textContent = data.progress + "%";
            if (text) text.textContent = data.message || "Working";
            setTimeout(poll, 1500);
          } else {
            clearInterval(tick);
            window.location.reload();
          }
        })
        .catch(function () {
          failures += 1;
          if (failures < 20) setTimeout(poll, 3000);
          else if (text) text.textContent = "Lost contact with the server. Reload the page to check the scan.";
        });
    };
    setTimeout(poll, 800);
  }
})();

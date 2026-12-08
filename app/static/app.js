// Progressive enhancement only: every page and form works without JavaScript.
// 1. Cloud mode: add the CSRF token to every POST form (the server rejects forms without it).
// 2. Confirmation prompts for destructive forms (data-confirm); no inline handlers, so the
//    Content-Security-Policy can forbid inline script.
// 3. Busy state for long-running submissions (data-busy): disables the button, shows a spinner and
//    prevents double submission. It reports no fake progress: the server does not stream progress.
// 4. Copy-to-clipboard for hashes (data-copy).
// 5. APK drop zone: drag and drop onto the file input plus a client-side check of the file type and
//    size. The server repeats every check; this only saves a wasted upload.
document.addEventListener("DOMContentLoaded", function () {
  var meta = document.querySelector('meta[name="csrf-token"]');

  document.querySelectorAll('form[method="post"], form[method="POST"]').forEach(function (form) {
    if (meta && !form.querySelector('input[name="csrf_token"]')) {
      var input = document.createElement("input");
      input.type = "hidden";
      input.name = "csrf_token";
      input.value = meta.getAttribute("content");
      form.appendChild(input);
    }
    form.addEventListener("submit", function (event) {
      var message = form.getAttribute("data-confirm");
      if (message && !window.confirm(message)) {
        event.preventDefault();
        return;
      }
      if (form.dataset.validate === "upload" && !validateUpload(form)) {
        event.preventDefault();
        return;
      }
      if (form.dataset.submitted === "1") {   // block double submission
        event.preventDefault();
        return;
      }
      form.dataset.submitted = "1";
      var button = event.submitter || form.querySelector('button[type="submit"]');
      if (button && button.dataset.busy) {
        button.classList.add("is-busy");
        button.setAttribute("aria-busy", "true");
        button.innerHTML = '<span class="spinner" aria-hidden="true"></span><span></span>';
        button.lastChild.textContent = button.dataset.busy;
        var note = form.querySelector(".busy-note");
        if (note) { note.hidden = false; }
      }
      // Re-enable if the browser stays on the page (for example a file download response).
      window.setTimeout(function () { form.dataset.submitted = ""; }, 15000);
    });
  });

  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var value = btn.getAttribute("data-copy");
      var label = btn.querySelector("span");
      function done(text) { if (label) { label.textContent = text; window.setTimeout(function () { label.textContent = "Copy"; }, 1500); } }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value).then(function () { done("Copied"); }, function () { done("Copy failed"); });
      } else {
        done("Copy unavailable");
      }
    });
  });

  document.querySelectorAll(".dropzone").forEach(function (zone) {
    var input = zone.querySelector('input[type="file"]');
    var label = zone.querySelector(".dz-file");
    if (!input) { return; }
    function show() {
      if (label) { label.textContent = input.files.length ? input.files[0].name + " (" + formatSize(input.files[0].size) + ")" : "No file selected"; }
      var form = zone.closest("form");
      if (form) { clearError(form); }
    }
    ["dragenter", "dragover"].forEach(function (name) {
      zone.addEventListener(name, function (e) { e.preventDefault(); zone.classList.add("is-over"); });
    });
    ["dragleave", "drop"].forEach(function (name) {
      zone.addEventListener(name, function (e) { e.preventDefault(); zone.classList.remove("is-over"); });
    });
    zone.addEventListener("drop", function (e) {
      if (e.dataTransfer && e.dataTransfer.files.length) {
        input.files = e.dataTransfer.files;
        show();
      }
    });
    input.addEventListener("change", show);
  });

  function formatSize(bytes) {
    if (bytes >= 1048576) { return (bytes / 1048576).toFixed(1) + " MB"; }
    if (bytes >= 1024) { return Math.round(bytes / 1024) + " KB"; }
    return bytes + " B";
  }

  function clearError(form) {
    var box = form.querySelector(".field-error");
    if (box) { box.textContent = ""; box.hidden = true; }
  }

  function validateUpload(form) {
    var input = form.querySelector('input[type="file"]');
    var box = form.querySelector(".field-error");
    var allowed = (form.dataset.allowed || "").split(",").filter(Boolean);
    var max = parseInt(form.dataset.maxBytes || "0", 10);
    var problem = "";
    if (!input || !input.files.length) {
      problem = "Choose a file to upload.";
    } else {
      var file = input.files[0];
      var name = file.name.toLowerCase();
      if (allowed.length && !allowed.some(function (ext) { return name.endsWith(ext); })) {
        problem = "'" + file.name + "' is not an allowed file type. Allowed: " + allowed.join(", ") + ".";
      } else if (file.size === 0) {
        problem = "'" + file.name + "' is empty.";
      } else if (max && file.size > max) {
        problem = "'" + file.name + "' is " + formatSize(file.size) + ", larger than the " + formatSize(max) + " limit.";
      }
    }
    if (problem && box) { box.textContent = problem; box.hidden = false; }
    return !problem;
  }
});

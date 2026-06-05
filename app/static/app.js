(function () {
  "use strict";

  function buildModal() {
    var overlay = document.createElement("div");
    overlay.className = "modal-overlay";
    overlay.innerHTML =
      '<div class="modal" role="dialog" aria-modal="true">' +
      '  <h3 class="js-modal-title"></h3>' +
      '  <p class="js-modal-message muted"></p>' +
      '  <div class="modal-actions">' +
      '    <button type="button" class="btn btn-secondary btn-sm js-modal-cancel">Cancel</button>' +
      '    <button type="button" class="btn btn-danger btn-sm js-modal-confirm">Confirm</button>' +
      "  </div>" +
      "</div>";
    document.body.appendChild(overlay);
    return overlay;
  }

  document.addEventListener("DOMContentLoaded", function () {
    var overlay = buildModal();
    var titleEl = overlay.querySelector(".js-modal-title");
    var messageEl = overlay.querySelector(".js-modal-message");
    var confirmBtn = overlay.querySelector(".js-modal-confirm");
    var cancelBtn = overlay.querySelector(".js-modal-cancel");
    var pendingForm = null;

    function close() {
      overlay.classList.remove("open");
      pendingForm = null;
    }

    cancelBtn.addEventListener("click", close);
    overlay.addEventListener("click", function (e) {
      if (e.target === overlay) close();
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") close();
    });
    confirmBtn.addEventListener("click", function () {
      if (pendingForm) {
        var form = pendingForm;
        pendingForm = null;
        form.submit();
      }
    });

    document.querySelectorAll("form.js-confirm").forEach(function (form) {
      form.addEventListener("submit", function (e) {
        if (pendingForm === form) return;
        e.preventDefault();
        titleEl.textContent = form.getAttribute("data-title") || "Please confirm";
        messageEl.textContent =
          form.getAttribute("data-message") || "This action cannot be undone.";
        var label = form.getAttribute("data-confirm-label");
        confirmBtn.textContent = label || "Confirm";
        pendingForm = form;
        overlay.classList.add("open");
        confirmBtn.focus();
      });
    });
  });
})();

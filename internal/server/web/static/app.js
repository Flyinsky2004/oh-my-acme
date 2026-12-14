(() => {
  let hideTimer;
  let deployTrigger;
  let deployRowID;

  function showToast(message, type) {
    const toast = document.getElementById("toast");
    if (!toast) {
      return;
    }

    const isError = type === "error";
    toast.textContent = message || "请求失败，请稍后重试";
    toast.dataset.type = isError ? "error" : "success";
    toast.setAttribute("role", isError ? "alert" : "status");
    toast.setAttribute("aria-live", isError ? "assertive" : "polite");
    toast.hidden = false;

    clearTimeout(hideTimer);
    hideTimer = setTimeout(() => {
      toast.hidden = true;
    }, 5000);
  }

  function updateDeploySelection(form) {
    const options = form.querySelectorAll('input[name="agents"]:not(:disabled)');
    const selected = Array.from(options).filter((option) => option.checked).length;
    form.querySelector("[data-deploy-count]").textContent = `已选择 ${selected} / ${options.length} 个 Agent`;
    form.querySelector("[data-deploy-submit]").disabled = selected === 0 || form.dataset.submitting === "true";
    const error = form.querySelector(".deploy-selection-error");
    error.textContent = selected === 0 ? "请至少选择一个 Agent" : "";
    error.hidden = selected > 0;
  }

  function showRequestError(event, message) {
    const element = event.detail && event.detail.elt;
    const form = element && element.closest("[data-deploy-form]");
    if (form) {
      const error = form.querySelector(".deploy-selection-error");
      error.textContent = message;
      error.hidden = false;
    } else if (element && element.getAttribute("aria-controls") === "certificate-deploy-dialog") {
      const loading = document.querySelector("[data-deploy-loading]");
      if (loading) {
        loading.textContent = message;
        loading.setAttribute("role", "alert");
      }
    }
    showToast(message, "error");
  }

  // Resolve the dialog when handling events: it may not exist yet when this
  // script loads, or may have been replaced by a page navigation.
  document.addEventListener("close", (event) => {
    if (event.target.id === "certificate-deploy-dialog") {
      const row = document.getElementById(deployRowID);
      const target = deployTrigger && deployTrigger.isConnected && !deployTrigger.disabled
        ? deployTrigger
        : row && row.querySelector("a, button:not(:disabled)");
      if (target) {
        target.focus();
      }
    }
  }, true);

  function initializeDeployForm(event) {
    const deployDialog = document.getElementById("certificate-deploy-dialog");
    const content = document.getElementById("certificate-deploy-content");
    const element = (event.detail && event.detail.elt) || event.target;
    if (!deployDialog || !content || !content.contains(element)) {
      return;
    }
    const form = content.querySelector("[data-deploy-form]");
    if (form) {
      updateDeploySelection(form);
      if (deployDialog.open) {
        form.querySelector("[data-deploy-cancel]").focus();
      }
    }
  }

  document.addEventListener("htmx:afterSwap", initializeDeployForm);
  document.addEventListener("htmx:load", initializeDeployForm);

  document.addEventListener("htmx:confirm", (event) => {
    const form = event.detail.elt.closest("[data-deploy-form]");
    if (!form) {
      return;
    }
    event.preventDefault();
    const selected = Array.from(form.querySelectorAll('input[name="agents"]:checked:not(:disabled)'));
    if (selected.length === 0) {
      updateDeploySelection(form);
      return;
    }
    const agents = selected.map((option) => option.dataset.agentName || option.value);
    const question = `${event.detail.question}\n\n本次下发的 Agent（${agents.length} 台）：\n${agents.join("\n")}`;
    if (window.confirm(question)) {
      event.detail.issueRequest(true);
    }
  });

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!form.matches("[data-confirm-action]")) {
      return;
    }
    const version = form.querySelector('[name="version"]');
    const action = form.dataset.confirmAction + (version ? ` 至 ${version.value}` : "");
    let question = `警告：是否要对「${form.dataset.confirmTarget}」执行「${action}」操作？`;
    if (form.dataset.confirmNotice) {
      question += `\n\n${form.dataset.confirmNotice}`;
    }
    if (!window.confirm(question)) {
      event.preventDefault();
    }
  });

  document.addEventListener("click", (event) => {
    const cancel = event.target.closest("[data-deploy-cancel]");
    if (cancel) {
      cancel.closest("dialog").close();
      return;
    }
    const select = event.target.closest("[data-deploy-select]");
    if (select) {
      const form = select.closest("[data-deploy-form]");
      form.querySelectorAll('input[name="agents"]:not(:disabled)').forEach((option) => {
        option.checked = select.dataset.deploySelect === "all";
      });
      updateDeploySelection(form);
    }
  });

  document.addEventListener("change", (event) => {
    const form = event.target.closest("[data-deploy-form]");
    if (form) {
      updateDeploySelection(form);
    }
  });

  document.addEventListener("htmx:beforeRequest", (event) => {
    const element = event.detail.elt;
    if (element.getAttribute("aria-controls") === "certificate-deploy-dialog") {
      const deployDialog = document.getElementById("certificate-deploy-dialog");
      const content = document.getElementById("certificate-deploy-content");
      if (!deployDialog || !content) {
        return;
      }
      deployTrigger = element;
      deployRowID = element.closest("tr").id;
      const loading = document.createElement("p");
      loading.dataset.deployLoading = "";
      loading.id = "deploy-dialog-title";
      loading.setAttribute("role", "status");
      loading.textContent = "正在加载 Agent…";
      const cancel = document.getElementById("deploy-loading-cancel").content.firstElementChild.cloneNode(true);
      content.replaceChildren(loading, cancel);
      if (!deployDialog.open) {
        deployDialog.showModal();
      }
      return;
    }
    if (!element.matches("[data-deploy-form]")) {
      return;
    }
    if (!element.querySelector('input[name="agents"]:checked:not(:disabled)')) {
      event.preventDefault();
      updateDeploySelection(element);
      return;
    }
    element.dataset.submitting = "true";
    element.querySelector("[data-deploy-submit-label]").textContent = "正在提交…";
    updateDeploySelection(element);
  });

  document.addEventListener("htmx:afterRequest", (event) => {
    const form = event.detail.elt;
    if (!form.matches("[data-deploy-form]")) {
      return;
    }
    delete form.dataset.submitting;
    form.querySelector("[data-deploy-submit-label]").textContent = "确认下发";
    const selected = form.querySelector('input[name="agents"]:checked:not(:disabled)');
    form.querySelector("[data-deploy-submit]").disabled = !selected;
    const deployDialog = form.closest("dialog");
    if (deployDialog) {
      if (event.detail.successful) {
        deployDialog.close();
      } else if (deployDialog.open) {
        form.querySelector("[data-deploy-submit]").focus();
      }
    }
  });

  document.addEventListener("showToast", (event) => {
    const detail = event.detail || {};
    showToast(detail.message, detail.type);
  });

  document.addEventListener("htmx:responseError", (event) => {
    const responseText = event.detail && event.detail.xhr && event.detail.xhr.responseText;
    let message = "请求失败，请稍后重试";
    try {
      const response = JSON.parse(responseText);
      if (typeof response.error === "string" && response.error) {
        message = response.error;
      }
    } catch (_) {
      // Keep the fallback message when the response is not JSON.
    }
    showRequestError(event, message);
  });

  ["htmx:sendError", "htmx:timeout"].forEach((eventName) => {
    document.addEventListener(eventName, (event) => {
      showRequestError(event, "网络连接失败，请稍后重试");
    });
  });

  // Every state-changing HTMX request carries the session-bound CSRF token
  // from the page meta tag. It travels in a header, never in the URL.
  document.addEventListener("htmx:configRequest", (event) => {
    const detail = event.detail || {};
    const verb = typeof detail.verb === "string" ? detail.verb.toUpperCase() : "GET";
    if (verb === "GET" || !detail.headers) {
      return;
    }
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) {
      detail.headers["X-CSRF-Token"] = meta.content;
    }
  });

  // Domain certificate form: dual-list Agent picker. Moved out of the template
  // so pages never need inline script.
  function initializeAgentPicker(picker) {
    if (!picker || picker.dataset.pickerReady === "true") {
      return;
    }
    const form = picker.closest("form");
    const left = picker.querySelector("#agents-available");
    const right = picker.querySelector("#agents-selected");
    const rightBtn = picker.querySelector('[data-dir="right"]');
    const leftBtn = picker.querySelector('[data-dir="left"]');
    if (!form || !left || !right || !rightBtn || !leftBtn) {
      return;
    }
    picker.dataset.pickerReady = "true";

    function updateButtons() {
      rightBtn.disabled = left.selectedOptions.length === 0;
      leftBtn.disabled = right.selectedOptions.length === 0;
    }

    picker.addEventListener("click", (event) => {
      const button = event.target.closest(".dual-move");
      if (!button) {
        return;
      }
      const toRight = button.dataset.dir === "right";
      const source = toRight ? left : right;
      const destination = toRight ? right : left;
      const options = Array.prototype.slice.call(source.selectedOptions);
      if (options.length === 0) {
        return;
      }
      options.forEach((option) => {
        // Only the right panel is submitted (name="agents").
        option.selected = toRight;
        destination.appendChild(option);
      });
      updateButtons();
    });

    left.addEventListener("change", updateButtons);
    right.addEventListener("change", updateButtons);
    form.addEventListener("submit", () => {
      Array.prototype.forEach.call(right.options, (option) => {
        option.selected = true;
      });
    });
    updateButtons();
  }

  function initializeAgentPickers(root) {
    const scope = root && typeof root.querySelectorAll === "function" ? root : document;
    if (typeof scope.querySelectorAll !== "function") {
      return;
    }
    scope.querySelectorAll("#agent-picker").forEach(initializeAgentPicker);
  }

  // IP certificate form: switching the single Agent brings its registered
  // address into the editable IP field. Editing an existing record never
  // overwrites the stored address.
  document.addEventListener("change", (event) => {
    const select = event.target;
    if (!select || typeof select.matches !== "function" || !select.matches("[data-ip-agent]")) {
      return;
    }
    const form = select.closest("[data-ip-form]");
    if (!form || form.dataset.ipEdit === "true") {
      return;
    }
    const input = form.querySelector("[data-ip-input]");
    const option = select.selectedOptions && select.selectedOptions[0];
    if (!input || !option) {
      return;
    }
    const address = option.getAttribute("data-address") || "";
    if (address) {
      input.value = address;
    }
  });

  // Certificate log pages: keep the newest line visible after loads/swaps.
  function scrollCertificateLog() {
    const log = document.getElementById("certificate-log");
    if (log) {
      log.scrollTop = log.scrollHeight;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    initializeAgentPickers(document);
    scrollCertificateLog();
  });
  document.addEventListener("htmx:afterSwap", () => {
    initializeAgentPickers(document);
    scrollCertificateLog();
  });
})();

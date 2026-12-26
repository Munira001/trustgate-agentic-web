// Mounts the Open Agentic Web browser runtime inside TrustGate's #assistant section.
import { App } from "./script.js";

export class AssistantMount {
  static GREETING =
    "I am TrustGate's 3-agent auditor running directly in your browser. Give me any public Open Agentic Website URL to inspect, ask me to load the prompt-injection benchmark, adjust Permission Gate rules, or export a SHA-256 Trust Report.";

  static DIALOGS = {
    export_trust_certificate: {
      title: "Export signed Trust Report?",
      sentence:
        "TrustGate will compute a SHA-256 integrity hash for the active audit and download the Trust Report to your device.",
      confirm: "Export Trust Report",
      decline: "Don't export",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;

      const needsKey = AssistantMount.needsKey(booted.engine);
      if (status) {
        status.textContent = needsKey
          ? "Assistant ready — add your own AI provider key in Model Settings below (your key stays in your browser)."
          : "3-agent TrustGate network connected to this page.";
      }
      if (!needsKey) {
        AssistantMount.greet();
      }
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent =
          "The assistant runtime could not load. You can still run live audits and manage permissions above.";
      }
      console.error("TrustGate assistant startup failed", error);
      return null;
    }
  }

  static needsKey(engine) {
    return (
      !engine.mockLLM &&
      !engine.publisherFundedLLM &&
      (!engine.byokKey || engine.byokKey === "demo")
    );
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) {
      first.textContent = AssistantMount.GREETING;
    }
  }

  static async review(items) {
    const pageOrigin = new URL(document.URL).origin;
    if (items.length === 1) {
      const item = items[0];
      if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
        const state = App.page.getState();
        if (!state.currentAudit) {
          throw new Error("No audit is loaded yet. Run an audit before exporting a Trust Report.");
        }
        return App.page.confirmExportInPage(state.currentAudit);
      }
    }
    return AssistantMount.defaultReview ? AssistantMount.defaultReview(items) : true;
  }

  static async consent(request) {
    if (AssistantMount.defaultConsent) {
      return AssistantMount.defaultConsent(request);
    }
    return false;
  }
}

AssistantMount.start();

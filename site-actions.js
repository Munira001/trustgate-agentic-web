// Registers TrustGate's workbench operations with the Open Agentic Web browser runtime.
// Loaded by agent-manifest.json via "actions.module". Only names listed in
// "actions.agentTools" are exposed to the agent network as website_<name>.
import { App } from "./script.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getWorkbenchStateAction());
    actions.register(SiteActions.auditAgenticSiteAction());
    actions.register(SiteActions.loadSampleAuditAction());
    actions.register(SiteActions.setToolPermissionAction());
    actions.register(SiteActions.exportTrustCertificateAction());
  }

  static getWorkbenchStateAction() {
    return {
      name: "get_workbench_state",
      description:
        "Read the currently audited Open Agentic Website's conformance score, security score, Stage-1 checks, detected risks, per-tool permission settings, and last exported report digest. Call this before answering questions about the active audit.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static auditAgenticSiteAction() {
    return {
      name: "audit_agentic_site",
      description:
        "Fetch and audit any public HTTPS Open Agentic Website URL in the browser (checking agent-manifest.json, CORS headers, .network.json, prompt-injection patterns, and exposed tools). Updates the visible workbench.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["url"],
        properties: {
          url: {
            type: "string",
            minLength: 4,
            description: "The public website URL to audit (e.g. https://example.com/).",
          },
        },
      },
      execute: (args) => App.page.auditAgenticSite(args.url, { requireCrossOriginConsent: true }),
    };
  }

  static loadSampleAuditAction() {
    return {
      name: "load_sample_audit",
      description:
        "Load one of TrustGate's built-in audits: 'self' runs a real live audit on TrustGate itself, and 'adversarial_fixture' loads a prompt-injection & open-peer security benchmark.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["sampleId"],
        properties: {
          sampleId: {
            type: "string",
            enum: ["self", "adversarial_fixture"],
            description: "Which built-in audit to load: 'self' or 'adversarial_fixture'.",
          },
        },
      },
      execute: (args) => App.page.loadSampleAudit(args.sampleId),
    };
  }

  static setToolPermissionAction() {
    return {
      name: "set_tool_permission",
      description:
        "Update the visitor's Permission Gate policy ('allow', 'ask', or 'block') for a discovered tool on the currently audited site.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["toolName", "permission"],
        properties: {
          toolName: {
            type: "string",
            minLength: 1,
            description: "The discovered tool name (with or without 'website_' prefix).",
          },
          permission: {
            type: "string",
            enum: ["allow", "ask", "block"],
            description: "The visitor consent policy to apply.",
          },
        },
      },
      execute: (args) => App.page.setToolPermission(args.toolName, args.permission),
    };
  }

  static exportTrustCertificateAction() {
    return {
      name: "export_trust_certificate",
      description:
        "Compute a SHA-256 integrity hash and export a signed Trust Report for the currently audited site. Requires explicit visitor confirmation in the browser.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["auditId"],
        properties: {
          auditId: {
            type: "string",
            minLength: 3,
            description: "The active auditId from website_get_workbench_state.",
          },
          format: {
            type: "string",
            enum: ["json", "markdown"],
            description: "Report file format ('json' or 'markdown').",
          },
        },
      },
      execute: (args) => App.page.exportTrustCertificate(args.auditId, args.format || "json"),
    };
  }
}

export const registerActions = SiteActions.registerActions;

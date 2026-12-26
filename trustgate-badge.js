/**
 * TrustGate Badge — Reusable Open Agentic Web Community Widget
 * Drop onto any Open Agentic Website to display a live, self-verifying
 * MVP Profile 0.3 conformance & safety badge:
 *
 *   <script src="https://trustgate-agentic-web.vercel.app/trustgate-badge.js"
 *           data-site="self" data-target="#trustgate-badge"></script>
 */
(function () {
  "use strict";

  const currentScript = document.currentScript;
  const siteAttr = (currentScript && currentScript.getAttribute("data-site")) || "self";
  const targetSelector = currentScript && currentScript.getAttribute("data-target");
  const auditorUrl =
    (currentScript && currentScript.getAttribute("data-auditor")) ||
    "https://trustgate-agentic-web.vercel.app/";

  function resolveBaseUrl(siteValue) {
    if (!siteValue || siteValue === "self") {
      return new URL("./", window.location.href).href;
    }
    const normalized = siteValue.endsWith("/") ? siteValue : siteValue + "/";
    return new URL(normalized, window.location.href).href;
  }

  function createBadgeRoot() {
    if (targetSelector) {
      const existing = document.querySelector(targetSelector);
      if (existing) return existing;
    }
    const container = document.createElement("div");
    if (currentScript && currentScript.parentNode) {
      currentScript.parentNode.insertBefore(container, currentScript.nextSibling);
    } else {
      document.body.appendChild(container);
    }
    return container;
  }

  function renderBadge(root, state) {
    const colors = {
      pass: { dot: "#1b7348", bg: "#ffffff", border: "#d7e7de", text: "#171614", sub: "#1b7348" },
      warn: { dot: "#a6670c", bg: "#ffffff", border: "#ebd9b7", text: "#171614", sub: "#a6670c" },
      fail: { dot: "#c0352b", bg: "#ffffff", border: "#efc8c4", text: "#171614", sub: "#c0352b" },
      loading: { dot: "#8a847a", bg: "#ffffff", border: "#e6e2d9", text: "#171614", sub: "#5c5850" },
    }[state.status];

    root.innerHTML = "";
    const link = document.createElement("a");
    link.href = auditorUrl + "?audit=" + encodeURIComponent(state.siteUrl);
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.setAttribute("aria-label", "Inspect this site in TrustGate");
    Object.assign(link.style, {
      display: "inline-flex",
      alignItems: "center",
      gap: "10px",
      padding: "8px 14px",
      borderRadius: "999px",
      background: colors.bg,
      border: "1px solid " + colors.border,
      color: colors.text,
      fontFamily: "Inter, -apple-system, BlinkMacSystemFont, sans-serif",
      fontSize: "13px",
      textDecoration: "none",
      boxShadow: "0 1px 2px rgba(23, 22, 20, 0.05)",
    });

    const dot = document.createElement("span");
    Object.assign(dot.style, {
      width: "8px",
      height: "8px",
      borderRadius: "50%",
      background: colors.dot,
      flexShrink: "0",
    });

    const label = document.createElement("span");
    label.style.fontWeight = "600";
    label.textContent = "TrustGate";

    const meta = document.createElement("span");
    Object.assign(meta.style, {
      fontFamily: "JetBrains Mono, ui-monospace, monospace",
      fontSize: "11.5px",
      color: colors.sub,
    });
    meta.textContent = state.summary;

    link.appendChild(dot);
    link.appendChild(label);
    link.appendChild(meta);
    root.appendChild(link);
  }

  async function verifySite(root, baseUrl) {
    renderBadge(root, { status: "loading", siteUrl: baseUrl, summary: "Verifying manifest…" });
    try {
      const manifestUrl = new URL("agent-manifest.json", baseUrl).href;
      const res = await fetch(manifestUrl, { mode: "cors" });
      if (!res.ok) {
        renderBadge(root, {
          status: "fail",
          siteUrl: baseUrl,
          summary: "Manifest HTTP " + res.status,
        });
        return;
      }
      const manifest = await res.json();
      const hasNetwork = Array.isArray(manifest.networks) && manifest.networks.length > 0;
      const byok = Boolean(manifest.deployment && manifest.deployment.direct_byok);
      const closedPeers = Boolean(manifest.peer_policy && manifest.peer_policy.mode === "closed");

      if (hasNetwork && byok) {
        renderBadge(root, {
          status: closedPeers ? "pass" : "warn",
          siteUrl: baseUrl,
          summary: closedPeers
            ? "MVP 0.3 Verified · BYOK · Closed Peers"
            : "MVP 0.3 Verified · Open Peers",
        });
      } else {
        renderBadge(root, {
          status: "warn",
          siteUrl: baseUrl,
          summary: "Partial MVP 0.3 Manifest",
        });
      }
    } catch (_err) {
      renderBadge(root, {
        status: "fail",
        siteUrl: baseUrl,
        summary: "Unreachable / CORS blocked",
      });
    }
  }

  function init() {
    const root = createBadgeRoot();
    const baseUrl = resolveBaseUrl(siteAttr);
    verifySite(root, baseUrl);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();

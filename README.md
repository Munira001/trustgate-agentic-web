# TrustGate — The Safety Label & Permission Shield for AI Websites

TrustGate is a browser-native **Open Agentic Web (MVP Profile 0.3)** trust, conformance, and permission auditor built for the **Open Agentic Web Challenge**.

## What It Does
- **Human-First Safety & Privacy Label:** Translates any public Open Agentic Website's `agent-manifest.json` and `.network.json` into four plain-English verdicts (page/money actions, cross-site peer policy, prompt-injection scan, and BYOK API-key privacy).
- **Live MVP Profile 0.3 Conformance Ledger:** Fetches public manifests over CORS in the browser and validates HTTPS, CORS headers, `networks[]`, `front_man` resolution, `direct_byok`, and `peer_policy`.
- **AI Security & Prompt-Injection Scanner:** Inspects agent instructions for instruction-override phrases, credential exfiltration directives, silent-execution bypasses, and open peer policies — with a built-in adversarial benchmark fixture for instant testing.
- **Per-Tool Permission Gate & SHA-256 Trust Reports:** Lets visitors toggle discovered `website_*` tools (`Allow` / `Ask First` / `Block`) and export a SHA-256 hashed Trust Report after explicit browser confirmation.
- **3-Agent Browser Network (`trustgate.network.json`):** Runs `trustgate_front`, `spec_conformance_auditor`, and `security_risk_analyst` directly in the browser with bring-your-own-key (BYOK) LLM configuration.
- **Reusable Community Widget (`trustgate-badge.js`):** A zero-dependency drop-in script any Open Agentic Website builder can embed to display a live, self-verifying MVP 0.3 badge.

## Run Locally
```bash
python3 -m http.server 8080
```
Then open `http://127.0.0.1:8080/`.

## Embed the Reusable TrustGate Badge
```html
<div id="trustgate-badge"></div>
<script src="https://trustgate-agentic-web.vercel.app/trustgate-badge.js"
        data-site="self"
        data-target="#trustgate-badge"></script>
```

## Stage-1 Conformance Verification
```bash
node conformance/check_site.mjs https://trustgate-agentic-web.vercel.app/
```

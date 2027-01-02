# TrustGate — The Safety Label & Permission Shield for AI Websites

**Live App:** [https://trustgate-agentic-web.vercel.app/](https://trustgate-agentic-web.vercel.app/)  
**Spec:** Open Agentic Web — **MVP Profile 0.3** (`Stage-1 Conformance: PASS`)  
**License:** [MIT](./LICENSE)

TrustGate is a browser-native **Open Agentic Web (MVP Profile 0.3)** trust, conformance, and permission auditor built for the **[Open Agentic Web Challenge](https://cognizant-agenticweb.devpost.com/)**. It is an Open Agentic Website that audits other Open Agentic Websites — 100% client-side, with zero server lock-in and bring-your-own-key (BYOK) LLM privacy.

## What It Does
- **Human-First Safety & Privacy Label:** Translates any public Open Agentic Website's `agent-manifest.json` and `.network.json` into four plain-English verdicts (page/money actions, cross-site peer policy, prompt-injection scan, and BYOK API-key privacy).
- **Live MVP Profile 0.3 Conformance Ledger:** Fetches public manifests over CORS directly in the browser and validates HTTPS, CORS headers, `networks[]`, `front_man` resolution, `direct_byok`, and `peer_policy`.
- **AI Security & Prompt-Injection Scanner + 1-Click Fix Patch:** Inspects agent instructions for instruction-override phrases, credential exfiltration directives, silent-execution bypasses, and open peer policies — with a built-in adversarial benchmark (`ShadowCart AI Deals`) and **Copy Fix Patch** remediation.
- **Per-Tool Permission Gate, Shareable Audit Links & SHA-256 Trust Reports:** Lets visitors toggle discovered `website_*` tools (`Allow` / `Ask First` / `Block`), copy a shareable `?site=` audit permalink (**Copy Audit Link**), and export a **SHA-256 hashed Trust Report** after explicit browser confirmation.
- **3-Agent Browser Network (`trustgate.network.json`):** Runs `trustgate_front`, `spec_conformance_auditor`, and `security_risk_analyst` directly in the browser with visitor-controlled BYOK LLM configuration (**Mozilla Otari**, OpenAI, Anthropic, OpenRouter).
- **Reusable Community Widget (`trustgate-badge.js`):** A zero-dependency drop-in script any Open Agentic Website builder can embed to display a live, self-verifying MVP 0.3 safety badge.

## Published Open Agentic Web Files
- Manifest: `https://trustgate-agentic-web.vercel.app/agent-manifest.json`
- Agent Network: `https://trustgate-agentic-web.vercel.app/trustgate.network.json`
- Links Policy: `https://trustgate-agentic-web.vercel.app/links.json`
- Reusable Badge Script: `https://trustgate-agentic-web.vercel.app/trustgate-badge.js`

## Embed the Reusable Community Widget (`trustgate-badge.js`)
```html
<div id="trustgate-badge"></div>
<script src="https://trustgate-agentic-web.vercel.app/trustgate-badge.js"
        data-site="self"
        data-target="#trustgate-badge"></script>
```

## Run Locally
```bash
python3 -m http.server 8080
```
Then open `http://127.0.0.1:8080/`.

## Stage-1 Conformance Verification
Verified passing against the official `cognizant-ai-labs/agentic-web` Stage-1 conformance script:
```bash
node conformance/check_site.mjs https://trustgate-agentic-web.vercel.app/
```

## License
Released under the [MIT License](./LICENSE).

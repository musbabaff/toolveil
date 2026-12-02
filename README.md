<p align="center">
  <img src="./assets/banner.svg" alt="toolveil banner" width="100%" />
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/toolveil"><img src="https://img.shields.io/npm/v/toolveil.svg" alt="npm version" /></a>
  <a href="https://www.npmjs.com/package/toolveil"><img src="https://img.shields.io/npm/dm/toolveil.svg" alt="npm downloads" /></a>
  <a href="https://github.com/musbabaff/toolveil/actions/workflows/ci.yml"><img src="https://github.com/musbabaff/toolveil/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen.svg" alt="Node >= 20" />
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-3776ab.svg" alt="Python >= 3.10" />
  <img src="https://img.shields.io/badge/dependencies-0-success.svg" alt="Zero Dependencies" />
</p>

**toolveil** is a deterministic, zero-dependency, sub-millisecond local firewall for LLM applications and MCP agents — available in **TypeScript (npm)** and **Python (PyPI-ready)**.

> **Try it live in your browser (zero data leaves your machine):** [musbabaff.github.io/toolveil](https://musbabaff.github.io/toolveil/)

Protect your prompts, tool calls, and model outputs from PII leaks, hardcoded credentials, prompt injection, SSRF, path traversal, shell injection, and destructive SQL **without calling another LLM or sending sensitive data to a third-party SaaS**.

---

## Why toolveil?

| Capability | `toolveil` | LLM-Based Guardrails | Regex-Only Scrubbers |
| :--- | :---: | :---: | :---: |
| Latency | **< 1 ms local** | 300–1500 ms extra LLM call | < 1 ms |
| Cost | **$0** | Extra tokens per request | $0 |
| Checksum-validated PII (Luhn, IBAN MOD-97, T.C. Kimlik, SSN) | **Yes** | Probabilistic | High false positives |
| Reversible Pseudonymization Vault (`veil` -> LLM -> `unveil`) | **Yes** | No | No |
| Agent / MCP Tool-Call Firewall (SSRF, Path, Shell, SQL) | **Yes** | No | No |
| TypeScript & Python with **zero runtime dependencies** | **Yes** | Heavy stacks | Partial |

---

## Quick Start (TypeScript)

```bash
npm install toolveil
```

### 1. Reversible Pseudonymization Vault (Send Safe Tokens to LLM, Restore Locally)

```ts
import { createVault } from "toolveil";

const vault = createVault();

const { text: safePrompt } = vault.veil(
  "Email receipt to ada@acme.com for IBAN DE89370400440532013000"
);
// -> "Email receipt to <EMAIL_1> for IBAN <IBAN_1>"

// Send safePrompt to OpenAI / Anthropic / Gemini ...
const llmReply = "Sent payment confirmation to <EMAIL_1> for account <IBAN_1>.";

const finalAnswer = vault.unveil(llmReply);
// -> "Sent payment confirmation to ada@acme.com for account DE89370400440532013000."
```

### 2. Guard AI Agent & MCP Tool Calls Before Execution

```ts
import { guardToolCall } from "toolveil";

const check = guardToolCall(
  "web_fetch",
  { url: "http://169.254.169.254/latest/meta-data/" },
  { allowedDomains: ["docs.github.com"] }
);

if (!check.allowed) {
  console.error(check.violations);
  // [{ code: "SSRF_PRIVATE_NETWORK", severity: "critical", field: "url", ... }]
}
```

### 3. Drop-in `wrapFetch` Middleware

```ts
import { wrapFetch } from "toolveil";

const safeFetch = wrapFetch({
  blockPromptInjection: true,
  unveilResponse: true,
});
// Pass into OpenAI, Anthropic, or Vercel AI SDK: new OpenAI({ fetch: safeFetch })
```

---

## Quick Start (Python — Zero Dependencies)

```python
from toolveil import Vault, guard_tool_call, scan

vault = Vault()
safe_prompt, findings = vault.veil("Email ada@acme.com IBAN DE89370400440532013000")
# -> "Email <EMAIL_1> IBAN <IBAN_1>"
restored = vault.unveil(f"Confirmed for {safe_prompt}")

guard = guard_tool_call("fetch_url", {"url": "http://127.0.0.1:8080/admin"})
assert not guard["allowed"]
```

---

## Architecture

```mermaid
flowchart LR
    User["User Prompt / Agent Input"] --> Inject["Prompt Injection Scorer"]
    Inject --> Vault["Reversible PII & Secret Vault"]
    Vault -->|Safe Tokens Only| LLM["OpenAI / Anthropic / Gemini"]
    LLM -->|Tool Call Request| ToolGuard["Tool-Call Firewall (SSRF / Path / Shell / SQL)"]
    ToolGuard -->|Allowed| MCP["MCP / Local Tool Execution"]
    LLM -->|Final Text| Unveil["vault.unveil() Local Restore"]
```

---

## CLI Reference

```bash
toolveil scan "Email ada@acme.com" --mode redact   # Redact, mask, token, hash, or audit
toolveil check ./prompt.txt --json                 # Exit 1 if PII, secrets, or prompt injection detected
toolveil guard-tool web_fetch --args '{"url":"http://127.0.0.1/secret"}'
toolveil rules [--json]                            # List all 17 built-in PII & secret rules
```

---

## Adding Regional PII or Secret Rules (5-Minute PR)

Adding a country-specific national ID / tax ID (Brazilian CPF, UK NINO, Indian Aadhaar, Polish PESEL, German Steuer-ID) or a new SaaS API key takes ~15 lines in `src/rules/pii.ts` or `src/rules/secrets.ts`!

See [CONTRIBUTING.md](./CONTRIBUTING.md) and [`good first issue`](https://github.com/musbabaff/toolveil/labels/good%20first%20issue).

## License

MIT © [musbabaff](https://github.com/musbabaff)

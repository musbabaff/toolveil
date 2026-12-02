# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-02

### Added
- 17 built-in PII & secret detection rules with algorithmic checksum validation (Luhn credit card, ISO 13616 IBAN MOD-97, Turkish T.C. Kimlik No, US SSN validation).
- Reversible pseudonymization vault (`createVault` in TS, `Vault` in Python) supporting text and recursive JSON objects.
- Deterministic prompt injection scorer (`detectPromptInjection`).
- Agent & MCP tool-call firewall (`guardToolCall` / `guard_tool_call`) blocking SSRF private networks, disallowed domains, path traversal, shell injection, destructive SQL, and leaked secrets.
- `wrapFetch` LLM middleware and CLI (`scan`, `check`, `guard-tool`, `rules`).
- Zero-dependency Python mirror package under `python/` with full unit test suite.

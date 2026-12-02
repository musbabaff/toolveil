"""Zero-dependency local AI output, prompt & tool-call firewall."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse


def luhn_valid(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def iban_valid(raw: str) -> bool:
    clean = re.sub(r"\s+", "", raw).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", clean):
        return False
    rearranged = clean[4:] + clean[:4]
    remainder = 0
    for ch in rearranged:
        expanded = str(ord(ch) - 55) if "A" <= ch <= "Z" else ch
        for d in expanded:
            remainder = (remainder * 10 + int(d)) % 97
    return remainder == 1


def turkish_tckn_valid(raw: str) -> bool:
    if not re.fullmatch(r"[1-9]\d{10}", raw):
        return False
    d = [int(c) for c in raw]
    odd_sum = d[0] + d[2] + d[4] + d[6] + d[8]
    even_sum = d[1] + d[3] + d[5] + d[7]
    d10 = ((odd_sum * 7 - even_sum) % 10 + 10) % 10
    d11 = (odd_sum + even_sum + d[9]) % 10
    return d[9] == d10 and d[10] == d11


@dataclass(frozen=True)
class DetectionRule:
    id: str
    label: str
    category: str
    severity: str
    pattern: re.Pattern[str]
    validate: Callable[[str], bool] | None = None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    label: str
    category: str
    severity: str
    start: int
    end: int
    replacement: str | None = None


BUILTIN_RULES: tuple[DetectionRule, ...] = (
    DetectionRule("secret.aws_access_key", "AWS_KEY", "secret", "critical", re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b")),
    DetectionRule("secret.anthropic_key", "ANTHROPIC_KEY", "secret", "critical", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    DetectionRule("secret.openai_key", "OPENAI_KEY", "secret", "critical", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    DetectionRule("secret.github_token", "GITHUB_TOKEN", "secret", "critical", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    DetectionRule("secret.stripe_key", "STRIPE_KEY", "secret", "critical", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b|\bwhsec_[0-9A-Za-z]{20,}\b")),
    DetectionRule("secret.database_url", "DATABASE_URL", "secret", "critical", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp)://[^\s:@/]+:[^\s@/]+@[^\s\"'`]+")),
    DetectionRule("pii.email", "EMAIL", "pii", "medium", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")),
    DetectionRule("pii.credit_card", "CREDIT_CARD", "pii", "critical", re.compile(r"\b(?:\d[ -]*?){13,19}\b"), luhn_valid),
    DetectionRule("pii.iban", "IBAN", "pii", "high", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\b"), iban_valid),
    DetectionRule("pii.tr_tckn", "TR_TCKN", "pii", "high", re.compile(r"\b[1-9]\d{10}\b"), turkish_tckn_valid),
)


def _collect_matches(text: str, rules: tuple[DetectionRule, ...] = BUILTIN_RULES) -> list[tuple[DetectionRule, int, int, str]]:
    raw: list[tuple[DetectionRule, int, int, str]] = []
    for rule in rules:
        for m in rule.pattern.finditer(text):
            val = m.group(0)
            if rule.validate and not rule.validate(val):
                continue
            raw.append((rule, m.start(), m.end(), val))
    raw.sort(key=lambda item: (item[1], -(item[2] - item[1]), 0 if item[0].category == "secret" else 1))
    accepted: list[tuple[DetectionRule, int, int, str]] = []
    cursor = -1
    for item in raw:
        if item[1] >= cursor:
            accepted.append(item)
            cursor = item[2]
    return accepted


class Vault:
    """Reversible pseudonymization vault for safe LLM round-trips."""

    def __init__(self, rules: tuple[DetectionRule, ...] = BUILTIN_RULES) -> None:
        self._rules = rules
        self._orig_to_tok: dict[str, str] = {}
        self._tok_to_orig: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    def _token_for(self, label: str, original: str) -> str:
        key = f"{label}::{original}"
        if key in self._orig_to_tok:
            return self._orig_to_tok[key]
        idx = self._counters.get(label, 0) + 1
        self._counters[label] = idx
        token = f"<{label}_{idx}>"
        self._orig_to_tok[key] = token
        self._tok_to_orig[token] = original
        return token

    def veil(self, text: str) -> tuple[str, list[Finding]]:
        matches = _collect_matches(text, self._rules)
        out: list[str] = []
        findings: list[Finding] = []
        cursor = 0
        for rule, start, end, val in matches:
            token = self._token_for(rule.label, val)
            out.append(text[cursor:start])
            out.append(token)
            cursor = end
            findings.append(Finding(rule.id, rule.label, rule.category, rule.severity, start, end, token))
        out.append(text[cursor:])
        return "".join(out), findings

    def unveil(self, text: str) -> str:
        result = text
        for token, original in self._tok_to_orig.items():
            result = result.replace(token, original)
        return result


def scan(text: str, mode: str = "redact") -> dict[str, Any]:
    matches = _collect_matches(text)
    out: list[str] = []
    findings: list[Finding] = []
    cursor = 0
    for rule, start, end, _val in matches:
        replacement = f"[REDACTED:{rule.label}]" if mode == "redact" else None
        findings.append(Finding(rule.id, rule.label, rule.category, rule.severity, start, end, replacement))
        if replacement is not None:
            out.append(text[cursor:start])
            out.append(replacement)
            cursor = end
    final_text = text if mode in ("audit", "block") else "".join(out) + text[cursor:]
    return {
        "blocked": mode == "block" and len(findings) > 0,
        "text": final_text,
        "findings": findings,
    }


def guard_tool_call(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    violations: list[dict[str, str]] = []

    def walk(val: Any, field: str) -> None:
        if isinstance(val, dict):
            for k, v in val.items():
                walk(v, f"{field}.{k}" if field else str(k))
            return
        if isinstance(val, list):
            for i, item in enumerate(val):
                walk(item, f"{field}[{i}]")
            return
        if not isinstance(val, str):
            return
        for raw_url in re.findall(r"\b(?:https?|file|gopher|ftp)://[^\s\"'<>]+", val, flags=re.I):
            parsed = urlparse(raw_url)
            host = (parsed.hostname or "").lower()
            if parsed.scheme.lower() in ("file", "gopher", "ftp"):
                violations.append({"code": "SSRF_PRIVATE_NETWORK", "field": field, "message": f"Disallowed scheme {parsed.scheme}"})
            elif host in ("localhost", "0.0.0.0") or host.endswith(".internal"):
                violations.append({"code": "SSRF_PRIVATE_NETWORK", "field": field, "message": f"Blocked private host {host}"})
            else:
                try:
                    ip = ipaddress.ip_address(host)
                    if ip.is_private or ip.is_loopback or ip.is_link_local:
                        violations.append({"code": "SSRF_PRIVATE_NETWORK", "field": field, "message": f"Blocked private IP {host}"})
                except ValueError:
                    pass
        if re.search(r"(?:^|[\\/])\.\.(?:[\\/]|$)|/etc/passwd", val):
            violations.append({"code": "PATH_TRAVERSAL", "field": field, "message": "Blocked path traversal"})
        if re.search(r"\bDROP\s+(?:TABLE|DATABASE)\b|\bTRUNCATE\s+TABLE\b", val, flags=re.I):
            violations.append({"code": "DESTRUCTIVE_SQL", "field": field, "message": "Blocked destructive SQL"})

    walk(args, "")
    return {"allowed": len(violations) == 0, "tool_name": tool_name, "violations": violations}


__all__ = [
    "BUILTIN_RULES",
    "DetectionRule",
    "Finding",
    "Vault",
    "guard_tool_call",
    "iban_valid",
    "luhn_valid",
    "scan",
    "turkish_tckn_valid",
]

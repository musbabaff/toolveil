import { collectMatches, selectRules } from "./scanner.js";
import type { Finding, ScanOptions } from "./types.js";

export interface Vault {
  veil(text: string): { text: string; findings: Finding[] };
  unveil(text: string): string;
  veilObject<T>(value: T): { value: T; findings: Finding[] };
  unveilObject<T>(value: T): T;
  entries(): ReadonlyArray<readonly [token: string, original: string]>;
  clear(): void;
}

export function createVault(options: Omit<ScanOptions, "mode"> = {}): Vault {
  const rules = selectRules(options);
  const originalToToken = new Map<string, string>();
  const tokenToOriginal = new Map<string, string>();
  const counters = new Map<string, number>();

  function getOrCreateToken(label: string, original: string): string {
    const key = `${label}::${original}`;
    const existing = originalToToken.get(key);
    if (existing) return existing;
    const count = (counters.get(label) ?? 0) + 1;
    counters.set(label, count);
    const token = `<${label}_${count}>`;
    originalToToken.set(key, token);
    tokenToOriginal.set(token, original);
    return token;
  }

  function veil(text: string): { text: string; findings: Finding[] } {
    const matches = collectMatches(text, rules);
    let out = "";
    let cursor = 0;
    const findings: Finding[] = [];

    for (const m of matches) {
      const token = getOrCreateToken(m.rule.label, m.value);
      out += text.slice(cursor, m.start) + token;
      cursor = m.end;
      findings.push({
        ruleId: m.rule.id,
        label: m.rule.label,
        category: m.rule.category,
        severity: m.rule.severity,
        start: m.start,
        end: m.end,
        matchPreview: m.value.length <= 8 ? "****" : `${m.value.slice(0, 3)}***${m.value.slice(-3)}`,
        replacement: token,
      });
    }
    out += text.slice(cursor);
    return { text: out, findings };
  }

  function unveil(text: string): string {
    if (tokenToOriginal.size === 0) return text;
    let out = text;
    for (const [token, original] of tokenToOriginal.entries()) {
      out = out.split(token).join(original);
    }
    return out;
  }

  function walk<T>(val: T, fn: (s: string) => string): T {
    if (typeof val === "string") {
      return fn(val) as unknown as T;
    }
    if (Array.isArray(val)) {
      return val.map((item) => walk(item, fn)) as unknown as T;
    }
    if (val !== null && typeof val === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        out[k] = walk(v, fn);
      }
      return out as T;
    }
    return val;
  }

  return {
    veil,
    unveil,
    veilObject<T>(value: T): { value: T; findings: Finding[] } {
      const allFindings: Finding[] = [];
      const veiled = walk(value, (s) => {
        const res = veil(s);
        allFindings.push(...res.findings);
        return res.text;
      });
      return { value: veiled, findings: allFindings };
    },
    unveilObject<T>(value: T): T {
      return walk(value, unveil);
    },
    entries() {
      return Array.from(tokenToOriginal.entries());
    },
    clear() {
      originalToToken.clear();
      tokenToOriginal.clear();
      counters.clear();
    },
  };
}

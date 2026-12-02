import { createHash } from "node:crypto";
import { BUILTIN_RULES } from "./rules/index.js";
import type { ActionMode, DetectionRule, Finding, ScanOptions, ScanResult } from "./types.js";

function previewMatch(raw: string): string {
  if (raw.length <= 8) return "*".repeat(raw.length);
  return `${raw.slice(0, 3)}***${raw.slice(-3)}`;
}

function maskValue(raw: string): string {
  if (raw.length <= 4) return "*".repeat(raw.length);
  return `${raw.slice(0, 2)}${"*".repeat(Math.min(raw.length - 4, 12))}${raw.slice(-2)}`;
}

function hashValue(label: string, raw: string): string {
  const digest = createHash("sha256").update(raw).digest("hex").slice(0, 8);
  return `<${label}_${digest}>`;
}

export function selectRules(options?: ScanOptions): DetectionRule[] {
  const all = [...BUILTIN_RULES, ...(options?.extraRules ?? [])];
  const include = options?.includeRules ? new Set(options.includeRules) : undefined;
  const exclude = options?.excludeRules ? new Set(options.excludeRules) : undefined;
  const categories = options?.categories ? new Set(options.categories) : undefined;

  return all.filter((rule) => {
    if (categories && !categories.has(rule.category)) return false;
    if (include && !include.has(rule.id)) return false;
    if (exclude && exclude.has(rule.id)) return false;
    return true;
  });
}

interface RawMatch {
  rule: DetectionRule;
  start: number;
  end: number;
  value: string;
}

export function collectMatches(text: string, rules: readonly DetectionRule[]): RawMatch[] {
  const raw: RawMatch[] = [];
  for (const rule of rules) {
    const flags = rule.pattern.flags.includes("g") ? rule.pattern.flags : `${rule.pattern.flags}g`;
    const regex = new RegExp(rule.pattern.source, flags);
    let m: RegExpExecArray | null;
    while ((m = regex.exec(text)) !== null) {
      const value = m[0];
      if (!value) {
        regex.lastIndex += 1;
        continue;
      }
      if (rule.validate && !rule.validate(value)) {
        continue;
      }
      raw.push({
        rule,
        start: m.index,
        end: m.index + value.length,
        value,
      });
    }
  }

  // Sort by start offset, then prefer longer matches and secrets over PII on ties
  raw.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    if (a.rule.category !== b.rule.category) {
      return a.rule.category === "secret" ? -1 : 1;
    }
    return 0;
  });

  // Deduplicate overlapping spans greedily
  const accepted: RawMatch[] = [];
  let cursor = -1;
  for (const item of raw) {
    if (item.start >= cursor) {
      accepted.push(item);
      cursor = item.end;
    }
  }
  return accepted;
}

export function scan(text: string, options: ScanOptions = {}): ScanResult {
  const mode: ActionMode = options.mode ?? "redact";
  const rules = selectRules(options);
  const matches = collectMatches(text, rules);

  const labelCounters = new Map<string, number>();
  const valueTokens = new Map<string, string>();
  const countsByCategory: Record<string, number> = {};
  const findings: Finding[] = [];

  let cursor = 0;
  let output = "";

  for (const item of matches) {
    countsByCategory[item.rule.category] = (countsByCategory[item.rule.category] ?? 0) + 1;

    let replacement: string | undefined;
    if (mode === "redact") {
      replacement = `[REDACTED:${item.rule.label}]`;
    } else if (mode === "mask") {
      replacement = maskValue(item.value);
    } else if (mode === "hash") {
      replacement = hashValue(item.rule.label, item.value);
    } else if (mode === "token") {
      const key = `${item.rule.label}::${item.value}`;
      let tok = valueTokens.get(key);
      if (!tok) {
        const nextIdx = (labelCounters.get(item.rule.label) ?? 0) + 1;
        labelCounters.set(item.rule.label, nextIdx);
        tok = `<${item.rule.label}_${nextIdx}>`;
        valueTokens.set(key, tok);
      }
      replacement = tok;
    }

    findings.push({
      ruleId: item.rule.id,
      label: item.rule.label,
      category: item.rule.category,
      severity: item.rule.severity,
      start: item.start,
      end: item.end,
      matchPreview: previewMatch(item.value),
      replacement,
    });

    if (mode !== "audit" && mode !== "block" && replacement !== undefined) {
      output += text.slice(cursor, item.start) + replacement;
      cursor = item.end;
    }
  }

  const finalText =
    mode === "audit" || mode === "block" ? text : output + text.slice(cursor);

  return {
    blocked: mode === "block" && findings.length > 0,
    text: finalText,
    findings,
    countsByCategory,
  };
}

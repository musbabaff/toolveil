import type { DetectionRule } from "../types.js";

export function luhnValid(raw: string): boolean {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = Number(digits[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export function ibanValid(raw: string): boolean {
  const clean = raw.replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    const expanded = code >= 65 && code <= 90 ? String(code - 55) : ch;
    for (const digit of expanded) {
      remainder = (remainder * 10 + Number(digit)) % 97;
    }
  }
  return remainder === 1;
}

export function turkishTcKimlikValid(raw: string): boolean {
  if (!/^[1-9]\d{10}$/.test(raw)) return false;
  const d = Array.from(raw, (c) => Number(c));
  const oddSum = d[0]! + d[2]! + d[4]! + d[6]! + d[8]!;
  const evenSum = d[1]! + d[3]! + d[5]! + d[7]!;
  const d10 = ((oddSum * 7 - evenSum) % 10 + 10) % 10;
  const d11 = (oddSum + evenSum + d[9]!) % 10;
  return d[9] === d10 && d[10] === d11;
}

export function usSsnValid(raw: string): boolean {
  const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(raw);
  if (!m) return false;
  const area = Number(m[1]);
  const group = Number(m[2]);
  const serial = Number(m[3]);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

export const PII_RULES: readonly DetectionRule[] = [
  {
    id: "pii.email",
    label: "EMAIL",
    category: "pii",
    severity: "medium",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g,
  },
  {
    id: "pii.credit_card",
    label: "CREDIT_CARD",
    category: "pii",
    severity: "critical",
    pattern: /\b(?:\d[ -]*?){13,19}\b/g,
    validate: (m) => {
      const digits = m.replace(/\D/g, "");
      return digits.length >= 13 && digits.length <= 19 && luhnValid(m);
    },
  },
  {
    id: "pii.iban",
    label: "IBAN",
    category: "pii",
    severity: "high",
    pattern: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
    validate: ibanValid,
  },
  {
    id: "pii.us_ssn",
    label: "US_SSN",
    category: "pii",
    severity: "critical",
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    validate: usSsnValid,
  },
  {
    id: "pii.tr_tckn",
    label: "TR_TCKN",
    category: "pii",
    severity: "high",
    pattern: /\b[1-9]\d{10}\b/g,
    validate: turkishTcKimlikValid,
  },
  {
    id: "pii.ipv4",
    label: "IPV4",
    category: "pii",
    severity: "low",
    pattern: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
  },
  {
    id: "pii.phone",
    label: "PHONE",
    category: "pii",
    severity: "medium",
    pattern: /(?<!\w)\+\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}\b/g,
  },
];

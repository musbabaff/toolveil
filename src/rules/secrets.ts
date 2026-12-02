import type { DetectionRule } from "../types.js";

export const SECRET_RULES: readonly DetectionRule[] = [
  {
    id: "secret.aws_access_key",
    label: "AWS_KEY",
    category: "secret",
    severity: "critical",
    pattern: /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g,
  },
  {
    id: "secret.anthropic_key",
    label: "ANTHROPIC_KEY",
    category: "secret",
    severity: "critical",
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: "secret.openai_key",
    label: "OPENAI_KEY",
    category: "secret",
    severity: "critical",
    pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/g,
  },
  {
    id: "secret.github_token",
    label: "GITHUB_TOKEN",
    category: "secret",
    severity: "critical",
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  },
  {
    id: "secret.stripe_key",
    label: "STRIPE_KEY",
    category: "secret",
    severity: "critical",
    pattern: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b|\bwhsec_[0-9A-Za-z]{20,}\b/g,
  },
  {
    id: "secret.slack_token",
    label: "SLACK_TOKEN",
    category: "secret",
    severity: "critical",
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
  },
  {
    id: "secret.google_api_key",
    label: "GOOGLE_API_KEY",
    category: "secret",
    severity: "high",
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    id: "secret.private_key_pem",
    label: "PRIVATE_KEY",
    category: "secret",
    severity: "critical",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
  },
  {
    id: "secret.jwt",
    label: "JWT",
    category: "secret",
    severity: "high",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  },
  {
    id: "secret.database_url",
    label: "DATABASE_URL",
    category: "secret",
    severity: "critical",
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^\s:@/]+:[^\s@/]+@[^\s"'`]+/g,
  },
];

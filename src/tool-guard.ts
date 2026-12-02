import { scan } from "./scanner.js";
import type { ToolCallPolicy, ToolGuardResult, ToolGuardViolation } from "./types.js";

const PRIVATE_IP_PATTERNS: readonly RegExp[] = [
  /^localhost$/i,
  /^127\./,
  /^10\./,
  /^192\.168\./,
  /^169\.254\./,
  /^172\.(?:1[6-9]|2\d|3[01])\./,
  /^0\.0\.0\.0$/,
  /^::1$/,
  /^\[::1\]$/,
  /^fc[0-9a-f]{2}:/i,
  /^fd[0-9a-f]{2}:/i,
  /\.internal$/i,
  /\.local$/i,
];

const DANGEROUS_SCHEMES = new Set(["file:", "gopher:", "dict:", "ftp:", "ldap:"]);

const PATH_TRAVERSAL_PATTERNS: readonly RegExp[] = [
  /(?:^|[\\/])\.\.(?:[\\/]|$)/,
  /(?:^|\/)etc\/(?:passwd|shadow|sudoers)\b/i,
  /(?:^|[\\/])\.ssh(?:[\\/]|$)/i,
  /(?:^|[\\/])\.env(?:\.[a-z0-9_-]+)?$/i,
];

const SHELL_INJECTION_PATTERNS: readonly RegExp[] = [
  /[;&|]\s*(?:rm\s+-rf|curl\s+|wget\s+|nc\s+|bash\s+-i|sh\s+-c|powershell\s+-e)/i,
  /\$\([^)]+\)/,
  /`[^`]+`/,
  /\|\s*(?:sh|bash|zsh|pwsh)\b/i,
];

const DESTRUCTIVE_SQL_PATTERNS: readonly RegExp[] = [
  /\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b/i,
  /\bTRUNCATE\s+TABLE\b/i,
  /\bDELETE\s+FROM\s+[A-Za-z0-9_."`]+\s*(?:;|$)/i,
  /;\s*--/,
];

function extractStringFields(
  value: unknown,
  path: string,
  out: Array<{ field: string; value: string }>,
): void {
  if (typeof value === "string") {
    out.push({ field: path || "$", value });
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => extractStringFields(item, `${path}[${idx}]`, out));
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      extractStringFields(v, path ? `${path}.${k}` : k, out);
    }
  }
}

function isPrivateHost(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, "");
  return PRIVATE_IP_PATTERNS.some((rx) => rx.test(clean));
}

export function guardToolCall(
  toolName: string,
  args: unknown,
  policy: ToolCallPolicy = {},
): ToolGuardResult {
  const violations: ToolGuardViolation[] = [];
  const blockPrivateNetworks = policy.blockPrivateNetworks ?? true;
  const blockPathTraversal = policy.blockPathTraversal ?? true;
  const blockShellInjection = policy.blockShellInjection ?? true;
  const blockDestructiveSql = policy.blockDestructiveSql ?? true;
  const blockSecretsInArgs = policy.blockSecretsInArgs ?? true;

  if (policy.deniedTools?.includes(toolName)) {
    violations.push({
      code: "TOOL_DENIED",
      severity: "critical",
      field: "$tool",
      message: `Tool "${toolName}" is explicitly denied by policy.`,
    });
  } else if (policy.allowedTools && !policy.allowedTools.includes(toolName)) {
    violations.push({
      code: "TOOL_DENIED",
      severity: "high",
      field: "$tool",
      message: `Tool "${toolName}" is not in the allowedTools allowlist.`,
    });
  }

  const fields: Array<{ field: string; value: string }> = [];
  extractStringFields(args, "", fields);

  for (const { field, value } of fields) {
    // Check URLs for SSRF & allowed domains
    const urlMatches = value.match(/\b(?:https?|file|gopher|dict|ftp|ldap):\/\/[^\s"'<>]+/gi) ?? [];
    for (const rawUrl of urlMatches) {
      try {
        const parsed = new URL(rawUrl);
        if (DANGEROUS_SCHEMES.has(parsed.protocol.toLowerCase())) {
          violations.push({
            code: "SSRF_PRIVATE_NETWORK",
            severity: "critical",
            field,
            message: `Disallowed URL protocol "${parsed.protocol}" in argument "${field}".`,
          });
        } else if (blockPrivateNetworks && isPrivateHost(parsed.hostname)) {
          violations.push({
            code: "SSRF_PRIVATE_NETWORK",
            severity: "critical",
            field,
            message: `Blocked SSRF attempt to private/loopback host "${parsed.hostname}" in "${field}".`,
          });
        } else if (
          policy.allowedDomains &&
          policy.allowedDomains.length > 0 &&
          !policy.allowedDomains.some(
            (d) => parsed.hostname === d || parsed.hostname.endsWith(`.${d}`),
          )
        ) {
          violations.push({
            code: "DISALLOWED_DOMAIN",
            severity: "high",
            field,
            message: `Host "${parsed.hostname}" is outside allowedDomains policy.`,
          });
        }
      } catch {
        // ignore unparseable URL-like substrings
      }
    }

    if (blockPathTraversal && PATH_TRAVERSAL_PATTERNS.some((rx) => rx.test(value))) {
      violations.push({
        code: "PATH_TRAVERSAL",
        severity: "high",
        field,
        message: `Blocked suspicious path traversal or sensitive file path in "${field}".`,
      });
    }

    if (blockShellInjection && SHELL_INJECTION_PATTERNS.some((rx) => rx.test(value))) {
      violations.push({
        code: "SHELL_INJECTION",
        severity: "critical",
        field,
        message: `Blocked shell command injection pattern in "${field}".`,
      });
    }

    if (blockDestructiveSql && DESTRUCTIVE_SQL_PATTERNS.some((rx) => rx.test(value))) {
      violations.push({
        code: "DESTRUCTIVE_SQL",
        severity: "critical",
        field,
        message: `Blocked destructive SQL statement in "${field}".`,
      });
    }

    if (blockSecretsInArgs) {
      const secretScan = scan(value, { categories: ["secret"], mode: "audit" });
      if (secretScan.findings.length > 0) {
        violations.push({
          code: "SECRET_IN_ARGS",
          severity: "high",
          field,
          message: `Detected secret (${secretScan.findings.map((f) => f.label).join(", ")}) in tool argument "${field}".`,
        });
      }
    }
  }

  return {
    allowed: violations.length === 0,
    toolName,
    violations,
  };
}

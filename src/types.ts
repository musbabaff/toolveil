export type RuleCategory = "secret" | "pii" | "injection" | "tool-policy";

export type Severity = "low" | "medium" | "high" | "critical";

export type ActionMode = "redact" | "mask" | "token" | "hash" | "audit" | "block";

export interface DetectionRule {
  readonly id: string;
  readonly label: string;
  readonly category: "secret" | "pii";
  readonly severity: Severity;
  readonly pattern: RegExp;
  readonly validate?: (match: string) => boolean;
}

export interface Finding {
  readonly ruleId: string;
  readonly label: string;
  readonly category: RuleCategory;
  readonly severity: Severity;
  readonly start: number;
  readonly end: number;
  readonly matchPreview: string;
  readonly replacement?: string;
}

export interface ScanOptions {
  readonly categories?: readonly ("secret" | "pii")[];
  readonly includeRules?: readonly string[];
  readonly excludeRules?: readonly string[];
  readonly extraRules?: readonly DetectionRule[];
  readonly mode?: ActionMode;
}

export interface ScanResult {
  readonly blocked: boolean;
  readonly text: string;
  readonly findings: Finding[];
  readonly countsByCategory: Record<string, number>;
}

export interface InjectionResult {
  readonly detected: boolean;
  readonly score: number;
  readonly severity: Severity | "none";
  readonly signals: Array<{
    readonly ruleId: string;
    readonly description: string;
    readonly weight: number;
    readonly matched: string;
  }>;
}

export interface ToolCallPolicy {
  readonly allowedTools?: readonly string[];
  readonly deniedTools?: readonly string[];
  readonly allowedDomains?: readonly string[];
  readonly blockPrivateNetworks?: boolean;
  readonly blockPathTraversal?: boolean;
  readonly blockShellInjection?: boolean;
  readonly blockDestructiveSql?: boolean;
  readonly blockSecretsInArgs?: boolean;
}

export interface ToolGuardViolation {
  readonly code:
    | "TOOL_DENIED"
    | "SSRF_PRIVATE_NETWORK"
    | "DISALLOWED_DOMAIN"
    | "PATH_TRAVERSAL"
    | "SHELL_INJECTION"
    | "DESTRUCTIVE_SQL"
    | "SECRET_IN_ARGS";
  readonly severity: Severity;
  readonly field: string;
  readonly message: string;
}

export interface ToolGuardResult {
  readonly allowed: boolean;
  readonly toolName: string;
  readonly violations: ToolGuardViolation[];
}

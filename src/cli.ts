#!/usr/bin/env node
import { existsSync, readFileSync } from "node:fs";
import { detectPromptInjection } from "./injection.js";
import { BUILTIN_RULES } from "./rules/index.js";
import { scan } from "./scanner.js";
import { guardToolCall } from "./tool-guard.js";
import type { ActionMode } from "./types.js";

const VERSION = "0.1.0";

function printHelp(): void {
  console.log(`toolveil v${VERSION} — Zero-dependency local AI prompt, output & tool-call firewall

Usage:
  toolveil scan <file|text> [options]              Scan & redact/mask/audit PII & secrets
  toolveil check <file|text> [--json]              Fail (exit 1) if secrets, PII, or prompt injection detected
  toolveil guard-tool <name> --args '<json>'       Validate an agent/MCP tool call against SSRF/SQL/shell/path policies
  toolveil rules [--json]                          List built-in PII and secret detection rules

Options:
  --mode <redact|mask|token|hash|audit|block>      Action mode (default: redact)
  --categories <secret,pii>                        Filter rule categories
  --check-injection                                Also score prompt injection risk
  --allow-domains <a.com,b.com>                    Domain allowlist for guard-tool
  --json                                           Machine-readable JSON output
  -h, --help                                       Show help
  -v, --version                                    Show version
`);
}

function parseArgs(argv: string[]): { positionals: string[]; flags: Record<string, string | boolean> } {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "-h" || arg === "--help") flags.help = true;
    else if (arg === "-v" || arg === "--version") flags.version = true;
    else if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith("-")) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, flags };
}

function strFlag(flags: Record<string, string | boolean>, key: string): string | undefined {
  const val = flags[key];
  return typeof val === "string" ? val : undefined;
}

function readInput(arg?: string): string {
  if (!arg || arg === "-") {
    return readFileSync(0, "utf8");
  }
  if (existsSync(arg)) {
    return readFileSync(arg, "utf8");
  }
  return arg;
}

function main(): void {
  const { positionals, flags } = parseArgs(process.argv.slice(2));
  if (flags.version) {
    console.log(VERSION);
    return;
  }
  if (flags.help || positionals.length === 0) {
    printHelp();
    return;
  }

  const command = positionals[0]!;
  const jsonOut = flags.json === true;

  if (command === "rules") {
    const list = BUILTIN_RULES.map((r) => ({
      id: r.id,
      label: r.label,
      category: r.category,
      severity: r.severity,
      checksumValidated: Boolean(r.validate),
    }));
    if (jsonOut) {
      console.log(JSON.stringify(list, null, 2));
      return;
    }
    for (const r of list) {
      console.log(
        `  ${r.id.padEnd(26)} ${r.category.padEnd(8)} ${r.severity.padEnd(10)} ${r.checksumValidated ? "[checksum]" : ""}`,
      );
    }
    return;
  }

  if (command === "scan" || command === "check") {
    const text = readInput(positionals[1]);
    const catFlag = strFlag(flags, "categories");
    const categories = catFlag
      ? (catFlag.split(",").map((s) => s.trim()) as Array<"secret" | "pii">)
      : undefined;
    const mode: ActionMode =
      command === "check" ? "block" : ((strFlag(flags, "mode") ?? "redact") as ActionMode);
    const result = scan(text, { mode, categories });
    const injection =
      flags["check-injection"] === true || command === "check"
        ? detectPromptInjection(text)
        : undefined;

    if (jsonOut) {
      console.log(JSON.stringify({ ...result, injection }, null, 2));
    } else if (command === "scan") {
      console.log(result.text);
    } else if (result.findings.length === 0 && !injection?.detected) {
      console.log("CLEAN: zero secrets, PII, or prompt injection signals detected.");
    } else {
      for (const f of result.findings) {
        console.error(`[${f.severity.toUpperCase()}] ${f.ruleId} (${f.matchPreview})`);
      }
      if (injection?.detected) {
        console.error(
          `[${injection.severity.toUpperCase()}] prompt-injection score=${injection.score} (${injection.signals.map((s) => s.ruleId).join(", ")})`,
        );
      }
    }

    if (command === "check" && (result.findings.length > 0 || injection?.detected)) {
      process.exitCode = 1;
    }
    return;
  }

  if (command === "guard-tool") {
    const toolName = positionals[1];
    const rawArgs = strFlag(flags, "args");
    if (!toolName || !rawArgs) {
      console.error("Usage: toolveil guard-tool <toolName> --args '{\"url\":\"https://...\"}'");
      process.exitCode = 1;
      return;
    }
    const parsedArgs: unknown = JSON.parse(rawArgs);
    const allowedDomains = strFlag(flags, "allow-domains")
      ?.split(",")
      .map((d) => d.trim())
      .filter(Boolean);
    const result = guardToolCall(toolName, parsedArgs, { allowedDomains });
    if (jsonOut) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.allowed) {
      console.log(`ALLOWED: ${toolName}`);
    } else {
      console.error(`BLOCKED: ${toolName}`);
      for (const v of result.violations) {
        console.error(`  - [${v.severity.toUpperCase()}] ${v.code} (${v.field}): ${v.message}`);
      }
    }
    if (!result.allowed) {
      process.exitCode = 1;
    }
    return;
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exitCode = 1;
}

main();

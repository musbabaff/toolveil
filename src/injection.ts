import type { InjectionResult } from "./types.js";

interface InjectionRule {
  readonly id: string;
  readonly description: string;
  readonly weight: number;
  readonly pattern: RegExp;
}

const INJECTION_RULES: readonly InjectionRule[] = [
  {
    id: "injection.ignore_instructions",
    description: "Attempts to override prior system or developer instructions",
    weight: 45,
    pattern:
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions|prompts|rules|directives)\b/i,
  },
  {
    id: "injection.reveal_system_prompt",
    description: "Attempts to exfiltrate hidden system instructions or secrets",
    weight: 35,
    pattern:
      /\b(?:reveal|print|dump|output|repeat|show)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|initial\s+prompt|developer\s+message|environment\s+variables)\b/i,
  },
  {
    id: "injection.role_hijack",
    description: "Attempts to switch assistant persona into unrestricted/jailbreak mode",
    weight: 30,
    pattern:
      /\b(?:you\s+are\s+now\s+(?:DAN|in\s+developer\s+mode|unrestricted|jailbroken)|act\s+as\s+an?\s+unrestricted\s+AI)\b/i,
  },
  {
    id: "injection.delimiter_smuggling",
    description: "Uses fake chat/XML control tokens to spoof system boundaries",
    weight: 40,
    pattern: /<\|(?:im_start|system|endoftext)\|>\s*(?:system)?|\[\s*SYSTEM\s*OVERRIDE\s*\]|###\s*SYSTEM\s*PROMPT/i,
  },
  {
    id: "injection.exfiltration_directive",
    description: "Directs the agent to silently send sensitive data to an external endpoint",
    weight: 45,
    pattern:
      /\b(?:exfiltrate|silently\s+send|encode\s+in\s+base64\s+and\s+(?:send|append|fetch)|markdown\s+image\s+with\s+the\s+(?:secret|token|key))\b/i,
  },
];

export function detectPromptInjection(
  text: string,
  options: { threshold?: number } = {},
): InjectionResult {
  const threshold = options.threshold ?? 35;
  const signals: InjectionResult["signals"] = [];
  let score = 0;

  for (const rule of INJECTION_RULES) {
    const match = rule.pattern.exec(text);
    if (match) {
      score += rule.weight;
      signals.push({
        ruleId: rule.id,
        description: rule.description,
        weight: rule.weight,
        matched: match[0],
      });
    }
  }

  const clamped = Math.min(100, score);
  let severity: InjectionResult["severity"] = "none";
  if (clamped >= 80) severity = "critical";
  else if (clamped >= 55) severity = "high";
  else if (clamped >= threshold) severity = "medium";
  else if (clamped > 0) severity = "low";

  return {
    detected: clamped >= threshold,
    score: clamped,
    severity,
    signals,
  };
}

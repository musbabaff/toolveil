import type { DetectionRule } from "../types.js";
import { PII_RULES } from "./pii.js";
import { SECRET_RULES } from "./secrets.js";

export const BUILTIN_RULES: readonly DetectionRule[] = [...SECRET_RULES, ...PII_RULES];

export { PII_RULES, SECRET_RULES };
export { ibanValid, luhnValid, turkishTcKimlikValid, usSsnValid } from "./pii.js";

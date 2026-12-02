import { detectPromptInjection } from "./injection.js";
import { createVault } from "./vault.js";
import type { Finding, InjectionResult, ScanOptions } from "./types.js";

export interface GuardFetchOptions extends Omit<ScanOptions, "mode"> {
  readonly upstreamFetch?: typeof fetch;
  readonly blockPromptInjection?: boolean;
  readonly injectionThreshold?: number;
  readonly unveilResponse?: boolean;
  readonly onAudit?: (event: {
    url: string;
    findings: Finding[];
    injection: InjectionResult;
  }) => void;
}

export function wrapFetch(options: GuardFetchOptions = {}): typeof fetch {
  const baseFetch = options.upstreamFetch ?? globalThis.fetch;
  const unveilResponse = options.unveilResponse ?? true;

  return async (input, init) => {
    const req = new Request(input, init);
    if (req.method === "GET" || req.method === "HEAD") {
      return baseFetch(req);
    }

    const rawBody = await req.clone().text();
    const injection = detectPromptInjection(rawBody, {
      threshold: options.injectionThreshold,
    });

    if (options.blockPromptInjection && injection.detected) {
      options.onAudit?.({ url: req.url, findings: [], injection });
      throw new Error(
        `[toolveil] Blocked outbound request due to prompt injection (score=${injection.score}, signals=${injection.signals.map((s) => s.ruleId).join(",")})`,
      );
    }

    const vault = createVault(options);
    let outboundBody = rawBody;
    let findings: Finding[] = [];

    try {
      const parsed: unknown = JSON.parse(rawBody);
      const res = vault.veilObject(parsed);
      outboundBody = JSON.stringify(res.value);
      findings = res.findings;
    } catch {
      const res = vault.veil(rawBody);
      outboundBody = res.text;
      findings = res.findings;
    }

    options.onAudit?.({ url: req.url, findings, injection });

    const headers = new Headers(req.headers);
    headers.delete("content-length");
    const response = await baseFetch(req.url, {
      method: req.method,
      headers,
      body: outboundBody,
    });

    if (!unveilResponse || vault.entries().length === 0) {
      return response;
    }

    const ct = response.headers.get("content-type") ?? "";
    if (!ct.includes("application/json") && !ct.includes("text/")) {
      return response;
    }

    const resText = await response.text();
    const restored = vault.unveil(resText);
    const outHeaders = new Headers(response.headers);
    outHeaders.delete("content-length");
    outHeaders.delete("content-encoding");
    return new Response(restored, {
      status: response.status,
      statusText: response.statusText,
      headers: outHeaders,
    });
  };
}

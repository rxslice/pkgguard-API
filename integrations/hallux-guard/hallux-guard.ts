// hallux-guard.ts: check an install command with HALLUX before an agent runs it.
// No dependencies. Works in Cloudflare Workers / Agents SDK / Sandbox SDK, Node 18+, Deno, Bun.
// Docs: https://guard.blvkware.dev/   Licence: MIT

export type GuardResult = {
  decision: "ALLOW" | "BLOCK" | "REVIEW" | "UNVERIFIED" | "NO_IDENTIFIERS";
  allow: boolean;           // false means do not run the command
  reason: string;           // human/model-readable explanation, empty when allowed
  results: Array<{ namespace: string; value: string; verdict: string; successor?: string; risk?: string }>;
};

export type GuardOptions = {
  apiKey?: string;                       // bk_live_... key; omit for the free daily allowance
  endpoint?: string;                     // default https://guard.blvkware.dev/v1/guard
  onUnverified?: "allow" | "block";      // HALLUX unreachable, allowance used up, or registry down. Default "allow".
  onReview?: "allow" | "block";          // risky-but-real packages. Default "allow".
  timeoutMs?: number;                    // default 8000
  fetcher?: typeof fetch;                // e.g. a service binding's fetch
};

export async function halluxGuard(command: string, opts: GuardOptions = {}): Promise<GuardResult> {
  const endpoint = opts.endpoint || "https://guard.blvkware.dev/v1/guard";
  const doFetch = opts.fetcher || fetch;
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (opts.apiKey) headers.authorization = "Bearer " + opts.apiKey;
  let body: any;
  try {
    const res = await doFetch(endpoint, {
      method: "POST",
      headers,
      body: JSON.stringify({ command }),
      signal: AbortSignal.timeout(opts.timeoutMs ?? 8000),
    });
    body = await res.json();
    if (!res.ok) throw new Error("HTTP " + res.status);
  } catch (e) {
    const allow = (opts.onUnverified || "allow") === "allow";
    return { decision: "UNVERIFIED", allow, reason: "HALLUX could not be reached, so this install was not verified.", results: [] };
  }
  const decision = body.decision as GuardResult["decision"];
  let allow = body.allow === true;
  if (body.allow === null || body.allow === undefined) {
    allow = decision === "REVIEW" ? (opts.onReview || "allow") === "allow" : (opts.onUnverified || "allow") === "allow";
  }
  return { decision, allow, reason: body.reason || "", results: body.results || [] };
}

// Wrap any shell-tool executor so every command is checked first.
export function withInstallGuard<T>(
  run: (command: string) => Promise<T>,
  opts: GuardOptions = {},
): (command: string) => Promise<T | string> {
  return async (command: string) => {
    const g = await halluxGuard(command, opts);
    if (!g.allow) return g.reason + " Command not run.";
    return run(command);
  };
}

// A ready-made tool definition (JSON Schema) for agents that want to check before installing.
// AI SDK: tool({ description: halluxCheckTool.description, inputSchema: jsonSchema(halluxCheckTool.inputSchema), execute: halluxCheckTool.execute })
export function halluxCheckTool(opts: GuardOptions = {}) {
  return {
    description:
      "Check a package install command (pip, uv, poetry, npm, pnpm, yarn, bun, cargo) before running it. " +
      "Returns BLOCK for packages that do not exist or were squatted after AI models invented them, with the real package to use instead.",
    inputSchema: {
      type: "object",
      properties: { command: { type: "string", description: "The exact install command you are about to run" } },
      required: ["command"],
      additionalProperties: false,
    },
    execute: async ({ command }: { command: string }) => halluxGuard(command, opts),
  };
}

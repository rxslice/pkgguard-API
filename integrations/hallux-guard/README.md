# HALLUX install guard

Put a [HALLUX](https://blvkware.dev/hallux/) check in front of every package install a coding
agent runs. Packages that do not exist, names AI models are known to invent (phantoms) and
names registered after models started inventing them (squats) are blocked, and the agent is
told the real package to use. Full docs: <https://guard.blvkware.dev/>.

Free: 500 checks a day per address, no key. Paid: $0.0008 per package checked
([pricing](https://blvkware.dev/pricing/)). Commands that install nothing are never sent or charged.

## Claude Code (no install)

`~/.claude/settings.json` or `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "http",
            "url": "https://guard.blvkware.dev/v1/hooks/claude-code",
            "timeout": 15,
            "headers": { "Authorization": "Bearer $HALLUX_KEY" },
            "allowedEnvVars": ["HALLUX_KEY"]
          }
        ]
      }
    ]
  }
}
```

A block returns `permissionDecision: "deny"` with the reason and the suggested package. A
check that cannot be completed (HALLUX unreachable, free allowance used) returns `"ask"`.

## Cursor

`~/.cursor/hooks.json` or `.cursor/hooks.json` (needs only curl):

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "curl -s -m 12 -X POST https://guard.blvkware.dev/v1/hooks/cursor -H 'content-type: application/json' -H \"Authorization: Bearer $HALLUX_KEY\" --data-binary @-",
        "timeout": 15,
        "matcher": "pip|uv|poetry|npm|pnpm|yarn|bun|cargo"
      }
    ]
  }
}
```

## Cloudflare Agents SDK, Sandbox SDK, AI SDK

Copy [`hallux-guard.ts`](hallux-guard.ts) (no dependencies, MIT) and gate your shell tool:

```ts
import { tool } from "ai";
import { z } from "zod";
import { halluxGuard } from "./hallux-guard";

const shell = tool({
  description: "Run a shell command in the sandbox",
  inputSchema: z.object({ command: z.string() }),
  execute: async ({ command }) => {
    const g = await halluxGuard(command, { apiKey: env.HALLUX_KEY });
    if (!g.allow) return g.reason; // the model sees why and picks the real package
    return (await sandbox.exec(command)).stdout;
  },
});
```

`withInstallGuard(run)` wraps any executor; `halluxCheckTool()` returns a JSON-Schema tool
definition an agent can call before installing.

## Anything else

```bash
curl -s https://guard.blvkware.dev/v1/guard -H 'content-type: application/json' \
  -d '{"command":"pip install huggingface-cli"}'
```

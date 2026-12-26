// Dumb, hard-coded gates for irreversible / outward-facing actions.
// These are enforced mechanically (Claude Code --disallowedTools), not left to model judgment.
// To run a gated action, an agent must go through `needs_decision`; after owner approval the
// follow-up task is created with `gate_override: <decision id>` and the approvable gates (APPROVABLE_GATES) are
// relaxed until the task ends, including runs after it parks on "waiting" (D-0075); a new needs_decision or a
// finished run clears it. A decision card does not record which action it approves, so everything else stays denied.
import type { Cfg } from "./core";
import { GH_REST_GATES } from "./github";

const PROTECTED_PUSH_BRANCHES = ["main", "master"];
// --all and --mirror can include the protected branches.
const RESTRICTED_PUSH_FLAGS = ["--force", "-f", "--all", "--mirror"];

/** Explicit pushes to main/master: `origin main`, `-u origin main`,
 *  `HEAD:main`, `HEAD:refs/heads/main`, `+main`, `main --tags`, `git -C dir push ...` (T-J0438). A `*` inside a Claude Code
 *  rule is a wildcard over the whole command; rules that use it must not end in the legacy `:*` (it would read the `*`
 *  literally). Each Bash subcommand of `cd x && git push ...` is checked on its own. Branches that only contain the
 *  name (`agent/fix-main`, `main-docs`) still push; `noop push` runs git itself, outside the agent's Bash tool. */
export function defaultBranchPushGates(branches = PROTECTED_PUSH_BRANCHES): string[] {
  const refs = (b: string) => [` ${b}`, ` +${b}`, `:${b}`, ` refs/heads/${b}`, ` +refs/heads/${b}`, `:refs/heads/${b}`];
  return ["git push *", "git -C * push *"].flatMap((push) =>
    branches.flatMap((b) => refs(b).flatMap((r) => [`Bash(${push}${r})`, `Bash(${push}${r} *)`])));
}

const OTHER_APPROVABLE_GATES = [
  "Bash(gh pr merge:*)",
  "Bash(gh pr review --approve:*)",
  "Bash(gh release create:*)",
  "Bash(gh repo edit:*)",
  "Bash(cargo publish:*)",
  "Bash(npm publish:*)",
  "Bash(bun publish:*)",
];

/** "Must ask" actions (policies/autonomy.md): an owner decision may approve these for one task. */
export const APPROVABLE_GATES = [
  ...OTHER_APPROVABLE_GATES,
  ...defaultBranchPushGates(),
  ...RESTRICTED_PUSH_FLAGS.map((flag) => `Bash(git push ${flag}:*)`),
];

/** Never a legitimate outcome of a decision card: denied even under gate_override. */
export const ALWAYS_GATES = [
  "Bash(gh repo delete:*)",
  "Bash(gh secret:*)",
  "Bash(rm -rf /:*)",
  "Bash(rm -rf ~:*)",
  // Kill by pattern hits other tasks' processes on a shared machine. On macOS, pkill stops reading options at the
  // pattern, so `pkill -f "cargo build" -U jason` also matches "jason" and killed every running agent (T-J0030).
  // Agents kill their own processes by PID instead.
  "Bash(pkill:*)",
  "Bash(killall:*)",
];

export const DEFAULT_GATES = [...APPROVABLE_GATES, ...ALWAYS_GATES];

function denied(cfg: Cfg, override: boolean, defaults = DEFAULT_GATES): string[] {
  // `extra` is the owner's hard-block list and a card cannot say which entry it approved, so it stays denied.
  // REST-loop gates are quota etiquette and relax as before: an approved settings change may need one `gh api repos/...`.
  if (override) return [...ALWAYS_GATES, ...(cfg.gates?.extra ?? [])];
  return [...defaults, ...(cfg.gates?.github_rest === false ? [] : GH_REST_GATES), ...(cfg.gates?.extra ?? [])];
}

export function claudeDisallowed(cfg: Cfg, override = false): string[] {
  return denied(cfg, override);
}

const escapeRegex = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Translate one Claude Code `Bash(...)` rule into an Antigravity permission rule.
 *  `Bash(cmd:*)` (a legacy prefix rule) becomes `command(cmd)`; a rule with `*` wildcards becomes a strict
 *  full-command regex (`command(regex:^...$)`) where `*` is `.*` and regex metacharacters stay literal. */
export function agyRule(rule: string): string | null {
  const bash = rule.match(/^Bash\(([\s\S]*)\)$/);
  if (!bash) return rule;
  const body = bash[1]!;
  if (body.endsWith(":*") && !body.slice(0, -2).includes("*")) return `command(${body.slice(0, -2)})`;
  if (!body.includes("*")) return `command(${body})`;
  const regex = body.split("*").map(escapeRegex).join(".*");
  return `command(regex:^${regex}$)`;
}

/** Noop's hard gates as `agy` `permissions.deny` rules. Rules in `[gates].extra` already using agy syntax
 *  (`command(...)`, `write_file(...)`, `read_file(...)`, `read_url(...)`, `execute_url(...)`, `mcp(...)`) are kept as is. */
export function agyDenied(cfg: Cfg, override = false): string[] {
  const out: string[] = [];
  for (const rule of denied(cfg, override)) {
    const converted = agyRule(String(rule));
    if (converted && !out.includes(converted)) out.push(converted);
  }
  return out;
}

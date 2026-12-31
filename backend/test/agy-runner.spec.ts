import { describe, expect, spyOn, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { accountEnv, agyGatewayAuth, classify, failoverAccount, loginArgv, loginHint, loginSpawn, orderedClis, pendingLoginIds, reportFailure, retryLogins, usable, type Account } from "../src/accounts";
import { AgyModel } from "../src/brain";
import { AGENT_CLIS, HOME_DIR, P, cliName } from "../src/core";
import { agyDenied, agyRule } from "../src/gates";
import { guestCommand, guestCmd } from "../src/guest";
import { medicCommand } from "../src/medic";
import * as notifications from "../src/notify";
import { ask, cliCommand, mcpLaunch, quickAsk, runAgent, startModel } from "../src/runner";
import { settingsView } from "../src/server";
import { agyInputMessage, agyMessages } from "../src/agy-output";

const writeBin = (name: string, source: string) => {
  const dir = mkdtempSync(join(tmpdir(), "noop-agy-bin-"));
  const file = join(dir, name);
  writeFileSync(file, source, { mode: 0o755 });
  chmodSync(file, 0o755);
  return { dir, file };
};

const withPath = async <T>(dir: string, fn: () => Promise<T>): Promise<T> => {
  const old = process.env.PATH;
  process.env.PATH = `${dir}${delimiter}${old ?? ""}`;
  try { return await fn(); } finally { process.env.PATH = old; }
};

const STATE = join(HOME_DIR, "accounts", "state.json");
mkdirSync(P(), { recursive: true }); // quickAsk/ask spawn with cwd = ROOT, which must exist
const withState = async <T>(state: unknown, fn: () => Promise<T>): Promise<T> => {
  mkdirSync(join(HOME_DIR, "accounts"), { recursive: true });
  const prev = existsSync(STATE) ? readFileSync(STATE) : undefined;
  writeFileSync(STATE, JSON.stringify(state));
  try { return await fn(); } finally {
    if (prev) writeFileSync(STATE, prev); else rmSync(STATE, { force: true });
  }
};

/** `agy` permission prefix/regex rule matcher for assertions. */
const agyHits = (rule: string, command: string): boolean => {
  if (rule.startsWith("command(regex:")) {
    const body = rule.slice("command(regex:".length, -1);
    return new RegExp(body, "s").test(command);
  }
  if (!rule.startsWith("command(")) return false;
  const prefix = rule.slice("command(".length, -1);
  return command === prefix || command.startsWith(`${prefix} `) || command.startsWith(prefix);
};

describe("cliCommand, gates and MCP", () => {
  test("agy command uses stream-json stdin/stdout, skips permissions and applies hard gates", () => {
    const cfg = { gates: { extra: ["command(kubectl delete)", "write_file(/etc/secret)"] } } as any;
    const cmd = cliCommand("agy", cfg);
    expect(cmd[0]).toBe("agy");
    expect(cmd).toContain("--input-format");
    expect(cmd[cmd.indexOf("--input-format") + 1]).toBe("stream-json");
    expect(cmd).toContain("--output-format");
    expect(cmd[cmd.indexOf("--output-format") + 1]).toBe("stream-json");
    expect(cmd).toContain("--disable-slash-commands");
    expect(cmd).toContain("--dangerously-skip-permissions");
    expect(cmd).not.toContain("-p");
    expect(cmd).not.toContain("--print");
    expect(cmd).not.toContain("--mcp-config");
    expect(cmd).not.toContain("--mode");
    const settings = JSON.parse(cmd[cmd.indexOf("--settings") + 1]);
    expect(settings.permissions.deny).toEqual(expect.arrayContaining([
      "command(gh pr merge)", "command(gh repo delete)", "command(rm -rf /)", "command(pkill)",
      "command(regex:^git push --force.*$)", "command(regex:^git push .* --force.*$)",
      "command(git push --all)", "command(git push --mirror)",
      "command(regex:^git push .* \\+.*$)", "command(gh api repos/)",
      "command(regex:^git push .* main$)", "command(regex:^git -C .* push .* main$)",
      "command(kubectl delete)", "write_file(/etc/secret)",
    ]));
    for (const d of settings.permissions.deny) expect(d).not.toContain("Bash(");
  });

  test("agy mode, sandbox, model, effort, agent and mcpArgs flags", () => {
    for (const mode of ["auto", "accept-edits", "plan"]) {
      const cmd = cliCommand("agy", { clis: { agy: { permission_mode: mode, sandbox: true, model: "gemini-helium-low", effort: "high", agent: "reviewer" } } } as any, false, ["--extra-mcp"]);
      expect(cmd[cmd.indexOf("--mode") + 1]).toBe(mode);
      expect(cmd).not.toContain("--dangerously-skip-permissions");
      expect(cmd).toContain("--sandbox");
      expect(cmd[cmd.indexOf("--model") + 1]).toBe("gemini-helium-low");
      expect(cmd[cmd.indexOf("--effort") + 1]).toBe("high");
      expect(cmd[cmd.indexOf("--agent") + 1]).toBe("reviewer");
      expect(cmd.at(-1)).toBe("--extra-mcp");
    }
    const bare = cliCommand("agy", {} as any);
    expect(bare).toContain("--dangerously-skip-permissions");
    expect(bare).toContain("--settings"); // default gates are non-empty
    expect(bare).not.toContain("--mode");
    expect(bare).not.toContain("--sandbox");
  });

  test("gate_override relaxes approvable gates but keeps always and extra gates", () => {
    const cfg = { gates: { extra: ["command(kubectl delete)"] } } as any;
    const relaxed = cliCommand("agy", cfg, true);
    const denyApproved = JSON.parse(relaxed[relaxed.indexOf("--settings") + 1]!).permissions.deny;
    expect(denyApproved).not.toContain("command(gh pr merge)");
    expect(denyApproved).not.toContain("command(git push --force)");
    expect(denyApproved).toContain("command(gh repo delete)");
    expect(denyApproved).toContain("command(rm -rf /)");
    expect(denyApproved).toContain("command(kubectl delete)");
  });

  test("agy rule conversion escapes regex metacharacters and matches the intended commands", () => {
    expect(agyRule("Bash(git push * +main)")).toBe("command(regex:^git push .* \\+main$)");
    expect(agyRule("Bash(echo a.b+c *)")).toBe("command(regex:^echo a\\.b\\+c .*$)");
    expect(agyRule("Bash(gh api repos/:*)")).toBe("command(gh api repos/)");
    expect(agyRule("file exists *")).toBe("file exists *"); // non-Bash rules pass through
    const deny = agyDenied({ gates: { extra: ["command(kubectl delete)", "write_file(/etc/secret)", "read_file(/etc/shadow)", "read_url(evil.example)", "execute_url(evil.example)", "mcp(github/delete_repo)"] } } as any);
    for (const preserved of ["command(kubectl delete)", "write_file(/etc/secret)", "read_file(/etc/shadow)", "read_url(evil.example)", "execute_url(evil.example)", "mcp(github/delete_repo)"]) expect(deny).toContain(preserved);
    const hits = (c: string) => deny.some((r) => agyHits(r, c));
    for (const c of [
      "git push origin main", "git push -u origin main", "git push origin HEAD:main", "git push origin +HEAD:main",
      "git push origin +main", "git push origin HEAD:refs/heads/main", "git -C /tmp/repo push origin HEAD:main",
      "git push --force origin agent/x", "git push -f origin agent/x", "gh pr merge 12", "gh api repos/o/r",
      "gh api --paginate repos/o/r", "gh repo delete o/r", "rm -rf /", "rm -rf ~", "pkill foo", "kubectl delete pod",
    ]) expect([c, hits(c)]).toEqual([c, true]);
    for (const c of [
      "git push origin main-docs", "git push origin agent/main", "git push origin HEAD:refs/heads/agent/x",
      "git -C /tmp/repo push origin agent/x", "gh pr list", "echo hi",
    ]) expect([c, hits(c)]).toEqual([c, false]);
  });

  test("mcpLaunch for agy never returns Claude's --mcp-config", async () => {
    const launch = await mcpLaunch("agy", { mcp_servers: [{ name: "s", command: "echo", args: [] }] } as any);
    expect(launch).toEqual({ args: [], env: {} });
    expect(await mcpLaunch("agy", { clis: { agy: { command: ["agy"] } } } as any)).toEqual({ args: [], env: {} });
  });

  test("startModel reads an explicit --model, else agy's settings.json model", () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-settings-"));
    writeFileSync(join(dir, "settings.json"), JSON.stringify({ model: "Gemini Neon (High)" }));
    expect(startModel("agy", ["agy", "--model", "gemini-helium-low"], undefined, dir)).toBe("gemini-helium-low");
    expect(startModel("agy", ["agy"], undefined, dir)).toBe("Gemini Neon (High)");
    expect(startModel("agy", ["agy"], undefined, join(dir, "missing"))).toBeUndefined();
  });
});

describe("runAgent with agy stream-json", () => {
  test("feeds agyInputMessage to stdin and parses NDJSON init, steps and result", async () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-run-"));
    const marker = join(dir, "stdin.jsonl");
    const script = `
      const fs = require("node:fs");
      const input = fs.readFileSync(0, "utf8");
      fs.writeFileSync(${JSON.stringify(marker)}, input);
      const events = [
        { event: "init", conversation_id: "c1", init: { model: "gemini-helium-low", cwd: "/x", tools: [], permission_mode: "always-proceed" } },
        { event: "step_update", step_update: { step_index: 0, state: "DONE", step_type: "user_input" } },
        { event: "step_update", step_update: { step_index: 2, state: "ACTIVE", step_type: "tool", tool_name: "run_command", tool_info: { name: "run_command", parameters: { CommandLine: "echo hi" } } } },
        { event: "step_update", step_update: { step_index: 2, state: "ACTIVE", step_type: "tool", tool_name: "run_command", tool_info: { name: "run_command", parameters: { CommandLine: "echo hi" } } } },
        { event: "step_update", step_update: { step_index: 2, state: "DONE", step_type: "tool", tool_name: "run_command", tool_info: { name: "run_command", parameters: { CommandLine: "echo hi" }, output: "hi" } } },
        { event: "step_update", step_update: { step_index: 3, state: "ACTIVE", step_type: "agent_response", text_delta: "partial " } },
        { event: "step_update", step_update: { step_index: 3, state: "DONE", step_type: "agent_response", text_delta: "text\\n" } },
        { event: "result", result: { conversation_id: "c1", status: "SUCCESS", response: "partial text\\n\\n\\\`\\\`\\\`json\\n{\\"status\\":\\"done\\",\\"summary\\":\\"agy ok\\"}\\n\\\`\\\`\\\`\\n", duration_seconds: 1, num_turns: 1, usage: { input_tokens: 1 } } },
      ];
      process.stdout.write(events.map((e) => JSON.stringify(e)).join("\\n") + "\\n");
    `;
    const cfg = { clis: { agy: { command: [process.execPath, "-e", script, "--input-format", "stream-json", "--output-format", "stream-json"] } } } as any;
    const log = join(dir, "run.log");
    try {
      const out = await runAgent("agy", "do the thing", dir, cfg, log);
      expect(JSON.parse(readFileSync(marker, "utf8"))).toEqual({ event: "user", message: { content: "do the thing" } });
      expect(readFileSync(marker, "utf8")).toBe(agyInputMessage("do the thing"));
      expect(out).toContain("partial text");
      expect(agyMessages(readFileSync(log, "utf8").split("(exit 0)")[1] ?? "")).toContain('"summary":"agy ok"');
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  test("repeated ACTIVE step updates do not double-count steps in activity", async () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-activity-"));
    const first = join(dir, "first");
    const second = join(dir, "second");
    const release1 = join(dir, "release1");
    const release2 = join(dir, "release2");
    const script = `
      const fs = require("node:fs");
      fs.readFileSync(0, "utf8");
      const emit = (e) => process.stdout.write(JSON.stringify(e) + "\\n");
      emit({ event: "init", init: { model: "gemini-helium-low" } });
      emit({ event: "step_update", step_update: { step_index: 2, state: "ACTIVE", step_type: "tool", tool_name: "run_command", tool_info: { name: "run_command", parameters: { CommandLine: "echo hi" } } } });
      fs.writeFileSync(${JSON.stringify(first)}, "");
      let phase = 0;
      const timer = setInterval(() => {
        if (phase === 0 && fs.existsSync(${JSON.stringify(release1)})) {
          phase = 1;
          emit({ event: "step_update", step_update: { step_index: 2, state: "ACTIVE", step_type: "tool", tool_name: "run_command", tool_info: { name: "run_command", parameters: { CommandLine: "echo hi" } } } });
          fs.writeFileSync(${JSON.stringify(second)}, "");
        } else if (phase === 1 && fs.existsSync(${JSON.stringify(release2)})) {
          phase = 2; clearInterval(timer);
          emit({ event: "step_update", step_update: { step_index: 2, state: "DONE", step_type: "tool", tool_name: "run_command", tool_info: { name: "run_command", parameters: { CommandLine: "echo hi" } } } });
          emit({ event: "result", result: { status: "SUCCESS", response: "\\\`\\\`\\\`json\\n{\\"status\\":\\"done\\",\\"summary\\":\\"streamed\\"}\\n\\\`\\\`\\\`" } });
        }
      }, 10);
    `;
    const cfg = { clis: { agy: { command: [process.execPath, "-e", script, "--input-format", "stream-json", "--output-format", "stream-json"] } } } as any;
    const log = join(dir, `T-9001-${Date.now()}-agy.log`);
    const { agentActivity } = await import("../src/core");
    try {
      const run = runAgent("agy", "prompt", dir, cfg, log);
      for (let i = 0; i < 500 && !existsSync(first); i++) await Bun.sleep(20);
      let act: any;
      for (let i = 0; i < 500; i++) {
        act = agentActivity.get("T-9001");
        if (act?.steps === 1) break;
        await Bun.sleep(20);
      }
      expect(act).toMatchObject({ steps: 1, model: "gemini-helium-low" });
      expect(act.step).toContain("run_command");
      const firstAt = act.at;
      writeFileSync(release1, "");
      for (let i = 0; i < 500 && !existsSync(second); i++) await Bun.sleep(20);
      for (let i = 0; i < 500; i++) {
        act = agentActivity.get("T-9001");
        if (act && act.at !== firstAt) break;
        await Bun.sleep(20);
      }
      expect(agentActivity.get("T-9001")?.steps).toBe(1); // repeated ACTIVE for step 2 is not counted twice
      writeFileSync(release2, "");
      const out = await run;
      expect(out).toContain('"summary":"streamed"');
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  test("a failed agy result reaches classify() as a quota wall", async () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-error-"));
    const script = `
      require("node:fs").readFileSync(0, "utf8");
      process.stdout.write(JSON.stringify({ event: "init", init: { model: "gemini-helium-low" } }) + "\\n");
      process.stdout.write(JSON.stringify({ event: "result", result: { status: "ERROR", response: "", error: "RESOURCE_EXHAUSTED: quota exceeded" } }) + "\\n");
    `;
    const cfg = { clis: { agy: { command: [process.execPath, "-e", script, "--input-format", "stream-json", "--output-format", "stream-json"] } } } as any;
    const log = join(dir, "run.log");
    try {
      const out = await runAgent("agy", "prompt", dir, cfg, log);
      expect(out).toContain("ERROR: RESOURCE_EXHAUSTED: quota exceeded");
      expect(classify(out)).toBe("quota");
      expect(out).not.toContain("gemini-helium-low"); // init is not assistant text
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

const shellAgy = (marker: string, response: string) => `#!/bin/sh
{
  printf 'ARGS\\n'
  for a in "$@"; do printf '%s\\n' "$a"; done
  printf 'STDIN\\n'
  cat
} > ${JSON.stringify(marker)}
printf '%s\\n' '{"event":"init","init":{"model":"gemini-helium-low"}}'
printf '%s\\n' ${JSON.stringify(JSON.stringify({ event: "result", result: { status: "SUCCESS", response, usage: {} } }))}
`;

describe("quickAsk and ask with agy", () => {
  test.skipIf(process.platform === "win32")("quickAsk runs agy in plan mode with every tool denied", async () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-router-"));
    const marker = join(dir, "capture");
    const response = JSON.stringify({ task: { "T-9001": { requires: "", cli: "agy", channels: [] } } });
    const { dir: binDir } = writeBin("agy", shellAgy(marker, response));
    const logFile = join(dir, "router.log");
    const cfg = { router: { cli: "agy", model: "gemini-helium-low", timeout_seconds: 10 }, accounts: [], clis: {} } as any;
    try {
      const res = await withPath(binDir, () => withState({ seq: 0, accounts: {} }, () => quickAsk("route this", cfg, logFile)));
      expect(res).toEqual(JSON.parse(response));
      const [argsPart, stdinPart] = readFileSync(marker, "utf8").split("STDIN\n");
      const args = argsPart.split("\n").slice(1).filter(Boolean);
      expect(args).toContain("--input-format");
      expect(args[args.indexOf("--input-format") + 1]).toBe("stream-json");
      expect(args[args.indexOf("--output-format") + 1]).toBe("stream-json");
      expect(args[args.indexOf("--mode") + 1]).toBe("plan");
      expect(args).toContain("--disable-slash-commands");
      expect(args[args.indexOf("--model") + 1]).toBe("gemini-helium-low");
      expect(args).not.toContain("--mcp-config");
      const settings = JSON.parse(args[args.indexOf("--settings") + 1]);
      expect(settings.permissions.deny).toEqual(expect.arrayContaining(["command(*)", "read_url(*)", "execute_url(*)", "mcp(*)"]));
      expect(stdinPart).toBe(agyInputMessage("route this"));
      expect(readFileSync(logFile, "utf8")).toContain("agy/default gemini-helium-low");
    } finally { rmSync(dir, { recursive: true, force: true }); rmSync(binDir, { recursive: true, force: true }); }
  });

  test.skipIf(process.platform === "win32")("ask runs on agy and falls back to it when the judge's CLI is not installed", async () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-judge-"));
    const marker = join(dir, "capture");
    const response = JSON.stringify({ verdict: "hold", answer: "A" });
    const { dir: binDir, file: binFile } = writeBin("agy", shellAgy(marker, response));
    const logFile = join(dir, "judge.log");
    const which = spyOn(Bun, "which").mockImplementation((c: string) => (c === "agy" ? binFile : null));
    try {
      const cfg = { judge: { cli: "claude", timeout_minutes: 1 }, clis: { agy: { model: "gemini-helium-low" } }, accounts: [] } as any;
      const res = await withPath(binDir, () => withState({ seq: 0, accounts: {} }, () => ask("judge this", cfg, logFile)));
      expect(res).toEqual({ verdict: "hold", answer: "A" });
      const [argsPart, stdinPart] = readFileSync(marker, "utf8").split("STDIN\n");
      const args = argsPart.split("\n").slice(1).filter(Boolean);
      expect(args[args.indexOf("--mode") + 1]).toBe("plan");
      expect(args[args.indexOf("--model") + 1]).toBe("gemini-helium-low");
      expect(args).not.toContain("--mcp-config");
      const settings = JSON.parse(args[args.indexOf("--settings") + 1]);
      expect(settings.permissions.deny).toEqual(expect.arrayContaining(["command(*)", "mcp(*)"]));
      expect(stdinPart).toBe(agyInputMessage("judge this"));
      expect(readFileSync(logFile, "utf8")).toContain("agy");
    } finally { which.mockRestore(); rmSync(dir, { recursive: true, force: true }); rmSync(binDir, { recursive: true, force: true }); }
  });

  test.skipIf(process.platform === "win32")("ask returns the judge model from judge.model when agy is primary", async () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-judge2-"));
    const marker = join(dir, "capture");
    const response = JSON.stringify({ verdict: "ok", answer: "B" });
    const { dir: binDir } = writeBin("agy", shellAgy(marker, response));
    const logFile = join(dir, "judge.log");
    try {
      const cfg = { judge: { cli: "agy", model: "gemini-4-neon-high", timeout_minutes: 1 }, accounts: [] } as any;
      const res = await withPath(binDir, () => withState({ seq: 0, accounts: {} }, () => ask("judge this", cfg, logFile)));
      expect(res).toEqual({ verdict: "ok", answer: "B" });
      const args = readFileSync(marker, "utf8").split("STDIN\n")[0].split("\n").slice(1).filter(Boolean);
      expect(args[args.indexOf("--model") + 1]).toBe("gemini-4-neon-high");
    } finally { rmSync(dir, { recursive: true, force: true }); rmSync(binDir, { recursive: true, force: true }); }
  });
});

describe("AgyModel chat brain", () => {
  test.skipIf(process.platform === "win32")("a persistent multi-turn process prepends the system prompt on turn one only", async () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-brain-"));
    const argsMarker = join(dir, "args.json");
    const linesMarker = join(dir, "lines.jsonl");
    const script = `#!${process.execPath}
      const fs = require("node:fs");
      fs.writeFileSync(${JSON.stringify(argsMarker)}, JSON.stringify(process.argv.slice(2)));
      let buf = "", turn = 0;
      process.stdin.setEncoding("utf8");
      const emit = (e) => process.stdout.write(JSON.stringify(e) + "\\n");
      process.stdin.on("data", (chunk) => {
        buf += chunk;
        for (;;) {
          const nl = buf.indexOf("\\n");
          if (nl < 0) break;
          const line = buf.slice(0, nl); buf = buf.slice(nl + 1);
          if (!line.trim()) continue;
          turn++;
          fs.appendFileSync(${JSON.stringify(linesMarker)}, line + "\\n");
          const msg = JSON.parse(line);
          emit({ event: "init", init: { model: "gemini-helium-low" } });
          emit({ event: "step_update", step_update: { step_index: 1, state: "ACTIVE", step_type: "agent_response", text_delta: "part" } });
          emit({ event: "result", result: { status: "SUCCESS", response: "reply" + turn + ":" + msg.message.content, usage: {} } });
        }
      });
    `;
    const { file } = writeBin("agy-model", script);
    try {
      await withState({ seq: 0, accounts: {} }, async () => {
        const model = new AgyModel("gemini-helium-low", file, 10_000);
        const conv = await model.open("SYSTEM PROMPT");
        try {
          expect(await conv.send("hello")).toBe("reply1:SYSTEM PROMPT\n\nhello");
          expect(await conv.send("second")).toBe("reply2:second");
        } finally {
          conv.close();
          const processes = (model as any).processes as Map<string, any>;
          for (const p of processes.values()) { p.next?.proc?.kill(); p.next = null; }
        }
        const args = JSON.parse(readFileSync(argsMarker, "utf8"));
        expect(args[args.indexOf("--input-format") + 1]).toBe("stream-json");
        expect(args[args.indexOf("--output-format") + 1]).toBe("stream-json");
        expect(args[args.indexOf("--mode") + 1]).toBe("plan");
        expect(args).toContain("--disable-slash-commands");
        expect(args[args.indexOf("--model") + 1]).toBe("gemini-helium-low");
        expect(args).not.toContain("--mcp-config");
        const settings = JSON.parse(args[args.indexOf("--settings") + 1]);
        expect(settings.permissions.deny).toEqual(expect.arrayContaining(["command(*)", "read_url(*)", "execute_url(*)", "mcp(*)"]));
        const lines = readFileSync(linesMarker, "utf8").trim().split("\n").map((l) => JSON.parse(l));
        expect(lines).toHaveLength(2);
        expect(lines[0]).toEqual({ event: "user", message: { content: "SYSTEM PROMPT\n\nhello" } });
        expect(lines[1]).toEqual({ event: "user", message: { content: "second" } });
      });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  test.skipIf(process.platform === "win32")("a non-SUCCESS result throws and parks the agy account as quota", async () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-brain-err-"));
    mkdirSync(P("journal"), { recursive: true });
    const script = `#!${process.execPath}
      process.stdin.setEncoding("utf8");
      process.stdin.once("data", () => {
        process.stdout.write(JSON.stringify({ event: "init", init: { model: "gemini-helium-low" } }) + "\\n");
        process.stdout.write(JSON.stringify({ event: "result", result: { status: "ERROR", response: "", error: "RESOURCE_EXHAUSTED quota exceeded" } }) + "\\n");
      });
    `;
    const { file } = writeBin("agy-model-err", script);
    const notify = spyOn(notifications, "notify").mockResolvedValue([]);
    try {
      await withState({ seq: 0, accounts: {} }, async () => {
        const model = new AgyModel("gemini-helium-low", file, 10_000);
        const conv = await model.open("SYSTEM");
        try {
          await expect(conv.send("hi")).rejects.toThrow("RESOURCE_EXHAUSTED");
        } finally {
          conv.close();
          const processes = (model as any).processes as Map<string, any>;
          for (const p of processes.values()) { p.next?.proc?.kill(); p.next = null; }
        }
        const state = JSON.parse(readFileSync(STATE, "utf8"));
        expect(state.accounts["agy-default"]?.cooldown_until).toBeTruthy();
        expect(state.accounts["agy-default"]?.needs_login).toBeUndefined();
      });
    } finally { notify.mockRestore(); rmSync(dir, { recursive: true, force: true }); }
  });

  test.skipIf(process.platform === "win32")("an early stderr exit without a result event still propagates into classify()", async () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-brain-stderr-"));
    mkdirSync(P("journal"), { recursive: true });
    const script = `#!${process.execPath}
      process.stdin.once("data", () => {
        process.stderr.write("Error: RESOURCE_EXHAUSTED: five hour limit reached\\n");
        process.exit(1);
      });
    `;
    const { file } = writeBin("agy-model-stderr", script);
    const notify = spyOn(notifications, "notify").mockResolvedValue([]);
    try {
      await withState({ seq: 0, accounts: {} }, async () => {
        const model = new AgyModel("gemini-helium-low", file, 10_000);
        const conv = await model.open("SYSTEM");
        try {
          await expect(conv.send("hi")).rejects.toThrow("RESOURCE_EXHAUSTED");
        } finally {
          conv.close();
          const processes = (model as any).processes as Map<string, any>;
          for (const p of processes.values()) { p.next?.proc?.kill(); p.next = null; }
        }
        const state = JSON.parse(readFileSync(STATE, "utf8"));
        expect(state.accounts["agy-default"]?.cooldown_until).toBeTruthy();
      });
    } finally { notify.mockRestore(); rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("accounts for agy", () => {
  test("quota and auth classification covers Antigravity errors", () => {
    expect(classify("RESOURCE_EXHAUSTED: You exceeded your current quota")).toBe("quota");
    expect(classify("quota exceeded for model")).toBe("quota");
    expect(classify("five hour limit reached")).toBe("quota");
    expect(classify("weekly limit reached")).toBe("quota");
    expect(classify("Authentication required. Run agy login --no-browser")).toBe("auth");
    expect(classify("unauthenticated: agy login")).toBe("auth");
    expect(classify("Error: model crashed")).toBeNull();
  });

  test("agyGatewayAuth detects Gemini API key mode in settings.json", () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-gw-"));
    writeFileSync(join(dir, "settings.json"), JSON.stringify({ modelProvider: "gemini", model: "Gemini Neon (High)" }));
    expect(agyGatewayAuth(dir)).toBe("gemini-api-key");
    writeFileSync(join(dir, "settings.json"), JSON.stringify({ modelProvider: "antigravity" }));
    expect(agyGatewayAuth(dir)).toBeNull();
    expect(agyGatewayAuth(join(dir, "missing"))).toBeNull();
    expect(agyGatewayAuth(dir)).toBeNull();
    rmSync(dir, { recursive: true, force: true });
  });

  test("an auth failure on a Gemini API key agy account cools it down instead of parking for login", async () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-gw-fail-"));
    writeFileSync(join(dir, "settings.json"), JSON.stringify({ modelProvider: "gemini" }));
    mkdirSync(P("journal"), { recursive: true });
    const acct: Account = { cli: "agy", name: "gemini-key", dir };
    const cfg = { accounts: [acct] } as any;
    const notify = spyOn(notifications, "notify").mockResolvedValue([]);
    try {
      await withState({ seq: 0, accounts: {} }, async () => {
        await reportFailure(acct, "auth", "authentication required", cfg);
        const st = JSON.parse(readFileSync(STATE, "utf8")).accounts["agy-gemini-key"];
        expect(st.cooldown_until).toBeTruthy();
        expect(st.needs_login).toBeFalsy();
        const text = String(notify.mock.calls.at(-1)?.[0]);
        expect(text).toContain("Antigravity");
        expect(text).toContain("modelProvider");
      });
    } finally { notify.mockRestore(); rmSync(dir, { recursive: true, force: true }); }
  });

  test("a custom agy account's credential file stamps a fresh login", async () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-cred-"));
    const acct: Account = { cli: "agy", name: "cred", dir };
    try {
      await withState({ seq: 0, accounts: { "agy-cred": { needs_login: true, cred: 0 } } }, async () => {
        expect(usable(acct)).toBe(false);
        writeFileSync(join(dir, "antigravity-oauth-token-unified"), "{}");
        expect(usable(acct)).toBe(true);
        expect(usable(acct)).toBe(true);
      });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  test("agy chat drops its prewarmed process when the login changes", () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-cache-"));
    const acct: Account = { cli: "agy", name: "cache", dir };
    const token = join(dir, "antigravity-oauth-token-unified");
    try {
      writeFileSync(token, "{}");
      utimesSync(token, new Date(Date.UTC(2026, 0, 1)), new Date(Date.UTC(2026, 0, 1)));
      const model = new AgyModel("gemini-helium-low", "agy", 10_000);
      const first = (model as any).process(acct);
      const processes = (model as any).processes as Map<string, unknown>;
      expect(processes.size).toBe(1);
      utimesSync(token, new Date(Date.UTC(2026, 0, 2)), new Date(Date.UTC(2026, 0, 2)));
      const second = (model as any).process(acct);
      expect(second).not.toBe(first);
      expect(processes.size).toBe(1);
      expect([...processes.values()][0]).toBe(second);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  test("agy login command, hint, spawn and argv never receive Claude auth flags", () => {
    expect(loginHint("agy")).toBe("agy login --no-browser");
    for (const auth of ["oauth", "api", undefined] as const) {
      const a: Account = { cli: "agy", name: "default", dir: "", default: true, auth };
      expect(loginArgv(a)).toEqual(["agy", "login", "--no-browser"]);
      expect(accountEnv(a)).not.toHaveProperty("NOOP_CLAUDE_AUTH");
    }
    const cmd = ["agy", "login", "--no-browser"];
    for (const platform of ["darwin", "linux", "win32"]) expect(loginSpawn("agy", cmd, platform, true)).toEqual({ argv: cmd, pty: false });
  });

  test("failover walks every agent CLI in preference order", () => {
    const all = () => true;
    const claude: Account = { cli: "claude", name: "c", dir: "" };
    const codex: Account = { cli: "codex", name: "x", dir: "" };
    const agy: Account = { cli: "agy", name: "a", dir: "" };
    const base = { accounts: [claude, codex, agy] } as any;
    expect(orderedClis(base)).toEqual(AGENT_CLIS);
    expect(orderedClis({ clis: { preference: ["agy", "codex"] } } as any)).toEqual(["agy", "codex", "claude"]);
    expect(failoverAccount(base, claude, ["claude"], all)?.cli).toBe("codex");
    const pref = { ...base, clis: { preference: ["agy", "codex", "claude"] } };
    expect(failoverAccount(pref, claude, ["claude"], all)?.cli).toBe("agy");
    expect(failoverAccount(base, agy, ["agy"], all)?.cli).toBe("claude");
    expect(failoverAccount(base, claude, ["claude"], all, (c) => c !== "codex")?.cli).toBe("agy");
  });

  test("retryLogins includes an agy account and spawns its plain-text login", async () => {
    const dir = mkdtempSync(join(tmpdir(), "noop-agy-retry-"));
    const acct: Account = { cli: "agy", name: "retry", dir, auth: "oauth" };
    const cfg = { accounts: [acct], clis: { preference: ["agy"] } } as any;
    const which = spyOn(Bun, "which").mockImplementation((c: string) => (c === "agy" ? "/fake/agy" : null));
    const notify = spyOn(notifications, "notify").mockResolvedValue([]);
    let finish: (code: number) => void = () => {};
    const empty = () => new ReadableStream({ start: (c) => c.close() });
    const spawn = spyOn(Bun, "spawn").mockImplementation(() => {
      const exited = new Promise<number>((resolve) => { finish = resolve; });
      return { stdout: empty(), stderr: empty(), exited } as ReturnType<typeof Bun.spawn>;
    });
    try {
      await withState({ seq: 0, accounts: { "agy-retry": { needs_login: true, cred: 0, login_tried: 0 } } }, async () => {
        await retryLogins(cfg);
        expect(spawn).toHaveBeenCalled();
        const call = spawn.mock.calls[0] as [string[], any];
        expect(call[0]).toEqual(["agy", "login", "--no-browser"]);
        expect(call[1]?.terminal).toBeUndefined();
        expect(call[1]?.stdin).toBe("pipe");
      });
    } finally {
      if (pendingLoginIds().size) { finish(1); await Promise.resolve(); }
      which.mockRestore(); notify.mockRestore(); spawn.mockRestore();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("guest, medic, labels and settings", () => {
  test("guestCommand for agy is sandboxed with shell/network/MCP denied", () => {
    const cmd = guestCommand("agy");
    expect(cmd[0]).toBe("agy");
    expect(cmd[cmd.indexOf("--input-format") + 1]).toBe("stream-json");
    expect(cmd[cmd.indexOf("--output-format") + 1]).toBe("stream-json");
    expect(cmd).toContain("--sandbox");
    expect(cmd[cmd.indexOf("--mode") + 1]).toBe("accept-edits");
    expect(cmd).toContain("--disable-slash-commands");
    expect(cmd).not.toContain("--mcp-config");
    const settings = JSON.parse(cmd[cmd.indexOf("--settings") + 1]);
    expect(settings.permissions.deny).toEqual(["command(*)", "read_url(*)", "execute_url(*)", "mcp(*)"]);
  });

  test.skipIf(process.platform === "win32")("guest run with agy pipes a user message and reports its parsed reply", async () => {
    const home = mkdtempSync(join(tmpdir(), "noop-guest-home-"));
    const dir = mkdtempSync(join(tmpdir(), "noop-guest-agy-"));
    const marker = join(dir, "stdin.jsonl");
    const { file: fakeAgy } = writeBin("agy", `#!/bin/sh
cat > ${JSON.stringify(marker)}
printf '%s\\n' '{"event":"init","init":{"model":"gemini-helium-low"}}'
printf '%s\\n' '{"event":"result","result":{"status":"SUCCESS","response":"guest done","usage":{}}}'
`);
    const realSpawn = Bun.spawn;
    const spawn = spyOn(Bun, "spawn").mockImplementation(((cmd: any, opts: any) => {
      if (Array.isArray(cmd) && cmd[0] === "agy") return realSpawn([fakeAgy, ...cmd.slice(1)], opts);
      return realSpawn(cmd, opts);
    }) as typeof Bun.spawn);
    let results: any[] = [];
    let served = 0;
    const server = Bun.serve({
      port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/api/guest/next") {
          return Response.json({ ok: true, task: served++ === 0 ? { id: "T-7001", title: "guest agy", body: "do it" } : null });
        }
        if (url.pathname === "/api/guest/result" && req.method === "POST") {
          results.push(await req.json());
          return Response.json({ ok: true });
        }
        return new Response("not found", { status: 404 });
      },
    });
    const oldHome = process.env.NOOP_GUEST_HOME;
    process.env.NOOP_GUEST_HOME = home;
    writeFileSync(join(home, "guest.json"), JSON.stringify({ url: `http://127.0.0.1:${server.port}`, id: "G-1", token: "g_test" }));
    try {
      await guestCmd(["run", "--cli", "agy", "--once"], () => ({}));
      const stdin = readFileSync(marker, "utf8");
      const message = JSON.parse(stdin);
      expect(message.event).toBe("user");
      expect(message.message.content).toContain("Task T-7001: guest agy");
      expect(results).toEqual([{ id: "T-7001", ok: true, text: "guest done" }]);
    } finally {
      spawn.mockRestore();
      if (oldHome === undefined) delete process.env.NOOP_GUEST_HOME; else process.env.NOOP_GUEST_HOME = oldHome;
      server.stop(true);
      rmSync(home, { recursive: true, force: true });
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("medicCommand supports agy with destructive git/rm denied and no MCP config", () => {
    const cmd = medicCommand("agy");
    expect(cmd[0]).toBe("agy");
    expect(cmd).toContain("--dangerously-skip-permissions");
    expect(cmd).toContain("--disable-slash-commands");
    expect(cmd[cmd.indexOf("--input-format") + 1]).toBe("stream-json");
    expect(cmd[cmd.indexOf("--output-format") + 1]).toBe("stream-json");
    expect(cmd).not.toContain("--mcp-config");
    const deny = JSON.parse(cmd[cmd.indexOf("--settings") + 1]).permissions.deny;
    expect(deny).toEqual(expect.arrayContaining([
      "command(regex:^git push --force.*$)", "command(regex:^git push .* --force.*$)",
      "command(git push -f)", "command(regex:^git push -f .*$)", "command(regex:^git push .* -f .*$)",
      "command(regex:^git push .* \\+.*$)", "command(rm -rf /)", "command(rm -rf ~)",
    ]));
    expect(medicCommand("claude")).toContain("--disallowedTools");
    expect(medicCommand("codex")).toContain("--json");
  });

  test("cliName names Antigravity and settingsView offers agy combinations", () => {
    expect(cliName("agy")).toBe("Antigravity");
    mkdirSync(P("agents"), { recursive: true });
    const opts = settingsView().options.clis;
    for (const combo of [["agy"], ["agy", "claude"], ["claude", "agy"], ["agy", "codex"], ["codex", "agy"]]) expect(opts).toContainEqual(combo);
    expect(opts).toContainEqual(["claude"]);
  });
});

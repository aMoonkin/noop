// Where the brain looks for the Claude settings (the API gateway env lives there) when HOME is not set.
import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { claudeSettingsPath, userSettingsAuthArgs, userSettingsEnv } from "../src/brain";

test("claudeSettingsPath: CLAUDE_CONFIG_DIR wins, then HOME, then the OS home directory", () => {
  expect(claudeSettingsPath({ CLAUDE_CONFIG_DIR: join("/c", "cfg"), HOME: join("/h", "me") })).toBe(join("/c", "cfg", "settings.json"));
  expect(claudeSettingsPath({ HOME: join("/h", "me") })).toBe(join("/h", "me", ".claude", "settings.json"));
  expect(claudeSettingsPath({})).toBe(join(homedir(), ".claude", "settings.json")); // a PowerShell-started daemon on Windows: no HOME
  expect(claudeSettingsPath({})).not.toContain("undefined");
});

test("userSettingsEnv: reads the env block of the settings file, string values only", () => {
  const dir = mkdtempSync(join(tmpdir(), "noop-settings-"));
  const f = join(dir, "settings.json");
  writeFileSync(f, JSON.stringify({ env: { ANTHROPIC_BASE_URL: "https://gw.example", N: 1 } }));
  expect(userSettingsEnv(f)).toEqual({ ANTHROPIC_BASE_URL: "https://gw.example" });
  expect(userSettingsEnv(join(dir, "missing.json"))).toEqual({});
});

test("userSettingsAuthArgs: forwards apiKeyHelper via 0o600 settings file unless oauth or explicit API key overrides it", () => {
  const dir = mkdtempSync(join(tmpdir(), "noop-helper-"));
  const outDir = mkdtempSync(join(tmpdir(), "noop-helper-out-"));
  const f = join(dir, "settings.json");
  const helper = "/usr/local/bin/get-key --token inline-secret";
  writeFileSync(f, JSON.stringify({ apiKeyHelper: helper, env: { ANTHROPIC_BASE_URL: "https://gw.example" } }));

  // Default account behind apiKeyHelper: passes a 0o600 settings file path (never leaks helper command in argv)
  const args = userSettingsAuthArgs({}, f, outDir);
  expect(args[0]).toBe("--settings");
  expect(args[1]).not.toContain("inline-secret");
  expect(JSON.parse(readFileSync(args[1], "utf8"))).toEqual({ apiKeyHelper: helper });
  if (process.platform !== "win32") expect(statSync(args[1]).mode & 0o777).toBe(0o600);

  // Respects CLAUDE_CONFIG_DIR when path is omitted
  const dirArgs = userSettingsAuthArgs({ CLAUDE_CONFIG_DIR: dir }, undefined, outDir);
  expect(dirArgs[0]).toBe("--settings");
  expect(JSON.parse(readFileSync(dirArgs[1], "utf8"))).toEqual({ apiKeyHelper: helper });

  // OAuth subscription mask wins and clears apiKeyHelper instead of forwarding it
  const oauthArgs = userSettingsAuthArgs({ NOOP_CLAUDE_AUTH: "oauth" }, f, outDir);
  expect(oauthArgs[0]).toBe("--settings");
  expect(JSON.parse(oauthArgs[1]).apiKeyHelper).toBe("");

  // Explicit API key/token in authEnv (e.g. shared/named account) does not mix in local apiKeyHelper
  expect(userSettingsAuthArgs({ NOOP_CLAUDE_AUTH: "api", ANTHROPIC_API_KEY: "sk-shared" }, f, outDir)).toEqual([]);
  expect(userSettingsAuthArgs({ NOOP_CLAUDE_AUTH: "api", ANTHROPIC_AUTH_TOKEN: "tok-shared" }, f, outDir)).toEqual([]);

  // Empty, whitespace, or missing settings returns []
  const emptyDir = mkdtempSync(join(tmpdir(), "noop-helper-empty-"));
  mkdirSync(emptyDir, { recursive: true });
  const emptyFile = join(emptyDir, "settings.json");
  writeFileSync(emptyFile, JSON.stringify({ apiKeyHelper: "   " }));
  expect(userSettingsAuthArgs({}, emptyFile, outDir)).toEqual([]);
  expect(userSettingsAuthArgs({}, join(emptyDir, "missing.json"), outDir)).toEqual([]);
});

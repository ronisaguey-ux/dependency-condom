import { execFileSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const DC_BIN = process.env.DC_BIN || join(homedir(), ".local/bin/dc");
const CACHE = process.env.DC_HOME ? join(process.env.DC_HOME, "") : join(homedir(), ".cache/dependency-condom");
const ERROR_LOG = join(CACHE, "error.log");
const BREAKAGE_STATE = join(CACHE, "state", "breakage.json");
const HOOK_BUDGET_MS = 150;

const MUTATING_TOOLS = /^(write|edit|apply_patch|patch|multiedit|write_file|edit_file|replace)$/i;
const SHELL_TOOLS = /^(bash|shell|execute|run|terminal)$/i;
const PATH_KEYS = ["path", "filePath", "file_path", "filepath", "file", "target", "filename", "newPath"];
const WRITE_SHELL = /(?:^|[\s;&|])(?:sed\s+[^;&|]*-i|tee\b|cp\b|mv\b|install\b|dd\b|truncate\b|perl\s+[^;&|]*-i|python3?\s+[^;&|]*(?:open\(|write_text|writelines)|patchelf\b)|(?:\d?>>?\s*[^\s&|])/;

function logError(message: string) {
  try {
    mkdirSync(join(CACHE, "state"), { recursive: true });
    appendFileSync(ERROR_LOG, new Date().toISOString() + " " + message + "\n");
  } catch {}
}

function stateDir(): string {
  return join(homedir(), ".local/state/opencode/sessions");
}

function sessionDir(sessionID: string): string {
  if (!sessionID) return "";
  const a = join(stateDir(), sessionID);
  if (existsSync(a)) return a;
  return "";
}

function runDc(args: string[], budgetMs: number): { ok: boolean; stdout: string; status: number | null } {
  try {
    const out = execFileSync(DC_BIN, args, {
      timeout: budgetMs,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env },
    });
    return { ok: true, stdout: out, status: 0 };
  } catch (err: any) {
    // exit code 2 (warn) is expected and carries JSON on stdout
    const status = typeof err?.status === "number" ? err.status : null;
    const stdout = err?.stdout ? String(err.stdout) : "";
    if (err?.code === "ETIMEDOUT" || err?.signal === "SIGTERM") {
      logError("dc timeout after " + budgetMs + "ms: " + args.join(" "));
      return { ok: false, stdout: "", status };
    }
    if (!stdout) logError("dc failed: " + args.join(" ") + " :: " + String(err?.message ?? err));
    return { ok: stdout !== "", stdout, status };
  }
}

function overridePresent(tool: string, input: any, command: string): boolean {
  if (input && (input.override === true || input.force === true || input.dcOverride === true)) return true;
  if (input && typeof input.override === "string" && input.override.length > 0) return true;
  if (command && /(?:^|\s)DC_OVERRIDE=1(?:\s|$)|--override(?:\s|$)/.test(command)) return true;
  if (command && /(?:^|\s)dc\s+override\b/.test(command)) return true;
  const code = input && typeof input.code === "string" ? input.code : "";
  if (code && /DC_OVERRIDE=1|\boverride\s*:\s*true\b/.test(code)) return true;
  return false;
}

function targetsFromInput(input: any): string[] {
  const out: string[] = [];
  if (!input || typeof input !== "object") return out;
  for (const key of PATH_KEYS) {
    const v = (input as any)[key];
    if (typeof v === "string" && v.trim()) out.push(v.trim());
  }
  // apply_patch payload: "*** Update File: <path>" / "*** Add File: <path>"
  const patch = typeof input.patch === "string" ? input.patch : typeof input.input === "string" ? input.input : "";
  if (patch) {
    const rx = /\*\*\*\s+(?:Update|Add|Delete|Move to)\s+File:\s*([^\n]+)/g;
    let m: RegExpExecArray | null;
    while ((m = rx.exec(patch)) !== null) out.push(m[1].trim());
  }
  return out;
}

function commandFromInput(input: any): string {
  if (!input || typeof input !== "object") return "";
  for (const key of ["command", "cmd", "cmdline"]) {
    const v = (input as any)[key];
    if (typeof v === "string" && v.trim()) return v;
  }
  return "";
}

function codeModeTargets(code: string): string[] {
  const out: string[] = [];
  if (!code) return out;
  const callRx = /tools\.(?:write|edit)\s*\(\s*\{[^]{0,400}?(?:path|filePath|file_path)\s*:\s*["'\x60]([^"'\x60]+)["'\x60]/g;
  let m: RegExpExecArray | null;
  while ((m = callRx.exec(code)) !== null) {
    if (m[1].startsWith("/") || m[1].startsWith("~")) out.push(m[1]);
  }
  return out;
}

function gatePaths(paths: string[], sessionID: string, tool: string, override: boolean) {
  for (const p of paths) {
    const args = ["gate", p, "--session", sessionID];
    if (override) args.push("--override-present");
    const res = runDc(args, HOOK_BUDGET_MS);
    if (!res.ok) continue; // fail open on error or timeout
    let verdict: any;
    try {
      verdict = JSON.parse(res.stdout);
    } catch {
      continue;
    }
    if (verdict.action === "warn") {
      // snapshot before the agent decides, so dc rollback always has a target
      runDc(["backup", p], 400);
      throw new Error(verdict.message || ("DEPENDENCY-CONDOM: guard warning for " + p));
    }
  }
}

async function before(event: any) {
  const tool = String(event?.tool ?? "");
  const input = (event?.input ?? {}) as Record<string, unknown>;
  const sid = String(event?.sessionID ?? event?.session?.id ?? "");
  const command = SHELL_TOOLS.test(tool) ? commandFromInput(input) : "";
  if (command && /(?:^|\s)dc\s+(?:override|scan|status|check|deps|verify|rollback|backup|gate|serve|ping)\b/.test(command)) return;

  let targets: string[] = [];
  if (MUTATING_TOOLS.test(tool)) {
    targets = targetsFromInput(input);
  } else if (SHELL_TOOLS.test(tool) && command && WRITE_SHELL.test(command)) {
    const res = runDc(["bash-targets", command], HOOK_BUDGET_MS);
    if (res.ok) {
      try {
        const parsed = JSON.parse(res.stdout);
        targets = (parsed.targets || []).map((t: any) => t.path).filter(Boolean);
      } catch {}
    }
  }
  // Code Mode execute scripts: only paths passed to a mutating tool call (tools.write / tools.edit)
  if (!targets.length && tool === "execute") {
    const code = typeof (input as any)?.code === "string" ? (input as any).code : "";
    targets = codeModeTargets(code);
  }
  if (!targets.length) return;
  const unique = Array.from(new Set(targets));
  gatePaths(unique, sid, tool, overridePresent(tool, input, command));
}

function verifyAfterEdit(targets: string[], sid: string) {
  let broken: Array<{ path: string; report: any }> = [];
  for (const p of targets) {
    const res = runDc(["verify", p], 1200);
    if (!res.ok || res.status === 0) continue;
    let report: any = null;
    try {
      report = JSON.parse(res.stdout);
    } catch {
      report = { raw: res.stdout };
    }
    if (report && report.ok === false) broken.push({ path: p, report });
  }
  if (!broken.length) {
    // clear stale breakage for session
    try { writeFileSync(BREAKAGE_STATE, JSON.stringify({ sid, at: Date.now(), broken: [] })); } catch {}
    return;
  }
  let alertCount = 0;
  let prevBroken: string[] = [];
  try {
    if (existsSync(BREAKAGE_STATE)) {
      const prev = JSON.parse(readFileSync(BREAKAGE_STATE, "utf8"));
      prevBroken = (prev.broken || []).map((b: any) => b.path + ":" + JSON.stringify(b.report?.syntax ?? b.report?.dangling ?? ""));
    }
  } catch {}
  const nowBroken = broken.map((b) => b.path + ":" + JSON.stringify(b.report?.syntax ?? b.report?.dangling ?? ""));
  const survived = nowBroken.some((sig) => prevBroken.includes(sig));
  try { writeFileSync(BREAKAGE_STATE, JSON.stringify({ sid, at: Date.now(), broken: nowBroken })); } catch {}

  const lines: string[] = ["DEPENDENCY-CONDOM VERIFY FAILED after edit:"];
  for (const b of broken) {
    const issues = [...(b.report.syntax || []), ...(b.report.dangling || [])];
    lines.push("File " + b.path + " (dependents=" + (b.report.dependents ?? "?") + "):");
    for (const issue of issues) lines.push("  - " + JSON.stringify(issue));
  }
  lines.push("Fix the failing file/line(s) above and re-run.");
  if (survived) {
    // same breakage survived a retry: alert the owner's primary bot
    const msg = "dependency-condom: breakage survived retry in session " + sid + ": " + nowBroken.join("; ");
    const sender = join(homedir(), ".local/bin/tele-send-agent");
    if (existsSync(sender)) {
      try {
        execFileSync(sender, ["gideon", msg.slice(0, 1500)], { timeout: 3000, stdio: "ignore" });
        alertCount = 1;
      } catch (e) {
        logError("tele alert failed: " + String(e));
      }
    }
  }
  throw new Error(lines.join("\n"));
}

async function after(event: any) {
  const tool = String(event?.tool ?? "");
  const input = (event?.input ?? {}) as Record<string, unknown>;
  const sid = String(event?.sessionID ?? event?.session?.id ?? "");
  let targets: string[] = [];
  if (MUTATING_TOOLS.test(tool)) targets = targetsFromInput(input);
  else if (tool === "execute") {
    const code = typeof (input as any)?.code === "string" ? (input as any).code : "";
    targets = codeModeTargets(code);
  }
  if (!targets.length) return;
  const guardedTargets: string[] = [];
  for (const p of Array.from(new Set(targets))) {
    const res = runDc(["gate", p, "--override-present"], 400);
    // gate with override flag returns allow + path for guarded files; use check instead
    const chk = runDc(["check", p, "--json"], 600);
    if (chk.ok) {
      try {
        const parsed = JSON.parse(chk.stdout);
        if (parsed.guarded) guardedTargets.push(p);
      } catch {}
    }
  }
  if (!guardedTargets.length) return;
  // rebuild incrementally after the edit lands (longer budget, errors logged/fail open)
  runDc(["scan"], 4000);
  verifyAfterEdit(guardedTargets, sid);
}

interface PluginCtx {
  tool?: { hook?: (name: string, cb: (event: any) => unknown) => Promise<unknown> };
  hook?: (name: string, cb: (event: any) => unknown) => Promise<unknown>;
}

export async function registerPlugin(ctx: PluginCtx): Promise<() => void> {
  try {
    mkdirSync(join(CACHE, "state"), { recursive: true });
  } catch {}
  const register = async (name: string, cb: (event: any) => unknown) => {
    if (ctx.tool?.hook) await ctx.tool.hook(name, cb);
    else if (ctx.hook) await ctx.hook(name, cb);
  };
  try {
    await register("execute.before", async (event: any) => {
      try {
        await before(event);
      } catch (err: any) {
        if (String(err?.message ?? "").startsWith("DEPENDENCY-CONDOM")) throw err;
        logError("before hook error: " + String(err?.message ?? err));
        // Q8: fail open on hook errors/timeouts
      }
    });
    await register("execute.after", async (event: any) => {
      try {
        await after(event);
      } catch (err: any) {
        if (String(err?.message ?? "").startsWith("DEPENDENCY-CONDOM")) throw err;
        logError("after hook error: " + String(err?.message ?? err));
      }
    });
  } catch (err: any) {
    logError("register failed: " + String(err?.message ?? err));
  }
  return () => {};
}

export default { id: "dependency-condom", setup: registerPlugin };

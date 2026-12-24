# dependency-condom

A dependency-graph guard for OpenCode agents: consolidates active configs,
systemd units, scripts and web assets into a symlinked hub (default
`~/config-hub`), keeps a cached AST dependency graph
(`~/.cache/dependency-condom/ast-graph.json`), and intercepts edits to guarded
files before they break dependents.

## Parsers

1. **rust-graph** (primary) — `rust-graph build <dir> --stdout --no-cache` on a
   one-file mirror; a file counts as deep-parsed only when its source reports
   `parsed_by: deep...`.
2. **tree-sitter** (fallback) — used when rust-graph is unavailable, the file
   fails its deep/CST path, or the grammar is not in rust-graph.
3. **regex** — final lightweight literal/import scan.

URL/port/path literal edges are always scanned (static literals only; dynamic
templates such as `${...}`, `{{...}}`, `%s` are flagged `dynamic: true`).
Queries/fragments are stripped from URL node ids, and every literal is passed
through `shengcun secrets --stdin --redact` with a regex fallback.

## Commands

    dc scan [--hub DIR] [--force]   rebuild ast-graph.json (incremental by mtime/size)
    dc status                       hub and graph summary
    dc deps <path>                  inbound dependents and outbound edges
    dc verify <path>                syntax + dangling-ref checks for file and 1-hop dependents
    dc ping [--limit N]             out-of-band HTTP liveness probe for url:// nodes
    dc gate <path> [--session S] [--override-present]   hook verdict (exit 2 = warn)
    dc override <path> [--session S] [--reason R]        one-shot explicit override
    dc rollback <path>              restore latest backup, then rescan
    dc backup <path>                snapshot current file
    dc bash-targets '<cmd>'         guarded paths a shell command would write
    dc serve                        MCP stdio server (tools: dc_status, dc_scan, dc_deps,
                                    dc_verify, dc_override, dc_rollback, dc_ping, dc_gate)

## OpenCode plugin

`plugin/dependency-condom.ts` hooks `execute.before` and `execute.after`:

- Mutating tools (`write`, `edit`, `apply_patch`, `patch`, `multiedit`) and
  shell tools writing hub paths (redirection, `sed -i`, `tee`, `cp`, `mv`,
  `dd of=`, `truncate`, `install`) are gated. Only files resolving into the
  hub are ever blocked; everything else passes.
- On a guarded file with >=1 inbound dependent edge, a warning is thrown with
  the latest AST edges and the dependent list (file:line + literal). A backup is
  taken first. The call proceeds only with an explicit override flag
  (`override: true` / `force: true` in the tool input, `DC_OVERRIDE=1` or
  `--override` in a shell command, or a prior `dc override <path> --session <id>`).
- After an edit lands, an incremental scan runs and `dc verify` checks the file
  and its direct dependents. Failures throw the exact failing file/line back to
  the agent. If the same breakage survives a retry, the owner's primary bot is
  alerted via `tele-send-agent gideon`.
- Hook errors and timeouts (>150 ms on the gate path) fail open and are appended
  to `~/.cache/dependency-condom/error.log`.

## Hub

`~/config-hub` contains symlinks (and plain files) pointing at the live
configs. `~/config-hub/manifest.json` maps each entry to its real target.
Live dirs are linked only after the suite passes against a temporary hub.

## Tests

    python3 -m unittest discover -s tests -v

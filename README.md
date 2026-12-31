# ThreadLodge

<img src="assets/icon.svg" width="96" alt="ThreadLodge icon">

A fast, zero-WMI Windows process priority, CPU affinity, I/O priority, memory priority, and EcoQoS manager written in Rust — with a native GUI, scriptable CLI (`--json`), stdio **MCP server** for AI agents, and timestamped backups. Sister project of [MailLodge](https://github.com/bberka/MailLodge) and TabLodge.

- **Zero WMI:** Uses `CreateToolhelp32Snapshot` and direct Win32 calls (`SetPriorityClass`, `SetProcessAffinityMask`, `NtSetInformationProcess`, `SetProcessInformation`). No `WmiPrvSE` CPU spikes.
- **No leak, no log spam:** Tracks applied processes by `(PID, creation_time)` so recycled PIDs are handled cleanly and exited/protected processes are silently skipped. Logs are size-capped and rotated (`2 MB` max).
- **Short-lived CLI guard:** Configurable denylist (`git`, `git-remote-https`, `pnpm`, `npm`, `tsc`, `vp` by default) prevents thrashing on ephemeral child processes.
- **One binary, three interfaces:** Native `eframe`/`egui` desktop GUI, `--json` CLI, and stdio JSON-RPC 2.0 MCP server.
- **Backups & migration:** Atomic config writes, timestamped backup/restore, and one-command import from ThreadPilot (`persistent_rules.json`).

---

## Usage

### Desktop GUI (default)

Launch `threadlodge.exe` with no arguments (or `threadlodge gui --guard`) to open the native GUI:
- **Rules** — live editable table (enable, priority, I/O priority, affinity mask, EcoQoS, delete) + ThreadPilot importer
- **Processes** — real-time ToolHelp snapshot sorted by Private RAM, Working Set, Threads, or Name with one-click `+ Rule`
- **Backups** — export and restore timestamped JSON snapshots
- **Settings & MCP** — poll interval, short-lived denylist, activity log, and copy-paste MCP config

### CLI (`--json` on every command)

```powershell
threadlodge status
threadlodge ps --top 20 --sort mem
threadlodge rules list --enabled-only
threadlodge rules add robocopy --priority below_normal --io-priority low --affinity 0xffffc
threadlodge rules disable git
threadlodge apply --dry-run
threadlodge daemon --interval-ms 2000
threadlodge backup export --label pre-change
threadlodge backup list
threadlodge backup restore backup_20261231_171952.json
threadlodge import-threadpilot --replace
```

### MCP Server

Register `threadlodge mcp` in any MCP client (T3 Code, Claude, Codex, etc.):

```json
{
  "mcpServers": {
    "threadlodge": {
      "command": "C:\\path\\to\\threadlodge.exe",
      "args": ["mcp"]
    }
  }
}
```

Exposed tools:
- `tl_status`
- `tl_list_processes`
- `tl_list_rules`
- `tl_upsert_rule`
- `tl_set_rule_enabled`
- `tl_delete_rule`
- `tl_apply_rules`
- `tl_backup_export`
- `tl_backup_list`
- `tl_backup_restore`
- `tl_import_threadpilot`

---

## Config & Data

By default config and backups live in `%APPDATA%\lodge\ThreadLodge\config` (override with `THREADLODGE_HOME`):

- `config.json` — rules and daemon settings (written atomically via temp file rename)
- `backups/` — timestamped JSON snapshots (`pre_restore` and `pre_tp_import` created automatically)
- `threadlodge.log` — bounded rotating log

## Build

```powershell
cargo test
cargo build --release
```

## License

[MIT](LICENSE) © 2026 Berkay Bayar

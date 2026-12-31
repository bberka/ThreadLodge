# ThreadLodge

<img src="assets/icon.png" width="84" alt="ThreadLodge icon">

Windows process rule manager written in Rust. Sets CPU priority, CPU affinity mask, I/O priority, memory priority, and EcoQoS on matching processes without WMI.

- Uses `CreateToolhelp32Snapshot` and direct Win32 calls (`SetPriorityClass`, `SetProcessAffinityMask`, `NtSetInformationProcess`, `SetProcessInformation`).
- Tracks applied processes by `(PID, creation_time)` so exited processes are skipped quietly and recycled PIDs get re-applied.
- Skips short-lived CLI processes by default (`git`, `git-remote-https`, `pnpm`, `npm`, `tsc`, `vp`).
- Caps and rotates `threadlodge.log` at 2 MB.
- Ships as one binary with a desktop GUI, system tray icon, `--json` CLI, and stdio MCP server.

## Install & Run

Download `threadlodge.exe` from the latest GitHub release, or build it yourself:

```powershell
cargo test
cargo build --release
```

Double-click `threadlodge.exe` (or run `threadlodge gui --guard`) to open the window and tray icon. The tray menu lets you open the window, apply rules now, toggle the guard loop, or quit.

Enable the background daemon at Windows sign-in:

```powershell
threadlodge autostart install
threadlodge autostart status
threadlodge autostart remove
```

`autostart install` writes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ThreadLodge` to launch `threadlodge.exe daemon --interval-ms 2000`. No admin prompt is needed.

## CLI

Add `--json` to any command for script or agent output.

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

## MCP Server

Add `threadlodge mcp` to any stdio MCP client:

```json
{
  "mcpServers": {
    "threadlodge": {
      "command": "C:\\Users\\<you>\\AppData\\Local\\Programs\\ThreadLodge\\threadlodge.exe",
      "args": ["mcp"]
    }
  }
}
```

Tools: `tl_status`, `tl_list_processes`, `tl_list_rules`, `tl_upsert_rule`, `tl_set_rule_enabled`, `tl_delete_rule`, `tl_apply_rules`, `tl_backup_export`, `tl_backup_list`, `tl_backup_restore`, `tl_import_threadpilot`.

## Files

Config and backups live under `%APPDATA%\lodge\ThreadLodge\config` (override with `THREADLODGE_HOME`):

- `config.json` — rules and daemon settings (written atomically via temp file rename)
- `backups/` — timestamped JSON snapshots; `pre_restore` and `pre_tp_import` backups are created automatically
- `threadlodge.log` — bounded rotating log

## CI / Releases

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `cargo test --locked`, builds `threadlodge.exe` on `windows-latest`, uploads the build artifact on every push and PR, and publishes a GitHub Release with `SHA256SUMS.txt` on `v*` tags.

## License

[MIT](LICENSE)

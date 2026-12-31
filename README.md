# ThreadLodge

<img src="assets/icon.png" width="84" alt="ThreadLodge icon">

Zero-WMI Windows process scheduler and rule manager written in Rust. It prioritizes the focused app and restrains busy background tasks while you use the PC, then lifts restraint when you lock the screen or go idle so builds and batch jobs run at full speed.

## Features

- **Adaptive ProBalance v2**: switches between three modes using `WTSQuerySessionInformationW`, `SHQueryUserNotificationState`, and a fullscreen window check.
  - **Active**: boosts the focused foreground app (`Normal` to `AboveNormal`, skipping `explorer` and self), checks total CPU pressure (`min_total_cpu_pct`), restrains background CPU hogs (`BelowNormal`, low I/O priority, optional lower page priority, disabled wake boost, and EcoQoS), and restores them when they go idle or come to the foreground.
  - **Gaming**: lowers the restraint threshold and applies `Idle` priority to background hogs while Game Mode or a fullscreen app is active.
  - **AFK**: on session lock or after the idle timeout (`GetLastInputInfo`), suspends restraint and restores background processes.
- **SmartTrim v2**: periodic or manual working-set trimming (`EmptyWorkingSet`) gated on physical RAM load (`GlobalMemoryStatusEx`, default `80%`). Skips the foreground app, games, `pinned` rules, exclusions, growing working sets, and small reclaims (`< 5 MB`). Caps processes trimmed per pass.
- **Hybrid CPU topology presets**: reads `GetSystemCpuSetInformation` (`EfficiencyClass`, `CoreIndex`, `LastLevelCacheIndex`, `Parked`) and resolves `All`, `P-Cores`, `E-Cores`, `No SMT`, and `L3Group(n)` at apply time. Applies CPU Sets to future and existing threads (`SetProcessDefaultCpuSets` and `SetThreadSelectedCpuSets`), spreads ideal processors across allowed CPUs, and keeps Instance Balancer physical-core aware.
- **Game Mode and Anti-Stutter power plan**: detects games by process list, fullscreen window, or manual toggle. Switches power plans, prevents sleep (`SetThreadExecutionState`), and boosts game priority. Optional admin-only Anti-Stutter plan duplicates a scheme with owned GUID tracking, rolls back on failure, and restores the previous plan on exit.
- **Power plan management and IdleSaver**: lists and switches Windows power plans directly through `powrprof.dll`, with per-process plan triggers and idle switching.
- **Process rule engine**: wildcard matching (`*`, `?`), parent-child inheritance (`inherit_children`), CPU priority (`Idle` through `Realtime`), affinity mask, CPU Sets, CPU presets, kernel Job Object rate caps (`cpu_cap_pct`), ideal processor, I/O priority, memory priority, page priority, GPU scheduling priority (`D3DKMTSetProcessSchedulingPriorityClass`), per-app GPU preference (`HKCU\Software\Microsoft\DirectX\UserGpuPreferences`), timer-resolution exemption (`IGNORE_TIMER_RESOLUTION`), EcoQoS, keep-awake, pinned (no trim), instance balancer, watchdog restart, and disallowed termination.
- **Single-pass scanner and hardware telemetry**: uses `NtQuerySystemInformation(SystemProcessInformation)` with a single `EnumWindows` pass for titles, I/O bytes/sec, page faults/sec, and handles. Performance tab adds per-core CPU usage, hybrid P/E load split, DPC/ISR readouts, live GPU usage/VRAM via PDH, NVIDIA GPU temp/power/clocks/P-state/fan via `nvml.dll`, CPU clock (GHz) and ACPI thermal zone via PDH, battery/AC wattage via `CallNtPowerInformation`, and commit/kernel pool/uptime via `K32GetPerformanceInfo`. All sampling runs on background threads with zero WMI.
- **Optional memory tools (admin-gated)**: manual buttons for combine pages, low-priority standby purge, full standby purge, flush modified list, and empty working sets (`NtSetSystemInformation`). Includes an optional, off-by-default standby auto-purge threshold check.
- **Startup apps, hotkeys, and process actions**: views and toggles `HKCU`/`HKLM` Run entries and Startup folder shortcuts (`StartupApproved` parity), registers optional global hotkeys (`Ctrl+Shift+T/M/G`), and adds live CPU preset switching, open file location, restart (preserving args with elevation guards), and end process / tree (PID creation-time and `IsProcessCritical` checks).
- **Presets**: `Responsive Desktop` (CLI alias `linux-smooth`), `Competitive Gaming`, `Battery / Silent`, and `Dev Workstation`.
- **Import rules**: supports auto-detect, ThreadPilot (`persistent_rules.json`), Process Lasso (`prolasso.ini`), ThreadLodge JSON / saved backups, CSV, and pasted clipboard text. Creates a safety backup before importing.
- **Usage log**: writes compact JSONL snapshots (`usage.jsonl`, ~0.4 KB per sample) capped by size (default 1 MB) and retention (default 48h), trimming to 75% when full.
- **Native Windows GUI and tray**: single `WINDOWS_GUI` binary (~4.9 MB, no console flash), responsive two-column Rule Editor on wide windows, sortable tables, confirmation dialogs for destructive actions, UAC elevation prompt with copyable PowerShell script, minimize-to-tray, and live tray tooltip.
- **Windows registration**: `threadlodge install --autostart` registers under `HKCU` without admin. Add `--admin` (run as Administrator) to create a Task Scheduler logon task with `/RL HIGHEST` so ThreadLodge starts as Administrator with no UAC prompt.

## Install and run

Download `threadlodge.exe` from the latest GitHub release, or build from source:

```powershell
cargo test --locked
cargo build --release --locked
```

Install, register in Windows, and enable standard sign-in autostart (minimized to tray):

```powershell
.\target\release\threadlodge.exe install --autostart
```

Register sign-in autostart as Administrator with no UAC prompt (run from an admin terminal):

```powershell
.\target\release\threadlodge.exe install --autostart --admin
```

Double-click `threadlodge.exe` (or run `threadlodge gui --guard`) to open the UI. Left-click the tray icon to restore the window. Right-click for Guard ON/OFF, Apply Rules Now, and Quit.

Remove Windows registration and standard autostart:

```powershell
threadlodge uninstall
```

## CLI

Add `--json` to any command for machine-readable output.

```powershell
# Status, diagnostics, presets, and live processes
threadlodge status
threadlodge diag
threadlodge preset responsive-desktop   # responsive-desktop (linux-smooth) | gaming | battery | dev
threadlodge --json ps --sort cpu --top 20

# Rules
threadlodge rules list --enabled-only
threadlodge rules add robocopy --priority below_normal --io-priority low --affinity 0xffffc
threadlodge rules add "rustc*" --cpu-preset e-cores --cpu-cap 70 --page-priority 2 --inherit-children true
threadlodge rules add worker --cpu-sets 0-3,8-11 --ideal-processor 2 --instance-balancer true
threadlodge rules add game --cpu-preset p-cores --gpu-priority high --gpu-preference high_performance --keep-awake true --pinned true
threadlodge rules disable git
threadlodge apply --dry-run

# ProBalance, SmartTrim, Game Mode, and power plans
threadlodge probalance status
threadlodge probalance enable
threadlodge probalance events --limit 30
threadlodge trim chrome
threadlodge eco chrome true
threadlodge mem-prio chrome low
threadlodge keep-awake true
threadlodge game-mode --enabled true --active true
threadlodge power list
threadlodge power set balanced

# Usage log
threadlodge usage status
threadlodge usage tail --limit 20
threadlodge --json usage summary --hours 6 --top 8
threadlodge usage clean

# Backups, autostart, and rule import
threadlodge backup export --label pre-change
threadlodge backup list
threadlodge backup restore backup_20261231_171952.json
threadlodge autostart status
threadlodge autostart admin-status
threadlodge autostart admin-enable
threadlodge autostart admin-disable
threadlodge import --source auto --path prolasso.ini
threadlodge import-threadpilot --replace
```

## Files

Data lives under `%APPDATA%\lodge\ThreadLodge\config` (override with `THREADLODGE_HOME`):

- `config.json`: rules, ProBalance, SmartTrim, Game Mode, IdleSaver, telemetry, and tray settings (atomic writes)
- `events.json`: bounded history (max 500) of ProBalance, SmartTrim, Game Mode, power plan, watchdog, and balancer events
- `usage.jsonl`: bounded auto-cleaning usage snapshots (default 1 MB / 48h)
- `backups/`: timestamped JSON snapshots (`pre_restore` and `pre_*_import` created automatically)
- `threadlodge.log`: bounded rotating log (2 MB)

## CI and releases

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `cargo test --locked`, builds `threadlodge.exe` on `windows-latest`, uploads the artifact on every push and PR, and publishes a GitHub Release with `SHA256SUMS.txt` on `v*` tags.

## License

[MIT](LICENSE)

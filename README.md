# ThreadLodge

<img src="assets/icon.png" width="84" alt="ThreadLodge icon">

Zero-WMI Windows process scheduler and rule manager written in Rust. Keeps Windows smooth during active use and gaming—inspired by Linux interactive scheduling—while letting background builds and batch tasks run at full compute when you step away.

## Features

- **Adaptive Activity-Aware ProBalance v2** — Automatically switches between three modes with instant lock & fullscreen detection (`WTSQuerySessionInformationW` + `SHQueryUserNotificationState` + borderless fullscreen rect check):
  - **ACTIVE · SMOOTH**: boosts the focused foreground app (`Normal` -> `AboveNormal`, skipping `explorer`/self), gates restraint on total CPU pressure (`min_total_cpu_pct`), dynamically restrains background CPU hogs (`BelowNormal` + `IO Priority: Low` + optional lower page priority / wake-boost disable / EcoQoS), and restores them cleanly as soon as they go idle or become foreground.
  - **GAMING · LOW LATENCY**: tighter restraint threshold and `Idle` priority for background hogs while Game Mode or a fullscreen app is active (prioritizing the foreground game).
  - **AFK · FULL COMPUTE**: instantly on session lock or after idle timeout (`GetLastInputInfo`), suspends restraint and restores all background processes so builds, renders, and downloads finish at 100% speed.
- **SmartTrim v2 (Pressure-Gated)** — Periodic or manual working-set trimming (`EmptyWorkingSet`) gated on physical RAM load (`GlobalMemoryStatusEx`, default `80%`). Skips foreground, games, `pinned` rules, exclusions, and actively growing working sets; skips tiny reclaims (`< 5 MB`) and caps processes trimmed per pass.
- **Hybrid CPU Topology Presets** — Reads `GetSystemCpuSetInformation` (`EfficiencyClass`, `CoreIndex`, `LastLevelCacheIndex`, `Parked`) and resolves **`All`**, **`P-Cores`**, **`E-Cores`**, **`No SMT`**, and **`L3Group(n)`** dynamically at apply time. Applies CPU Sets to both future threads (`SetProcessDefaultCpuSets`) and existing threads (`SetThreadSelectedCpuSets`), spreads Ideal Processor across allowed CPUs, and keeps Instance Balancer physical-core aware.
- **Game / Performance Mode** — Auto-detect by process list, fullscreen window, or manual toggle; switches power plan, prevents sleep (`SetThreadExecutionState`), and boosts game priority.
- **Power Plan Management & IdleSaver** — Enumerate and switch Windows power plans directly via `powrprof.dll` (zero WMI), per-process power plan triggers, and idle power-plan switching.
- **Full Process Rule Engine**:
  - Wildcard matching (`*`, `?`) and **parent–child inheritance** (`inherit_children`, via `parent_pid`)
  - CPU Priority (`Idle` through `Realtime`), Affinity Mask, **CPU Sets**, and **CPU Presets**
  - **Job Object CPU Rate Cap** (`cpu_cap_pct`, kernel-enforced hard cap with zero polling and automatic stale-handle pruning)
  - **Ideal Processor** (spread across allowed CPUs)
  - I/O Priority (`NtSetInformationProcess`), Memory Priority, **Page Priority** (`ProcessPagePriority`), and **GPU Scheduling Priority** (`D3DKMTSetProcessSchedulingPriorityClass`)
  - Efficiency Mode / **EcoQoS** (`ProcessPowerThrottling`)
  - **Keep-Awake** per rule and **Pinned** (never auto-trimmed)
  - **Instance Balancer** (spreads multiple instances across distinct physical cores, P-cores first)
  - **Watchdog / Keep-Running** (restarts monitored apps if they exit)
  - **Disallowed Processes** (terminates blocked processes, safely ignoring system/self PIDs)
- **Single-Pass Scanner & Live Window Titles** — Uses `NtQuerySystemInformation(SystemProcessInformation)` with `parent_pid` and a single `EnumWindows` pass for window titles, `(PID, creation_time)` caching, a short-lived CLI denylist, and a bounded 2 MB rotating log. Runs as a single `WINDOWS_GUI` binary (~4.5 MB, no console window flash, zero WMI).
- **One-Click Optimization Presets** — `Linux Smooth`, `Competitive Gaming`, `Battery / Silent`, and `Dev Workstation`.
- **Read-Only Diagnostics** — Hardware topology, RAM pressure, standby/modified/free/zero page lists (`SystemMemoryListInformation`), timer resolution (`NtQueryTimerResolution`), and session state.
- **Bounded Auto-Cleaning Usage Telemetry** — Logs compact JSONL snapshots (`usage.jsonl`, ~0.4 KB/sample) capped by size (default 1 MB) and retention (default 48h), auto-trimming to 75% when full for easy CLI analysis.
- **Native Windows 11 Fluent UI & Tray Icon** — Responsive layout, live CPU & RAM sparklines, sortable full-width tables with live window titles, full v0.4 Rule Editor dialog, icon context menus with sub-menus and checkboxes, live tray tooltip (mode, restrained count, active game), chip list editors, minimize-to-tray on close, and start-minimized-to-tray.
- **No-Admin Windows Registration** — `threadlodge install --autostart` installs to `%LOCALAPPDATA%\Programs\ThreadLodge`, registers Add/Remove Programs (`HKCU\...\Uninstall\ThreadLodge`), App Paths, and sign-in autostart (`HKCU\...\Run\ThreadLodge`).

## Install & Run

Download `threadlodge.exe` from the latest GitHub release, or build from source:

```powershell
cargo test --locked
cargo build --release --locked
```

Install, register in Windows, and enable sign-in autostart (minimized to tray):

```powershell
.\target\release\threadlodge.exe install --autostart
```

Double-click `threadlodge.exe` (or run `threadlodge gui --guard`) to open the UI. Left-click the tray icon to restore the window; right-click for Guard ON/OFF, Apply Rules Now, and Quit.

Uninstall registry entries (and autostart):

```powershell
threadlodge uninstall
```

## CLI

Add `--json` to any command for script or AI-agent output.

```powershell
# Status, diagnostics & live processes (includes window_title & parent_pid in JSON)
threadlodge status
threadlodge diag
threadlodge preset linux-smooth   # linux-smooth | gaming | battery | dev
threadlodge --json ps --sort cpu --top 20

# Rules
threadlodge rules list --enabled-only
threadlodge rules add robocopy --priority below_normal --io-priority low --affinity 0xffffc
threadlodge rules add "rustc*" --cpu-preset e-cores --cpu-cap 70 --page-priority 2 --inherit-children true
threadlodge rules add worker --cpu-sets 0-3,8-11 --ideal-processor 2 --instance-balancer true
threadlodge rules add game --cpu-preset p-cores --gpu-priority high --keep-awake true --pinned true
threadlodge rules disable git
threadlodge apply --dry-run

# ProBalance, SmartTrim, Game Mode, Power & Process Controls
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

# Bounded usage telemetry
threadlodge usage status
threadlodge usage tail --limit 20
threadlodge --json usage summary --hours 6 --top 8
threadlodge usage clean

# Backups, autostart & ThreadPilot migration
threadlodge backup export --label pre-change
threadlodge backup list
threadlodge backup restore backup_20261231_171952.json
threadlodge autostart status
threadlodge import-threadpilot --replace
```

## Files

Data lives under `%APPDATA%\lodge\ThreadLodge\config` (override with `THREADLODGE_HOME`):

- `config.json` — rules, ProBalance, SmartTrim, Game Mode, IdleSaver, telemetry, and tray settings (atomic writes)
- `events.json` — bounded history (max 500) of ProBalance, SmartTrim, Game Mode, Power Plan, Watchdog, and Balancer events
- `usage.jsonl` — bounded auto-cleaning usage snapshots (default 1 MB / 48h)
- `backups/` — timestamped JSON snapshots (`pre_restore` and `pre_tp_import` created automatically)
- `threadlodge.log` — bounded rotating log (2 MB)

## CI / Releases

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `cargo test --locked`, builds `threadlodge.exe` on `windows-latest`, uploads the artifact on every push and PR, and publishes a GitHub Release with `SHA256SUMS.txt` on `v*` tags.

## License

[MIT](LICENSE)

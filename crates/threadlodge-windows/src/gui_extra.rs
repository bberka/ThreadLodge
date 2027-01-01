//! Tier 1 & Tier 2 UI panels and modals for ThreadLodge.
//! Styled strictly with ThreadLodge's Windows 11 Fluent Dark tokens and helpers from `gui.rs`.
//! All OS enumerations and system mutations run on background threads via `bg_tx`.

use crate::gui::*;
use crate::handles::{HandleMatch, close_remote_handle, find_handles};
use crate::icons::IconCache;
use crate::ifeo::{apply_rule_ifeo, list_ifeo_entries, remove_all_owned_ifeo, remove_ifeo_entry};
use crate::inspector::{ProcessInspection, inspect_process};
use crate::interrupts::{
    PciInterruptDevice, list_pci_interrupt_devices, set_device_affinity, set_device_msi,
};
use crate::network::{NetConnection, close_tcp_connection, list_connections};
use crate::services::{
    ServiceEntry, ServiceStartType, list_services, set_service_start_type, start_service,
    stop_service,
};
use crate::updater::{UpdateInfo, check_latest_release, stage_verified_update_path};
use crate::win::ProcessEntry;
use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, Layout, Margin, RichText, Sense, Stroke, Vec2,
    pos2,
};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(PartialEq, Eq, Clone, Copy, Default)]
pub(crate) enum ProcViewMode {
    #[default]
    Flat,
    Grouped,
    Tree,
}

#[derive(PartialEq, Eq, Clone, Copy, Default)]
pub(crate) enum GroupSort {
    Name,
    Count,
    Cpu,
    #[default]
    PrivateMem,
    WorkingSet,
    Io,
    Faults,
}

#[derive(PartialEq, Eq, Clone, Copy, Default)]
pub(crate) enum NetSort {
    #[default]
    Process,
    Proto,
    Pid,
    Local,
    Remote,
    State,
}

#[derive(PartialEq, Eq, Clone, Copy, Default)]
pub(crate) enum SvcSort {
    #[default]
    State,
    DisplayName,
    Name,
    StartType,
}

#[derive(PartialEq, Eq, Clone, Copy, Default)]
pub(crate) enum InspectorTab {
    #[default]
    Overview,
    Network,
    Threads,
    Modules,
}

#[derive(Default)]
pub(crate) struct ExtraUiState {
    pub proc_view: ProcViewMode,
    pub expanded_groups: HashSet<String>,
    pub group_sort: GroupSort,
    pub group_sort_desc: bool,
    // Hysteresis + dismissal for paging/disk alert banner (keyed by telemetry diag_seq)
    pub thrash_streak: u8,
    pub last_thrash_seq: u64,
    pub thrash_dismissed: bool,
    // Process Inspector modal
    pub inspector_open: bool,
    pub inspector_loading: bool,
    pub inspector_tab: InspectorTab,
    pub inspector_data: Option<ProcessInspection>,
    // Open Handles finder modal (Ctrl+F)
    pub handles_open: bool,
    pub handles_query: String,
    pub handles_busy: bool,
    pub handles_results: Vec<HandleMatch>,
    pub handles_err: Option<String>,
    pub handles_confirm_close: Option<(u32, u64, u64, String)>,
    // Network tab
    pub net_connections: Vec<NetConnection>,
    pub net_filter: String,
    pub net_proto_filter: &'static str,
    pub net_sort: NetSort,
    pub net_sort_desc: bool,
    pub net_loaded: bool,
    pub net_loading: bool,
    pub net_confirm_close: Option<NetConnection>,
    // Services tab
    pub services: Vec<ServiceEntry>,
    pub svc_filter: String,
    pub svc_state_filter: &'static str,
    pub svc_sort: SvcSort,
    pub svc_sort_desc: bool,
    pub svc_loaded: bool,
    pub svc_loading: bool,
    pub svc_err: Option<String>,
    pub svc_confirm_stop: Option<ServiceEntry>,
    // Hardware (Interrupt Affinity + MSI + IFEO) tab
    pub pci_devices: Vec<PciInterruptDevice>,
    pub pci_loaded: bool,
    pub pci_loading: bool,
    pub pci_filter: String,
    pub pci_edit_mask: HashMap<String, String>,
    pub pci_confirm_msi: Option<(String, String, bool)>,
    pub ifeo_entries: Vec<crate::ifeo::IfeoEntry>,
    pub ifeo_loaded: bool,
    pub ifeo_loading: bool,
    pub ifeo_confirm_remove: Option<String>,
    pub ifeo_confirm_remove_all: bool,
    // Updater state
    pub update_busy: bool,
    pub update_info: Option<UpdateInfo>,
    pub update_status: String,
    pub staged_update_path: Option<std::path::PathBuf>,
}

pub(crate) fn build_pid_name_map(procs: &[ProcessEntry]) -> HashMap<u32, String> {
    procs.iter().map(|p| (p.pid, p.name.clone())).collect()
}

pub(crate) fn spawn_inspector(
    pid: u32,
    creation_time_100ns: u64,
    exe_hint: Option<String>,
    procs: &[ProcessEntry],
    extra: &mut ExtraUiState,
    tx: std::sync::mpsc::Sender<BgResult>,
    ctx: &egui::Context,
) {
    extra.inspector_open = true;
    extra.inspector_loading = true;
    extra.inspector_tab = InspectorTab::Overview;
    extra.inspector_data = None;
    let map = build_pid_name_map(procs);
    let ctx_bg = ctx.clone();
    std::thread::spawn(move || {
        let conns = list_connections(&map);
        let data = inspect_process(pid, creation_time_100ns, exe_hint.as_deref(), &conns);
        let _ = tx.send(BgResult::InspectDone(data));
        ctx_bg.request_repaint();
    });
}

pub(crate) fn spawn_handle_search(
    query: String,
    procs: &[ProcessEntry],
    extra: &mut ExtraUiState,
    tx: std::sync::mpsc::Sender<BgResult>,
    ctx: &egui::Context,
) {
    extra.handles_busy = true;
    extra.handles_err = None;
    let map = build_pid_name_map(procs);
    let ctx_bg = ctx.clone();
    std::thread::spawn(move || {
        let res = find_handles(&query, &map, 150).map_err(|e| e.to_string());
        let _ = tx.send(BgResult::HandlesDone(res));
        ctx_bg.request_repaint();
    });
}

pub(crate) fn spawn_update_check(
    include_pre: bool,
    extra: &mut ExtraUiState,
    tx: std::sync::mpsc::Sender<BgResult>,
    ctx: &egui::Context,
) {
    extra.update_busy = true;
    extra.staged_update_path = None;
    extra.update_status = "Checking GitHub Releases...".into();
    let ctx_bg = ctx.clone();
    std::thread::spawn(move || {
        let res = check_latest_release(include_pre).map_err(|e| e.to_string());
        let _ = tx.send(BgResult::UpdateCheckDone(res));
        ctx_bg.request_repaint();
    });
}

pub(crate) fn spawn_update_stage(
    info: UpdateInfo,
    extra: &mut ExtraUiState,
    tx: std::sync::mpsc::Sender<BgResult>,
    ctx: &egui::Context,
) {
    extra.update_busy = true;
    extra.update_status = format!("Downloading & verifying {}...", info.tag_name);
    let ctx_bg = ctx.clone();
    std::thread::spawn(move || {
        let res = stage_verified_update_path(&info).map_err(|e| e.to_string());
        let _ = tx.send(BgResult::UpdateStageDone(res));
        ctx_bg.request_repaint();
    });
}

fn draw_icon_or_gap(ui: &mut egui::Ui, icon_cache: &mut IconCache, exe_path: Option<&str>) {
    if let Some(exe) = exe_path
        && let Some(tex) = icon_cache.get_or_request(exe)
    {
        ui.image((tex.id(), Vec2::splat(16.0)));
    } else {
        ui.add_space(16.0);
    }
}

fn kpi_chip_tip(ui: &mut egui::Ui, label: &str, value: &str, color: Color32, tip: &str) {
    let resp = egui::Frame::new()
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(RichText::new(label).font(font_regular(11.0)).color(TEXT_SECONDARY));
                ui.label(RichText::new(value).font(font_semibold(14.0)).color(color));
            });
        })
        .response;
    if !tip.is_empty() {
        resp.on_hover_text(tip);
    }
}

pub(crate) fn draw_empty_state(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    let _ = draw_empty_state_action(ui, title, subtitle, None);
}

fn draw_empty_state_action(
    ui: &mut egui::Ui,
    title: &str,
    subtitle: &str,
    action_label: Option<&str>,
) -> bool {
    let mut clicked = false;
    ui.add_space(28.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(title).font(font_semibold(14.0)).color(TEXT_SECONDARY));
        if !subtitle.is_empty() {
            ui.add_space(4.0);
            ui.label(RichText::new(subtitle).font(font_regular(12.0)).color(TEXT_MUTED));
        }
        if let Some(lbl) = action_label {
            ui.add_space(10.0);
            if secondary_btn(ui, lbl) {
                clicked = true;
            }
        }
    });
    ui.add_space(28.0);
    clicked
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_perf_thrash_and_dpc(
    ui: &mut egui::Ui,
    extra: &mut ExtraUiState,
    sensors: &crate::sensors::SensorSnapshot,
    diag_seq: u64,
    mem_load_pct: u32,
    core_perf: &crate::runtime::PerCoreTracker,
    thrash_enabled: bool,
    thrash_pages_lim: f64,
    thrash_disk_lim: f64,
    etw_note: &str,
    etw_active: bool,
    etw_events: u64,
) -> bool {
    let mut open_settings = false;
    let pages = sensors.pages_per_sec.unwrap_or(0.0) as f64;
    let disk = sensors.disk_time_pct.unwrap_or(0.0) as f64;
    // Only treat as real pressure when memory paging spikes WITH high RAM pressure,
    // or disk time stays elevated for 3+ distinct telemetry samples (multi-queue NVMe can exceed 100%).
    let paging_hit = pages >= thrash_pages_lim && mem_load_pct >= 80;
    let disk_hit = disk >= thrash_disk_lim;
    let raw_hit = thrash_enabled && (paging_hit || disk_hit);
    if diag_seq != extra.last_thrash_seq {
        extra.last_thrash_seq = diag_seq;
        if raw_hit {
            extra.thrash_streak = extra.thrash_streak.saturating_add(1).min(10);
        } else {
            extra.thrash_streak = 0;
            extra.thrash_dismissed = false;
        }
    }
    let show_alert = thrash_enabled && extra.thrash_streak >= 3 && !extra.thrash_dismissed;

    if show_alert {
        ui.add_space(12.0);
        let accent = if paging_hit { STATUS_RED } else { STATUS_AMBER };
        let tint = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 0x16);
        let border = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 0x48);
        egui::Frame::new()
            .fill(tint)
            .stroke(Stroke::new(1.0_f32, border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (bar, _) = ui.allocate_exact_size(Vec2::new(3.0, 34.0), Sense::hover());
                    ui.painter().rect_filled(bar, CornerRadius::same(2), accent);
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        let title = if paging_hit {
                            "Sustained memory paging pressure"
                        } else {
                            "Sustained high disk activity"
                        };
                        ui.label(RichText::new(title).font(font_semibold(13.0)).color(TEXT_PRIMARY));
                        ui.label(
                            RichText::new(format!(
                                "RAM {mem_load_pct}%  |  {pages:.0} pages/s (limit {thrash_pages_lim:.0})  |  Disk Time {disk:.1}% (limit {thrash_disk_lim:.0}%). On NVMe drives, Windows % Disk Time sums active queues and can exceed 100% during builds or scans."
                            ))
                            .font(font_regular(11.5))
                            .color(TEXT_SECONDARY),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if secondary_btn(ui, "Dismiss") {
                            extra.thrash_dismissed = true;
                        }
                        if secondary_btn(ui, "Thresholds") {
                            open_settings = true;
                        }
                    });
                });
            });
    }

    ui.add_space(12.0);
    fluent_card(ui, |ui| {
        ui.horizontal(|ui| {
            section_title(ui, "Interrupts, DPC & Monitor Engine");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (txt, col) = if etw_active {
                    (format!("ETW Active  ·  {etw_events} events"), STATUS_GREEN)
                } else {
                    (etw_note.to_string(), TEXT_SECONDARY)
                };
                fluent_badge(ui, &txt, col);
            });
        });
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 8.0);
            let dpc_col = if core_perf.dpc_pct > 4.0 {
                STATUS_RED
            } else if core_perf.dpc_pct > 1.5 {
                STATUS_AMBER
            } else {
                ACCENT_BLUE
            };
            let isr_col = if core_perf.isr_pct > 4.0 {
                STATUS_RED
            } else if core_perf.isr_pct > 1.5 {
                STATUS_AMBER
            } else {
                ACCENT_BLUE
            };
            kpi_chip_tip(
                ui,
                "DPC Time",
                &format!("{:.2}%", core_perf.dpc_pct),
                dpc_col,
                "Deferred Procedure Call time — driver follow-up work. Sustained >2–4% can cause audio crackle or stutter.",
            );
            kpi_chip_tip(
                ui,
                "ISR Time",
                &format!("{:.2}%", core_perf.isr_pct),
                isr_col,
                "Hardware Interrupt Service Routine time. High values point to busy GPU, NIC, or USB interrupts.",
            );
            kpi_chip_tip(
                ui,
                "Interrupts",
                &format!("{:.0}/s", core_perf.interrupts_per_s),
                TEXT_PRIMARY,
                "Total hardware interrupts per second across all logical CPUs.",
            );
            kpi_chip_tip(
                ui,
                "Pages/sec",
                &sensors.pages_per_sec.map(|v| format!("{v:.0}")).unwrap_or_else(|| "n/a".into()),
                if paging_hit { STATUS_RED } else { TEXT_PRIMARY },
                "Memory pages read/written to resolve hard page faults (includes file-backed reads, not only swap).",
            );
            kpi_chip_tip(
                ui,
                "Disk Time",
                &sensors.disk_time_pct.map(|v| format!("{v:.1}%")).unwrap_or_else(|| "n/a".into()),
                if disk_hit { STATUS_AMBER } else { TEXT_PRIMARY },
                "Windows summed disk queue busy time. On NVMe SSDs this often exceeds 100% during normal builds or scans.",
            );
        });

        if !core_perf.core_int_rates.is_empty() {
            ui.add_space(12.0);
            ui.label(
                RichText::new("Per-Core Interrupt Load")
                    .font(font_semibold(12.0))
                    .color(TEXT_SECONDARY),
            );
            ui.add_space(6.0);
            let max_rate = core_perf
                .core_int_rates
                .iter()
                .copied()
                .fold(1.0_f64, f64::max);
            let avail_w = ui.available_width().max(420.0);
            let col_w = ((avail_w - 20.0) / 2.0).max(200.0);
            let bar_w = (col_w - 190.0).clamp(64.0, 200.0);
            egui::Grid::new("dpc_isr_grid")
                .spacing([20.0, 6.0])
                .show(ui, |ui| {
                    for (idx, rate) in core_perf.core_int_rates.iter().enumerate() {
                        let dpc = core_perf.core_dpc_pcts.get(idx).copied().unwrap_or(0.0);
                        let isr = core_perf.core_isr_pcts.get(idx).copied().unwrap_or(0.0);
                        let frac = (*rate / max_rate).clamp(0.0, 1.0) as f32;
                        let bar_col = if dpc + isr > 5.0 {
                            STATUS_RED
                        } else if dpc + isr > 2.0 {
                            STATUS_AMBER
                        } else {
                            ACCENT_BLUE
                        };
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.add_sized(
                                [46.0, 14.0],
                                egui::Label::new(
                                    RichText::new(format!("CPU {idx:02}"))
                                        .font(font_semibold(11.0))
                                        .color(TEXT_SECONDARY),
                                ),
                            );
                            let (rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, 8.0), Sense::hover());
                            ui.painter().rect_filled(rect, CornerRadius::same(4), BG_INPUT);
                            if frac > 0.005 {
                                let fill_rect = egui::Rect::from_min_size(
                                    rect.min,
                                    Vec2::new((rect.width() * frac).max(3.0), rect.height()),
                                );
                                ui.painter().rect_filled(fill_rect, CornerRadius::same(4), bar_col);
                            }
                            ui.add_sized(
                                [128.0, 14.0],
                                egui::Label::new(
                                    RichText::new(format!("{rate:>6.0}/s  {dpc:.1}/{isr:.1}%"))
                                        .font(font_regular(11.0))
                                        .color(TEXT_MUTED),
                                ),
                            );
                        });
                        if idx % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
        }
    });
    open_settings
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_grouped_processes(
    ui: &mut egui::Ui,
    procs: &[ProcessEntry],
    filter: &str,
    extra: &mut ExtraUiState,
    icon_cache: &mut IconCache,
    l3_groups: &[u8],
    action: &mut Option<ProcAction>,
    on_filter_proc: &mut Option<String>,
    clear_filter: &mut bool,
) {
    let fl = filter.to_ascii_lowercase();
    let mut groups: BTreeMap<String, Vec<&ProcessEntry>> = BTreeMap::new();
    for p in procs {
        if !fl.is_empty()
            && !p.normalized_name.contains(&fl)
            && !p.pid.to_string().contains(&fl)
            && !p
                .window_title
                .as_deref()
                .map(|t| t.to_ascii_lowercase().contains(&fl))
                .unwrap_or(false)
        {
            continue;
        }
        groups.entry(p.normalized_name.clone()).or_default().push(p);
    }

    struct GroupRow<'a> {
        name: String,
        display_name: String,
        exe_path: Option<String>,
        cnt: usize,
        priv_mb: f64,
        ws_mb: f64,
        cpu_pct: f64,
        io_mb_s: f64,
        faults_per_s: f64,
        list: Vec<&'a ProcessEntry>,
    }

    let mut summary: Vec<GroupRow<'_>> = groups
        .into_iter()
        .map(|(name, mut list)| {
            list.sort_by(|a, b| b.private_mb.total_cmp(&a.private_mb));
            let display_name = list[0].name.clone();
            let exe_path = list.iter().find_map(|p| p.exe_path.clone());
            let cnt = list.len();
            let priv_mb: f64 = list.iter().map(|p| p.private_mb).sum();
            let ws_mb: f64 = list.iter().map(|p| p.working_set_mb).sum();
            let cpu_pct: f64 = list.iter().map(|p| p.cpu_pct).sum();
            let io_mb_s: f64 = list.iter().map(|p| p.io_mb_s).sum();
            let faults_per_s: f64 = list.iter().map(|p| p.page_faults_per_s).sum();
            GroupRow {
                name,
                display_name,
                exe_path,
                cnt,
                priv_mb,
                ws_mb,
                cpu_pct,
                io_mb_s,
                faults_per_s,
                list,
            }
        })
        .collect();

    let desc = extra.group_sort_desc;
    summary.sort_by(|a, b| {
        let ord = match extra.group_sort {
            GroupSort::Name => a.name.cmp(&b.name),
            GroupSort::Count => a.cnt.cmp(&b.cnt),
            GroupSort::Cpu => a.cpu_pct.total_cmp(&b.cpu_pct),
            GroupSort::PrivateMem => a.priv_mb.total_cmp(&b.priv_mb),
            GroupSort::WorkingSet => a.ws_mb.total_cmp(&b.ws_mb),
            GroupSort::Io => a.io_mb_s.total_cmp(&b.io_mb_s),
            GroupSort::Faults => a.faults_per_s.total_cmp(&b.faults_per_s),
        };
        if desc { ord.reverse() } else { ord }
    });

    let total_groups = summary.len();
    let cap_groups = 180usize;

    fluent_card(ui, |ui| {
        let avail_w = (ui.available_width() - SCROLL_GUTTER).max(520.0);
        let w_cnt = 72.0_f32;
        let w_cpu = 74.0_f32;
        let w_priv = 90.0_f32;
        let w_ws = 90.0_f32;
        let w_io = 80.0_f32;
        let w_flt = 82.0_f32;
        let w_act = 40.0_f32;
        let fixed = w_cnt + w_cpu + w_priv + w_ws + w_io + w_flt + w_act;
        let w_name = (avail_w - fixed).max(200.0);
        let total_w = fixed + w_name;

        let cur_gsort = extra.group_sort;
        let cur_gdesc = extra.group_sort_desc;
        let mut click_gsort: Option<(GroupSort, bool)> = None;

        egui::ScrollArea::horizontal()
            .id_salt("grouped_hscroll")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    if sort_header_cell(ui, w_name, "   Process Group", cur_gsort == GroupSort::Name, cur_gdesc, false) {
                        click_gsort = Some((GroupSort::Name, false));
                    }
                    if sort_header_cell(ui, w_cnt, "Count", cur_gsort == GroupSort::Count, cur_gdesc, true) {
                        click_gsort = Some((GroupSort::Count, true));
                    }
                    if sort_header_cell(ui, w_cpu, "CPU %", cur_gsort == GroupSort::Cpu, cur_gdesc, true) {
                        click_gsort = Some((GroupSort::Cpu, true));
                    }
                    if sort_header_cell(ui, w_priv, "Priv MB", cur_gsort == GroupSort::PrivateMem, cur_gdesc, true) {
                        click_gsort = Some((GroupSort::PrivateMem, true));
                    }
                    if sort_header_cell(ui, w_ws, "WS MB", cur_gsort == GroupSort::WorkingSet, cur_gdesc, true) {
                        click_gsort = Some((GroupSort::WorkingSet, true));
                    }
                    if sort_header_cell(ui, w_io, "I/O MB/s", cur_gsort == GroupSort::Io, cur_gdesc, true) {
                        click_gsort = Some((GroupSort::Io, true));
                    }
                    if sort_header_cell(ui, w_flt, "Faults/s", cur_gsort == GroupSort::Faults, cur_gdesc, true) {
                        click_gsort = Some((GroupSort::Faults, true));
                    }
                    cell(ui, w_act, 30.0, Align::Center, |ui| { ui.label(""); });
                });
                ui.add_space(2.0);
                ui.separator();

                if summary.is_empty() {
                    if draw_empty_state_action(
                        ui,
                        "No matching process groups",
                        "Try clearing your search filter.",
                        (!filter.is_empty()).then_some("Clear search"),
                    ) {
                        *clear_filter = true;
                    }
                    return;
                }

                if total_groups > cap_groups {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("Showing top {cap_groups} of {total_groups} groups — use search to narrow."))
                            .font(font_regular(11.0))
                            .color(TEXT_MUTED),
                    );
                }

                egui::ScrollArea::vertical()
                    .id_salt("grouped_procs_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let mut visual_row = 0usize;
                        for grp in summary.into_iter().take(cap_groups) {
                            let is_open = extra.expanded_groups.contains(&grp.name);
                            let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(total_w, 36.0), Sense::click());
                            paint_table_row(ui, row_rect, row_resp.hovered(), visual_row);
                            visual_row += 1;

                            if row_resp.clone().on_hover_cursor(CursorIcon::PointingHand).clicked() {
                                if is_open {
                                    extra.expanded_groups.remove(&grp.name);
                                } else {
                                    extra.expanded_groups.insert(grp.name.clone());
                                }
                            }
                            let gname_ctx = grp.name.clone();
                            let first_p = grp.list[0];
                            row_resp.context_menu(|ui| {
                                ui.set_min_width(195.0);
                                if menu_item_icon(ui, Some(MenuIcon::Plus), "Create Rule...", false) {
                                    *action = Some(ProcAction::AddRule(gname_ctx.clone()));
                                    close_any_menu(ui);
                                }
                                if menu_item_icon(ui, Some(MenuIcon::List), "Show in Flat View", false) {
                                    *on_filter_proc = Some(gname_ctx.clone());
                                    close_any_menu(ui);
                                }
                                if menu_item_icon(ui, Some(MenuIcon::List), "Inspect Largest Instance", false) {
                                    *action = Some(ProcAction::Inspect(first_p.pid, first_p.creation_time_100ns, first_p.exe_path.clone()));
                                    close_any_menu(ui);
                                }
                            });

                            let mut row_ui = ui.new_child(
                                egui::UiBuilder::new()
                                    .max_rect(row_rect)
                                    .layout(Layout::left_to_right(Align::Center)),
                            );
                            row_ui.spacing_mut().item_spacing.x = 0.0;

                            cell(&mut row_ui, w_name, 36.0, Align::Min, |ui| {
                                ui.add_space(10.0);
                                let (cr, _) = ui.allocate_exact_size(Vec2::new(14.0, 14.0), Sense::hover());
                                if is_open {
                                    draw_chevron_down(ui.painter(), cr.center(), TEXT_SECONDARY);
                                } else {
                                    draw_chevron_right(ui.painter(), cr.center(), TEXT_SECONDARY);
                                }
                                ui.add_space(6.0);
                                draw_icon_or_gap(ui, icon_cache, grp.exe_path.as_deref());
                                ui.add_space(8.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&grp.display_name)
                                            .font(font_semibold(13.0))
                                            .color(TEXT_PRIMARY),
                                    )
                                    .truncate(),
                                );
                            });
                            cell(&mut row_ui, w_cnt, 36.0, Align::Max, |ui| {
                                ui.add_space(8.0);
                                let col = if grp.cnt >= 20 { STATUS_AMBER } else { TEXT_SECONDARY };
                                fluent_badge(ui, &format!("{}×", grp.cnt), col);
                            });
                            cell(&mut row_ui, w_cpu, 36.0, Align::Max, |ui| {
                                let col = if grp.cpu_pct >= 25.0 {
                                    STATUS_RED
                                } else if grp.cpu_pct >= 10.0 {
                                    STATUS_AMBER
                                } else if grp.cpu_pct > 0.5 {
                                    ACCENT_BLUE
                                } else {
                                    TEXT_SECONDARY
                                };
                                ui.label(RichText::new(format!("{:.1}%  ", grp.cpu_pct)).color(col).font(font_semibold(12.0)));
                            });
                            cell(&mut row_ui, w_priv, 36.0, Align::Max, |ui| {
                                ui.label(RichText::new(format!("{:.1}  ", grp.priv_mb)).color(TEXT_PRIMARY).font(font_regular(12.0)));
                            });
                            cell(&mut row_ui, w_ws, 36.0, Align::Max, |ui| {
                                ui.label(RichText::new(format!("{:.1}  ", grp.ws_mb)).color(TEXT_SECONDARY).font(font_regular(12.0)));
                            });
                            cell(&mut row_ui, w_io, 36.0, Align::Max, |ui| {
                                let txt = if grp.io_mb_s >= 0.01 { format!("{:.2}  ", grp.io_mb_s) } else { "-  ".into() };
                                ui.label(RichText::new(txt).color(TEXT_SECONDARY).font(font_regular(12.0)));
                            });
                            cell(&mut row_ui, w_flt, 36.0, Align::Max, |ui| {
                                let txt = if grp.faults_per_s >= 1.0 { format!("{:.0}  ", grp.faults_per_s) } else { "-  ".into() };
                                ui.label(RichText::new(txt).color(TEXT_SECONDARY).font(font_regular(12.0)));
                            });
                            cell(&mut row_ui, w_act, 36.0, Align::Center, |ui| {
                                three_dot_menu(ui, ("gmenu", &grp.name), |ui| {
                                    if menu_item_icon(ui, Some(MenuIcon::Plus), "Create Rule...", false) {
                                        *action = Some(ProcAction::AddRule(grp.name.clone()));
                                        close_any_menu(ui);
                                    }
                                    if menu_item_icon(ui, Some(MenuIcon::List), "Show in Flat View", false) {
                                        *on_filter_proc = Some(grp.name.clone());
                                        close_any_menu(ui);
                                    }
                                    if menu_item_icon(ui, Some(MenuIcon::List), "Inspect Largest Instance", false) {
                                        *action = Some(ProcAction::Inspect(first_p.pid, first_p.creation_time_100ns, first_p.exe_path.clone()));
                                        close_any_menu(ui);
                                    }
                                });
                            });

                            if is_open {
                                let extra_children = grp.list.len().saturating_sub(40);
                                for p in grp.list.into_iter().take(40) {
                                    let (c_rect, c_resp) = ui.allocate_exact_size(Vec2::new(total_w, 30.0), Sense::click());
                                    let bg = if c_resp.hovered() { ROW_HOVER } else { BG_INPUT };
                                    ui.painter().rect_filled(c_rect, CornerRadius::same(0), bg);
                                    ui.painter().line_segment(
                                        [pos2(c_rect.left() + 26.0, c_rect.top()), pos2(c_rect.left() + 26.0, c_rect.bottom())],
                                        Stroke::new(1.0_f32, BORDER_SUBTLE),
                                    );
                                    ui.painter().line_segment(
                                        [pos2(c_rect.left() + 26.0, c_rect.bottom()), pos2(c_rect.right(), c_rect.bottom())],
                                        Stroke::new(1.0_f32, ROW_DIVIDER),
                                    );
                                    let pid = p.pid;
                                    let ct = p.creation_time_100ns;
                                    let pname = p.name.clone();
                                    let pnorm = p.normalized_name.clone();
                                    let ptitle = p.window_title.clone();
                                    let pexe = p.exe_path.clone();
                                    c_resp.context_menu(|ui| {
                                        ui.set_min_width(210.0);
                                        render_process_menu(ui, pid, ct, &pname, &pnorm, ptitle.as_deref(), pexe.as_deref(), l3_groups, action, true);
                                    });
                                    let mut c_ui = ui.new_child(
                                        egui::UiBuilder::new()
                                            .max_rect(c_rect)
                                            .layout(Layout::left_to_right(Align::Center)),
                                    );
                                    c_ui.spacing_mut().item_spacing.x = 0.0;
                                    cell(&mut c_ui, w_name, 30.0, Align::Min, |ui| {
                                        ui.add_space(40.0);
                                        let label = if let Some(ref t) = p.window_title {
                                            format!("{}  —  {t}", p.name)
                                        } else {
                                            p.name.clone()
                                        };
                                        ui.add(egui::Label::new(RichText::new(label).font(font_regular(12.0)).color(TEXT_SECONDARY)).truncate());
                                    });
                                    cell(&mut c_ui, w_cnt, 30.0, Align::Max, |ui| {
                                        ui.label(RichText::new(format!("{}  ", p.pid)).font(font_regular(11.5)).color(TEXT_MUTED));
                                    });
                                    cell(&mut c_ui, w_cpu, 30.0, Align::Max, |ui| {
                                        ui.label(RichText::new(format!("{:.1}%  ", p.cpu_pct)).font(font_regular(11.5)).color(TEXT_SECONDARY));
                                    });
                                    cell(&mut c_ui, w_priv, 30.0, Align::Max, |ui| {
                                        ui.label(RichText::new(format!("{:.1}  ", p.private_mb)).font(font_regular(11.5)).color(TEXT_SECONDARY));
                                    });
                                    cell(&mut c_ui, w_ws, 30.0, Align::Max, |ui| {
                                        ui.label(RichText::new(format!("{:.1}  ", p.working_set_mb)).font(font_regular(11.5)).color(TEXT_MUTED));
                                    });
                                    cell(&mut c_ui, w_io, 30.0, Align::Max, |ui| {
                                        let txt = if p.io_mb_s >= 0.01 { format!("{:.2}  ", p.io_mb_s) } else { "-  ".into() };
                                        ui.label(RichText::new(txt).font(font_regular(11.5)).color(TEXT_MUTED));
                                    });
                                    cell(&mut c_ui, w_flt, 30.0, Align::Max, |ui| {
                                        let txt = if p.page_faults_per_s >= 1.0 { format!("{:.0}  ", p.page_faults_per_s) } else { "-  ".into() };
                                        ui.label(RichText::new(txt).font(font_regular(11.5)).color(TEXT_MUTED));
                                    });
                                    cell(&mut c_ui, w_act, 30.0, Align::Center, |ui| {
                                        three_dot_menu(ui, ("gcmenu", pid), |ui| {
                                            render_process_menu(ui, pid, ct, &pname, &pnorm, ptitle.as_deref(), pexe.as_deref(), l3_groups, action, false);
                                        });
                                    });
                                }
                                if extra_children > 0 {
                                    ui.horizontal(|ui| {
                                        ui.add_space(40.0);
                                        ui.label(
                                            RichText::new(format!("+{extra_children} more instances (use Flat View search to see all)"))
                                                .font(font_regular(11.0))
                                                .color(TEXT_MUTED),
                                        );
                                    });
                                }
                            }
                        }
                    });
            });
        if let Some((col, default_desc)) = click_gsort {
            if extra.group_sort == col {
                extra.group_sort_desc = !extra.group_sort_desc;
            } else {
                extra.group_sort = col;
                extra.group_sort_desc = default_desc;
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_tree_processes(
    ui: &mut egui::Ui,
    procs: &[ProcessEntry],
    filter: &str,
    _extra: &mut ExtraUiState,
    icon_cache: &mut IconCache,
    l3_groups: &[u8],
    action: &mut Option<ProcAction>,
    clear_filter: &mut bool,
) {
    let fl = filter.to_ascii_lowercase();
    let by_pid: HashMap<u32, &ProcessEntry> = procs.iter().map(|p| (p.pid, p)).collect();
    let mut children: HashMap<u32, Vec<&ProcessEntry>> = HashMap::new();
    let mut roots: Vec<&ProcessEntry> = Vec::new();

    for p in procs {
        let valid_parent = if p.parent_pid != p.pid && p.parent_pid > 0 {
            by_pid
                .get(&p.parent_pid)
                .map(|par| {
                    p.creation_time_100ns == 0
                        || par.creation_time_100ns == 0
                        || p.creation_time_100ns >= par.creation_time_100ns
                })
                .unwrap_or(false)
        } else {
            false
        };
        if valid_parent {
            children.entry(p.parent_pid).or_default().push(p);
        } else {
            roots.push(p);
        }
    }
    roots.sort_by(|a, b| b.private_mb.total_cmp(&a.private_mb));
    for list in children.values_mut() {
        list.sort_by(|a, b| b.private_mb.total_cmp(&a.private_mb));
    }

    let mut flat: Vec<(&ProcessEntry, usize)> = Vec::new();
    let mut visited = HashSet::new();
    let max_nodes = 350usize;

    fn collect<'a>(
        node: &'a ProcessEntry,
        depth: usize,
        children: &HashMap<u32, Vec<&'a ProcessEntry>>,
        fl: &str,
        visited: &mut HashSet<u32>,
        out: &mut Vec<(&'a ProcessEntry, usize)>,
        max_nodes: usize,
    ) {
        if out.len() >= max_nodes || !visited.insert(node.pid) {
            return;
        }
        let matches = fl.is_empty()
            || node.normalized_name.contains(fl)
            || node.pid.to_string().contains(fl)
            || node
                .window_title
                .as_deref()
                .is_some_and(|t| t.to_ascii_lowercase().contains(fl));
        if matches {
            out.push((node, depth));
        }
        if let Some(ch) = children.get(&node.pid) {
            for c in ch {
                collect(c, depth + 1, children, fl, visited, out, max_nodes);
            }
        }
    }
    for r in roots {
        collect(r, 0, &children, &fl, &mut visited, &mut flat, max_nodes);
    }

    fluent_card(ui, |ui| {
        let avail_w = (ui.available_width() - SCROLL_GUTTER).max(520.0);
        let w_pid = 68.0_f32;
        let w_cpu = 74.0_f32;
        let w_priv = 86.0_f32;
        let w_ws = 86.0_f32;
        let w_io = 76.0_f32;
        let w_act = 40.0_f32;
        let fixed = w_pid + w_cpu + w_priv + w_ws + w_io + w_act;
        let w_name = (avail_w - fixed).max(220.0);
        let total_w = fixed + w_name;

        egui::ScrollArea::horizontal()
            .id_salt("tree_hscroll")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    let _ = sort_header_cell(ui, w_name, "   Process Hierarchy", true, false, false);
                    let _ = sort_header_cell(ui, w_pid, "PID", false, false, true);
                    let _ = sort_header_cell(ui, w_cpu, "CPU %", false, true, true);
                    let _ = sort_header_cell(ui, w_priv, "Priv MB", false, true, true);
                    let _ = sort_header_cell(ui, w_ws, "WS MB", false, true, true);
                    let _ = sort_header_cell(ui, w_io, "I/O MB/s", false, true, true);
                    cell(ui, w_act, 30.0, Align::Center, |ui| { ui.label(""); });
                });
                ui.add_space(2.0);
                ui.separator();

                if flat.is_empty() {
                    if draw_empty_state_action(
                        ui,
                        "No matching processes",
                        "Try clearing your search filter.",
                        (!filter.is_empty()).then_some("Clear search"),
                    ) {
                        *clear_filter = true;
                    }
                    return;
                }

                let capped = flat.len() >= max_nodes;
                egui::ScrollArea::vertical()
                    .id_salt("tree_procs_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for (i, (p, depth)) in flat.into_iter().enumerate() {
                            let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(total_w, 32.0), Sense::click());
                            paint_table_row(ui, row_rect, row_resp.hovered(), i);

                            let pid = p.pid;
                            let ct = p.creation_time_100ns;
                            let name = p.name.clone();
                            let norm = p.normalized_name.clone();
                            let wtitle = p.window_title.clone();
                            let exe = p.exe_path.clone();

                            row_resp.context_menu(|ui| {
                                ui.set_min_width(210.0);
                                render_process_menu(ui, pid, ct, &name, &norm, wtitle.as_deref(), exe.as_deref(), l3_groups, action, true);
                            });

                            let mut row_ui = ui.new_child(
                                egui::UiBuilder::new()
                                    .max_rect(row_rect)
                                    .layout(Layout::left_to_right(Align::Center)),
                            );
                            row_ui.spacing_mut().item_spacing.x = 0.0;

                            cell(&mut row_ui, w_name, 32.0, Align::Min, |ui| {
                                let indent = (depth.min(8) as f32) * 16.0;
                                // Subtle vertical guide ticks for nested levels
                                for g in 0..depth.min(8) {
                                    let gx = row_rect.left() + 14.0 + (g as f32) * 16.0;
                                    ui.painter().line_segment(
                                        [pos2(gx, row_rect.top()), pos2(gx, row_rect.bottom())],
                                        Stroke::new(1.0_f32, BORDER_SUBTLE),
                                    );
                                }
                                if depth > 0 {
                                    let gx = row_rect.left() + 14.0 + ((depth.min(8) - 1) as f32) * 16.0;
                                    ui.painter().line_segment(
                                        [pos2(gx, row_rect.center().y), pos2(gx + 10.0, row_rect.center().y)],
                                        Stroke::new(1.0_f32, BORDER_SUBTLE),
                                    );
                                }
                                ui.add_space(10.0 + indent);
                                draw_icon_or_gap(ui, icon_cache, p.exe_path.as_deref());
                                ui.add_space(7.0);
                                let lbl_col = if depth == 0 { TEXT_PRIMARY } else { TEXT_SECONDARY };
                                let lbl_font = if depth == 0 { font_semibold(12.5) } else { font_regular(12.5) };
                                ui.add(egui::Label::new(RichText::new(&p.name).font(lbl_font).color(lbl_col)).truncate());
                            });
                            cell(&mut row_ui, w_pid, 32.0, Align::Max, |ui| {
                                ui.label(RichText::new(format!("{}  ", p.pid)).font(font_regular(11.5)).color(TEXT_MUTED));
                            });
                            cell(&mut row_ui, w_cpu, 32.0, Align::Max, |ui| {
                                let col = if p.cpu_pct >= 25.0 {
                                    STATUS_RED
                                } else if p.cpu_pct >= 10.0 {
                                    STATUS_AMBER
                                } else if p.cpu_pct > 0.5 {
                                    ACCENT_BLUE
                                } else {
                                    TEXT_SECONDARY
                                };
                                ui.label(RichText::new(format!("{:.1}%  ", p.cpu_pct)).font(font_semibold(11.5)).color(col));
                            });
                            cell(&mut row_ui, w_priv, 32.0, Align::Max, |ui| {
                                ui.label(RichText::new(format!("{:.1}  ", p.private_mb)).font(font_regular(11.5)).color(TEXT_PRIMARY));
                            });
                            cell(&mut row_ui, w_ws, 32.0, Align::Max, |ui| {
                                ui.label(RichText::new(format!("{:.1}  ", p.working_set_mb)).font(font_regular(11.5)).color(TEXT_SECONDARY));
                            });
                            cell(&mut row_ui, w_io, 32.0, Align::Max, |ui| {
                                let txt = if p.io_mb_s >= 0.01 { format!("{:.2}  ", p.io_mb_s) } else { "-  ".into() };
                                ui.label(RichText::new(txt).font(font_regular(11.5)).color(TEXT_SECONDARY));
                            });
                            cell(&mut row_ui, w_act, 32.0, Align::Center, |ui| {
                                three_dot_menu(ui, ("tmenu", pid), |ui| {
                                    render_process_menu(ui, pid, ct, &name, &norm, wtitle.as_deref(), exe.as_deref(), l3_groups, action, false);
                                });
                            });
                        }
                        if capped {
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(format!("Display capped at {max_nodes} nodes — use search to filter."))
                                    .font(font_regular(11.0))
                                    .color(TEXT_MUTED),
                            );
                        }
                    });
            });
    });
}

pub(crate) fn draw_inspector_window(ctx: &egui::Context, extra: &mut ExtraUiState) {
    if !extra.inspector_open {
        return;
    }
    let open = fluent_modal(
        ctx,
        "proc_inspector_modal",
        "Process Inspector",
        760.0,
        540.0,
        |ui, _w| {
            if extra.inspector_loading {
                draw_empty_state(ui, "Inspecting process...", "Collecting threads, loaded DLLs, Authenticode signature, SHA-256, and sockets.");
                return;
            }
            let Some(ref d) = extra.inspector_data else {
                draw_empty_state(ui, "No inspection data available", "The process may have exited or denied access.");
                return;
            };
            ui.horizontal(|ui| {
                fluent_segmented(
                    ui,
                    &mut extra.inspector_tab,
                    &[
                        ("Overview", InspectorTab::Overview),
                        ("Network", InspectorTab::Network),
                        ("Threads", InspectorTab::Threads),
                        ("Modules", InspectorTab::Modules),
                    ],
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let sig_col = if crate::inspector::is_valid_signature(&d.signature) {
                        STATUS_GREEN
                    } else if d.signature.eq_ignore_ascii_case("unsigned") {
                        STATUS_AMBER
                    } else {
                        STATUS_RED
                    };
                    fluent_badge(ui, &d.signature, sig_col);
                    fluent_badge(ui, &format!("PID {}", d.pid), ACCENT_BLUE);
                });
            });
            ui.add_space(10.0);

            match extra.inspector_tab {
                InspectorTab::Overview => {
                    let kv_row = |ui: &mut egui::Ui, label: &str, value: &str, copyable: bool| {
                        egui::Frame::new()
                            .fill(BG_INPUT)
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.add_sized(
                                        [105.0, 18.0],
                                        egui::Label::new(RichText::new(label).font(font_semibold(11.5)).color(TEXT_SECONDARY)),
                                    );
                                    ui.add(egui::Label::new(RichText::new(value).font(font_regular(12.0)).color(TEXT_PRIMARY)).wrap());
                                    if copyable {
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if secondary_btn(ui, "Copy") {
                                                ctx.copy_text(value.to_string());
                                            }
                                        });
                                    }
                                });
                            });
                        ui.add_space(6.0);
                    };
                    kv_row(ui, "Executable", d.exe_path.as_deref().unwrap_or("Unavailable"), d.exe_path.is_some());
                    kv_row(ui, "SHA-256", d.sha256.as_deref().unwrap_or("Unavailable"), d.sha256.is_some());
                    kv_row(ui, "Command Line", d.command_line.as_deref().unwrap_or("Unavailable"), d.command_line.is_some());
                    kv_row(
                        ui,
                        "Summary",
                        &format!("{} threads  ·  {} loaded modules  ·  {} sockets", d.threads.len(), d.modules.len(), d.connections.len()),
                        false,
                    );
                    if let Some(ref n) = d.note {
                        ui.label(RichText::new(n).font(font_regular(12.0)).color(STATUS_AMBER));
                    }
                }
                InspectorTab::Network => {
                    if d.connections.is_empty() {
                        draw_empty_state(ui, "No active network sockets", "");
                    } else {
                        for (i, c) in d.connections.iter().enumerate() {
                            let (r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::hover());
                            paint_table_row(ui, r, resp.hovered(), i);
                            let mut ru = ui.new_child(egui::UiBuilder::new().max_rect(r).layout(Layout::left_to_right(Align::Center)));
                            cell(&mut ru, 64.0, 30.0, Align::Min, |ui| {
                                ui.add_space(6.0);
                                fluent_badge(ui, &c.proto, ACCENT_BLUE);
                            });
                            cell(&mut ru, 185.0, 30.0, Align::Min, |ui| {
                                ui.label(RichText::new(format!("{}:{}", c.local_addr, c.local_port)).font(font_regular(12.0)));
                            });
                            cell(&mut ru, 220.0, 30.0, Align::Min, |ui| {
                                ui.label(RichText::new(format!("{}:{}", c.remote_addr, c.remote_port)).font(font_regular(12.0)).color(TEXT_SECONDARY));
                            });
                            ui.label(RichText::new(c.state).font(font_regular(11.5)).color(TEXT_MUTED));
                        }
                    }
                }
                InspectorTab::Threads => {
                    if d.threads.is_empty() {
                        draw_empty_state(ui, "No thread information available", "");
                    } else {
                        for (i, t) in d.threads.iter().take(200).enumerate() {
                            let (r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 28.0), Sense::hover());
                            paint_table_row(ui, r, resp.hovered(), i);
                            let mut ru = ui.new_child(egui::UiBuilder::new().max_rect(r).layout(Layout::left_to_right(Align::Center)));
                            cell(&mut ru, 120.0, 28.0, Align::Min, |ui| {
                                ui.add_space(8.0);
                                ui.label(RichText::new(format!("TID {}", t.tid)).font(font_semibold(12.0)));
                            });
                            ui.label(RichText::new(format!("Base priority {}", t.base_priority)).font(font_regular(12.0)).color(TEXT_SECONDARY));
                        }
                    }
                }
                InspectorTab::Modules => {
                    if d.modules.is_empty() {
                        draw_empty_state(ui, "No module list available", "Elevated rights may be required to inspect protected processes.");
                    } else {
                        for (i, m) in d.modules.iter().enumerate() {
                            let (r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 28.0), Sense::hover());
                            paint_table_row(ui, r, resp.hovered(), i);
                            let mut ru = ui.new_child(egui::UiBuilder::new().max_rect(r).layout(Layout::left_to_right(Align::Center)));
                            cell(&mut ru, 180.0, 28.0, Align::Min, |ui| {
                                ui.add_space(8.0);
                                ui.add(egui::Label::new(RichText::new(&m.name).font(font_semibold(12.0))).truncate());
                            });
                            cell(&mut ru, 78.0, 28.0, Align::Max, |ui| {
                                ui.label(RichText::new(format!("{} KB  ", m.size_kb)).font(font_regular(11.5)).color(TEXT_SECONDARY));
                            });
                            ui.add(egui::Label::new(RichText::new(&m.path).font(font_regular(11.5)).color(TEXT_MUTED)).truncate());
                        }
                    }
                }
            }
        },
        |ui| {
            if secondary_btn(ui, "Close") {
                extra.inspector_open = false;
            }
        },
    );
    if !open {
        extra.inspector_open = false;
    }
}

pub(crate) fn draw_handles_window(
    ctx: &egui::Context,
    extra: &mut ExtraUiState,
    procs: &[ProcessEntry],
    tx: std::sync::mpsc::Sender<BgResult>,
    status_line: &mut String,
) {
    if !extra.handles_open {
        return;
    }
    let mut close_handles_modal = false;
    let open = fluent_modal(
        ctx,
        "handles_finder_modal",
        "Find Locked File / Open Handles (Ctrl+F)",
        780.0,
        480.0,
        |ui, _w| {
            ui.horizontal(|ui| {
                fluent_search_box(
                    ui,
                    &mut extra.handles_query,
                    "File name or partial path (e.g. lock, .dll, game.log)...",
                    480.0,
                );
                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter))
                    && !extra.handles_busy
                    && extra.handles_query.len() >= 2;
                let clicked = primary_btn(ui, if extra.handles_busy { "Searching..." } else { "Search" });
                if (clicked || enter) && !extra.handles_busy && extra.handles_query.trim().len() >= 2 {
                    spawn_handle_search(extra.handles_query.clone(), procs, extra, tx.clone(), ctx);
                }
            });
            ui.add_space(8.0);
            if extra.handles_busy {
                draw_empty_state(ui, "Scanning open disk handles...", "Timeout-protected lookup (capped at 6s).");
                return;
            }
            if let Some(ref e) = extra.handles_err {
                ui.label(RichText::new(e).font(font_regular(12.5)).color(STATUS_RED));
                return;
            }
            if extra.handles_results.is_empty() {
                draw_empty_state(ui, "No matching disk handles", "Enter at least 2 characters and press Search.");
                return;
            }
            let total_w = ui.available_width().max(480.0);
            let w_proc = 150.0_f32;
            let w_pid = 60.0_f32;
            let w_hv = 76.0_f32;
            let w_btn = 104.0_f32;
            let w_path = (total_w - w_proc - w_pid - w_hv - w_btn).max(160.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                let _ = sort_header_cell(ui, w_proc, "Process", false, false, false);
                let _ = sort_header_cell(ui, w_pid, "PID", false, false, true);
                let _ = sort_header_cell(ui, w_hv, "Handle", false, false, true);
                let _ = sort_header_cell(ui, w_path, "Path", false, false, false);
                cell(ui, w_btn, 30.0, Align::Center, |ui| { ui.label(""); });
            });
            ui.separator();
            for (i, h) in extra.handles_results.iter().enumerate() {
                let (r, resp) = ui.allocate_exact_size(Vec2::new(total_w, 34.0), Sense::hover());
                paint_table_row(ui, r, resp.hovered(), i);
                let mut ru = ui.new_child(egui::UiBuilder::new().max_rect(r).layout(Layout::left_to_right(Align::Center)));
                ru.spacing_mut().item_spacing.x = 0.0;
                cell(&mut ru, w_proc, 34.0, Align::Min, |ui| {
                    ui.add_space(6.0);
                    ui.add(egui::Label::new(RichText::new(&h.process_name).font(font_semibold(12.0))).truncate());
                });
                cell(&mut ru, w_pid, 34.0, Align::Max, |ui| {
                    ui.label(RichText::new(format!("{}  ", h.pid)).font(font_regular(11.5)).color(TEXT_SECONDARY));
                });
                cell(&mut ru, w_hv, 34.0, Align::Max, |ui| {
                    ui.label(RichText::new(format!("0x{:X}  ", h.handle_value)).font(font_regular(11.5)).color(TEXT_MUTED));
                });
                cell(&mut ru, w_path, 34.0, Align::Min, |ui| {
                    ui.add_space(6.0);
                    ui.add(egui::Label::new(RichText::new(&h.display_path).font(font_regular(11.5)).color(TEXT_SECONDARY)).truncate())
                        .on_hover_text(&h.display_path);
                });
                cell(&mut ru, w_btn, 34.0, Align::Center, |ui| {
                    if danger_btn(ui, "Close") {
                        extra.handles_confirm_close = Some((
                            h.pid,
                            h.creation_time_100ns,
                            h.handle_value,
                            h.display_path.clone(),
                        ));
                    }
                });
            }
        },
        |ui| {
            if secondary_btn(ui, "Close") {
                close_handles_modal = true;
            }
        },
    );
    if close_handles_modal {
        extra.handles_open = false;
    }

    if let Some((pid, ct, hv, path)) = extra.handles_confirm_close.clone() {
        let mut keep = true;
        let not_closed = fluent_modal_layer(
            ctx,
            "handles_confirm_close",
            "Confirm Close Handle",
            480.0,
            240.0,
            egui::Order::Tooltip,
            |ui, _w| {
                ui.label(RichText::new(format!("Forcibly close handle 0x{hv:X} in PID {pid}?")).font(font_semibold(13.0)));
                ui.add_space(6.0);
                ui.label(RichText::new(&path).font(font_regular(12.0)).color(TEXT_SECONDARY));
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Closing an active file handle can crash the target application or corrupt pending writes.")
                        .font(font_regular(12.0))
                        .color(STATUS_AMBER),
                );
            },
            |ui| {
                if danger_btn(ui, "Close Handle") {
                    let tx2 = tx.clone();
                    let ctx2 = ctx.clone();
                    let path_check = path.clone();
                    *status_line = format!("Closing handle 0x{hv:X} in PID {pid}...");
                    std::thread::spawn(move || {
                        let msg = match close_remote_handle(pid, ct, hv, Some(&path_check)) {
                            Ok(()) => format!("Closed handle 0x{hv:X} in PID {pid} — rescan to confirm"),
                            Err(e) => format!("Close handle failed: {e}"),
                        };
                        let _ = tx2.send(BgResult::ActionMsg(msg, ""));
                        ctx2.request_repaint();
                    });
                    keep = false;
                }
                if secondary_btn(ui, "Cancel") {
                    keep = false;
                }
            },
        );
        if !keep || !not_closed {
            extra.handles_confirm_close = None;
        }
    }

    if !open {
        extra.handles_open = false;
    }
}

fn spawn_net_load(
    procs: &[ProcessEntry],
    extra: &mut ExtraUiState,
    tx: std::sync::mpsc::Sender<BgResult>,
    ctx: &egui::Context,
) {
    if extra.net_loading {
        return;
    }
    extra.net_loading = true;
    let map = build_pid_name_map(procs);
    let ctx_bg = ctx.clone();
    std::thread::spawn(move || {
        let list = list_connections(&map);
        let _ = tx.send(BgResult::NetLoaded(list));
        ctx_bg.request_repaint();
    });
}

pub(crate) fn draw_network_tab(
    ui: &mut egui::Ui,
    extra: &mut ExtraUiState,
    procs: &[ProcessEntry],
    icon_cache: &mut IconCache,
    tx: std::sync::mpsc::Sender<BgResult>,
    status_line: &mut String,
) {
    if !extra.net_loaded && !extra.net_loading {
        spawn_net_load(procs, extra, tx.clone(), ui.ctx());
    }
    page_header(
        ui,
        "Network Connections",
        "Active TCP & UDP connections mapped to each app (zero WMI)",
    );
    ui.horizontal(|ui| {
        fluent_search_box(ui, &mut extra.net_filter, "Filter by process, IP, port, or state...", 300.0);
        ui.add_space(6.0);
        fluent_segmented(
            ui,
            &mut extra.net_proto_filter,
            &[("All", ""), ("TCP", "TCP"), ("UDP", "UDP")],
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if !extra.net_loading && secondary_btn(ui, "Refresh") {
                spawn_net_load(procs, extra, tx.clone(), ui.ctx());
            }
            ui.label(
                RichText::new(if extra.net_loading {
                    "Loading...".into()
                } else {
                    format!("{} sockets", extra.net_connections.len())
                })
                .font(font_regular(12.5))
                .color(TEXT_SECONDARY),
            );
        });
    });
    ui.add_space(10.0);

    let pid_exe: HashMap<u32, &str> = procs
        .iter()
        .filter_map(|p| p.exe_path.as_deref().map(|e| (p.pid, e)))
        .collect();
    let fl = extra.net_filter.to_ascii_lowercase();
    let mut matched: Vec<&NetConnection> = extra
        .net_connections
        .iter()
        .filter(|c| {
            (extra.net_proto_filter.is_empty() || c.proto.starts_with(extra.net_proto_filter))
                && (fl.is_empty()
                    || c.process_name.to_ascii_lowercase().contains(&fl)
                    || c.local_addr.contains(&fl)
                    || c.remote_addr.contains(&fl)
                    || c.local_port.to_string().contains(&fl)
                    || c.remote_port.to_string().contains(&fl)
                    || c.state.to_ascii_lowercase().contains(&fl))
        })
        .collect();

    let desc = extra.net_sort_desc;
    matched.sort_by(|a, b| {
        let ord = match extra.net_sort {
            NetSort::Process => a.process_name.to_ascii_lowercase().cmp(&b.process_name.to_ascii_lowercase()),
            NetSort::Proto => a.proto.cmp(&b.proto),
            NetSort::Pid => a.pid.cmp(&b.pid),
            NetSort::Local => (a.local_addr.as_str(), a.local_port).cmp(&(b.local_addr.as_str(), b.local_port)),
            NetSort::Remote => (a.remote_addr.as_str(), a.remote_port).cmp(&(b.remote_addr.as_str(), b.remote_port)),
            NetSort::State => a.state.cmp(&b.state),
        };
        if desc { ord.reverse() } else { ord }
    });
    let total = matched.len();

    fluent_card(ui, |ui| {
        let avail_w = (ui.available_width() - SCROLL_GUTTER).max(520.0);
        let w_proto = 70.0_f32;
        let w_proc = 180.0_f32;
        let w_pid = 64.0_f32;
        let w_state = 112.0_f32;
        let w_act = 44.0_f32;
        let rem = (avail_w - w_proto - w_proc - w_pid - w_state - w_act).max(240.0);
        let w_local = rem * 0.48;
        let w_remote = rem * 0.52;
        let total_w = w_proto + w_proc + w_pid + w_local + w_remote + w_state + w_act;

        let cur_nsort = extra.net_sort;
        let cur_ndesc = extra.net_sort_desc;
        let mut click_nsort: Option<NetSort> = None;

        egui::ScrollArea::horizontal()
            .id_salt("net_hscroll")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    if sort_header_cell(ui, w_proto, "  Proto", cur_nsort == NetSort::Proto, cur_ndesc, false) {
                        click_nsort = Some(NetSort::Proto);
                    }
                    if sort_header_cell(ui, w_proc, "Process", cur_nsort == NetSort::Process, cur_ndesc, false) {
                        click_nsort = Some(NetSort::Process);
                    }
                    if sort_header_cell(ui, w_pid, "PID", cur_nsort == NetSort::Pid, cur_ndesc, true) {
                        click_nsort = Some(NetSort::Pid);
                    }
                    if sort_header_cell(ui, w_local, "  Local Endpoint", cur_nsort == NetSort::Local, cur_ndesc, false) {
                        click_nsort = Some(NetSort::Local);
                    }
                    if sort_header_cell(ui, w_remote, "Remote Endpoint", cur_nsort == NetSort::Remote, cur_ndesc, false) {
                        click_nsort = Some(NetSort::Remote);
                    }
                    if sort_header_cell(ui, w_state, "State", cur_nsort == NetSort::State, cur_ndesc, false) {
                        click_nsort = Some(NetSort::State);
                    }
                    cell(ui, w_act, 30.0, Align::Center, |ui| { ui.label(""); });
                });
                ui.add_space(2.0);
                ui.separator();

                if extra.net_loading && matched.is_empty() {
                    draw_empty_state(ui, "Loading active sockets...", "");
                    return;
                }
                if matched.is_empty() {
                    let has_filter = !extra.net_filter.is_empty() || !extra.net_proto_filter.is_empty();
                    if draw_empty_state_action(
                        ui,
                        "No matching network connections",
                        "Try changing the protocol filter or search query.",
                        has_filter.then_some("Clear filters"),
                    ) {
                        extra.net_filter.clear();
                        extra.net_proto_filter = "";
                    }
                    return;
                }
                if total > 400 {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("Showing 400 of {total} sockets — use search to filter."))
                            .font(font_regular(11.0))
                            .color(TEXT_MUTED),
                    );
                }

                egui::ScrollArea::vertical()
                    .id_salt("net_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for (i, c) in matched.into_iter().take(400).enumerate() {
                            let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(total_w, 34.0), Sense::click());
                            paint_table_row(ui, row_rect, row_resp.hovered(), i);

                            let c_clone = c.clone();
                            row_resp.context_menu(|ui| {
                                ui.set_min_width(195.0);
                                let remote = format!("{}:{}", c_clone.remote_addr, c_clone.remote_port);
                                if menu_item_icon(ui, Some(MenuIcon::Copy), "Copy Remote Endpoint", false) {
                                    ui.ctx().copy_text(remote);
                                    close_any_menu(ui);
                                }
                                if menu_item_icon(ui, Some(MenuIcon::Copy), "Copy PID", false) {
                                    ui.ctx().copy_text(c_clone.pid.to_string());
                                    close_any_menu(ui);
                                }
                                if c_clone.is_tcp_v4_closeable {
                                    ui.separator();
                                    if menu_item_icon(ui, Some(MenuIcon::Trash), "Close Socket", true) {
                                        extra.net_confirm_close = Some(c_clone.clone());
                                        close_any_menu(ui);
                                    }
                                }
                            });

                            let mut ru = ui.new_child(egui::UiBuilder::new().max_rect(row_rect).layout(Layout::left_to_right(Align::Center)));
                            ru.spacing_mut().item_spacing.x = 0.0;

                            cell(&mut ru, w_proto, 34.0, Align::Min, |ui| {
                                ui.add_space(8.0);
                                let col = if c.proto.starts_with("TCP") { ACCENT_BLUE } else { TEXT_SECONDARY };
                                fluent_badge(ui, &c.proto, col);
                            });
                            cell(&mut ru, w_proc, 34.0, Align::Min, |ui| {
                                draw_icon_or_gap(ui, icon_cache, pid_exe.get(&c.pid).copied());
                                ui.add_space(7.0);
                                ui.add(egui::Label::new(RichText::new(&c.process_name).font(font_regular(12.5)).color(TEXT_PRIMARY)).truncate());
                            });
                            cell(&mut ru, w_pid, 34.0, Align::Max, |ui| {
                                ui.label(RichText::new(format!("{}  ", c.pid)).font(font_regular(12.0)).color(TEXT_SECONDARY));
                            });
                            cell(&mut ru, w_local, 34.0, Align::Min, |ui| {
                                ui.add_space(8.0);
                                ui.add(egui::Label::new(RichText::new(format!("{}:{}", c.local_addr, c.local_port)).font(font_regular(12.0)).color(TEXT_PRIMARY)).truncate());
                            });
                            cell(&mut ru, w_remote, 34.0, Align::Min, |ui| {
                                let ep = if c.remote_addr.contains(':') && !c.remote_addr.starts_with('[') {
                                    format!("[{}]:{}", c.remote_addr, c.remote_port)
                                } else {
                                    format!("{}:{}", c.remote_addr, c.remote_port)
                                };
                                ui.add(egui::Label::new(RichText::new(ep).font(font_regular(12.0)).color(TEXT_SECONDARY)).truncate());
                            });
                            cell(&mut ru, w_state, 34.0, Align::Min, |ui| {
                                let col = match c.state {
                                    "ESTABLISHED" => STATUS_GREEN,
                                    "LISTEN" | "LISTENING" => ACCENT_BLUE,
                                    "TIME_WAIT" | "CLOSE_WAIT" => STATUS_AMBER,
                                    _ => TEXT_MUTED,
                                };
                                fluent_badge(ui, c.state, col);
                            });
                            cell(&mut ru, w_act, 34.0, Align::Center, |ui| {
                                three_dot_menu(ui, ("netmenu", i, c.pid, c.local_port), |ui| {
                                    let remote = if c.remote_addr.contains(':') && !c.remote_addr.starts_with('[') {
                                        format!("[{}]:{}", c.remote_addr, c.remote_port)
                                    } else {
                                        format!("{}:{}", c.remote_addr, c.remote_port)
                                    };
                                    if menu_item_icon(ui, Some(MenuIcon::Copy), "Copy Remote Endpoint", false) {
                                        ui.ctx().copy_text(remote);
                                        close_any_menu(ui);
                                    }
                                    if menu_item_icon(ui, Some(MenuIcon::Copy), "Copy PID", false) {
                                        ui.ctx().copy_text(c.pid.to_string());
                                        close_any_menu(ui);
                                    }
                                    if c.is_tcp_v4_closeable {
                                        ui.separator();
                                        if menu_item_icon(ui, Some(MenuIcon::Trash), "Close Socket", true) {
                                            extra.net_confirm_close = Some(c.clone());
                                            close_any_menu(ui);
                                        }
                                    }
                                });
                            });
                        }
                    });
            });
        if let Some(col) = click_nsort {
            if extra.net_sort == col {
                extra.net_sort_desc = !extra.net_sort_desc;
            } else {
                extra.net_sort = col;
                extra.net_sort_desc = false;
            }
        }
    });

    if let Some(conn) = extra.net_confirm_close.clone() {
        let mut keep = true;
        let conn_for_thread = conn.clone();
        let not_closed = fluent_modal(
            ui.ctx(),
            "net_confirm_close",
            "Close TCP Connection",
            460.0,
            220.0,
            |ui, _w| {
                ui.label(
                    RichText::new(format!("Close {} connection for {} (PID {})?", conn.proto, conn.process_name, conn.pid))
                        .font(font_semibold(13.0)),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!("{}:{}  ->  {}:{}", conn.local_addr, conn.local_port, conn.remote_addr, conn.remote_port))
                        .font(font_regular(12.0))
                        .color(TEXT_SECONDARY),
                );
            },
            |ui| {
                if danger_btn(ui, "Close Socket") {
                    let tx2 = tx.clone();
                    let ctx2 = ui.ctx().clone();
                    let c_bg = conn_for_thread.clone();
                    *status_line = format!("Closing TCP socket for PID {}...", c_bg.pid);
                    std::thread::spawn(move || {
                        let msg = match close_tcp_connection(&c_bg) {
                            Ok(()) => format!("Closed TCP socket for PID {}", c_bg.pid),
                            Err(e) => format!("Close socket error: {e}"),
                        };
                        let _ = tx2.send(BgResult::ActionMsg(msg, "net"));
                        ctx2.request_repaint();
                    });
                    keep = false;
                }
                if secondary_btn(ui, "Cancel") {
                    keep = false;
                }
            },
        );
        if !keep || !not_closed {
            extra.net_confirm_close = None;
        }
    }
}

fn spawn_svc_load(
    extra: &mut ExtraUiState,
    tx: std::sync::mpsc::Sender<BgResult>,
    ctx: &egui::Context,
) {
    if extra.svc_loading {
        return;
    }
    extra.svc_loading = true;
    let ctx_bg = ctx.clone();
    std::thread::spawn(move || {
        let res = list_services().map_err(|e| e.to_string());
        let _ = tx.send(BgResult::ServicesLoaded(res));
        ctx_bg.request_repaint();
    });
}

fn spawn_svc_start(name: String, tx: std::sync::mpsc::Sender<BgResult>, ctx: &egui::Context, status_line: &mut String) {
    *status_line = format!("Starting service {name}...");
    let ctx2 = ctx.clone();
    std::thread::spawn(move || {
        let msg = match start_service(&name) {
            Ok(()) => format!("Started service {name}"),
            Err(e) => format!("Start service error: {e}"),
        };
        let _ = tx.send(BgResult::ActionMsg(msg, "svc"));
        ctx2.request_repaint();
    });
}

fn spawn_svc_set_start(name: String, st: ServiceStartType, tx: std::sync::mpsc::Sender<BgResult>, ctx: &egui::Context, status_line: &mut String) {
    *status_line = format!("Updating {name} -> {}...", st.label());
    let ctx2 = ctx.clone();
    std::thread::spawn(move || {
        let msg = match set_service_start_type(&name, st) {
            Ok(()) => format!("Set {name} startup -> {}", st.label()),
            Err(e) => format!("Service config error: {e}"),
        };
        let _ = tx.send(BgResult::ActionMsg(msg, "svc"));
        ctx2.request_repaint();
    });
}

pub(crate) fn draw_services_tab(
    ui: &mut egui::Ui,
    extra: &mut ExtraUiState,
    tx: std::sync::mpsc::Sender<BgResult>,
    status_line: &mut String,
) {
    if !extra.svc_loaded && !extra.svc_loading {
        spawn_svc_load(extra, tx.clone(), ui.ctx());
    }
    page_header(
        ui,
        "Services",
        "Zero-WMI Windows Services Manager — critical OS services are protected from stop, disable, or manual downgrade",
    );
    ui.horizontal(|ui| {
        fluent_search_box(ui, &mut extra.svc_filter, "Filter by display name, service name, or state...", 320.0);
        ui.add_space(6.0);
        fluent_segmented(
            ui,
            &mut extra.svc_state_filter,
            &[("All", ""), ("Running", "Running"), ("Stopped", "Stopped")],
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if !extra.svc_loading && secondary_btn(ui, "Refresh") {
                spawn_svc_load(extra, tx.clone(), ui.ctx());
            }
            ui.label(
                RichText::new(if extra.svc_loading {
                    "Loading...".into()
                } else {
                    format!("{} services", extra.services.len())
                })
                .font(font_regular(12.5))
                .color(TEXT_SECONDARY),
            );
        });
    });
    if let Some(ref e) = extra.svc_err {
        ui.add_space(6.0);
        ui.label(RichText::new(format!("Service scan error: {e}")).font(font_regular(12.5)).color(STATUS_RED));
    }
    ui.add_space(10.0);

    let fl = extra.svc_filter.to_ascii_lowercase();
    let mut matched: Vec<&ServiceEntry> = extra
        .services
        .iter()
        .filter(|s| {
            (extra.svc_state_filter.is_empty() || s.state.eq_ignore_ascii_case(extra.svc_state_filter))
                && (fl.is_empty()
                    || s.name.to_ascii_lowercase().contains(&fl)
                    || s.display_name.to_ascii_lowercase().contains(&fl)
                    || s.state.to_ascii_lowercase().contains(&fl))
        })
        .collect();

    let desc = extra.svc_sort_desc;
    matched.sort_by(|a, b| {
        let ord = match extra.svc_sort {
            SvcSort::State => a.state.cmp(&b.state),
            SvcSort::DisplayName => a.display_name.to_ascii_lowercase().cmp(&b.display_name.to_ascii_lowercase()),
            SvcSort::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
            SvcSort::StartType => a.start_type.label().cmp(b.start_type.label()),
        };
        if desc { ord.reverse() } else { ord }
    });
    let total = matched.len();

    fluent_card(ui, |ui| {
        let avail_w = (ui.available_width() - SCROLL_GUTTER).max(520.0);
        let w_state = 96.0_f32;
        let w_name = 190.0_f32;
        let w_start = 104.0_f32;
        let w_prot = 88.0_f32;
        let w_act = 44.0_f32;
        let w_disp = (avail_w - w_state - w_name - w_start - w_prot - w_act).max(200.0);
        let total_w = w_state + w_disp + w_name + w_start + w_prot + w_act;

        let cur_ssort = extra.svc_sort;
        let cur_sdesc = extra.svc_sort_desc;
        let mut click_ssort: Option<SvcSort> = None;

        egui::ScrollArea::horizontal()
            .id_salt("svc_hscroll")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    if sort_header_cell(ui, w_state, "  State", cur_ssort == SvcSort::State, cur_sdesc, false) {
                        click_ssort = Some(SvcSort::State);
                    }
                    if sort_header_cell(ui, w_disp, "Display Name", cur_ssort == SvcSort::DisplayName, cur_sdesc, false) {
                        click_ssort = Some(SvcSort::DisplayName);
                    }
                    if sort_header_cell(ui, w_name, "Service Name", cur_ssort == SvcSort::Name, cur_sdesc, false) {
                        click_ssort = Some(SvcSort::Name);
                    }
                    if sort_header_cell(ui, w_start, "Startup", cur_ssort == SvcSort::StartType, cur_sdesc, false) {
                        click_ssort = Some(SvcSort::StartType);
                    }
                    let _ = sort_header_cell(ui, w_prot, "Safety", false, false, false);
                    cell(ui, w_act, 30.0, Align::Center, |ui| { ui.label(""); });
                });
                ui.add_space(2.0);
                ui.separator();

                if extra.svc_loading && matched.is_empty() {
                    draw_empty_state(ui, "Loading Windows services...", "");
                    return;
                }
                if matched.is_empty() {
                    let has_filter = !extra.svc_filter.is_empty() || !extra.svc_state_filter.is_empty();
                    if draw_empty_state_action(
                        ui,
                        "No matching services",
                        "Try adjusting your filter or search.",
                        has_filter.then_some("Clear filters"),
                    ) {
                        extra.svc_filter.clear();
                        extra.svc_state_filter = "";
                    }
                    return;
                }
                if total > 350 {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("Showing 350 of {total} services — use search to filter."))
                            .font(font_regular(11.0))
                            .color(TEXT_MUTED),
                    );
                }

                egui::ScrollArea::vertical()
                    .id_salt("svc_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let render_svc_menu = |ui: &mut egui::Ui, s: &ServiceEntry, ctx: &egui::Context, status_line: &mut String, confirm: &mut Option<ServiceEntry>| {
                            if menu_item_icon(ui, Some(MenuIcon::Copy), "Copy Service Name", false) {
                                ctx.copy_text(s.name.clone());
                                close_any_menu(ui);
                            }
                            if s.critical {
                                return;
                            }
                            ui.separator();
                            if s.state == "Running" {
                                if menu_item_icon(ui, Some(MenuIcon::Trash), "Stop Service", true) {
                                    *confirm = Some(s.clone());
                                    close_any_menu(ui);
                                }
                            } else if menu_item_icon(ui, Some(MenuIcon::Power), "Start Service", false) {
                                spawn_svc_start(s.name.clone(), tx.clone(), ctx, status_line);
                                close_any_menu(ui);
                            }
                            menu_submenu(ui, MenuIcon::List, "Startup Type", |ui| {
                                for st in [ServiceStartType::Auto, ServiceStartType::Manual, ServiceStartType::Disabled] {
                                    if menu_checkbox(ui, s.start_type == st, st.label()) && s.start_type != st {
                                        spawn_svc_set_start(s.name.clone(), st, tx.clone(), ctx, status_line);
                                        close_any_menu(ui);
                                    }
                                }
                            });
                        };

                        for (i, s) in matched.into_iter().take(350).enumerate() {
                            let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(total_w, 34.0), Sense::click());
                            paint_table_row(ui, row_rect, row_resp.hovered(), i);

                            let ctx = ui.ctx().clone();
                            row_resp.context_menu(|ui| {
                                ui.set_min_width(195.0);
                                render_svc_menu(ui, s, &ctx, status_line, &mut extra.svc_confirm_stop);
                            });

                            let mut ru = ui.new_child(egui::UiBuilder::new().max_rect(row_rect).layout(Layout::left_to_right(Align::Center)));
                            ru.spacing_mut().item_spacing.x = 0.0;

                            cell(&mut ru, w_state, 34.0, Align::Min, |ui| {
                                ui.add_space(8.0);
                                let col = if s.state == "Running" { STATUS_GREEN } else { TEXT_MUTED };
                                fluent_badge(ui, &s.state, col);
                            });
                            cell(&mut ru, w_disp, 34.0, Align::Min, |ui| {
                                ui.add(egui::Label::new(RichText::new(&s.display_name).font(font_regular(12.5)).color(TEXT_PRIMARY)).truncate())
                                    .on_hover_text(&s.display_name);
                            });
                            cell(&mut ru, w_name, 34.0, Align::Min, |ui| {
                                ui.add(egui::Label::new(RichText::new(&s.name).font(font_regular(12.0)).color(TEXT_SECONDARY)).truncate());
                            });
                            cell(&mut ru, w_start, 34.0, Align::Min, |ui| {
                                let col = match s.start_type {
                                    ServiceStartType::Auto => ACCENT_BLUE,
                                    ServiceStartType::Manual => TEXT_SECONDARY,
                                    ServiceStartType::Disabled => TEXT_MUTED,
                                    _ => TEXT_MUTED,
                                };
                                fluent_badge(ui, s.start_type.label(), col);
                            });
                            cell(&mut ru, w_prot, 34.0, Align::Min, |ui| {
                                if s.critical {
                                    fluent_badge(ui, "Protected", STATUS_AMBER);
                                }
                            });
                            cell(&mut ru, w_act, 34.0, Align::Center, |ui| {
                                three_dot_menu(ui, ("svcmenu", &s.name), |ui| {
                                    render_svc_menu(ui, s, &ctx, status_line, &mut extra.svc_confirm_stop);
                                });
                            });
                        }
                    });
            });
        if let Some(col) = click_ssort {
            if extra.svc_sort == col {
                extra.svc_sort_desc = !extra.svc_sort_desc;
            } else {
                extra.svc_sort = col;
                extra.svc_sort_desc = false;
            }
        }
    });

    if let Some(svc) = extra.svc_confirm_stop.clone() {
        let mut keep = true;
        let not_closed = fluent_modal(
            ui.ctx(),
            "svc_confirm_stop",
            "Stop Windows Service",
            440.0,
            200.0,
            |ui, _w| {
                ui.label(
                    RichText::new(format!("Stop service '{}' ({})?", svc.display_name, svc.name))
                        .font(font_semibold(13.0)),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Stopping a service may interrupt background features until restarted.")
                        .font(font_regular(12.0))
                        .color(TEXT_SECONDARY),
                );
            },
            |ui| {
                if danger_btn(ui, "Stop Service") {
                    let name = svc.name.clone();
                    let tx2 = tx.clone();
                    let ctx2 = ui.ctx().clone();
                    *status_line = format!("Stopping service {name}...");
                    std::thread::spawn(move || {
                        let msg = match stop_service(&name) {
                            Ok(()) => format!("Stopped service {name}"),
                            Err(e) => format!("Stop service error: {e}"),
                        };
                        let _ = tx2.send(BgResult::ActionMsg(msg, "svc"));
                        ctx2.request_repaint();
                    });
                    keep = false;
                }
                if secondary_btn(ui, "Cancel") {
                    keep = false;
                }
            },
        );
        if !keep || !not_closed {
            extra.svc_confirm_stop = None;
        }
    }
}

fn spawn_pci_load(
    extra: &mut ExtraUiState,
    tx: std::sync::mpsc::Sender<BgResult>,
    ctx: &egui::Context,
) {
    if extra.pci_loading {
        return;
    }
    extra.pci_loading = true;
    let ctx_bg = ctx.clone();
    std::thread::spawn(move || {
        let list = list_pci_interrupt_devices();
        let _ = tx.send(BgResult::PciLoaded(list));
        ctx_bg.request_repaint();
    });
}

fn spawn_ifeo_load(
    owned: Vec<String>,
    extra: &mut ExtraUiState,
    tx: std::sync::mpsc::Sender<BgResult>,
    ctx: &egui::Context,
) {
    if extra.ifeo_loading {
        return;
    }
    extra.ifeo_loading = true;
    let ctx_bg = ctx.clone();
    std::thread::spawn(move || {
        let list = list_ifeo_entries(&owned);
        let _ = tx.send(BgResult::IfeoLoaded(list));
        ctx_bg.request_repaint();
    });
}

pub(crate) fn draw_hardware_tab(
    ui: &mut egui::Ui,
    extra: &mut ExtraUiState,
    cfg: &mut crate::config::Config,
    is_admin: bool,
    tx: std::sync::mpsc::Sender<BgResult>,
    status_line: &mut String,
) -> bool {
    let mut cfg_dirty = false;
    if !extra.pci_loaded && !extra.pci_loading {
        spawn_pci_load(extra, tx.clone(), ui.ctx());
    }
    if !extra.ifeo_loaded && !extra.ifeo_loading {
        spawn_ifeo_load(cfg.settings.ifeo_owned_exes.clone(), extra, tx.clone(), ui.ctx());
    }

    egui::ScrollArea::vertical()
        .id_salt("hw_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_max_width((ui.available_width() - 6.0).max(400.0));
            page_header(
                ui,
                "Hardware, Interrupts & IFEO",
                "PCI MSI Mode, Interrupt Affinity Policy (restart required), and optional zero-overhead IFEO persistence",
            );
            if !is_admin {
                egui::Frame::new()
                    .fill(Color32::from_rgba_unmultiplied(0xFC, 0xE1, 0x00, 0x16))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0xFC, 0xE1, 0x00, 0x48)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(14, 9))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("Read-only preview — run ThreadLodge as Administrator to modify MSI, Interrupt Affinity, or IFEO.")
                                .font(font_regular(12.5))
                                .color(STATUS_AMBER),
                        );
                    });
                ui.add_space(10.0);
            }

            fluent_card(ui, |ui| {
                ui.horizontal(|ui| {
                    section_title(ui, "PCI Interrupt Affinity & MSI Mode");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !extra.pci_loading && secondary_btn(ui, "Refresh PCI") {
                            spawn_pci_load(extra, tx.clone(), ui.ctx());
                        }
                    });
                });
                ui.add_space(8.0);
                fluent_search_box(ui, &mut extra.pci_filter, "Filter GPU, NIC, USB, NVMe...", 300.0);
                ui.add_space(10.0);

                if extra.pci_loading && extra.pci_devices.is_empty() {
                    draw_empty_state(ui, "Scanning PCI devices...", "");
                } else {
                    let fl = extra.pci_filter.to_ascii_lowercase();
                    let devices: Vec<&PciInterruptDevice> = extra
                        .pci_devices
                        .iter()
                        .filter(|d| {
                            fl.is_empty()
                                || d.friendly_name.to_ascii_lowercase().contains(&fl)
                                || d.class_name.to_ascii_lowercase().contains(&fl)
                        })
                        .collect();

                    let avail_w = (ui.available_width() - 4.0).max(520.0);
                    let w_cls = 88.0_f32;
                    let w_pol = 112.0_f32;
                    let w_msi = 88.0_f32;
                    let w_mask = 92.0_f32;
                    let w_act = 152.0_f32;
                    let w_dev = (avail_w - w_cls - w_pol - w_msi - w_mask - w_act).max(160.0);
                    let total_w = w_cls + w_dev + w_pol + w_msi + w_mask + w_act;

                    egui::ScrollArea::horizontal()
                        .id_salt("pci_hscroll")
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                let _ = sort_header_cell(ui, w_cls, "  Class", false, false, false);
                                let _ = sort_header_cell(ui, w_dev, "Device", false, false, false);
                                let _ = sort_header_cell(ui, w_pol, "Policy", false, false, false);
                                let _ = sort_header_cell(ui, w_msi, "MSI Mode", false, false, false);
                                let _ = sort_header_cell(ui, w_mask, "Mask", false, false, false);
                                cell(ui, w_act, 30.0, Align::Center, |ui| {
                                    ui.label(RichText::new("Actions").font(font_semibold(12.0)).color(TEXT_SECONDARY));
                                });
                            });
                            ui.separator();

                            if devices.is_empty() {
                                let has_filter = !extra.pci_filter.is_empty();
                                if draw_empty_state_action(
                                    ui,
                                    "No matching PCI devices",
                                    "Try clearing your device filter.",
                                    has_filter.then_some("Clear search"),
                                ) {
                                    extra.pci_filter.clear();
                                }
                            }

                            let mut reset_masks = Vec::new();
                            for (i, d) in devices.into_iter().enumerate() {
                                let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(total_w, 40.0), Sense::hover());
                                paint_table_row(ui, row_rect, row_resp.hovered(), i);

                                let mut ru = ui.new_child(egui::UiBuilder::new().max_rect(row_rect).layout(Layout::left_to_right(Align::Center)));
                                ru.spacing_mut().item_spacing.x = 0.0;

                                cell(&mut ru, w_cls, 40.0, Align::Min, |ui| {
                                    ui.add_space(6.0);
                                    fluent_badge(ui, &d.class_name, ACCENT_BLUE);
                                });
                                cell(&mut ru, w_dev, 40.0, Align::Min, |ui| {
                                    ui.add(egui::Label::new(RichText::new(&d.friendly_name).font(font_semibold(12.5)).color(TEXT_PRIMARY)).truncate())
                                        .on_hover_text(&d.friendly_name);
                                });
                                cell(&mut ru, w_pol, 40.0, Align::Min, |ui| {
                                    let col = if d.assignment_mask.is_some() { STATUS_AMBER } else { TEXT_SECONDARY };
                                    ui.label(RichText::new(d.policy_label()).font(font_regular(12.0)).color(col));
                                });
                                cell(&mut ru, w_msi, 40.0, Align::Min, |ui| {
                                    if d.has_msi_key {
                                        let cur = d.msi_supported.unwrap_or(false);
                                        let mut toggle = cur;
                                        if is_admin {
                                            let msi_lbl = format!(
                                                "{} MSI mode for {}",
                                                if cur { "Disable" } else { "Enable" },
                                                d.friendly_name
                                            );
                                            let _ = ui
                                                .scope(|ui| fluent_toggle(ui, &mut toggle, ""))
                                                .response
                                                .on_hover_text(msi_lbl);
                                            if toggle != cur {
                                                extra.pci_confirm_msi = Some((d.instance_path.clone(), d.friendly_name.clone(), toggle));
                                            }
                                        } else {
                                            fluent_badge(ui, if cur { "On" } else { "Off" }, if cur { STATUS_GREEN } else { TEXT_MUTED });
                                        }
                                    } else {
                                        ui.label(RichText::new("n/a").font(font_regular(11.5)).color(TEXT_MUTED));
                                    }
                                });
                                cell(&mut ru, w_mask, 40.0, Align::Min, |ui| {
                                    let mask_buf = extra
                                        .pci_edit_mask
                                        .entry(d.instance_path.clone())
                                        .or_insert_with(|| d.assignment_mask.map(|m| format!("0x{m:x}")).unwrap_or_default());
                                    fluent_text_input(ui, mask_buf, "0x4", 76.0)
                                        .on_hover_text("CPU bitmask in hex (e.g. 0x1 = CPU 0, 0x4 = CPU 2, 0xf = CPUs 0–3). Reboot required.");
                                });
                                cell(&mut ru, w_act, 40.0, Align::Center, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        if is_admin && secondary_btn(ui, "Pin") {
                                            let mask_buf = extra.pci_edit_mask.get(&d.instance_path).cloned().unwrap_or_default();
                                            let trimmed = mask_buf.trim().trim_start_matches("0x").trim_start_matches("0X");
                                            match u64::from_str_radix(trimmed, 16) {
                                                Ok(mask) if mask != 0 => {
                                                    let path = d.instance_path.clone();
                                                    let name = d.friendly_name.clone();
                                                    let tx2 = tx.clone();
                                                    let ctx2 = ui.ctx().clone();
                                                    *status_line = format!("Pinning {name} interrupts...");
                                                    std::thread::spawn(move || {
                                                        let msg = match set_device_affinity(&path, 4, Some(mask)) {
                                                            Ok(()) => format!("Pinned {name} interrupts to 0x{mask:x} (reboot required)"),
                                                            Err(e) => format!("Affinity error: {e}"),
                                                        };
                                                        let _ = tx2.send(BgResult::ActionMsg(msg, "pci"));
                                                        ctx2.request_repaint();
                                                    });
                                                }
                                                _ => *status_line = "Enter a nonzero hex mask (e.g. 0x4 for CPU 2).".into(),
                                            }
                                        }
                                        if is_admin && d.has_affinity_key && secondary_btn(ui, "Reset") {
                                            let path = d.instance_path.clone();
                                            let name = d.friendly_name.clone();
                                            reset_masks.push(path.clone());
                                            let tx2 = tx.clone();
                                            let ctx2 = ui.ctx().clone();
                                            *status_line = format!("Resetting interrupt policy for {name}...");
                                            std::thread::spawn(move || {
                                                let msg = match set_device_affinity(&path, 0, None) {
                                                    Ok(()) => format!("Reset interrupt policy for {name} (reboot required)"),
                                                    Err(e) => format!("Reset policy error: {e}"),
                                                };
                                                let _ = tx2.send(BgResult::ActionMsg(msg, "pci"));
                                                ctx2.request_repaint();
                                            });
                                        }
                                    });
                                });
                            }
                            for p in reset_masks {
                                extra.pci_edit_mask.remove(&p);
                            }
                        });
                }
            });

            ui.add_space(12.0);
            fluent_card(ui, |ui| {
                ui.horizontal(|ui| {
                    section_title(ui, "IFEO PerfOptions Persistence");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if is_admin && !cfg.settings.ifeo_owned_exes.is_empty() && danger_btn(ui, "Remove All Owned") {
                            extra.ifeo_confirm_remove_all = true;
                        }
                        if !extra.ifeo_loading && secondary_btn(ui, "Refresh IFEO") {
                            spawn_ifeo_load(cfg.settings.ifeo_owned_exes.clone(), extra, tx.clone(), ui.ctx());
                        }
                        if is_admin && primary_btn(ui, "Sync IFEO Rules") {
                            let mut ok_n = 0usize;
                            let mut errs = Vec::new();
                            for r in cfg.rules.iter().filter(|r| r.enabled && r.ifeo_persist.unwrap_or(false)) {
                                match apply_rule_ifeo(r) {
                                    Ok(exe) => {
                                        if !cfg.settings.ifeo_owned_exes.iter().any(|o| o.eq_ignore_ascii_case(&exe)) {
                                            cfg.settings.ifeo_owned_exes.push(exe);
                                            cfg_dirty = true;
                                        }
                                        ok_n += 1;
                                    }
                                    Err(e) => {
                                        // Refresh ownership list even on partial failure so tracked markers stay synced.
                                        if let Ok(exe) = crate::ifeo::exe_name_for_rule(r) {
                                            let entries = list_ifeo_entries(&cfg.settings.ifeo_owned_exes);
                                            if entries.iter().any(|en| en.exe_name.eq_ignore_ascii_case(&exe) && en.owned_by_threadlodge)
                                                && !cfg.settings.ifeo_owned_exes.iter().any(|o| o.eq_ignore_ascii_case(&exe))
                                            {
                                                cfg.settings.ifeo_owned_exes.push(exe);
                                                cfg_dirty = true;
                                            }
                                        }
                                        errs.push(format!("{}: {e}", r.process_name));
                                    }
                                }
                            }
                            extra.ifeo_loaded = false;
                            *status_line = if errs.is_empty() {
                                format!("Synced {ok_n} IFEO PerfOptions rules")
                            } else {
                                format!("Synced {ok_n} IFEO rules ({} failed: {})", errs.len(), errs[0])
                            };
                        }
                    });
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Writes startup priority under Windows Image File Execution Options so matching apps inherit it at launch with zero background CPU.")
                        .font(font_regular(12.0))
                        .color(TEXT_SECONDARY),
                );
                ui.add_space(10.0);

                if extra.ifeo_entries.is_empty() {
                    if !extra.ifeo_loading {
                        draw_empty_state(ui, "No IFEO PerfOptions entries", "Enable 'Persist via IFEO' in a rule's Advanced editor, then click Sync IFEO Rules.");
                    }
                } else {
                    let total_w = (ui.available_width() - 4.0).max(480.0);
                    let w_exe = (total_w - 390.0).max(160.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        let _ = sort_header_cell(ui, w_exe, "  Executable", false, false, false);
                        let _ = sort_header_cell(ui, 90.0, "CPU", false, false, false);
                        let _ = sort_header_cell(ui, 80.0, "IO", false, false, false);
                        let _ = sort_header_cell(ui, 80.0, "Page", false, false, false);
                        let _ = sort_header_cell(ui, 96.0, "Source", false, false, false);
                        cell(ui, 44.0, 30.0, Align::Center, |ui| { ui.label(""); });
                    });
                    ui.separator();
                    for (i, e) in extra.ifeo_entries.iter().enumerate() {
                        let (r, resp) = ui.allocate_exact_size(Vec2::new(total_w, 34.0), Sense::click());
                        paint_table_row(ui, r, resp.hovered(), i);
                        let mut ru = ui.new_child(egui::UiBuilder::new().max_rect(r).layout(Layout::left_to_right(Align::Center)));
                        ru.spacing_mut().item_spacing.x = 0.0;
                        cell(&mut ru, w_exe, 34.0, Align::Min, |ui| {
                            ui.add_space(8.0);
                            ui.label(RichText::new(&e.exe_name).font(font_semibold(12.5)).color(TEXT_PRIMARY));
                        });
                        cell(&mut ru, 90.0, 34.0, Align::Min, |ui| {
                            ui.label(RichText::new(e.cpu_priority.map(|v| format!("{v}")).unwrap_or_else(|| "-".into())).font(font_regular(12.0)).color(TEXT_SECONDARY));
                        });
                        cell(&mut ru, 80.0, 34.0, Align::Min, |ui| {
                            ui.label(RichText::new(e.io_priority.map(|v| format!("{v}")).unwrap_or_else(|| "-".into())).font(font_regular(12.0)).color(TEXT_SECONDARY));
                        });
                        cell(&mut ru, 80.0, 34.0, Align::Min, |ui| {
                            ui.label(RichText::new(e.page_priority.map(|v| format!("{v}")).unwrap_or_else(|| "-".into())).font(font_regular(12.0)).color(TEXT_SECONDARY));
                        });
                        cell(&mut ru, 96.0, 34.0, Align::Min, |ui| {
                            if e.owned_by_threadlodge {
                                fluent_badge(ui, "ThreadLodge", ACCENT_BLUE);
                            } else {
                                fluent_badge(ui, "External", TEXT_MUTED);
                            }
                        });
                        cell(&mut ru, 44.0, 34.0, Align::Center, |ui| {
                            if is_admin && e.owned_by_threadlodge {
                                three_dot_menu(ui, ("ifeo", &e.exe_name), |ui| {
                                    if menu_item_icon(ui, Some(MenuIcon::Trash), "Remove Owned IFEO Entry", true) {
                                        extra.ifeo_confirm_remove = Some(e.exe_name.clone());
                                        close_any_menu(ui);
                                    }
                                });
                            }
                        });
                    }
                }
            });
        });

    if let Some((path, name, target)) = extra.pci_confirm_msi.clone() {
        let mut keep = true;
        let name_bg = name.clone();
        let not_closed = fluent_modal(
            ui.ctx(),
            "pci_confirm_msi",
            "Confirm MSI Mode Change",
            450.0,
            200.0,
            |ui, _w| {
                ui.label(
                    RichText::new(format!("Set MSISupported={} for {}?", u8::from(target), name))
                        .font(font_semibold(13.0)),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new("A system restart is required for interrupt mode changes to take effect.")
                        .font(font_regular(12.0))
                        .color(STATUS_AMBER),
                );
            },
            |ui| {
                if primary_btn(ui, "Apply") {
                    let tx2 = tx.clone();
                    let ctx2 = ui.ctx().clone();
                    let name_move = name_bg.clone();
                    *status_line = format!("Updating MSI mode for {name_move}...");
                    std::thread::spawn(move || {
                        let msg = match set_device_msi(&path, target) {
                            Ok(()) => format!("Set MSI={} for {name_move} (reboot required)", if target { "ON" } else { "OFF" }),
                            Err(e) => format!("MSI error: {e}"),
                        };
                        let _ = tx2.send(BgResult::ActionMsg(msg, "pci"));
                        ctx2.request_repaint();
                    });
                    keep = false;
                }
                if secondary_btn(ui, "Cancel") {
                    keep = false;
                }
            },
        );
        if !keep || !not_closed {
            extra.pci_confirm_msi = None;
        }
    }

    if let Some(exe) = extra.ifeo_confirm_remove.clone() {
        let mut keep = true;
        let not_closed = fluent_modal(
            ui.ctx(),
            "ifeo_confirm_remove",
            "Confirm Remove IFEO Entry",
            440.0,
            190.0,
            |ui, _w| {
                ui.label(RichText::new(format!("Remove IFEO PerfOptions key for '{exe}'?")).font(font_semibold(13.0)));
                ui.add_space(6.0);
                ui.label(RichText::new("Existing running instances are unaffected until restarted.").font(font_regular(12.0)).color(TEXT_SECONDARY));
            },
            |ui| {
                if danger_btn(ui, "Remove") {
                    match remove_ifeo_entry(&exe) {
                        Ok(()) => {
                            cfg.settings.ifeo_owned_exes.retain(|o| !o.eq_ignore_ascii_case(&exe));
                            cfg_dirty = true;
                            extra.ifeo_loaded = false;
                            *status_line = format!("Removed IFEO entry {exe}");
                        }
                        Err(err) => *status_line = format!("Remove IFEO error: {err}"),
                    }
                    keep = false;
                }
                if secondary_btn(ui, "Cancel") {
                    keep = false;
                }
            },
        );
        if !keep || !not_closed {
            extra.ifeo_confirm_remove = None;
        }
    }

    if extra.ifeo_confirm_remove_all {
        let mut keep = true;
        let owned_len = cfg.settings.ifeo_owned_exes.len();
        let not_closed = fluent_modal(
            ui.ctx(),
            "ifeo_confirm_remove_all",
            "Remove All Owned IFEO Entries",
            450.0,
            195.0,
            |ui, _w| {
                ui.label(
                    RichText::new(format!("Remove {owned_len} ThreadLodge-owned IFEO PerfOptions entries?"))
                        .font(font_semibold(13.0)),
                );
                ui.add_space(6.0);
                ui.label(RichText::new("Entries created by other tools will be left untouched.").font(font_regular(12.0)).color(TEXT_SECONDARY));
            },
            |ui| {
                if danger_btn(ui, "Remove All") {
                    let (removed, failed) = remove_all_owned_ifeo(&cfg.settings.ifeo_owned_exes);
                    for r in &removed {
                        cfg.settings.ifeo_owned_exes.retain(|o| !o.eq_ignore_ascii_case(r));
                    }
                    if !removed.is_empty() {
                        cfg_dirty = true;
                    }
                    extra.ifeo_loaded = false;
                    *status_line = if failed.is_empty() {
                        format!("Removed {} ThreadLodge-owned IFEO entries", removed.len())
                    } else {
                        format!("Removed {}, failed {}: {}", removed.len(), failed.len(), failed[0])
                    };
                    keep = false;
                }
                if secondary_btn(ui, "Cancel") {
                    keep = false;
                }
            },
        );
        if !keep || !not_closed {
            extra.ifeo_confirm_remove_all = false;
        }
    }

    cfg_dirty
}

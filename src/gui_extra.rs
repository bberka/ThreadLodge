//! Tier 1 & Tier 2 UI panels and modals for ThreadLodge v0.6.0.
//! All OS enumerations and system mutations run on background threads via `bg_tx`
//! so the GUI stays responsive even on 1,000+ process machines.

use crate::gui::*;
use crate::handles::{HandleMatch, close_remote_handle, find_handles};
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
use crate::updater::{UpdateInfo, check_latest_release, stage_verified_update};
use crate::win::ProcessEntry;
use eframe::egui::{self, Align, Color32, CornerRadius, Layout, Margin, RichText, Stroke, Vec2};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(PartialEq, Eq, Clone, Copy, Default)]
pub(crate) enum ProcViewMode {
    #[default]
    Flat,
    Grouped,
    Tree,
}

#[derive(Default)]
pub(crate) struct ExtraUiState {
    pub proc_view: ProcViewMode,
    pub expanded_groups: HashSet<String>,
    // Process Inspector modal
    pub inspector_open: bool,
    pub inspector_loading: bool,
    pub inspector_data: Option<ProcessInspection>,
    // Open Handles finder modal (Ctrl+F)
    pub handles_open: bool,
    pub handles_query: String,
    pub handles_busy: bool,
    pub handles_results: Vec<HandleMatch>,
    pub handles_err: Option<String>,
    pub handles_confirm_close: Option<(u32, u64, u64, String)>, // (pid, ct, hv, path)
    // Network tab
    pub net_connections: Vec<NetConnection>,
    pub net_filter: String,
    pub net_proto_filter: &'static str,
    pub net_loaded: bool,
    pub net_loading: bool,
    pub net_confirm_close: Option<NetConnection>,
    // Services tab
    pub services: Vec<ServiceEntry>,
    pub svc_filter: String,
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
        let res = stage_verified_update(&info).map_err(|e| e.to_string());
        let _ = tx.send(BgResult::UpdateStageDone(res));
        ctx_bg.request_repaint();
    });
}

pub(crate) fn draw_perf_thrash_and_dpc(
    ui: &mut egui::Ui,
    sensors: &crate::sensors::SensorSnapshot,
    core_perf: &crate::runtime::PerCoreTracker,
    thrash_enabled: bool,
    thrash_pages_lim: f64,
    thrash_disk_lim: f64,
    etw_note: &str,
    etw_active: bool,
    etw_events: u64,
) {
    let pages = sensors.pages_per_sec.unwrap_or(0.0) as f64;
    let disk = sensors.disk_time_pct.unwrap_or(0.0) as f64;
    let is_thrashing = thrash_enabled && (pages >= thrash_pages_lim || disk >= thrash_disk_lim);

    if is_thrashing {
        ui.add_space(10.0);
        egui::Frame::new()
            .fill(Color32::from_rgb(0x3B, 0x1D, 0x1D))
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0xFF, 0x7B, 0x72)))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("[!] MEMORY / DISK THRASHING DETECTED")
                            .strong()
                            .color(Color32::from_rgb(0xFF, 0x9B, 0x93)),
                    );
                    ui.label(format!(
                        "Paging: {:.0} pages/s (limit {:.0})  |  Disk Time: {:.1}% (limit {:.0}%)",
                        pages, thrash_pages_lim, disk, thrash_disk_lim
                    ));
                });
            });
    }

    ui.add_space(12.0);
    fluent_card(ui, |ui| {
        ui.horizontal(|ui| {
            section_title(ui, "DPC / ISR Latency Audit & Monitor Engine");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let col = if etw_active {
                    Color32::from_rgb(0x6C, 0xCB, 0x5F)
                } else {
                    Color32::from_rgb(0xA6, 0xA6, 0xA6)
                };
                ui.label(
                    RichText::new(if etw_active {
                        format!("{etw_note} ({etw_events} events)")
                    } else {
                        etw_note.to_string()
                    })
                    .size(11.5)
                    .color(col),
                );
            });
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("DPC: {:.2}%", core_perf.dpc_pct));
            ui.label("  |  ");
            ui.label(format!("ISR: {:.2}%", core_perf.isr_pct));
            ui.label("  |  ");
            ui.label(format!("Interrupts: {:.0}/s", core_perf.interrupts_per_s));
            ui.label("  |  ");
            ui.label(match sensors.pages_per_sec {
                Some(v) => format!("Pages/s: {v:.0}"),
                None => "Pages/s: n/a".into(),
            });
            ui.label("  |  ");
            ui.label(match sensors.disk_time_pct {
                Some(v) => format!("Disk Time: {v:.1}%"),
                None => "Disk Time: n/a".into(),
            });
        });
        if !core_perf.core_int_rates.is_empty() {
            ui.add_space(8.0);
            let max_rate = core_perf
                .core_int_rates
                .iter()
                .copied()
                .fold(1.0_f64, f64::max);
            egui::Grid::new("dpc_isr_grid")
                .spacing([8.0, 3.0])
                .show(ui, |ui| {
                    for (idx, rate) in core_perf.core_int_rates.iter().enumerate() {
                        let dpc = core_perf.core_dpc_pcts.get(idx).copied().unwrap_or(0.0);
                        let isr = core_perf.core_isr_pcts.get(idx).copied().unwrap_or(0.0);
                        let frac = (*rate / max_rate).clamp(0.0, 1.0) as f32;
                        ui.label(RichText::new(format!("CPU {idx:02}")).monospace().size(11.0));
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::new(110.0, 10.0), egui::Sense::hover());
                        ui.painter().rect_filled(rect, 3.0, Color32::from_rgb(0x2B, 0x2B, 0x2B));
                        let fill_w = rect.width() * frac;
                        let fill_rect =
                            egui::Rect::from_min_size(rect.min, Vec2::new(fill_w, rect.height()));
                        let bar_col = if dpc + isr > 5.0 {
                            Color32::from_rgb(0xFF, 0x7B, 0x72)
                        } else if dpc + isr > 2.0 {
                            Color32::from_rgb(0xFC, 0xE1, 0x00)
                        } else {
                            Color32::from_rgb(0x60, 0xCD, 0xFF)
                        };
                        ui.painter().rect_filled(fill_rect, 3.0, bar_col);
                        ui.label(
                            RichText::new(format!("{rate:>6.0}/s  DPC {dpc:.1}%  ISR {isr:.1}%"))
                                .monospace()
                                .size(11.0),
                        );
                        if idx % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
        }
    });
}

pub(crate) fn draw_grouped_processes(
    ui: &mut egui::Ui,
    procs: &[ProcessEntry],
    filter: &str,
    expanded: &mut HashSet<String>,
    on_inspect: &mut Option<(u32, u64, Option<String>)>,
    on_filter_proc: &mut Option<String>,
) {
    let fl = filter.to_ascii_lowercase();
    let mut groups: BTreeMap<String, Vec<&ProcessEntry>> = BTreeMap::new();
    for p in procs {
        if !fl.is_empty() && !p.normalized_name.contains(&fl) && !p.pid.to_string().contains(&fl) {
            continue;
        }
        groups.entry(p.normalized_name.clone()).or_default().push(p);
    }

    let mut summary: Vec<(String, usize, f64, f64, f64, f64, Vec<&ProcessEntry>)> = groups
        .into_iter()
        .map(|(name, list)| {
            let cnt = list.len();
            let pm: f64 = list.iter().map(|p| p.private_mb).sum();
            let ws: f64 = list.iter().map(|p| p.working_set_mb).sum();
            let cpu: f64 = list.iter().map(|p| p.cpu_pct).sum();
            let flt: f64 = list.iter().map(|p| p.page_faults_per_s).sum();
            (name, cnt, pm, ws, cpu, flt, list)
        })
        .collect();
    summary.sort_by(|a, b| b.2.total_cmp(&a.2));
    let total_groups = summary.len();
    let cap_groups = 180usize;

    fluent_card(ui, |ui| {
        if total_groups > cap_groups {
            ui.label(
                RichText::new(format!("Showing top {cap_groups} of {total_groups} groups (use search to narrow)"))
                    .size(11.0)
                    .color(Color32::from_rgb(0xA6, 0xA6, 0xA6)),
            );
        }
        egui::ScrollArea::vertical()
            .id_salt("grouped_procs_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (name, cnt, pm, ws, cpu, flt, list) in summary.into_iter().take(cap_groups) {
                    let is_open = expanded.contains(&name);
                    ui.horizontal(|ui| {
                        let arrow = if is_open { "v" } else { ">" };
                        if ui
                            .button(RichText::new(format!("{arrow}  {name}  x{cnt}")).strong())
                            .clicked()
                        {
                            if is_open {
                                expanded.remove(&name);
                            } else {
                                expanded.insert(name.clone());
                            }
                        }
                        ui.label(
                            RichText::new(format!(
                                "PM {:.0} MB  |  WS {:.0} MB  |  CPU {:.1}%  |  Fault/s {:.0}",
                                pm, ws, cpu, flt
                            ))
                            .monospace()
                            .size(12.0),
                        );
                        if ui.small_button("Filter Flat").clicked() {
                            *on_filter_proc = Some(name.clone());
                        }
                    });
                    if is_open {
                        let extra_children = list.len().saturating_sub(40);
                        ui.indent(format!("grp_{name}"), |ui| {
                            for p in list.into_iter().take(40) {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "PID {:<6}  PM {:>7.1} MB  WS {:>7.1} MB  CPU {:>5.1}%  IO {:>5.2} MB/s  Flt/s {:>6.0}",
                                            p.pid, p.private_mb, p.working_set_mb, p.cpu_pct, p.io_mb_s, p.page_faults_per_s
                                        ))
                                        .monospace()
                                        .size(11.5),
                                    );
                                    if ui.small_button("Inspect").clicked() {
                                        *on_inspect = Some((p.pid, p.creation_time_100ns, p.exe_path.clone()));
                                    }
                                });
                            }
                            if extra_children > 0 {
                                ui.label(RichText::new(format!("... +{extra_children} more instances")).size(11.0).color(Color32::GRAY));
                            }
                        });
                    }
                    ui.separator();
                }
            });
    });
}

pub(crate) fn draw_tree_processes(
    ui: &mut egui::Ui,
    procs: &[ProcessEntry],
    filter: &str,
    on_inspect: &mut Option<(u32, u64, Option<String>)>,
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
    roots.sort_by_key(|p| p.pid);

    let mut rendered = 0usize;
    let max_nodes = 350usize;
    let mut visited = HashSet::new();
    #[allow(clippy::too_many_arguments)]
    fn render_node(
        ui: &mut egui::Ui,
        node: &ProcessEntry,
        depth: usize,
        children: &HashMap<u32, Vec<&ProcessEntry>>,
        fl: &str,
        rendered: &mut usize,
        max_nodes: usize,
        visited: &mut HashSet<u32>,
        on_inspect: &mut Option<(u32, u64, Option<String>)>,
    ) {
        if *rendered >= max_nodes || !visited.insert(node.pid) {
            return;
        }
        let matches = fl.is_empty()
            || node.normalized_name.contains(fl)
            || node.pid.to_string().contains(fl);
        if matches {
            *rendered += 1;
            ui.horizontal(|ui| {
                ui.add_space((depth.min(8) * 14) as f32);
                let prefix = if depth == 0 { "" } else { "|- " };
                ui.label(
                    RichText::new(format!(
                        "{prefix}{} ({})  PM {:.0} MB  CPU {:.1}%",
                        node.name, node.pid, node.private_mb, node.cpu_pct
                    ))
                    .monospace()
                    .size(11.5),
                );
                if ui.small_button("Inspect").clicked() {
                    *on_inspect = Some((node.pid, node.creation_time_100ns, node.exe_path.clone()));
                }
            });
        }
        if let Some(ch) = children.get(&node.pid) {
            for c in ch {
                render_node(ui, c, depth + 1, children, fl, rendered, max_nodes, visited, on_inspect);
            }
        }
    }

    fluent_card(ui, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("tree_procs_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for r in roots {
                    render_node(ui, r, 0, &children, &fl, &mut rendered, max_nodes, &mut visited, on_inspect);
                }
                if rendered >= max_nodes {
                    ui.label(
                        RichText::new(format!("Display capped at {max_nodes} nodes — use search to filter."))
                            .size(11.0)
                            .color(Color32::from_rgb(0xA6, 0xA6, 0xA6)),
                    );
                }
            });
    });
}

pub(crate) fn draw_inspector_window(ctx: &egui::Context, extra: &mut ExtraUiState) {
    if !extra.inspector_open {
        return;
    }
    let mut open = extra.inspector_open;
    egui::Window::new("Process Inspector")
        .collapsible(false)
        .resizable(true)
        .default_size(Vec2::new(720.0, 520.0))
        .open(&mut open)
        .show(ctx, |ui| {
            if extra.inspector_loading {
                ui.label("Inspecting process (threads, modules, signature, SHA-256, sockets)...");
                return;
            }
            let Some(ref d) = extra.inspector_data else {
                ui.label("No inspection data.");
                return;
            };
            egui::ScrollArea::vertical()
                .id_salt("insp_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.label(RichText::new(format!("PID {}  |  Signature: {}", d.pid, d.signature)).strong());
                    if let Some(ref p) = d.exe_path {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(format!("Path: {p}")).monospace().size(11.5));
                            if ui.small_button("Copy").clicked() {
                                ctx.copy_text(p.clone());
                            }
                        });
                    }
                    if let Some(ref h) = d.sha256 {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(format!("SHA-256: {h}")).monospace().size(11.0));
                            if ui.small_button("Copy").clicked() {
                                ctx.copy_text(h.clone());
                            }
                        });
                    }
                    if let Some(ref cmd) = d.command_line {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(format!("Command Line: {cmd}")).monospace().size(11.0));
                            if ui.small_button("Copy").clicked() {
                                ctx.copy_text(cmd.clone());
                            }
                        });
                    }
                    if let Some(ref n) = d.note {
                        ui.label(RichText::new(n).color(Color32::from_rgb(0xFC, 0xE1, 0x00)).size(11.5));
                    }
                    ui.separator();
                    ui.collapsing(format!("Network Connections ({})", d.connections.len()), |ui| {
                        for c in &d.connections {
                            ui.label(
                                RichText::new(format!(
                                    "{:<4} {}:{} -> {}:{}  [{}]",
                                    c.proto, c.local_addr, c.local_port, c.remote_addr, c.remote_port, c.state
                                ))
                                .monospace()
                                .size(11.0),
                            );
                        }
                    });
                    ui.collapsing(format!("Threads ({})", d.threads.len()), |ui| {
                        for t in d.threads.iter().take(200) {
                            ui.label(
                                RichText::new(format!("TID {:<8} base_prio={}", t.tid, t.base_priority))
                                    .monospace()
                                    .size(11.0),
                            );
                        }
                    });
                    ui.collapsing(format!("Loaded Modules / DLLs ({})", d.modules.len()), |ui| {
                        for m in &d.modules {
                            ui.label(
                                RichText::new(format!("{:<32} {:>6} KB  {}", m.name, m.size_kb, m.path))
                                    .monospace()
                                    .size(11.0),
                            );
                        }
                    });
                });
        });
    extra.inspector_open = open;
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
    let mut open = extra.handles_open;
    egui::Window::new("Find Locked File / Open Handles (Ctrl+F)")
        .collapsible(false)
        .resizable(true)
        .default_size(Vec2::new(740.0, 440.0))
        .open(&mut open)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut extra.handles_query)
                        .hint_text("File name or partial path (e.g. lock, .dll, game.log)...")
                        .desired_width(420.0),
                );
                let trigger = ui.button("Search").clicked()
                    || (ui.input(|i| i.key_pressed(egui::Key::Enter))
                        && !extra.handles_busy
                        && extra.handles_query.len() >= 2);
                if trigger && !extra.handles_busy {
                    spawn_handle_search(extra.handles_query.clone(), procs, extra, tx.clone(), ctx);
                }
            });
            ui.add_space(4.0);
            if extra.handles_busy {
                ui.label("Scanning open disk handles (timeout-protected, capped at 6s)...");
            }
            if let Some(ref e) = extra.handles_err {
                ui.label(RichText::new(e).color(Color32::from_rgb(0xFF, 0x7B, 0x72)));
            }
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("handles_results_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for h in &extra.handles_results {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} ({})  0x{:X}  {}",
                                    h.process_name, h.pid, h.handle_value, h.display_path
                                ))
                                .monospace()
                                .size(11.0),
                            );
                            if danger_btn(ui, "Close Handle") {
                                extra.handles_confirm_close = Some((
                                    h.pid,
                                    h.creation_time_100ns,
                                    h.handle_value,
                                    h.display_path.clone(),
                                ));
                            }
                        });
                    }
                    if !extra.handles_busy && extra.handles_results.is_empty() && extra.handles_err.is_none() {
                        ui.label("No matching disk handles found.");
                    }
                });
        });

    if let Some((pid, ct, hv, path)) = extra.handles_confirm_close.clone() {
        let mut keep = true;
        egui::Window::new("Confirm Close Handle")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .open(&mut keep)
            .show(ctx, |ui| {
                ui.label(format!("Forcibly close handle 0x{hv:X} in PID {pid}?"));
                ui.label(RichText::new(&path).monospace().size(11.0));
                ui.label(
                    RichText::new("Warning: closing an active handle can crash the target app or corrupt open writes.")
                        .color(Color32::from_rgb(0xFC, 0xE1, 0x00))
                        .size(11.5),
                );
                ui.horizontal(|ui| {
                    if danger_btn(ui, "Close Handle") {
                        let tx2 = tx.clone();
                        let ctx2 = ctx.clone();
                        extra.handles_results.retain(|r| !(r.pid == pid && r.handle_value == hv));
                        *status_line = format!("Closing handle 0x{hv:X} in PID {pid}...");
                        std::thread::spawn(move || {
                            let msg = match close_remote_handle(pid, ct, hv) {
                                Ok(()) => format!("Closed handle 0x{hv:X} in PID {pid}"),
                                Err(e) => format!("Close handle failed: {e}"),
                            };
                            let _ = tx2.send(BgResult::ActionMsg(msg, ""));
                            ctx2.request_repaint();
                        });
                        extra.handles_confirm_close = None;
                    }
                    if secondary_btn(ui, "Cancel") {
                        extra.handles_confirm_close = None;
                    }
                });
            });
        if !keep {
            extra.handles_confirm_close = None;
        }
    }

    extra.handles_open = open;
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
    tx: std::sync::mpsc::Sender<BgResult>,
    status_line: &mut String,
) {
    if !extra.net_loaded && !extra.net_loading {
        spawn_net_load(procs, extra, tx.clone(), ui.ctx());
    }
    page_header(
        ui,
        "Network Connections",
        "Zero-WMI IPv4/IPv6 TCP & UDP sockets mapped to owning PIDs via iphlpapi.dll.",
    );
    ui.horizontal(|ui| {
        fluent_search_box(ui, &mut extra.net_filter, "Filter by process, IP, port, or state...", 320.0);
        for (lbl, val) in [("All", ""), ("TCP", "TCP"), ("UDP", "UDP")] {
            if ui.selectable_label(extra.net_proto_filter == val, lbl).clicked() {
                extra.net_proto_filter = val;
            }
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if !extra.net_loading && secondary_btn(ui, "Refresh") {
                spawn_net_load(procs, extra, tx.clone(), ui.ctx());
            }
            ui.label(if extra.net_loading {
                "Loading...".into()
            } else {
                format!("{} sockets", extra.net_connections.len())
            });
        });
    });
    ui.add_space(8.0);
    let fl = extra.net_filter.to_ascii_lowercase();
    let matched: Vec<&NetConnection> = extra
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
    let total = matched.len();
    fluent_card(ui, |ui| {
        if total > 400 {
            ui.label(
                RichText::new(format!("Showing 400 of {total} sockets (use search to filter)"))
                    .size(11.0)
                    .color(Color32::from_rgb(0xA6, 0xA6, 0xA6)),
            );
        }
        egui::ScrollArea::vertical()
            .id_salt("net_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for c in matched.into_iter().take(400) {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{:<4}  {:<22} {:<6}  {}:{} -> {}:{}  [{}]",
                                c.proto,
                                c.process_name.chars().take(22).collect::<String>(),
                                c.pid,
                                c.local_addr,
                                c.local_port,
                                c.remote_addr,
                                c.remote_port,
                                c.state
                            ))
                            .monospace()
                            .size(11.5),
                        );
                        if c.is_tcp_v4_closeable && ui.small_button("Close").clicked() {
                            extra.net_confirm_close = Some(c.clone());
                        }
                    });
                    ui.separator();
                }
            });
    });

    if let Some(conn) = extra.net_confirm_close.clone() {
        let mut keep = true;
        egui::Window::new("Close TCP Connection")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .open(&mut keep)
            .show(ui.ctx(), |ui| {
                ui.label(format!(
                    "Close {} connection for {} (PID {})?\n{}:{} -> {}:{}",
                    conn.proto, conn.process_name, conn.pid, conn.local_addr, conn.local_port, conn.remote_addr, conn.remote_port
                ));
                ui.horizontal(|ui| {
                    if danger_btn(ui, "Close Socket") {
                        let tx2 = tx.clone();
                        let ctx2 = ui.ctx().clone();
                        *status_line = format!("Closing TCP socket for PID {}...", conn.pid);
                        std::thread::spawn(move || {
                            let msg = match close_tcp_connection(&conn) {
                                Ok(()) => format!("Closed TCP socket for PID {}", conn.pid),
                                Err(e) => format!("Close socket error: {e}"),
                            };
                            let _ = tx2.send(BgResult::ActionMsg(msg, "net"));
                            ctx2.request_repaint();
                        });
                        extra.net_confirm_close = None;
                    }
                    if secondary_btn(ui, "Cancel") {
                        extra.net_confirm_close = None;
                    }
                });
            });
        if !keep {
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
        "Zero-WMI Windows Services Manager. Critical OS services are protected from stop/disable/manual downgrade.",
    );
    ui.horizontal(|ui| {
        fluent_search_box(ui, &mut extra.svc_filter, "Filter by service name, display name, or state...", 360.0);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if !extra.svc_loading && secondary_btn(ui, "Refresh") {
                spawn_svc_load(extra, tx.clone(), ui.ctx());
            }
            ui.label(if extra.svc_loading {
                "Loading...".into()
            } else {
                format!("{} services", extra.services.len())
            });
        });
    });
    if let Some(ref e) = extra.svc_err {
        ui.label(RichText::new(format!("Service scan error: {e}")).color(Color32::from_rgb(0xFF, 0x7B, 0x72)));
    }
    ui.add_space(8.0);
    let fl = extra.svc_filter.to_ascii_lowercase();
    let matched: Vec<&ServiceEntry> = extra
        .services
        .iter()
        .filter(|s| {
            fl.is_empty()
                || s.name.to_ascii_lowercase().contains(&fl)
                || s.display_name.to_ascii_lowercase().contains(&fl)
                || s.state.to_ascii_lowercase().contains(&fl)
        })
        .collect();
    let total = matched.len();
    fluent_card(ui, |ui| {
        if total > 350 {
            ui.label(
                RichText::new(format!("Showing 350 of {total} services (use search to filter)"))
                    .size(11.0)
                    .color(Color32::from_rgb(0xA6, 0xA6, 0xA6)),
            );
        }
        egui::ScrollArea::vertical()
            .id_salt("svc_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for s in matched.into_iter().take(350) {
                    ui.horizontal_wrapped(|ui| {
                        let st_col = if s.state == "Running" {
                            Color32::from_rgb(0x6C, 0xCB, 0x5F)
                        } else {
                            Color32::from_rgb(0xA6, 0xA6, 0xA6)
                        };
                        ui.label(RichText::new(format!("{:<8}", s.state)).monospace().color(st_col).size(11.5));
                        ui.label(RichText::new(&s.display_name).strong().size(12.0));
                        ui.label(RichText::new(format!("({}) [{}]", s.name, s.start_type.label())).monospace().size(11.0));
                        if s.critical {
                            ui.label(RichText::new("CRITICAL").size(10.5).color(Color32::from_rgb(0xFC, 0xE1, 0x00)));
                        } else {
                            if s.state == "Running" {
                                if ui.small_button("Stop").clicked() {
                                    extra.svc_confirm_stop = Some(s.clone());
                                }
                            } else if ui.small_button("Start").clicked() {
                                let name = s.name.clone();
                                let tx2 = tx.clone();
                                let ctx2 = ui.ctx().clone();
                                *status_line = format!("Starting service {name}...");
                                std::thread::spawn(move || {
                                    let msg = match start_service(&name) {
                                        Ok(()) => format!("Started service {name}"),
                                        Err(e) => format!("Start service error: {e}"),
                                    };
                                    let _ = tx2.send(BgResult::ActionMsg(msg, "svc"));
                                    ctx2.request_repaint();
                                });
                            }
                            for (lbl, st) in [
                                ("Auto", ServiceStartType::Auto),
                                ("Manual", ServiceStartType::Manual),
                                ("Disable", ServiceStartType::Disabled),
                            ] {
                                if s.start_type != st && ui.small_button(lbl).clicked() {
                                    let name = s.name.clone();
                                    let tx2 = tx.clone();
                                    let ctx2 = ui.ctx().clone();
                                    *status_line = format!("Updating {name} -> {}...", st.label());
                                    std::thread::spawn(move || {
                                        let msg = match set_service_start_type(&name, st) {
                                            Ok(()) => format!("Set {name} startup -> {}", st.label()),
                                            Err(e) => format!("Service config error: {e}"),
                                        };
                                        let _ = tx2.send(BgResult::ActionMsg(msg, "svc"));
                                        ctx2.request_repaint();
                                    });
                                }
                            }
                        }
                    });
                    ui.separator();
                }
            });
    });

    if let Some(svc) = extra.svc_confirm_stop.clone() {
        let mut keep = true;
        egui::Window::new("Stop Windows Service")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .open(&mut keep)
            .show(ui.ctx(), |ui| {
                ui.label(format!("Stop service '{}' ({})?", svc.display_name, svc.name));
                ui.horizontal(|ui| {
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
                        extra.svc_confirm_stop = None;
                    }
                    if secondary_btn(ui, "Cancel") {
                        extra.svc_confirm_stop = None;
                    }
                });
            });
        if !keep {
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
            page_header(
                ui,
                "Hardware, Interrupts & IFEO",
                "PCI MSI Mode, Interrupt Affinity Policy (restart required), and optional zero-overhead IFEO persistence (Admin).",
            );
            if !is_admin {
                ui.label(
                    RichText::new("Read-only preview — run ThreadLodge as Administrator to modify MSI, Interrupt Affinity, or IFEO.")
                        .color(Color32::from_rgb(0xFC, 0xE1, 0x00)),
                );
                ui.add_space(6.0);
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
                fluent_search_box(ui, &mut extra.pci_filter, "Filter GPU, NIC, USB, NVMe...", 280.0);
                if extra.pci_loading {
                    ui.label("Loading PCI devices...");
                }
                ui.add_space(6.0);
                let fl = extra.pci_filter.to_ascii_lowercase();
                let mut reset_masks = Vec::new();
                for d in extra.pci_devices.iter().filter(|d| {
                    fl.is_empty()
                        || d.friendly_name.to_ascii_lowercase().contains(&fl)
                        || d.class_name.to_ascii_lowercase().contains(&fl)
                }) {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("[{}]", d.class_name)).monospace().size(11.0));
                        ui.label(RichText::new(&d.friendly_name).strong().size(12.0));
                        ui.label(RichText::new(format!("Policy: {}", d.policy_label())).size(11.5));
                        if let Some(m) = d.assignment_mask {
                            ui.label(RichText::new(format!("Mask: 0x{m:x}")).monospace().size(11.0));
                        }
                        if d.has_msi_key {
                            let cur = d.msi_supported.unwrap_or(false);
                            let lbl = if cur { "MSI: ON" } else { "MSI: OFF" };
                            if ui.add_enabled(is_admin, egui::Button::new(lbl)).clicked() {
                                extra.pci_confirm_msi = Some((d.instance_path.clone(), d.friendly_name.clone(), !cur));
                            }
                        } else {
                            ui.label(RichText::new("MSI: n/a").size(11.0).color(Color32::GRAY));
                        }
                        let mask_buf = extra
                            .pci_edit_mask
                            .entry(d.instance_path.clone())
                            .or_insert_with(|| d.assignment_mask.map(|m| format!("0x{m:x}")).unwrap_or_default());
                        ui.add(egui::TextEdit::singleline(mask_buf).hint_text("0x4").desired_width(64.0));
                        if ui.add_enabled(is_admin, egui::Button::new("Pin Mask")).clicked() {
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
                        if d.has_affinity_key && ui.add_enabled(is_admin, egui::Button::new("Reset Policy")).clicked() {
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
                    ui.separator();
                }
                for p in reset_masks {
                    extra.pci_edit_mask.remove(&p);
                }
            });

            ui.add_space(12.0);
            fluent_card(ui, |ui| {
                ui.horizontal(|ui| {
                    section_title(ui, "IFEO PerfOptions Persistence (Zero Daemon CPU)");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add_enabled(is_admin && !cfg.settings.ifeo_owned_exes.is_empty(), egui::Button::new("Remove All Owned")).clicked() {
                            extra.ifeo_confirm_remove_all = true;
                        }
                        if !extra.ifeo_loading && secondary_btn(ui, "Refresh IFEO") {
                            spawn_ifeo_load(cfg.settings.ifeo_owned_exes.clone(), extra, tx.clone(), ui.ctx());
                        }
                        if ui.add_enabled(is_admin, egui::Button::new("Sync Rules Marked IFEO")).clicked() {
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
                                    Err(e) => errs.push(format!("{}: {e}", r.process_name)),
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
                ui.label(
                    RichText::new("Writes CpuPriorityClass / IoPriority / PagePriority under HKLM\\...\\Image File Execution Options\\<exe>\\PerfOptions.")
                        .size(11.5)
                        .color(Color32::from_rgb(0xA6, 0xA6, 0xA6)),
                );
                ui.add_space(6.0);
                for e in &extra.ifeo_entries {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&e.exe_name).monospace().strong());
                        ui.label(format!(
                            "CPU={:?}  IO={:?}  Page={:?}{}",
                            e.cpu_priority,
                            e.io_priority,
                            e.page_priority,
                            if e.owned_by_threadlodge { "  [ThreadLodge]" } else { "" }
                        ));
                        if ui.add_enabled(is_admin, egui::Button::new("Remove")).clicked() {
                            extra.ifeo_confirm_remove = Some(e.exe_name.clone());
                        }
                    });
                }
                if !extra.ifeo_loading && extra.ifeo_entries.is_empty() {
                    ui.label("No IFEO PerfOptions entries found.");
                }
            });
        });

    if let Some((path, name, target)) = extra.pci_confirm_msi.clone() {
        let mut keep = true;
        egui::Window::new("Confirm MSI Mode Change")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .open(&mut keep)
            .show(ui.ctx(), |ui| {
                ui.label(format!("Set MSISupported={} for {}?\nA system restart is required.", u8::from(target), name));
                ui.horizontal(|ui| {
                    if primary_btn(ui, "Apply") {
                        let tx2 = tx.clone();
                        let ctx2 = ui.ctx().clone();
                        *status_line = format!("Updating MSI mode for {name}...");
                        std::thread::spawn(move || {
                            let msg = match set_device_msi(&path, target) {
                                Ok(()) => format!("Set MSI={} for {name} (reboot required)", if target { "ON" } else { "OFF" }),
                                Err(e) => format!("MSI error: {e}"),
                            };
                            let _ = tx2.send(BgResult::ActionMsg(msg, "pci"));
                            ctx2.request_repaint();
                        });
                        extra.pci_confirm_msi = None;
                    }
                    if secondary_btn(ui, "Cancel") {
                        extra.pci_confirm_msi = None;
                    }
                });
            });
        if !keep {
            extra.pci_confirm_msi = None;
        }
    }

    if let Some(exe) = extra.ifeo_confirm_remove.clone() {
        let mut keep = true;
        egui::Window::new("Confirm Remove IFEO Entry")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .open(&mut keep)
            .show(ui.ctx(), |ui| {
                ui.label(format!("Remove IFEO PerfOptions key for '{exe}'?"));
                ui.horizontal(|ui| {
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
                        extra.ifeo_confirm_remove = None;
                    }
                    if secondary_btn(ui, "Cancel") {
                        extra.ifeo_confirm_remove = None;
                    }
                });
            });
        if !keep {
            extra.ifeo_confirm_remove = None;
        }
    }

    if extra.ifeo_confirm_remove_all {
        let mut keep = true;
        egui::Window::new("Remove All Owned IFEO Entries")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .open(&mut keep)
            .show(ui.ctx(), |ui| {
                ui.label(format!("Remove {} ThreadLodge-owned IFEO PerfOptions entries?", cfg.settings.ifeo_owned_exes.len()));
                ui.horizontal(|ui| {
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
                        extra.ifeo_confirm_remove_all = false;
                    }
                    if secondary_btn(ui, "Cancel") {
                        extra.ifeo_confirm_remove_all = false;
                    }
                });
            });
        if !keep {
            extra.ifeo_confirm_remove_all = false;
        }
    }
    cfg_dirty
}

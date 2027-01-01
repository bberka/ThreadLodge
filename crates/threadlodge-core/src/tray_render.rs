//! Dynamic 32x32 RGBA tray icon renderer.
//! Supports numeric readouts (0-99 / 100), rolling history graphs, vertical bars,
//! dual CPU+RAM bars, and customizable color / background styles.

use crate::config::{TrayBgStyle, TrayColorMode, TrayIconConfig, TrayIconMode, TrayMetric};

pub const ICON_SIZE: u32 = 32;

/// Parse `#RRGGBB` or `RRGGBB` hex color strings with safe fallback (never panics on non-ASCII).
pub fn parse_hex_color(hex: &str) -> [u8; 3] {
    let s = hex.trim().trim_start_matches('#');
    if s.is_ascii()
        && s.len() == 6
        && let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&s[0..2], 16),
            u8::from_str_radix(&s[2..4], 16),
            u8::from_str_radix(&s[4..6], 16),
        )
    {
        return [r, g, b];
    }
    [0x4D, 0xA3, 0xFF]
}

fn fg_color(cfg: &TrayIconConfig, pct_for_threshold: f32) -> [u8; 3] {
    match cfg.color_mode {
        TrayColorMode::Custom => parse_hex_color(&cfg.custom_color),
        TrayColorMode::MonochromeLight => [0xF5, 0xF7, 0xFA],
        TrayColorMode::MonochromeDark => [0x1C, 0x20, 0x26],
        TrayColorMode::AutoThreshold => {
            let warn = cfg.warn_threshold.min(99) as f32;
            let crit = cfg.crit_threshold.max(cfg.warn_threshold).min(100) as f32;
            if pct_for_threshold >= crit {
                [0xFF, 0x5A, 0x5F] // red
            } else if pct_for_threshold >= warn {
                [0xF5, 0xB0, 0x41] // amber
            } else {
                [0x34, 0xD3, 0x99] // emerald green
            }
        }
    }
}

fn secondary_color(cfg: &TrayIconConfig) -> [u8; 3] {
    match cfg.color_mode {
        TrayColorMode::MonochromeLight => [0xA8, 0xB3, 0xC2],
        TrayColorMode::MonochromeDark => [0x4B, 0x55, 0x63],
        _ => [0x60, 0xA5, 0xFA], // cool blue for RAM secondary bar
    }
}

fn fill_bg(rgba: &mut [u8], style: TrayBgStyle) {
    let w = ICON_SIZE as i32;
    let h = ICON_SIZE as i32;
    let bg = match style {
        TrayBgStyle::Transparent => return,
        TrayBgStyle::DarkPill => [0x14, 0x18, 0x20, 0xEB],
        TrayBgStyle::LightPill => [0xF1, 0xF4, 0xF8, 0xF0],
    };
    let border = match style {
        TrayBgStyle::Transparent => [0, 0, 0, 0],
        TrayBgStyle::DarkPill => [0x3A, 0x44, 0x54, 0xFF],
        TrayBgStyle::LightPill => [0xC2, 0xCB, 0xD6, 0xFF],
    };
    let r = 6i32;
    for y in 0..h {
        for x in 0..w {
            let cx = x.clamp(r, w - 1 - r);
            let cy = y.clamp(r, h - 1 - r);
            let dx = x - cx;
            let dy = y - cy;
            let d2 = dx * dx + dy * dy;
            if d2 <= r * r {
                let is_border = x == 0 || y == 0 || x == w - 1 || y == h - 1 || d2 >= (r - 1) * (r - 1) + 2;
                let px = if is_border { border } else { bg };
                put_px(rgba, x, y, px);
            }
        }
    }
}

#[inline]
fn put_px(rgba: &mut [u8], x: i32, y: i32, c: [u8; 4]) {
    if x < 0 || y < 0 || x >= ICON_SIZE as i32 || y >= ICON_SIZE as i32 {
        return;
    }
    let idx = ((y as u32 * ICON_SIZE + x as u32) * 4) as usize;
    let sa = c[3] as f32 / 255.0;
    let da = rgba[idx + 3] as f32 / 255.0;
    let out_a = sa + da * (1.0 - sa);
    if out_a <= 0.0001 {
        rgba[idx..idx + 4].copy_from_slice(&[0, 0, 0, 0]);
        return;
    }
    for ch in 0..3 {
        let src = c[ch] as f32 / 255.0;
        let dst = rgba[idx + ch] as f32 / 255.0;
        let out = (src * sa + dst * da * (1.0 - sa)) / out_a;
        rgba[idx + ch] = (out.clamp(0.0, 1.0) * 255.0).round() as u8;
    }
    rgba[idx + 3] = (out_a.clamp(0.0, 1.0) * 255.0).round() as u8;
}

/// Crisp 5x7 bitmap glyphs for digits 0-9 (scaled cleanly to fit 32x32 tray icons).
fn digit_glyph(d: u8) -> [u8; 7] {
    match d {
        0 => [0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110],
        1 => [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        2 => [0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111],
        3 => [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110],
        4 => [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010],
        5 => [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110],
        6 => [0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110],
        7 => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000],
        8 => [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110],
        9 => [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00010, 0b11100],
        _ => [0; 7],
    }
}

fn draw_scaled_digit(
    rgba: &mut [u8],
    d: u8,
    ox: i32,
    oy: i32,
    sx: i32,
    sy: i32,
    color: [u8; 3],
    outline: Option<[u8; 3]>,
) {
    let g = digit_glyph(d);
    if let Some(oc) = outline {
        for (row, bits) in g.iter().enumerate() {
            for col in 0..5i32 {
                if (bits >> (4 - col)) & 1 != 0 {
                    for dy in -1..=sy {
                        for dx in -1..=sx {
                            put_px(rgba, ox + col * sx + dx, oy + row as i32 * sy + dy, [oc[0], oc[1], oc[2], 0xD0]);
                        }
                    }
                }
            }
        }
    }
    for (row, bits) in g.iter().enumerate() {
        for col in 0..5i32 {
            if (bits >> (4 - col)) & 1 != 0 {
                for dy in 0..sy {
                    for dx in 0..sx {
                        put_px(rgba, ox + col * sx + dx, oy + row as i32 * sy + dy, [color[0], color[1], color[2], 0xFF]);
                    }
                }
            }
        }
    }
}

fn draw_number(rgba: &mut [u8], val: u32, cfg: &TrayIconConfig, fg: [u8; 3]) {
    let outline = if cfg.bg_style == TrayBgStyle::Transparent {
        Some(match cfg.color_mode {
            TrayColorMode::MonochromeDark => [0xF5, 0xF7, 0xFA],
            _ => [0x0D, 0x11, 0x17],
        })
    } else {
        None
    };

    if val >= 100 {
        // Fit "100" tightly with 2x3 pixel blocks (width 10*2 + gaps = 26px)
        draw_scaled_digit(rgba, 1, 1, 6, 1, 3, fg, outline);
        draw_scaled_digit(rgba, 0, 8, 6, 2, 3, fg, outline);
        draw_scaled_digit(rgba, 0, 20, 6, 2, 3, fg, outline);
    } else if val >= 10 {
        // Crisp 2-digit display centered inside 32x32
        let tens = (val / 10) as u8;
        let ones = (val % 10) as u8;
        draw_scaled_digit(rgba, tens, 4, 6, 2, 3, fg, outline);
        draw_scaled_digit(rgba, ones, 18, 6, 2, 3, fg, outline);
    } else {
        // Single digit large & centered
        draw_scaled_digit(rgba, val as u8, 9, 6, 3, 3, fg, outline);
    }
}

fn draw_graph(rgba: &mut [u8], history: &[f32], fg: [u8; 3]) {
    let pad = 3i32;
    let w = ICON_SIZE as i32 - pad * 2;
    let h = ICON_SIZE as i32 - pad * 2;
    let bottom = ICON_SIZE as i32 - pad - 1;
    let take = w as usize;
    let slice = if history.len() > take {
        &history[history.len() - take..]
    } else {
        history
    };
    let offset = take.saturating_sub(slice.len());
    for i in 0..take {
        let x = pad + i as i32;
        if i < offset {
            // Subtle baseline dot
            put_px(rgba, x, bottom, [fg[0], fg[1], fg[2], 0x55]);
            continue;
        }
        let v = slice[i - offset].clamp(0.0, 100.0);
        let bar_h = ((v / 100.0) * (h as f32 - 1.0)).round() as i32;
        let top_y = (bottom - bar_h).clamp(pad, bottom);
        for y in (top_y + 1)..=bottom {
            put_px(rgba, x, y, [fg[0], fg[1], fg[2], 0x70]);
        }
        put_px(rgba, x, top_y, [fg[0], fg[1], fg[2], 0xFF]);
        if top_y + 1 <= bottom {
            put_px(rgba, x, top_y + 1, [fg[0], fg[1], fg[2], 0xDD]);
        }
    }
}

fn draw_single_bar(rgba: &mut [u8], pct: f32, fg: [u8; 3], bg_style: TrayBgStyle) {
    let track = match bg_style {
        TrayBgStyle::LightPill => [0xD0, 0xD7, 0xDE, 0xFF],
        _ => [0x26, 0x2C, 0x36, 0xC8],
    };
    let x0 = 9i32;
    let x1 = 22i32;
    let y0 = 4i32;
    let y1 = 27i32;
    let h = (y1 - y0 + 1) as f32;
    let fill_h = ((pct.clamp(0.0, 100.0) / 100.0) * h).round() as i32;
    for y in y0..=y1 {
        for x in x0..=x1 {
            let filled = y > y1 - fill_h;
            put_px(rgba, x, y, if filled { [fg[0], fg[1], fg[2], 0xFF] } else { track });
        }
    }
}

fn draw_dual_bar(rgba: &mut [u8], primary_pct: f32, secondary_pct: f32, cfg: &TrayIconConfig) {
    let c1 = fg_color(cfg, primary_pct);
    let c2 = secondary_color(cfg);
    let track = match cfg.bg_style {
        TrayBgStyle::LightPill => [0xD0, 0xD7, 0xDE, 0xFF],
        _ => [0x26, 0x2C, 0x36, 0xC8],
    };
    let y0 = 4i32;
    let y1 = 27i32;
    let h = (y1 - y0 + 1) as f32;
    let f1 = ((primary_pct.clamp(0.0, 100.0) / 100.0) * h).round() as i32;
    let f2 = ((secondary_pct.clamp(0.0, 100.0) / 100.0) * h).round() as i32;
    for y in y0..=y1 {
        for x in 5..=14 {
            let filled = y > y1 - f1;
            put_px(rgba, x, y, if filled { [c1[0], c1[1], c1[2], 0xFF] } else { track });
        }
        for x in 17..=26 {
            let filled = y > y1 - f2;
            put_px(rgba, x, y, if filled { [c2[0], c2[1], c2[2], 0xFF] } else { track });
        }
    }
}

/// Renders a 32x32 RGBA bitmap for the given configuration and telemetry values.
/// Returns `None` when `mode == TrayIconMode::Logo` (caller should use the embedded logo icon).
pub fn render_tray_rgba(
    cfg: &TrayIconConfig,
    primary_value: f32,
    secondary_ram_pct: f32,
    history: &[f32],
) -> Option<Vec<u8>> {
    if cfg.mode == TrayIconMode::Logo {
        return None;
    }
    let mut rgba = vec![0u8; (ICON_SIZE * ICON_SIZE * 4) as usize];
    fill_bg(&mut rgba, cfg.bg_style);
    // Normalize threshold percentage (temperature maps roughly 0..100 C).
    let threshold_pct = primary_value.clamp(0.0, 100.0);
    let fg = fg_color(cfg, threshold_pct);
    match cfg.mode {
        TrayIconMode::Logo => return None,
        TrayIconMode::Number => {
            let n = primary_value.round().clamp(0.0, 999.0) as u32;
            draw_number(&mut rgba, n, cfg, fg);
        }
        TrayIconMode::Graph => {
            draw_graph(&mut rgba, history, fg);
        }
        TrayIconMode::Bar => {
            draw_single_bar(&mut rgba, threshold_pct, fg, cfg.bg_style);
        }
        TrayIconMode::DualBar => {
            draw_dual_bar(&mut rgba, threshold_pct, secondary_ram_pct, cfg);
        }
    }
    Some(rgba)
}

/// Renders a muted `--` badge when a sensor metric (e.g. CPU temp / GPU) is unavailable.
pub fn render_unavailable_rgba(cfg: &TrayIconConfig) -> Vec<u8> {
    let mut rgba = vec![0u8; (ICON_SIZE * ICON_SIZE * 4) as usize];
    fill_bg(&mut rgba, cfg.bg_style);
    let fg = match cfg.color_mode {
        TrayColorMode::MonochromeDark => [0x4B, 0x55, 0x63, 0xFF],
        _ => [0x8B, 0x94, 0x9E, 0xFF],
    };
    for y in 14..=17 {
        for x in 6..=13 {
            put_px(&mut rgba, x, y, fg);
        }
        for x in 18..=25 {
            put_px(&mut rgba, x, y, fg);
        }
    }
    rgba
}

/// Compute a lightweight render signature so we skip redundant `set_icon()` calls when
/// nothing visible changed.
pub fn render_signature(cfg: &TrayIconConfig, primary_value: Option<f32>, ram_pct: f32, history: &[f32]) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    (cfg.mode as u8).hash(&mut h);
    (cfg.metric as u8).hash(&mut h);
    (cfg.color_mode as u8).hash(&mut h);
    cfg.custom_color.hash(&mut h);
    (cfg.bg_style as u8).hash(&mut h);
    cfg.warn_threshold.hash(&mut h);
    cfg.crit_threshold.hash(&mut h);
    primary_value.map(|v| v.round() as i32).hash(&mut h);
    if cfg.mode == TrayIconMode::DualBar {
        (ram_pct.round() as i32).hash(&mut h);
    }
    if cfg.mode == TrayIconMode::Graph {
        let start = history.len().saturating_sub(26);
        for &v in &history[start..] {
            (v.round() as i32).hash(&mut h);
        }
    }
    h.finish()
}

pub fn metric_value(
    metric: TrayMetric,
    cpu_pct: f32,
    ram_pct: f32,
    cpu_temp_c: Option<f32>,
    gpu_pct: Option<f32>,
) -> Option<f32> {
    match metric {
        TrayMetric::Cpu => Some(cpu_pct.clamp(0.0, 100.0)),
        TrayMetric::Ram => Some(ram_pct.clamp(0.0, 100.0)),
        TrayMetric::CpuTemp => cpu_temp_c.map(|v| v.clamp(0.0, 120.0)),
        TrayMetric::Gpu => gpu_pct.map(|v| v.clamp(0.0, 100.0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_dynamic_modes() {
        let mut cfg = TrayIconConfig::default();
        assert!(render_tray_rgba(&cfg, 42.0, 50.0, &[10.0, 40.0]).is_none());
        for mode in [
            TrayIconMode::Number,
            TrayIconMode::Graph,
            TrayIconMode::Bar,
            TrayIconMode::DualBar,
        ] {
            cfg.mode = mode;
            let bytes = render_tray_rgba(&cfg, 73.0, 61.0, &[12.0, 33.0, 73.0]).unwrap();
            assert_eq!(bytes.len(), (ICON_SIZE * ICON_SIZE * 4) as usize);
            assert!(bytes.chunks_exact(4).any(|px| px[3] > 0));
        }
    }

    #[test]
    fn parses_hex_with_fallback() {
        assert_eq!(parse_hex_color("#112233"), [0x11, 0x22, 0x33]);
        assert_eq!(parse_hex_color("AABBCC"), [0xAA, 0xBB, 0xCC]);
        assert_eq!(parse_hex_color("bad"), [0x4D, 0xA3, 0xFF]);
        assert_eq!(parse_hex_color("ééé"), [0x4D, 0xA3, 0xFF]); // 6 UTF-8 bytes, must not panic
    }

    #[test]
    fn graph_signature_reflects_history_values() {
        let mut cfg = TrayIconConfig::default();
        cfg.mode = TrayIconMode::Graph;
        let s1 = render_signature(&cfg, Some(20.0), 50.0, &[10.0, 20.0]);
        let s2 = render_signature(&cfg, Some(20.0), 50.0, &[80.0, 20.0]);
        assert_ne!(s1, s2);
        assert!(metric_value(TrayMetric::CpuTemp, 50.0, 60.0, None, None).is_none());
        assert!(metric_value(TrayMetric::Gpu, 50.0, 60.0, None, None).is_none());
    }
}

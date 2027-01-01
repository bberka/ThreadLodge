//! Linux panel tray icon via freedesktop/KDE `StatusNotifierItem` (`ksni`).
//! Uses pure-Rust D-Bus (`zbus` over `async-io`, zero GTK/C library dependency)
//! so it works cleanly alongside `eframe` on KDE Plasma, Hyprland/Waybar, Sway,
//! COSMIC, and GNOME (with AppIndicator). Degrades gracefully when no session
//! bus or StatusNotifierWatcher is available.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    OpenWindow,
    ToggleGuard,
    ToggleProBalance,
    ToggleGameMode,
    ApplyNow,
    Quit,
}

#[derive(Debug, Clone)]
pub struct TrayState {
    pub tooltip_title: String,
    pub tooltip_body: String,
    pub argb_icon: Option<(i32, i32, Vec<u8>)>,
    pub guard_enabled: bool,
    pub probalance_enabled: bool,
    pub game_mode_active: bool,
}

impl Default for TrayState {
    fn default() -> Self {
        Self {
            tooltip_title: "ThreadLodge".into(),
            tooltip_body: "Ready".into(),
            argb_icon: None,
            guard_enabled: true,
            probalance_enabled: true,
            game_mode_active: false,
        }
    }
}

/// Converts packed RGBA8 pixels (from `threadlodge_core::tray_render`) into
/// StatusNotifierItem ARGB32 network byte order (`[A, R, G, B]` per pixel).
pub fn rgba_to_argb(rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rgba.len());
    for px in rgba.chunks_exact(4) {
        out.push(px[3]); // A
        out.push(px[0]); // R
        out.push(px[1]); // G
        out.push(px[2]); // B
    }
    out
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use ksni::blocking::{Handle, TrayMethods};
    use ksni::{Icon, MenuItem, ToolTip, Tray};
    use std::sync::mpsc::{self, Receiver, Sender};

    struct TlTray {
        state: TrayState,
        tx: Sender<TrayAction>,
    }

    impl Tray for TlTray {
        fn id(&self) -> String {
            "threadlodge".into()
        }

        fn title(&self) -> String {
            self.state.tooltip_title.clone()
        }

        fn icon_pixmap(&self) -> Vec<Icon> {
            match self.state.argb_icon {
                Some((w, h, ref data)) if !data.is_empty() => vec![Icon {
                    width: w,
                    height: h,
                    data: data.clone(),
                }],
                _ => Vec::new(),
            }
        }

        fn icon_name(&self) -> String {
            if self.state.argb_icon.is_some() {
                String::new()
            } else {
                "utilities-system-monitor".into()
            }
        }

        fn tool_tip(&self) -> ToolTip {
            ToolTip {
                title: self.state.tooltip_title.clone(),
                description: self.state.tooltip_body.clone(),
                ..Default::default()
            }
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            let _ = self.tx.send(TrayAction::OpenWindow);
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            use ksni::menu::*;
            vec![
                StandardItem {
                    label: "Open ThreadLodge".into(),
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.tx.send(TrayAction::OpenWindow);
                    }),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                CheckmarkItem {
                    label: "Auto-Apply (Guard)".into(),
                    checked: self.state.guard_enabled,
                    activate: Box::new(|this: &mut Self| {
                        this.state.guard_enabled = !this.state.guard_enabled;
                        let _ = this.tx.send(TrayAction::ToggleGuard);
                    }),
                    ..Default::default()
                }
                .into(),
                CheckmarkItem {
                    label: "ProBalance".into(),
                    checked: self.state.probalance_enabled,
                    activate: Box::new(|this: &mut Self| {
                        this.state.probalance_enabled = !this.state.probalance_enabled;
                        let _ = this.tx.send(TrayAction::ToggleProBalance);
                    }),
                    ..Default::default()
                }
                .into(),
                CheckmarkItem {
                    label: "Game Mode".into(),
                    checked: self.state.game_mode_active,
                    activate: Box::new(|this: &mut Self| {
                        this.state.game_mode_active = !this.state.game_mode_active;
                        let _ = this.tx.send(TrayAction::ToggleGameMode);
                    }),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                StandardItem {
                    label: "Apply Rules Now".into(),
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.tx.send(TrayAction::ApplyNow);
                    }),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                StandardItem {
                    label: "Quit ThreadLodge".into(),
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.tx.send(TrayAction::Quit);
                    }),
                    ..Default::default()
                }
                .into(),
            ]
        }
    }

    pub struct TrayServiceHandle {
        handle: Option<Handle<TlTray>>,
        rx: Receiver<TrayAction>,
    }

    impl TrayServiceHandle {
        pub fn start(initial: TrayState) -> Option<Self> {
            let (tx, rx) = mpsc::channel();
            let tray = TlTray {
                state: initial,
                tx,
            };
            match tray.assume_sni_available(false).spawn() {
                Ok(handle) => Some(Self {
                    handle: Some(handle),
                    rx,
                }),
                Err(_) => None,
            }
        }

        pub fn update(&self, state: TrayState) {
            if let Some(ref h) = self.handle {
                let _ = h.update(|t| {
                    t.state = state;
                });
            }
        }

        pub fn try_recv(&self) -> Option<TrayAction> {
            self.rx.try_recv().ok()
        }
    }

    impl Drop for TrayServiceHandle {
        fn drop(&mut self) {
            if let Some(h) = self.handle.take() {
                let _ = h.shutdown();
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub struct TrayServiceHandle;

    impl TrayServiceHandle {
        pub fn start(_initial: TrayState) -> Option<Self> {
            None
        }

        pub fn update(&self, _state: TrayState) {}

        pub fn try_recv(&self) -> Option<TrayAction> {
            None
        }
    }
}

pub use imp::TrayServiceHandle;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_rgba_to_argb_network_order() {
        let rgba = [10u8, 20, 30, 255, 1, 2, 3, 128];
        let argb = rgba_to_argb(&rgba);
        assert_eq!(argb, vec![255, 10, 20, 30, 128, 1, 2, 3]);
    }
}

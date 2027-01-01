//! Shared IPC request/response protocol used by both Windows named pipes
//! and Linux Unix domain sockets.

use crate::config::{AppAction, TrayBgStyle, TrayColorMode, TrayIconMode, TrayMetric};
use serde::{Deserialize, Serialize};
use std::sync::mpsc::SyncSender;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    Action {
        action: AppAction,
    },
    SetTray {
        mode: Option<TrayIconMode>,
        metric: Option<TrayMetric>,
        color_mode: Option<TrayColorMode>,
        custom_color: Option<String>,
        bg_style: Option<TrayBgStyle>,
    },
    SetGuard {
        enabled: bool,
    },
    SetGameMode {
        active: bool,
    },
    ReloadConfig,
    Quit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveStatusPayload {
    pub version: String,
    pub pid: u32,
    pub guard_enabled: bool,
    pub probalance_enabled: bool,
    pub game_mode_active: bool,
    pub keep_awake: bool,
    pub hotkeys_enabled: bool,
    pub cpu_pct: f32,
    pub ram_pct: u32,
    pub restrained_count: usize,
    pub rules_count: usize,
    pub tray_mode: TrayIconMode,
    pub tray_metric: TrayMetric,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<LiveStatusPayload>,
}

impl IpcResponse {
    pub fn ok(message: impl Into<String>) -> Self {
        Self {
            ok: true,
            message: message.into(),
            status: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
            status: None,
        }
    }

    pub fn with_status(status: LiveStatusPayload) -> Self {
        Self {
            ok: true,
            message: "ok".into(),
            status: Some(status),
        }
    }
}

pub struct IncomingIpc {
    pub req: IpcRequest,
    pub reply: SyncSender<IpcResponse>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_protocol_round_trip() {
        let req = IpcRequest::SetTray {
            mode: Some(TrayIconMode::Graph),
            metric: Some(TrayMetric::Cpu),
            color_mode: Some(TrayColorMode::AutoThreshold),
            custom_color: None,
            bg_style: Some(TrayBgStyle::DarkPill),
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: IpcRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            back,
            IpcRequest::SetTray {
                mode: Some(TrayIconMode::Graph),
                metric: Some(TrayMetric::Cpu),
                ..
            }
        ));

        let resp = IpcResponse::ok("pong");
        let rjson = serde_json::to_string(&resp).unwrap();
        let rback: IpcResponse = serde_json::from_str(&rjson).unwrap();
        assert!(rback.ok);
        assert_eq!(rback.message, "pong");
    }
}

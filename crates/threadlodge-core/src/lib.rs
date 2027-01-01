//! Cross-platform core crate for ThreadLodge.
//! Contains shared config/rule schema (with OS scoping and portable GitHub-sync export),
//! IPC protocol types, platform capability & backend traits, pure-Rust dynamic tray
//! icon rendering, updater security/verification helpers, and Fluent Dark theme tokens.

pub mod config;
pub mod ipc_protocol;
pub mod platform;
pub mod theme;
pub mod tray_render;
pub mod updater_common;

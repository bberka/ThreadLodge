//! Shared Windows 11 Fluent Dark palette and layout constants.
//! Used by both `threadlodge-windows` and `threadlodge-linux` so the GUI
//! looks and feels consistent across both operating systems.

pub const BG_APP_RGB: [u8; 3] = [0x19, 0x19, 0x19];
pub const BG_RAIL_RGB: [u8; 3] = [0x14, 0x14, 0x14];
pub const BG_CARD_RGB: [u8; 3] = [0x22, 0x22, 0x22];
pub const BG_INPUT_RGB: [u8; 3] = [0x1A, 0x1A, 0x1A];
pub const BG_BTN_RGB: [u8; 3] = [0x2D, 0x2D, 0x2D];
pub const BG_HOVER_RGB: [u8; 3] = [0x36, 0x36, 0x36];
pub const BG_POPUP_RGB: [u8; 3] = [0x2A, 0x2A, 0x2A];
pub const BORDER_SUBTLE_RGB: [u8; 3] = [0x35, 0x35, 0x35];
pub const BORDER_INPUT_RGB: [u8; 3] = [0x42, 0x42, 0x42];
pub const ROW_DIVIDER_RGB: [u8; 3] = [0x2C, 0x2C, 0x2C];
pub const ROW_ALT_RGB: [u8; 3] = [0x25, 0x25, 0x25];
pub const ROW_HOVER_RGB: [u8; 3] = [0x30, 0x30, 0x30];
pub const TEXT_PRIMARY_RGB: [u8; 3] = [0xF3, 0xF3, 0xF3];
pub const TEXT_SECONDARY_RGB: [u8; 3] = [0xA6, 0xA6, 0xA6];
pub const TEXT_MUTED_RGB: [u8; 3] = [0x78, 0x78, 0x78];
pub const ACCENT_BLUE_RGB: [u8; 3] = [0x60, 0xCD, 0xFF];
pub const ACCENT_BTN_RGB: [u8; 3] = [0x00, 0x78, 0xD4];
pub const ACCENT_BTN_HOVER_RGB: [u8; 3] = [0x18, 0x86, 0xDC];
pub const STATUS_GREEN_RGB: [u8; 3] = [0x6C, 0xCB, 0x5F];
pub const STATUS_AMBER_RGB: [u8; 3] = [0xFC, 0xE1, 0x00];
pub const STATUS_RED_RGB: [u8; 3] = [0xFF, 0x7B, 0x72];
pub const GRAPH_MEM_RGB: [u8; 3] = [0xB1, 0x80, 0xD7];

pub const SCROLL_GUTTER: f32 = 16.0;
pub const INPUT_H: f32 = 32.0;
pub const ROW_H: f32 = 34.0;
pub const BADGE_H: f32 = 20.0;
pub const BADGE_PAD_X: f32 = 7.0;

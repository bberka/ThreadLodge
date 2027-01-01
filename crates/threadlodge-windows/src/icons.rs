//! Async cached Windows executable icon loader (`SHGetFileInfoW` + `GetDIBits`).
//! Zero new crates, zero UI-thread blocking, proper GDI handle cleanup.

use eframe::egui::{self, ColorImage, TextureHandle, TextureOptions};
use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{self, Receiver, Sender};

const MAX_CACHE_ENTRIES: usize = 512;

pub struct IconCache {
    textures: HashMap<String, Option<TextureHandle>>,
    in_flight: HashSet<String>,
    req_tx: Sender<String>,
    resp_rx: Receiver<(String, Option<(usize, usize, Vec<u8>)>)>,
}

impl Default for IconCache {
    fn default() -> Self {
        Self::new()
    }
}

impl IconCache {
    pub fn new() -> Self {
        let (req_tx, req_rx) = mpsc::channel::<String>();
        let (resp_tx, resp_rx) = mpsc::channel::<(String, Option<(usize, usize, Vec<u8>)>)>();
        let _ = std::thread::Builder::new()
            .name("tl-icons".into())
            .spawn(move || {
                while let Ok(path) = req_rx.recv() {
                    let img = imp::extract_exe_icon_rgba(&path);
                    if resp_tx.send((path, img)).is_err() {
                        break;
                    }
                }
            });
        Self {
            textures: HashMap::new(),
            in_flight: HashSet::new(),
            req_tx,
            resp_rx,
        }
    }

    /// Uploads any decoded icons delivered by the background worker.
    /// Returns true if at least one new icon texture was uploaded.
    pub fn poll_uploads(&mut self, ctx: &egui::Context) -> bool {
        let mut uploaded = false;
        while let Ok((key, img_opt)) = self.resp_rx.try_recv() {
            self.in_flight.remove(&key);
            if self.textures.len() >= MAX_CACHE_ENTRIES && !self.textures.contains_key(&key) {
                continue;
            }
            let tex = img_opt.map(|(w, h, rgba)| {
                let ci = ColorImage::from_rgba_unmultiplied([w, h], &rgba);
                ctx.load_texture(format!("proc_icon_{key}"), ci, TextureOptions::LINEAR)
            });
            self.textures.insert(key, tex);
            uploaded = true;
        }
        uploaded
    }

    /// Looks up a cached texture handle for `exe_path`, or queues async extraction.
    pub fn get_or_request(&mut self, exe_path: &str) -> Option<&TextureHandle> {
        let key = exe_path.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        if !self.textures.contains_key(&key) {
            if self.in_flight.len() < 64
                && self.textures.len() < MAX_CACHE_ENTRIES
                && self.in_flight.insert(key.clone())
            {
                let _ = self.req_tx.send(key);
            }
            return None;
        }
        self.textures.get(&key).and_then(|o| o.as_ref())
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::{OsStr, c_void};
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    const SHGFI_ICON: u32 = 0x0000_0100;
    const SHGFI_SMALLICON: u32 = 0x0000_0001;
    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;

    #[repr(C)]
    struct ShFileInfoW {
        h_icon: isize,
        i_icon: i32,
        dw_attributes: u32,
        sz_display_name: [u16; 260],
        sz_type_name: [u16; 80],
    }

    #[repr(C)]
    struct IconInfo {
        f_icon: i32,
        x_hotspot: u32,
        y_hotspot: u32,
        hbm_mask: isize,
        hbm_color: isize,
    }

    #[repr(C)]
    struct Bitmap {
        bm_type: i32,
        bm_width: i32,
        bm_height: i32,
        bm_width_bytes: i32,
        bm_planes: u16,
        bm_bits_pixel: u16,
        bm_bits: *mut c_void,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [u32; 1],
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHGetFileInfoW(
            psz_path: *const u16,
            dw_file_attributes: u32,
            psfi: *mut ShFileInfoW,
            cb_file_info: u32,
            u_flags: u32,
        ) -> usize;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetIconInfo(h_icon: isize, piconinfo: *mut IconInfo) -> i32;
        fn DestroyIcon(h_icon: isize) -> i32;
        fn GetDC(hwnd: isize) -> isize;
        fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
    }

    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn GetObjectW(hgdiobj: isize, cb_buffer: i32, lpv_object: *mut c_void) -> i32;
        fn DeleteObject(ho: isize) -> i32;
        fn GetDIBits(
            hdc: isize,
            hbmp: isize,
            start: u32,
            c_lines: u32,
            lpv_bits: *mut u8,
            lpbmi: *mut BitmapInfo,
            usage: u32,
        ) -> i32;
    }

    pub fn extract_exe_icon_rgba(path: &str) -> Option<(usize, usize, Vec<u8>)> {
        let pw: Vec<u16> = OsStr::new(path).encode_wide().chain(Some(0)).collect();
        let mut shfi: ShFileInfoW = unsafe { zeroed() };
        let ok = unsafe {
            SHGetFileInfoW(
                pw.as_ptr(),
                0,
                &mut shfi,
                size_of::<ShFileInfoW>() as u32,
                SHGFI_ICON | SHGFI_SMALLICON,
            )
        };
        if ok == 0 || shfi.h_icon == 0 {
            return None;
        }
        let h_icon = shfi.h_icon;
        let res = read_icon_bits(h_icon);
        unsafe {
            let _ = DestroyIcon(h_icon);
        }
        res
    }

    fn read_icon_bits(h_icon: isize) -> Option<(usize, usize, Vec<u8>)> {
        let mut ii: IconInfo = unsafe { zeroed() };
        if unsafe { GetIconInfo(h_icon, &mut ii) } == 0 {
            return None;
        }
        let hbm_color = ii.hbm_color;
        let hbm_mask = ii.hbm_mask;
        let out = if hbm_color != 0 {
            extract_color_bitmap(hbm_color, hbm_mask)
        } else {
            None
        };
        unsafe {
            if hbm_color != 0 {
                let _ = DeleteObject(hbm_color);
            }
            if hbm_mask != 0 {
                let _ = DeleteObject(hbm_mask);
            }
        }
        out
    }

    fn extract_color_bitmap(hbm_color: isize, hbm_mask: isize) -> Option<(usize, usize, Vec<u8>)> {
        let mut bm: Bitmap = unsafe { zeroed() };
        if unsafe { GetObjectW(hbm_color, size_of::<Bitmap>() as i32, &mut bm as *mut _ as *mut c_void) } == 0 {
            return None;
        }
        let w = bm.bm_width;
        let h = bm.bm_height;
        if !(1..=64).contains(&w) || !(1..=64).contains(&h) {
            return None;
        }
        let hdc = unsafe { GetDC(0) };
        if hdc == 0 {
            return None;
        }
        let mut bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: size_of::<BitmapInfoHeader>() as u32,
                bi_width: w,
                bi_height: -h, // top-down
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: BI_RGB,
                bi_size_image: 0,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            },
            bmi_colors: [0],
        };
        let mut bgra = vec![0u8; (w as usize) * (h as usize) * 4];
        let lines = unsafe {
            GetDIBits(
                hdc,
                hbm_color,
                0,
                h as u32,
                bgra.as_mut_ptr(),
                &mut bmi,
                DIB_RGB_COLORS,
            )
        };
        if lines == 0 {
            unsafe { ReleaseDC(0, hdc) };
            return None;
        }

        // Convert BGRA -> RGBA and handle legacy icons where all alpha bytes are 0.
        let mut has_alpha = false;
        for px in bgra.chunks_exact_mut(4) {
            px.swap(0, 2); // B <-> R
            if px[3] != 0 {
                has_alpha = true;
            }
        }
        if !has_alpha && hbm_mask != 0 {
            let mut mask_bgra = vec![0u8; (w as usize) * (h as usize) * 4];
            let mut mask_bmi = BitmapInfo {
                bmi_header: BitmapInfoHeader {
                    bi_size: size_of::<BitmapInfoHeader>() as u32,
                    bi_width: w,
                    bi_height: -h,
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: BI_RGB,
                    bi_size_image: 0,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                },
                bmi_colors: [0],
            };
            let ml = unsafe {
                GetDIBits(
                    hdc,
                    hbm_mask,
                    0,
                    h as u32,
                    mask_bgra.as_mut_ptr(),
                    &mut mask_bmi,
                    DIB_RGB_COLORS,
                )
            };
            if ml > 0 {
                for (px, mp) in bgra.chunks_exact_mut(4).zip(mask_bgra.chunks_exact(4)) {
                    // Mask white = transparent, black = opaque.
                    px[3] = if mp[0] == 0 { 255 } else { 0 };
                }
            }
        } else if !has_alpha {
            for px in bgra.chunks_exact_mut(4) {
                px[3] = 255;
            }
        }
        unsafe { ReleaseDC(0, hdc) };
        let _ = null::<u8>();
        let _ = null_mut::<u8>();
        Some((w as usize, h as usize, bgra))
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn extract_exe_icon_rgba(_: &str) -> Option<(usize, usize, Vec<u8>)> {
        None
    }
}

//! Linux thermal sensor reader via `/sys/class/hwmon`.

use std::fs;
use std::path::Path;
use threadlodge_core::platform::PortableSensorSnapshot;

pub fn sample_once() -> PortableSensorSnapshot {
    let root = Path::new("/sys/class/hwmon");
    let Ok(rd) = fs::read_dir(root) else {
        return PortableSensorSnapshot {
            source: "unavailable".into(),
            ..Default::default()
        };
    };
    let mut cpu_temp: Option<f32> = None;
    let mut gpu_temp: Option<f32> = None;
    let mut src = String::new();

    for ent in rd.flatten() {
        let dir = ent.path();
        let name = fs::read_to_string(dir.join("name"))
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let temp_c = fs::read_to_string(dir.join("temp1_input"))
            .ok()
            .and_then(|s| s.trim().parse::<f32>().ok())
            .map(|mc| mc / 1000.0)
            .filter(|&c| c > 0.0 && c < 130.0);
        let Some(t) = temp_c else { continue };
        if matches!(name.as_str(), "coretemp" | "k10temp" | "zenpower" | "cpu_thermal") {
            if cpu_temp.is_none() {
                cpu_temp = Some(t);
                src = name.clone();
            }
        } else if name == "acpitz" && cpu_temp.is_none() {
            cpu_temp = Some(t);
            src = name.clone();
        } else if matches!(name.as_str(), "amdgpu" | "nouveau" | "nvidia") && gpu_temp.is_none() {
            gpu_temp = Some(t);
        }
    }

    PortableSensorSnapshot {
        cpu_temp_c: cpu_temp,
        gpu_temp_c: gpu_temp,
        gpu_util_pct: None,
        power_w: None,
        source: if src.is_empty() { "hwmon".into() } else { src },
    }
}

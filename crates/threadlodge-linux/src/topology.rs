//! Linux CPU topology detection via `/sys/devices/system/cpu/`.
//! Identifies SMT siblings and hybrid P-cores vs E-cores using `cpuinfo_max_freq`.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use threadlodge_core::config::CpuPreset;

#[derive(Debug, Clone, Serialize)]
pub struct CpuTopology {
    pub logical_cpus: u32,
    pub physical_cores: u32,
    pub is_hybrid: bool,
    pub p_core_cpus: Vec<u32>,
    pub e_core_cpus: Vec<u32>,
    pub primary_smt_cpus: Vec<u32>,
}

impl CpuTopology {
    pub fn detect() -> Self {
        let root = Path::new("/sys/devices/system/cpu");
        let Ok(rd) = fs::read_dir(root) else {
            return Self::fallback();
        };
        let mut max_freqs: BTreeMap<u32, u64> = BTreeMap::new();
        let mut core_ids: BTreeMap<u32, u32> = BTreeMap::new();
        for ent in rd.flatten() {
            let name = ent.file_name();
            let Some(s) = name.to_str() else { continue };
            let Some(idx_str) = s.strip_prefix("cpu") else { continue };
            let Ok(idx) = idx_str.parse::<u32>() else { continue };
            let base = ent.path();
            let freq = fs::read_to_string(base.join("cpufreq/cpuinfo_max_freq"))
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let core_id = fs::read_to_string(base.join("topology/core_id"))
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .unwrap_or(idx);
            max_freqs.insert(idx, freq);
            core_ids.insert(idx, core_id);
        }
        if max_freqs.is_empty() {
            return Self::fallback();
        }
        Self::from_maps(&max_freqs, &core_ids)
    }

    pub fn from_maps(max_freqs: &BTreeMap<u32, u64>, core_ids: &BTreeMap<u32, u32>) -> Self {
        let logical_cpus = max_freqs.len() as u32;
        let unique_cores: BTreeSet<u32> = core_ids.values().copied().collect();
        let mut seen_core = BTreeSet::new();
        let mut primary_smt_cpus = Vec::new();
        for (&cpu, &cid) in core_ids {
            if seen_core.insert(cid) {
                primary_smt_cpus.push(cpu);
            }
        }
        let max_f = max_freqs.values().copied().max().unwrap_or(0);
        let min_f = max_freqs.values().copied().filter(|&v| v > 0).min().unwrap_or(max_f);
        let is_hybrid = max_f > 0 && min_f > 0 && (max_f as f64 / min_f as f64) > 1.15;
        let threshold = if is_hybrid { (max_f + min_f) / 2 } else { 0 };
        let mut p_core_cpus = Vec::new();
        let mut e_core_cpus = Vec::new();
        for (&cpu, &freq) in max_freqs {
            if !is_hybrid || freq >= threshold {
                p_core_cpus.push(cpu);
            } else {
                e_core_cpus.push(cpu);
            }
        }
        Self {
            logical_cpus,
            physical_cores: unique_cores.len().max(1) as u32,
            is_hybrid,
            p_core_cpus,
            e_core_cpus,
            primary_smt_cpus,
        }
    }

    fn fallback() -> Self {
        let n = crate::procfs::logical_cpu_count();
        let all: Vec<u32> = (0..n).collect();
        Self {
            logical_cpus: n,
            physical_cores: n,
            is_hybrid: false,
            p_core_cpus: all.clone(),
            e_core_cpus: Vec::new(),
            primary_smt_cpus: all,
        }
    }

    pub fn resolve_preset(&self, preset: CpuPreset) -> Vec<u32> {
        let all: Vec<u32> = (0..self.logical_cpus).collect();
        match preset {
            CpuPreset::All => all,
            CpuPreset::PCores => {
                if self.p_core_cpus.is_empty() { all } else { self.p_core_cpus.clone() }
            }
            CpuPreset::ECores => {
                if self.e_core_cpus.is_empty() { all } else { self.e_core_cpus.clone() }
            }
            CpuPreset::NoSmt => {
                if self.primary_smt_cpus.is_empty() { all } else { self.primary_smt_cpus.clone() }
            }
            CpuPreset::L3Group(_) => all,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_hybrid_intel_topology() {
        let mut freqs = BTreeMap::new();
        let mut cores = BTreeMap::new();
        // 2 P-cores with SMT (4 threads @ 5.0 GHz) + 2 E-cores (2 threads @ 3.6 GHz)
        for (cpu, cid, f) in [
            (0, 0, 5_000_000),
            (1, 0, 5_000_000),
            (2, 1, 5_000_000),
            (3, 1, 5_000_000),
            (4, 2, 3_600_000),
            (5, 3, 3_600_000),
        ] {
            freqs.insert(cpu, f);
            cores.insert(cpu, cid);
        }
        let topo = CpuTopology::from_maps(&freqs, &cores);
        assert!(topo.is_hybrid);
        assert_eq!(topo.physical_cores, 4);
        assert_eq!(topo.p_core_cpus, vec![0, 1, 2, 3]);
        assert_eq!(topo.e_core_cpus, vec![4, 5]);
        assert_eq!(topo.primary_smt_cpus, vec![0, 2, 4, 5]);
    }
}

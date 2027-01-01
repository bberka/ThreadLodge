use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct CpuSetEntry {
    pub id: u32,
    #[serde(default)]
    pub group: u16,
    pub logical_index: u32,
    pub core_index: u8,
    pub llc_index: u8,
    pub efficiency_class: u8,
    pub parked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CpuTopology {
    pub logical_cpus: u32,
    pub physical_cores: u32,
    pub p_core_count: u32,
    pub e_core_count: u32,
    pub is_hybrid: bool,
    pub l3_groups: Vec<u8>,
    pub sets: Vec<CpuSetEntry>,
}

impl CpuTopology {
    pub fn detect() -> Self {
        #[cfg(windows)]
        {
            detect_windows()
        }
        #[cfg(not(windows))]
        {
            let n = std::thread::available_parallelism()
                .map(|v| v.get() as u32)
                .unwrap_or(1);
            let sets = (0..n)
                .map(|i| CpuSetEntry {
                    id: i,
                    group: 0,
                    logical_index: i,
                    core_index: i as u8,
                    llc_index: 0,
                    efficiency_class: 0,
                    parked: false,
                })
                .collect();
            Self {
                logical_cpus: n,
                physical_cores: n,
                p_core_count: n,
                e_core_count: 0,
                is_hybrid: false,
                l3_groups: vec![0],
                sets,
            }
        }
    }

    pub fn summary(&self) -> String {
        if self.is_hybrid {
            let p_threads = self
                .sets
                .iter()
                .filter(|s| s.efficiency_class == self.max_efficiency_class())
                .count();
            let e_threads = self.sets.len().saturating_sub(p_threads);
            format!(
                "{}T  ({}P/{}T + {}E/{}T  |  {} L3)",
                self.logical_cpus,
                self.p_core_count,
                p_threads,
                self.e_core_count,
                e_threads,
                self.l3_groups.len()
            )
        } else {
            format!(
                "{}C / {}T  |  {} L3",
                self.physical_cores,
                self.logical_cpus,
                self.l3_groups.len()
            )
        }
    }

    pub fn max_efficiency_class(&self) -> u8 {
        self.sets.iter().map(|s| s.efficiency_class).max().unwrap_or(0)
    }

    pub fn min_efficiency_class(&self) -> u8 {
        self.sets.iter().map(|s| s.efficiency_class).min().unwrap_or(0)
    }

    /// Returns `(cpu_set_ids, logical_indices, affinity_mask)` for a named topology preset.
    pub fn resolve_preset(&self, preset: crate::config::CpuPreset) -> (Vec<u32>, Vec<u32>, u64) {
        use crate::config::CpuPreset;
        let max_eff = self.max_efficiency_class();
        let min_eff = self.min_efficiency_class();
        let chosen: Vec<&CpuSetEntry> = match preset {
            CpuPreset::All => self.sets.iter().collect(),
            CpuPreset::PCores => {
                if self.is_hybrid {
                    self.sets.iter().filter(|s| s.efficiency_class == max_eff).collect()
                } else {
                    self.sets.iter().collect()
                }
            }
            CpuPreset::ECores => {
                if self.is_hybrid {
                    self.sets.iter().filter(|s| s.efficiency_class == min_eff).collect()
                } else {
                    self.sets.iter().collect()
                }
            }
            CpuPreset::NoSmt => {
                let mut seen = std::collections::HashSet::new();
                self.sets
                    .iter()
                    .filter(|s| seen.insert((s.group, s.core_index)))
                    .collect()
            }
            CpuPreset::L3Group(g) => {
                let grp: Vec<&CpuSetEntry> = self.sets.iter().filter(|s| s.llc_index == g).collect();
                if grp.is_empty() {
                    self.sets.iter().collect()
                } else {
                    grp
                }
            }
        };

        let ids: Vec<u32> = chosen.iter().map(|s| s.id).collect();
        let logical: Vec<u32> = chosen.iter().map(|s| s.logical_index).collect();
        let mut mask = 0u64;
        for s in &chosen {
            if s.group == 0 && s.logical_index < 64 {
                mask |= 1u64 << s.logical_index;
            }
        }
        (ids, logical, mask)
    }

    /// Group logical CPUs by physical core (P-cores first) so Instance Balancer avoids SMT siblings.
    /// Preserves processor group ID so multi-group servers do not collide across groups.
    pub fn physical_core_groups(&self) -> Vec<Vec<u32>> {
        let mut by_core: std::collections::BTreeMap<(u8, u16, u8), Vec<u32>> =
            std::collections::BTreeMap::new();
        for s in &self.sets {
            // Sort highest efficiency class first via reverse key.
            let rev_eff = u8::MAX.saturating_sub(s.efficiency_class);
            by_core
                .entry((rev_eff, s.group, s.core_index))
                .or_default()
                .push(s.logical_index);
        }
        by_core.into_values().collect()
    }
}

#[cfg(windows)]
fn detect_windows() -> CpuTopology {
    use std::collections::HashSet;
    use std::ffi::c_void;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemCpuSetInformation(
            information: *mut u8,
            buffer_length: u32,
            returned_length: *mut u32,
            process: *mut c_void,
            flags: u32,
        ) -> i32;
    }

    let mut needed = 0u32;
    let proc = unsafe { GetCurrentProcess() };
    unsafe { GetSystemCpuSetInformation(std::ptr::null_mut(), 0, &mut needed, proc, 0) };
    let mut sets = Vec::new();
    if needed > 0 {
        let mut buf = vec![0u8; needed as usize];
        if unsafe {
            GetSystemCpuSetInformation(buf.as_mut_ptr(), needed, &mut needed, proc, 0)
        } != 0
        {
            let mut offset = 0usize;
            while offset + 20 <= needed as usize {
                let entry_size =
                    u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
                let entry_type =
                    u32::from_le_bytes(buf[offset + 4..offset + 8].try_into().unwrap());
                if entry_size == 0 || offset + entry_size > needed as usize {
                    break;
                }
                // SYSTEM_CPU_SET_INFORMATION (type 0 == CpuSetInformation):
                // +8 Id (u32), +12 Group (u16), +14 LogicalProcessorIndex (u8),
                // +15 CoreIndex (u8), +16 LastLevelCacheIndex (u8), +17 NumaNodeIndex (u8),
                // +18 EfficiencyClass (u8), +19 AllFlags (u8, bit 0 == Parked)
                if entry_type == 0 {
                    let id = u32::from_le_bytes(buf[offset + 8..offset + 12].try_into().unwrap());
                    let group = u16::from_le_bytes(buf[offset + 12..offset + 14].try_into().unwrap());
                    let logical_index = buf[offset + 14] as u32;
                    let core_index = buf[offset + 15];
                    let llc_index = buf[offset + 16];
                    let efficiency_class = buf[offset + 18];
                    let parked = (buf[offset + 19] & 0x01) != 0;
                    sets.push(CpuSetEntry {
                        id,
                        group,
                        logical_index,
                        core_index,
                        llc_index,
                        efficiency_class,
                        parked,
                    });
                }
                offset += entry_size;
            }
        }
    }

    let logical_cpus = sets.len() as u32;
    let mut phys_cores: HashSet<(u16, u8)> = HashSet::new();
    let mut eff_classes: HashSet<u8> = HashSet::new();
    let mut llcs: std::collections::BTreeSet<u8> = std::collections::BTreeSet::new();
    for s in &sets {
        phys_cores.insert((s.group, s.core_index));
        eff_classes.insert(s.efficiency_class);
        llcs.insert(s.llc_index);
    }
    let is_hybrid = eff_classes.len() > 1;
    let max_eff = sets.iter().map(|s| s.efficiency_class).max().unwrap_or(0);
    let mut p_cores: HashSet<(u16, u8)> = HashSet::new();
    let mut e_cores: HashSet<(u16, u8)> = HashSet::new();
    for s in &sets {
        if !is_hybrid || s.efficiency_class == max_eff {
            p_cores.insert((s.group, s.core_index));
        } else {
            e_cores.insert((s.group, s.core_index));
        }
    }

    CpuTopology {
        logical_cpus,
        physical_cores: phys_cores.len() as u32,
        p_core_count: p_cores.len() as u32,
        e_core_count: e_cores.len() as u32,
        is_hybrid,
        l3_groups: llcs.into_iter().collect(),
        sets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CpuPreset;

    fn fake_hybrid() -> CpuTopology {
        let mut sets = Vec::new();
        // 2 P-cores with SMT (logical 0..4, eff 1)
        for core in 0..2u8 {
            for t in 0..2u32 {
                let l = core as u32 * 2 + t;
                sets.push(CpuSetEntry {
                    id: 100 + l,
                    group: 0,
                    logical_index: l,
                    core_index: core,
                    llc_index: 0,
                    efficiency_class: 1,
                    parked: false,
                });
            }
        }
        // 2 E-cores (logical 4..6, eff 0)
        for e in 0..2u8 {
            let l = 4 + e as u32;
            sets.push(CpuSetEntry {
                id: 100 + l,
                group: 0,
                logical_index: l,
                core_index: 2 + e,
                llc_index: 0,
                efficiency_class: 0,
                parked: false,
            });
        }
        CpuTopology {
            logical_cpus: 6,
            physical_cores: 4,
            p_core_count: 2,
            e_core_count: 2,
            is_hybrid: true,
            l3_groups: vec![0],
            sets,
        }
    }

    #[test]
    fn resolves_hybrid_presets() {
        let topo = fake_hybrid();
        assert_eq!(topo.resolve_preset(CpuPreset::PCores).1, vec![0, 1, 2, 3]);
        assert_eq!(topo.resolve_preset(CpuPreset::ECores).1, vec![4, 5]);
        assert_eq!(topo.resolve_preset(CpuPreset::NoSmt).1, vec![0, 2, 4, 5]);
        assert_eq!(topo.physical_core_groups().len(), 4);
    }
}

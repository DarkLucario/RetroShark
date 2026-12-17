//! Recursive multi-level pointer scanner & .ptr rescan engine (Cheat Engine parity).

use std::fmt::Write;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticRegion {
    pub name: String,
    pub start: u64,
    pub end: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointerChain {
    pub base_module: String,
    pub base_offset: u64,
    pub offsets: Vec<u64>,
}

impl PointerChain {
    pub fn format_ce(&self) -> String {
        let mut s = format!("\"{}\"+{:X}", self.base_module, self.base_offset);
        for &off in &self.offsets {
            let _ = write!(s, " -> +{:X}", off);
        }
        s
    }

    pub fn parse_line(line: &str) -> Option<Self> {
        let mut parts = line.trim().split('\t');
        let base_module = parts.next()?.to_string();
        let base_offset = u64::from_str_radix(parts.next()?, 16).ok()?;
        let mut offsets = Vec::new();
        for p in parts {
            if !p.is_empty() {
                offsets.push(u64::from_str_radix(p, 16).ok()?);
            }
        }
        Some(Self {
            base_module,
            base_offset,
            offsets,
        })
    }

    pub fn serialize_line(&self) -> String {
        let mut s = format!("{}\t{:x}", self.base_module, self.base_offset);
        for &off in &self.offsets {
            let _ = write!(s, "\t{:x}", off);
        }
        s
    }
}

/// Sorted list of (target_value, pointer_address) for binary-search reverse pointer lookup.
#[derive(Clone, Debug, Default)]
pub struct PointerIndex {
    /// Sorted by `target` ascending, then `ptr_addr` ascending.
    pub by_target: Vec<(u64, u64)>,
    /// Sorted by `ptr_addr` ascending for O(log N) forward dereference.
    pub by_addr: Vec<(u64, u64)>,
}

impl PointerIndex {
    pub fn build(regions: &[(u64, &[u8])], ptr_width: usize, big_endian: bool) -> Self {
        let mut by_target = Vec::new();
        let mut by_addr = Vec::new();
        let step = if ptr_width == 4 { 4 } else { 8 };
        for &(base, bytes) in regions {
            if bytes.len() < step {
                continue;
            }
            let first = (step - (base as usize % step)) % step;
            for off in (first..=bytes.len() - step).step_by(step) {
                let target = if step == 4 {
                    let b: [u8; 4] = bytes[off..off + 4].try_into().unwrap();
                    if big_endian { u32::from_be_bytes(b) as u64 } else { u32::from_le_bytes(b) as u64 }
                } else {
                    let b: [u8; 8] = bytes[off..off + 8].try_into().unwrap();
                    if big_endian { u64::from_be_bytes(b) } else { u64::from_le_bytes(b) }
                };
                if target == 0 {
                    continue;
                }
                let ptr_addr = base + off as u64;
                by_target.push((target, ptr_addr));
                by_addr.push((ptr_addr, target));
            }
        }
        by_target.sort_unstable();
        by_addr.sort_unstable();
        Self { by_target, by_addr }
    }

    pub fn deref(&self, ptr_addr: u64) -> Option<u64> {
        let idx = self.by_addr.binary_search_by_key(&ptr_addr, |&(a, _)| a).ok()?;
        Some(self.by_addr[idx].1)
    }

    pub fn pointers_in_range(&self, lo: u64, hi: u64) -> &[(u64, u64)] {
        let start = self.by_target.partition_point(|&(t, _)| t < lo);
        let end = self.by_target.partition_point(|&(t, _)| t <= hi);
        &self.by_target[start..end]
    }
}

pub fn scan_chains(
    index: &PointerIndex,
    static_regions: &[StaticRegion],
    target: u64,
    max_depth: usize,
    max_offset: u64,
    max_results: usize,
) -> Vec<PointerChain> {
    let mut results = Vec::new();
    if max_depth == 0 || max_results == 0 {
        return results;
    }
    let mut current_offsets = Vec::with_capacity(max_depth);
    recurse_scan(
        index,
        static_regions,
        target,
        max_depth,
        max_offset,
        max_results,
        &mut current_offsets,
        &mut results,
    );
    results
}

#[allow(clippy::too_many_arguments)]
fn recurse_scan(
    index: &PointerIndex,
    static_regions: &[StaticRegion],
    node: u64,
    depth_left: usize,
    max_offset: u64,
    max_results: usize,
    offsets_rev: &mut Vec<u64>,
    results: &mut Vec<PointerChain>,
) {
    if results.len() >= max_results || depth_left == 0 {
        return;
    }
    let lo = node.saturating_sub(max_offset);
    for &(pointed_val, ptr_addr) in index.pointers_in_range(lo, node) {
        if results.len() >= max_results {
            break;
        }
        let off = node - pointed_val;
        offsets_rev.push(off);
        if let Some(st) = static_regions.iter().find(|r| ptr_addr >= r.start && ptr_addr < r.end) {
            let mut offsets = offsets_rev.clone();
            offsets.reverse();
            results.push(PointerChain {
                base_module: st.name.clone(),
                base_offset: ptr_addr - st.start,
                offsets,
            });
        } else if depth_left > 1 {
            recurse_scan(
                index,
                static_regions,
                ptr_addr,
                depth_left - 1,
                max_offset,
                max_results,
                offsets_rev,
                results,
            );
        }
        offsets_rev.pop();
    }
}

pub fn rescan_chains(
    index: &PointerIndex,
    static_regions: &[StaticRegion],
    chains: &[PointerChain],
    new_target: u64,
) -> Vec<PointerChain> {
    let mut kept = Vec::new();
    for chain in chains {
        let Some(st) = static_regions.iter().find(|r| r.name == chain.base_module) else {
            continue;
        };
        let mut ptr = st.start.saturating_add(chain.base_offset);
        let mut ok = true;
        for &off in &chain.offsets {
            let Some(val) = index.deref(ptr) else {
                ok = false;
                break;
            };
            ptr = val.saturating_add(off);
        }
        if ok && ptr == new_target {
            kept.push(chain.clone());
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_level_pointer_scan_and_rescan() {
        // Static module at 0x1000..0x1100, heap at 0x2000..0x2200
        // Chain: static+0x10 -> 0x2000 -> +0x20 (0x2020) -> 0x2100 -> +0x08 (0x2108 target)
        let mut static_mem = vec![0u8; 0x100];
        static_mem[0x10..0x18].copy_from_slice(&0x2000u64.to_le_bytes());

        let mut heap_mem = vec![0u8; 0x200];
        heap_mem[0x20..0x28].copy_from_slice(&0x2100u64.to_le_bytes());

        let index = PointerIndex::build(&[(0x1000, &static_mem), (0x2000, &heap_mem)], 8, false);
        let statics = vec![StaticRegion {
            name: "libgame.so".into(),
            start: 0x1000,
            end: 0x1100,
        }];

        let chains = scan_chains(&index, &statics, 0x2108, 3, 0x100, 32);
        assert!(chains.iter().any(|c| c.base_module == "libgame.so" && c.base_offset == 0x10 && c.offsets == vec![0x20, 0x08]));

        // Simulate restart where heap moved to 0x3000 and target to 0x3108
        let mut static2 = vec![0u8; 0x100];
        static2[0x10..0x18].copy_from_slice(&0x3000u64.to_le_bytes());
        let mut heap2 = vec![0u8; 0x200];
        heap2[0x20..0x28].copy_from_slice(&0x3100u64.to_le_bytes());
        let index2 = PointerIndex::build(&[(0x1000, &static2), (0x3000, &heap2)], 8, false);

        let rescanned = rescan_chains(&index2, &statics, &chains, 0x3108);
        assert_eq!(rescanned.len(), 1);
        assert_eq!(rescanned[0].format_ce(), "\"libgame.so\"+10 -> +20 -> +8");

        let line = rescanned[0].serialize_line();
        assert_eq!(PointerChain::parse_line(&line).as_ref(), Some(&rescanned[0]));
    }
}

//! In-process VEH-style page-guard debugger control & hit-report formatting.

use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VehHit {
    pub pc: u64,
    pub fault_addr: u64,
}

pub fn page_bounds(target: u64, page_size: u64) -> (u64, u64) {
    let size = if page_size == 0 { 4096 } else { page_size };
    let base = target & !(size - 1);
    (base, size)
}

pub fn format_veh_hits(target: u64, hits: &[VehHit]) -> String {
    let (page, size) = page_bounds(target, 4096);
    if hits.is_empty() {
        return format!("VEH Page-Guard @ 0x{target:X} (page 0x{page:X}+{size}): 0 SIGSEGV hits captured.");
    }
    let mut out = format!("VEH Page-Guard Hits @ 0x{target:X} ({} hit(s), TracerPid=0):\n\n", hits.len());
    for h in hits {
        let _ = writeln!(out, "  PC 0x{:016X}  ->  fault 0x{:016X}", h.pc, h.fault_addr);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn veh_page_bounds_and_hit_formatting() {
        assert_eq!(page_bounds(0x12345678, 4096), (0x12345000, 4096));
        let txt = format_veh_hits(
            0x12345678,
            &[VehHit { pc: 0x401008, fault_addr: 0x12345678 }],
        );
        assert!(txt.contains("TracerPid=0"));
        assert!(txt.contains("PC 0x0000000000401008  ->  fault 0x0000000012345678"));
    }
}

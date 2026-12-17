//! Dissect Code / Code Filter: function prologues, call targets, and string/address xrefs.

use std::fmt::Write;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeSummary {
    pub prologues: Vec<u64>,
    pub calls: Vec<(u64, u64)>,
    pub branches: Vec<(u64, u64)>,
    pub rets: Vec<u64>,
}

pub fn dissect_code(bytes: &[u8], base: u64, arch: usize) -> CodeSummary {
    let mut prologues = Vec::new();
    let mut calls = Vec::new();
    let mut branches = Vec::new();
    let mut rets = Vec::new();
    match arch {
        // ARM64
        0 => {
            for off in (0..bytes.len().saturating_sub(3)).step_by(4) {
                let insn = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
                let addr = base + off as u64;
                // STP X29, X30, [SP, #imm]! (pre-index)
                if (insn & 0xFFC0_7FFF) == 0xA980_7BFD || (insn & 0xFFC0_7FFF) == 0xA900_7BFD {
                    prologues.push(addr);
                }
                // BL imm26
                if (insn >> 26) == 0b100101 {
                    let raw = (insn & 0x03FF_FFFF) as i32;
                    let signed = ((raw << 6) >> 6) as i64 * 4;
                    let target = (addr as i64).wrapping_add(signed) as u64;
                    calls.push((addr, target));
                }
                // B imm26 (unconditional branch)
                if (insn >> 26) == 0b000101 {
                    let raw = (insn & 0x03FF_FFFF) as i32;
                    let signed = ((raw << 6) >> 6) as i64 * 4;
                    branches.push((addr, (addr as i64).wrapping_add(signed) as u64));
                }
                // B.cond imm19 (01010100 ...)
                if (insn & 0xFF00_0010) == 0x5400_0000 {
                    let raw = ((insn >> 5) & 0x7_FFFF) as i32;
                    let signed = ((raw << 13) >> 13) as i64 * 4;
                    branches.push((addr, (addr as i64).wrapping_add(signed) as u64));
                }
                // RET (D65F03C0)
                if insn == 0xD65F_03C0 {
                    rets.push(addr);
                }
            }
        }
        // x86 / x86_64
        3 | 4 => {
            for off in 0..bytes.len() {
                let addr = base + off as u64;
                if off + 4 <= bytes.len() && bytes[off..off + 4] == [0x55, 0x48, 0x89, 0xE5] {
                    prologues.push(addr);
                } else if off + 3 <= bytes.len() && bytes[off..off + 3] == [0x55, 0x89, 0xE5] {
                    prologues.push(addr);
                }
                // E8 rel32 call
                if off + 5 <= bytes.len() && bytes[off] == 0xE8 {
                    let rel = i32::from_le_bytes(bytes[off + 1..off + 5].try_into().unwrap()) as i64;
                    let target = (addr as i64).wrapping_add(5).wrapping_add(rel) as u64;
                    calls.push((addr, target));
                }
                // E9 rel32 jmp
                if off + 5 <= bytes.len() && bytes[off] == 0xE9 {
                    let rel = i32::from_le_bytes(bytes[off + 1..off + 5].try_into().unwrap()) as i64;
                    branches.push((addr, (addr as i64).wrapping_add(5).wrapping_add(rel) as u64));
                }
                // C3 ret
                if bytes[off] == 0xC3 {
                    rets.push(addr);
                }
            }
        }
        _ => {}
    }
    CodeSummary { prologues, calls, branches, rets }
}

pub fn format_summary(base: u64, summary: &CodeSummary) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Dissect Code & Branch Tracer @ 0x{base:X}: {} prologue(s), {} call(s), {} branch(es), {} ret(s)\n",
        summary.prologues.len(),
        summary.calls.len(),
        summary.branches.len(),
        summary.rets.len()
    );
    if !summary.prologues.is_empty() {
        out.push_str("Function Prologues:\n");
        for &p in summary.prologues.iter().take(64) {
            let _ = writeln!(out, "  0x{p:X}");
        }
        out.push('\n');
    }
    if !summary.calls.is_empty() {
        out.push_str("Direct Calls:\n");
        for &(from, to) in summary.calls.iter().take(64) {
            let _ = writeln!(out, "  0x{from:X} -> 0x{to:X}");
        }
        out.push('\n');
    }
    if !summary.branches.is_empty() {
        out.push_str("Branches:\n");
        for &(from, to) in summary.branches.iter().take(64) {
            let _ = writeln!(out, "  0x{from:X} -> 0x{to:X}");
        }
        out.push('\n');
    }
    if !summary.rets.is_empty() {
        out.push_str("Returns:\n");
        for &r in summary.rets.iter().take(32) {
            let _ = writeln!(out, "  0x{r:X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_arm64_and_x64_prologues_and_calls() {
        // ARM64: stp x29, x30, [sp, #-16]! (FD 7B BF A9), bl +0x10 (04 00 00 94)
        let arm64 = [0xFD, 0x7B, 0xBF, 0xA9, 0x04, 0x00, 0x00, 0x94];
        let s1 = dissect_code(&arm64, 0x1000, 0);
        assert_eq!(s1.prologues, vec![0x1000]);
        assert_eq!(s1.calls, vec![(0x1004, 0x1014)]);

        // x64: push rbp; mov rbp, rsp; call +0x10
        let x64 = [0x55, 0x48, 0x89, 0xE5, 0xE8, 0x10, 0x00, 0x00, 0x00];
        let s2 = dissect_code(&x64, 0x2000, 4);
        assert_eq!(s2.prologues, vec![0x2000]);
        assert_eq!(s2.calls, vec![(0x2004, 0x2019)]);
    }
}

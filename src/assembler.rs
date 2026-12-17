//! Lightweight in-place assembler for Cheat Engine memory patching (ARM64, ARM32, Thumb, x86, x86_64).

pub fn assemble(arch: usize, address: u64, text: &str) -> Result<Vec<u8>, String> {
    let line = text.trim();
    if line.is_empty() {
        return Err("Empty instruction.".into());
    }
    let low = line.to_ascii_lowercase();
    let tokens: Vec<&str> = low.split(|c: char| c.is_whitespace() || c == ',').filter(|s| !s.is_empty()).collect();
    if tokens.is_empty() {
        return Err("Empty instruction.".into());
    }

    match arch {
        // ARM64 / AArch64
        0 => match tokens.as_slice() {
            ["nop"] => Ok(vec![0x1F, 0x20, 0x03, 0xD5]),
            ["ret"] => Ok(vec![0xC0, 0x03, 0x5F, 0xD6]),
            ["b", target] => {
                let dst = parse_u64(target)?;
                let delta = (dst as i64).wrapping_sub(address as i64);
                if delta % 4 != 0 || !(-0x0800_0000..=0x07FF_FFFC).contains(&delta) {
                    return Err("ARM64 B target out of +/-128MiB range or unaligned.".into());
                }
                let imm26 = ((delta >> 2) as u32) & 0x03FF_FFFF;
                Ok((0x1400_0000u32 | imm26).to_le_bytes().to_vec())
            }
            ["bl", target] => {
                let dst = parse_u64(target)?;
                let delta = (dst as i64).wrapping_sub(address as i64);
                if delta % 4 != 0 || !(-0x0800_0000..=0x07FF_FFFC).contains(&delta) {
                    return Err("ARM64 BL target out of +/-128MiB range or unaligned.".into());
                }
                let imm26 = ((delta >> 2) as u32) & 0x03FF_FFFF;
                Ok((0x9400_0000u32 | imm26).to_le_bytes().to_vec())
            }
            ["mov", reg, imm] => {
                let (is_64, rd) = parse_arm64_reg(reg)?;
                let val = parse_u64(imm.trim_start_matches('#'))?;
                if val > 0xFFFF {
                    return Err("MOVZ immediate must be 0..=0xFFFF.".into());
                }
                let sf = if is_64 { 1u32 << 31 } else { 0 };
                let insn = sf | 0x5280_0000u32 | ((val as u32) << 5) | (rd as u32);
                Ok(insn.to_le_bytes().to_vec())
            }
            _ => Err("Unsupported ARM64 instruction (supported: nop, ret, b, bl, mov reg, #imm16).".into()),
        },
        // ARM32
        1 => match tokens.as_slice() {
            ["nop"] => Ok(vec![0x00, 0xF0, 0x20, 0xE3]),
            ["bx", "lr"] | ["ret"] => Ok(vec![0x1E, 0xFF, 0x2F, 0xE1]),
            _ => Err("Unsupported ARM32 instruction (supported: nop, bx lr, ret).".into()),
        },
        // Thumb
        2 => match tokens.as_slice() {
            ["nop"] => Ok(vec![0x00, 0xBF]),
            ["bx", "lr"] | ["ret"] => Ok(vec![0x70, 0x47]),
            _ => Err("Unsupported Thumb instruction (supported: nop, bx lr, ret).".into()),
        },
        // x86 / x86_64
        3 | 4 => match tokens.as_slice() {
            ["nop"] => Ok(vec![0x90]),
            ["ret"] => Ok(vec![0xC3]),
            ["int3"] => Ok(vec![0xCC]),
            ["xor", "eax", "eax"] => Ok(vec![0x31, 0xC0]),
            ["xor", "rax", "rax"] if arch == 4 => Ok(vec![0x48, 0x31, 0xC0]),
            ["mov", "eax", imm] => {
                let v = parse_u64(imm)? as u32;
                let mut out = vec![0xB8];
                out.extend_from_slice(&v.to_le_bytes());
                Ok(out)
            }
            ["jmp", target] => {
                let dst = parse_u64(target)?;
                let rel = (dst as i64).wrapping_sub((address + 5) as i64);
                let rel32 = i32::try_from(rel).map_err(|_| "JMP target out of 32-bit relative range.".to_string())?;
                let mut out = vec![0xE9];
                out.extend_from_slice(&rel32.to_le_bytes());
                Ok(out)
            }
            ["call", target] => {
                let dst = parse_u64(target)?;
                let rel = (dst as i64).wrapping_sub((address + 5) as i64);
                let rel32 = i32::try_from(rel).map_err(|_| "CALL target out of 32-bit relative range.".to_string())?;
                let mut out = vec![0xE8];
                out.extend_from_slice(&rel32.to_le_bytes());
                Ok(out)
            }
            _ => Err("Unsupported x86/x64 instruction (supported: nop, ret, int3, xor eax/rax, mov eax, jmp, call).".into()),
        },
        _ => Err("Unknown architecture.".into()),
    }
}

fn parse_u64(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex immediate '{t}'"))
    } else {
        t.parse::<u64>().map_err(|_| format!("Invalid immediate '{t}'"))
    }
}

fn parse_arm64_reg(reg: &str) -> Result<(bool, u8), String> {
    if let Some(n) = reg.strip_prefix('x') {
        let idx: u8 = n.parse().map_err(|_| format!("Invalid register '{reg}'"))?;
        if idx <= 30 { return Ok((true, idx)); }
    } else if let Some(n) = reg.strip_prefix('w') {
        let idx: u8 = n.parse().map_err(|_| format!("Invalid register '{reg}'"))?;
        if idx <= 30 { return Ok((false, idx)); }
    }
    Err(format!("Invalid ARM64 register '{reg}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_arm64_and_x86_patches() {
        assert_eq!(assemble(0, 0x1000, "nop").unwrap(), vec![0x1F, 0x20, 0x03, 0xD5]);
        assert_eq!(assemble(0, 0x1000, "ret").unwrap(), vec![0xC0, 0x03, 0x5F, 0xD6]);
        assert_eq!(assemble(0, 0x1000, "mov w0, #1").unwrap(), vec![0x20, 0x00, 0x80, 0x52]);
        assert_eq!(assemble(0, 0x1000, "b 0x1010").unwrap(), vec![0x04, 0x00, 0x00, 0x14]);
        assert_eq!(assemble(4, 0x4000, "mov eax, 0x1234").unwrap(), vec![0xB8, 0x34, 0x12, 0x00, 0x00]);
        assert_eq!(assemble(4, 0x4000, "jmp 0x4010").unwrap(), vec![0xE9, 0x0B, 0x00, 0x00, 0x00]);
    }
}

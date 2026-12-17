//! Symbol, PE Export, and IL2CPP/Unity metadata dissector (Cheat Engine Mono/Symbol parity).

use std::fmt::Write;

pub fn dissect_symbols(bytes: &[u8], base: u64) -> String {
    let mut out = String::new();
    let mut found = 0usize;

    // 1. Check ELF64 header (\x7FELF, class=2)
    if bytes.len() >= 64 && &bytes[0..4] == b"\x7fELF" && bytes[4] == 2 {
        let e_shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
        let e_shentsize = u16::from_le_bytes(bytes[58..60].try_into().unwrap()) as usize;
        let e_shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
        let _ = writeln!(out, "ELF64 Image @ 0x{base:X} (shoff=0x{e_shoff:X}, sections={e_shnum})");
        if e_shentsize >= 64 && e_shoff > 0 && e_shoff + e_shnum * e_shentsize <= bytes.len() {
            for s in 0..e_shnum {
                let sh = &bytes[e_shoff + s * e_shentsize..];
                let sh_type = u32::from_le_bytes(sh[4..8].try_into().unwrap());
                // SHT_SYMTAB (2) or SHT_DYNSYM (11)
                if sh_type == 2 || sh_type == 11 {
                    let sym_off = u64::from_le_bytes(sh[24..32].try_into().unwrap()) as usize;
                    let sym_size = u64::from_le_bytes(sh[32..40].try_into().unwrap()) as usize;
                    let str_idx = u32::from_le_bytes(sh[40..44].try_into().unwrap()) as usize;
                    if str_idx < e_shnum {
                        let str_sh = &bytes[e_shoff + str_idx * e_shentsize..];
                        let str_off = u64::from_le_bytes(str_sh[24..32].try_into().unwrap()) as usize;
                        let str_size = u64::from_le_bytes(str_sh[32..40].try_into().unwrap()) as usize;
                        if sym_off + sym_size <= bytes.len() && str_off + str_size <= bytes.len() {
                            let strtab = &bytes[str_off..str_off + str_size];
                            for pos in (sym_off..sym_off + sym_size).step_by(24) {
                                if pos + 24 > bytes.len() { break; }
                                let st_name = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
                                let st_value = u64::from_le_bytes(bytes[pos + 8..pos + 16].try_into().unwrap());
                                if st_name > 0 && st_name < strtab.len() && st_value != 0 {
                                    let end = strtab[st_name..].iter().position(|&b| b == 0).unwrap_or(0);
                                    if end > 0 {
                                        let name = String::from_utf8_lossy(&strtab[st_name..st_name + end]);
                                        let _ = writeln!(out, "  0x{:X}  {name}", base + st_value);
                                        found += 1;
                                        if found >= 128 { break; }
                                    }
                                }
                            }
                        }
                    }
                }
                if found >= 128 { break; }
            }
        }
    }

    // 2. Check PE/COFF MZ header
    if bytes.len() >= 0x40 && &bytes[0..2] == b"MZ" {
        let pe_off = u32::from_le_bytes(bytes[0x3C..0x40].try_into().unwrap()) as usize;
        if pe_off + 24 <= bytes.len() && &bytes[pe_off..pe_off + 4] == b"PE\0\0" {
            let machine = u16::from_le_bytes(bytes[pe_off + 4..pe_off + 6].try_into().unwrap());
            let num_sec = u16::from_le_bytes(bytes[pe_off + 6..pe_off + 8].try_into().unwrap());
            let _ = writeln!(out, "PE Image @ 0x{base:X} (machine=0x{machine:04X}, sections={num_sec})");
            found += 1;
        }
    }

    // 3. Check IL2CPP global-metadata magic (0xFAB11BAF) or Unity/Mono class/method names
    if bytes.len() >= 4 && u32::from_le_bytes(bytes[0..4].try_into().unwrap()) == 0xFAB1_1BAF {
        let ver = if bytes.len() >= 8 { u32::from_le_bytes(bytes[4..8].try_into().unwrap()) } else { 0 };
        let _ = writeln!(out, "IL2CPP global-metadata.dat @ 0x{base:X} (version {ver})");
        found += 1;
    }

    // 4. Scan for C++ / Mono / IL2CPP mangled or namespace-qualified identifiers
    let mut i = 0;
    while i < bytes.len() && found < 128 {
        if bytes[i].is_ascii_graphic() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_graphic() && i - start < 96 {
                i += 1;
            }
            let s = std::str::from_utf8(&bytes[start..i]).unwrap_or("");
            if s.len() >= 6 && (s.starts_with("_Z") || s.contains("::") || s.contains("Player") || s.contains("Health") || s.contains("UnityEngine")) {
                let _ = writeln!(out, "  +0x{:03X}  {s}", start);
                found += 1;
            }
        } else {
            i += 1;
        }
    }

    if found == 0 {
        format!("Symbol / IL2CPP Dissector @ 0x{base:X}: no ELF/PE headers, IL2CPP metadata, or symbol strings in this snapshot.")
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_il2cpp_metadata_and_symbols() {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&0xFAB1_1BAFu32.to_le_bytes());
        buf[4..8].copy_from_slice(&29u32.to_le_bytes());
        buf[16..34].copy_from_slice(b"UnityEngine::Actor");
        let report = dissect_symbols(&buf, 0x10000);
        assert!(report.contains("IL2CPP global-metadata.dat"));
        assert!(report.contains("UnityEngine::Actor"));
    }
}

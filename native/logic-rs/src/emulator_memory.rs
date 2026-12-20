use crate::java::JavaError;
use crate::live_value;
use std::collections::HashSet;

pub const LITTLE: i32 = 0;
pub const BIG: i32 = 1;
pub const WORD_SWAPPED: i32 = 2;
pub const HALF_SWAPPED: i32 = 3;

pub const ORDER_NAMES: [&str; 4] = [
    "Little endian",
    "Big endian",
    "N64 word swapped",
    "16-bit byte swapped (Genesis / Saturn)",
];

#[derive(Clone, Copy, Debug)]
pub struct Profile<'a> {
    pub id: &'a str,
    pub title: &'a str,
    pub guest: i64,
    pub order: i32,
    pub sizes: &'a [i64],
}

pub const PROFILES: &[Profile] = &[
    Profile {
        id: "ps1",
        title: "PlayStation / DuckStation",
        guest: 0x8000_0000,
        order: LITTLE,
        sizes: &[0x20_0000, 0x80_0000],
    },
    Profile {
        id: "psp",
        title: "PSP / PPSSPP",
        guest: 0x0800_0000,
        order: LITTLE,
        sizes: &[0x200_0000, 0x400_0000],
    },
    Profile {
        id: "ps2",
        title: "PS2 EE / NetherSX2",
        guest: 0,
        order: LITTLE,
        sizes: &[0x200_0000],
    },
    Profile {
        id: "ds",
        title: "DS / melonDS",
        guest: 0x0200_0000,
        order: LITTLE,
        sizes: &[0x40_0000, 0x100_0000],
    },
    Profile {
        id: "n64",
        title: "N64 / M64Plus",
        guest: 0x8000_0000,
        order: WORD_SWAPPED,
        sizes: &[0x40_0000, 0x80_0000],
    },
    Profile {
        id: "gc",
        title: "GameCube / Wii MEM1",
        guest: 0x8000_0000,
        order: BIG,
        sizes: &[0x180_0000],
    },
    Profile {
        id: "wii2",
        title: "Wii MEM2",
        guest: 0x9000_0000,
        order: BIG,
        sizes: &[0x400_0000],
    },
    Profile {
        id: "gba",
        title: "GBA external RAM / RetroArch",
        guest: 0x0200_0000,
        order: LITTLE,
        sizes: &[0x4_0000],
    },
    Profile {
        id: "gba-iwram",
        title: "GBA internal RAM / RetroArch",
        guest: 0x0300_0000,
        order: LITTLE,
        sizes: &[0x8000],
    },
    Profile {
        id: "nes",
        title: "NES / RetroArch (2 KiB RAM)",
        guest: 0,
        order: LITTLE,
        sizes: &[0x800],
    },
    Profile {
        id: "snes",
        title: "SNES / RetroArch (128 KiB WRAM)",
        guest: 0x7E_0000,
        order: LITTLE,
        sizes: &[0x2_0000],
    },
    Profile {
        id: "gb",
        title: "Game Boy / Color WRAM / RetroArch",
        guest: 0xC000,
        order: LITTLE,
        sizes: &[0x2000, 0x8000],
    },
    Profile {
        id: "genesis",
        title: "Genesis / Mega Drive 68K RAM",
        guest: 0xFF_0000,
        order: HALF_SWAPPED,
        sizes: &[0x1_0000],
    },
    Profile {
        id: "sms",
        title: "Master System / Game Gear RAM",
        guest: 0xC000,
        order: LITTLE,
        sizes: &[0x2000],
    },
    Profile {
        id: "pce",
        title: "PC Engine / TurboGrafx RAM",
        guest: 0x1F_0000,
        order: LITTLE,
        sizes: &[0x2000, 0x8000],
    },
    Profile {
        id: "saturn",
        title: "Saturn work RAM high",
        guest: 0x0600_0000,
        order: HALF_SWAPPED,
        sizes: &[0x10_0000],
    },
    Profile {
        id: "dc",
        title: "Dreamcast / Flycast main RAM",
        guest: 0x8C00_0000,
        order: LITTLE,
        sizes: &[0x100_0000],
    },
    Profile {
        id: "3ds",
        title: "3DS / Azahar: use signatures",
        guest: 0,
        order: LITTLE,
        sizes: &[],
    },
    Profile {
        id: "switch",
        title: "Switch / Eden: use signatures",
        guest: 0,
        order: LITTLE,
        sizes: &[],
    },
];

const HALF_SWAPPED_CORES: &[&str] = &[
    "genesis_plus_gx",
    "picodrive",
    "mednafen_saturn",
    "beetle_saturn",
    "yabause",
    "yabasanshiro",
    "kronos_libretro",
    "com.explusalpha.mdemu",
    "org.uoyabause",
];

fn illegal(msg: &str) -> JavaError {
    JavaError::new("IllegalArgumentException", msg)
}

fn jtrim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

pub fn search_order(profile_id: Option<&str>) -> i32 {
    let Some(id) = profile_id.filter(|s| !s.is_empty()) else {
        return live_value::LITTLE;
    };
    for p in PROFILES {
        if p.id == id {
            return if p.order == BIG {
                live_value::BIG
            } else if p.order == HALF_SWAPPED {
                live_value::HALF
            } else {
                live_value::LITTLE
            };
        }
    }
    live_value::LITTLE
}

pub fn core_order(maps: Option<&str>) -> i32 {
    let Some(maps) = maps.filter(|s| !s.is_empty()) else {
        return -1;
    };
    let low = maps.to_ascii_lowercase();
    for core in HALF_SWAPPED_CORES {
        if low.contains(core) {
            return live_value::HALF;
        }
    }
    -1
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bank {
    pub host: i64,
    pub end: i64,
    pub guest: i64,
    pub order: i32,
    pub profile: String,
    pub name: String,
    pub verified: bool,
}

impl Bank {
    pub fn new(
        host: i64,
        end: i64,
        guest: i64,
        order: i32,
        profile: &str,
        name: &str,
    ) -> Result<Self, JavaError> {
        if host < 0 || end <= host || guest < 0 {
            return Err(illegal("Invalid bank."));
        }
        Ok(Self {
            host,
            end,
            guest,
            order,
            profile: profile.to_owned(),
            name: name.to_owned(),
            verified: false,
        })
    }

    pub fn translate(&self, address: i64, width: i32) -> Result<i64, JavaError> {
        if !matches!(width, 1 | 2 | 4 | 8) {
            return Err(illegal("Unsupported value width."));
        }
        let w = i64::from(width);
        let mut offset = address.wrapping_sub(self.guest);
        if offset < 0 || offset > self.end - self.host - w {
            return Err(illegal("Guest address is outside this bank."));
        }
        if (address & (w - 1)) != 0 {
            return Err(illegal("Guest value is not aligned."));
        }
        if self.order == WORD_SWAPPED {
            if width == 1 {
                offset ^= 3;
            } else if width == 2 {
                offset ^= 2;
            }
        } else if self.order == HALF_SWAPPED && width == 1 {
            offset ^= 1;
        }
        if offset < 0 || offset > self.end - self.host - w {
            return Err(illegal("Swapped address crosses bank boundary."));
        }
        Ok(self.host + offset)
    }

    pub fn guest_address(&self, host_address: i64, width: i32) -> Result<i64, JavaError> {
        let mut offset = host_address.wrapping_sub(self.host);
        if offset < 0 || offset > self.end - self.host - i64::from(width) {
            return Err(illegal("Host address is outside the verified bank."));
        }
        if self.order == WORD_SWAPPED {
            if width == 1 {
                offset ^= 3;
            } else if width == 2 {
                offset ^= 2;
            }
        } else if self.order == HALF_SWAPPED && width == 1 {
            offset ^= 1;
        }
        let result = self.guest.wrapping_add(offset);
        if result < self.guest {
            return Err(illegal("Address overflow."));
        }
        Ok(result)
    }

    pub fn logical_little(&self, raw: &[u8]) -> Vec<u8> {
        if self.order == BIG {
            return raw.iter().rev().copied().collect();
        }
        if self.order == WORD_SWAPPED && raw.len() == 8 {
            let mut copy = raw.to_vec();
            copy[0..4].copy_from_slice(&raw[4..8]);
            copy[4..8].copy_from_slice(&raw[0..4]);
            return copy;
        }
        if self.order == HALF_SWAPPED && raw.len() > 2 {
            let mut copy = vec![0u8; raw.len()];
            let halves = raw.len() / 2;
            for i in 0..halves {
                let src = 2 * (halves - 1 - i);
                copy[2 * i] = raw[src];
                copy[2 * i + 1] = raw[src + 1];
            }
            return copy;
        }
        raw.to_vec()
    }
}

pub fn candidates(maps: &str, profile: &Profile) -> Vec<Bank> {
    let mut spans: Vec<(i64, i64, i64, String, String, String)> = Vec::new();
    for raw in maps.split('\n') {
        let line = jtrim(raw);
        let mut f = Vec::with_capacity(6);
        let mut rest = line;
        while !rest.is_empty() && f.len() < 5 {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            f.push(&rest[..end]);
            rest = rest[end..].trim_start();
        }
        if !rest.is_empty() {
            f.push(rest);
        }
        if f.len() < 2 || !f[1].starts_with("rw") || f[1].contains('x') {
            continue;
        }
        let Some((as_, bs_)) = f[0].split_once('-') else {
            continue;
        };
        let (Ok(a_u), Ok(b_u)) = (u64::from_str_radix(as_, 16), u64::from_str_radix(bs_, 16))
        else {
            continue;
        };
        let (a, b) = (a_u as i64, b_u as i64);
        let name = if f.len() == 6 { f[5] } else { "anonymous" };
        let lower = name.to_ascii_lowercase();
        if lower.contains("dalvik")
            || lower.contains("jit-cache")
            || lower.contains("[stack")
            || lower.contains("zygote")
        {
            continue;
        }
        if !(name == "anonymous"
            || name.starts_with("[anon:")
            || name.contains("ashmem")
            || name.contains("memfd"))
        {
            continue;
        }
        let offset = if f.len() > 2 {
            match u64::from_str_radix(f[2], 16) {
                Ok(v) => v as i64,
                Err(_) => continue,
            }
        } else {
            0
        };
        let inode = if f.len() > 4 { f[4] } else { "0" };
        if let Some(last) = spans.last_mut()
            && last.1 == a
            && last.3 == name
            && last.4 == f[1]
            && last.5 == inode
            && (inode == "0" || last.2.wrapping_add(last.1.wrapping_sub(last.0)) == offset)
        {
            last.1 = b;
            continue;
        }
        spans.push((
            a,
            b,
            offset,
            name.to_owned(),
            f[1].to_owned(),
            inode.to_owned(),
        ));
    }
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for (start, end, offset, name, _perms, inode) in spans {
        let len = end.wrapping_sub(start);
        if !profile.sizes.contains(&len) {
            continue;
        }
        if inode != "0" && !seen.insert(format!("{inode}:{offset}:{len}")) {
            continue;
        }
        if let Ok(bank) = Bank::new(start, end, profile.guest, profile.order, profile.id, &name) {
            result.push(bank);
        }
    }
    result
}

// java: format

pub fn format_code(bank: &Bank, at: i64, raw: &[u8]) -> Result<String, JavaError> {
    if !bank.verified {
        return Err(illegal(
            "Validate this RAM candidate with a known guest value before generating codes.",
        ));
    }
    let width = raw.len();
    let guest = bank.guest_address(at, width as i32)?;
    let bytes = bank.logical_little(raw);
    let mut value = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        value |= u64::from(b) << ((8 * i) & 63);
    }
    if (guest & (width as i64 - 1)) != 0 {
        return Err(illegal("Guest value is not aligned to its width."));
    }
    match bank.profile.as_str() {
        "ps2" => {
            if bank.order != LITTLE || guest > 0x1ff_ffff {
                return Err(illegal("PS2 EE export requires little-endian main RAM."));
            }
            let kind = match width {
                1 => "byte",
                2 => "short",
                4 => "word",
                _ => "double",
            };
            let hexw = width * 2;
            Ok(format!("patch=1,EE,{guest:08X},{kind},{value:0hexw$X}\n"))
        }
        "gba" | "gba-iwram" => {
            if bank.order != LITTLE || guest < 0x0200_0000 || guest + width as i64 > 0x0300_8000 {
                return Err(illegal(
                    "GBA CodeBreaker requires verified little-endian RAM.",
                ));
            }
            let mut out = String::new();
            let step = if width == 1 { 1 } else { 2 };
            let mut i = 0;
            while i < width {
                let mut part = u64::from(bytes[i]);
                if step == 2 {
                    part |=
                        u64::from(*bytes.get(i + 1).ok_or_else(|| {
                            JavaError::index_out_of_bounds((i + 1) as i64, width)
                        })?) << 8;
                }
                let op = if step == 1 {
                    0x3000_0000u64
                } else {
                    0x8000_0000u64
                };
                out.push_str(&format!(
                    "{:08X} {:04X}\n",
                    op | (guest as u64 + i as u64),
                    part
                ));
                i += step;
            }
            Ok(out)
        }
        "ds" => {
            if bank.order != LITTLE || guest + width as i64 > 0x1000_0000 {
                return Err(illegal(
                    "DS Action Replay requires a verified little-endian guest bank.",
                ));
            }
            let mut out = String::new();
            let step = width.min(4);
            let mut i = 0;
            while i < width {
                let mut part = 0u64;
                for j in 0..step {
                    part |=
                        u64::from(*bytes.get(i + j).ok_or_else(|| {
                            JavaError::index_out_of_bounds((i + j) as i64, width)
                        })?) << (8 * j);
                }
                let op = match step {
                    1 => 0x2000_0000u64,
                    2 => 0x1000_0000u64,
                    _ => 0,
                };
                out.push_str(&format!(
                    "{:08X} {:08X}\n",
                    op | (guest as u64 + i as u64),
                    part
                ));
                i += step;
            }
            Ok(out)
        }
        "psp" => {
            let offset = guest - 0x0880_0000;
            if offset < 0 || offset > 0x0fff_ffff - width as i64 + 1 {
                return Err(illegal(
                    "CWCheat target must be in PSP user memory at/above08800000.",
                ));
            }
            if width > 4 {
                return Err(illegal("Generate two32-bit entries for a64-bit PSP value."));
            }
            let opcode = match width {
                1 => 0u64,
                2 => 1,
                _ => 2,
            };
            Ok(format!(
                "_C1 RetroShark {guest:08X}\n_L 0x{:08X} 0x{value:08X}\n",
                (opcode << 28) | offset as u64
            ))
        }
        "ps1" | "n64" => {
            if width > 2 {
                return Err(illegal("This GameShark formatter supports8/16-bit writes."));
            }
            let offset = guest - bank.guest;
            if offset > 0xff_ffff {
                return Err(illegal("GameShark offset exceeds24 bits."));
            }
            let opcode = if bank.profile == "ps1" {
                if width == 1 {
                    0x3000_0000u64
                } else {
                    0x8000_0000u64
                }
            } else if width == 1 {
                0x8000_0000u64
            } else {
                0x8100_0000u64
            };
            Ok(format!("{:08X} {value:04X}\n", opcode | offset as u64))
        }
        _ => Err(illegal(
            "Address translation is available; this console's code formatter has not been validated.",
        )),
    }
}

pub fn anchored_bank(
    host_address: i64,
    guest: i64,
    width: i32,
    profile: &Profile,
    ram_size: i64,
    order: i32,
) -> Result<Bank, JavaError> {
    let mut offset = guest.wrapping_sub(profile.guest);
    if offset < 0 || offset > ram_size.wrapping_sub(i64::from(width)) {
        return Err(illegal(&format!(
            "That guest address is outside {}.",
            profile.title
        )));
    }
    if order == WORD_SWAPPED {
        if width == 1 {
            offset ^= 3;
        } else if width == 2 {
            offset ^= 2;
        }
    } else if order == HALF_SWAPPED && width == 1 {
        offset ^= 1;
    }
    let start = host_address.wrapping_sub(offset);
    if (start as u64) > (host_address as u64) {
        return Err(illegal("Host address is too low for this guest address."));
    }
    let bank = Bank::new(
        start,
        start.wrapping_add(ram_size),
        profile.guest,
        order,
        profile.id,
        "anchored",
    )?;
    if bank.translate(guest, width)? != host_address {
        return Err(illegal("Anchor translation check failed."));
    }
    Ok(bank)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn n64_word_swapped_and_psp_format() {
        let n64 = &PROFILES[4];
        let bank = anchored_bank(0x1003, 0x8000_0000, 1, n64, 0x40_0000, WORD_SWAPPED).unwrap();
        assert_eq!(bank.host, 0x1000);
        assert_eq!(bank.translate(0x8000_0000, 1).unwrap(), 0x1003);
        assert_eq!(bank.guest_address(0x1003, 1).unwrap(), 0x8000_0000);

        let psp = &PROFILES[1];
        let mut pbank =
            Bank::new(0x1000_0000, 0x1200_0000, psp.guest, LITTLE, "psp", "mem").unwrap();
        pbank.verified = true;
        let code = format_code(&pbank, 0x1080_0100, &[0x64, 0, 0, 0]).unwrap();
        assert_eq!(code, "_C1 RetroShark 08800100\n_L 0x20000100 0x00000064\n");
    }
}

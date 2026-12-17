//! Binary/bitfield pattern scanning and user-defined custom data types (Cheat Engine parity).

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitfieldPattern {
    pub width: u8,
    pub value_bits: u64,
    pub mask_bits: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitfieldMatch {
    pub address: u64,
    pub bit_offset: u8,
    pub width: u8,
    pub value: u64,
}

impl BitfieldPattern {
    /// Parse `0b10110`, `101?01`, or `bitfield:<width>:<u|s>:<value>`.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if let Some(rest) = trimmed.strip_prefix("bitfield:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 3 {
                return Err("Expected bitfield:<width>:<u|s>:<value>".into());
            }
            let width: u8 = parts[0].parse().map_err(|_| "Invalid bit width".to_string())?;
            if width == 0 || width > 64 {
                return Err("Bit width must be 1..=64".into());
            }
            let mask_bits = if width == 64 { u64::MAX } else { (1u64 << width) - 1 };
            let value_bits = match parts[1] {
                "u" | "U" => {
                    let v: u64 = parts[2].parse().map_err(|_| "Invalid unsigned value".to_string())?;
                    if width < 64 && v > mask_bits {
                        return Err("Unsigned value exceeds bit width".into());
                    }
                    v & mask_bits
                }
                "s" | "S" => {
                    let v: i64 = parts[2].parse().map_err(|_| "Invalid signed value".to_string())?;
                    let min = -(1i64 << (width - 1));
                    let max = if width == 64 { i64::MAX } else { (1i64 << (width - 1)) - 1 };
                    if width < 64 && (v < min || v > max) {
                        return Err("Signed value exceeds bit width".into());
                    }
                    (v as u64) & mask_bits
                }
                _ => return Err("Sign mode must be 'u' or 's'".into()),
            };
            return Ok(Self { width, value_bits, mask_bits });
        }

        let bits = trimmed.strip_prefix("0b").or_else(|| trimmed.strip_prefix("0B")).unwrap_or(trimmed);
        let clean: String = bits.chars().filter(|&c| c != '_' && c != ' ').collect();
        if clean.is_empty() || clean.len() > 64 {
            return Err("Binary pattern must be 1..=64 bits".into());
        }
        let mut value_bits = 0u64;
        let mut mask_bits = 0u64;
        for ch in clean.chars() {
            value_bits <<= 1;
            mask_bits <<= 1;
            match ch {
                '0' => mask_bits |= 1,
                '1' => {
                    value_bits |= 1;
                    mask_bits |= 1;
                }
                '?' => {}
                _ => return Err(format!("Invalid binary character '{ch}'")),
            }
        }
        Ok(Self {
            width: clean.len() as u8,
            value_bits,
            mask_bits,
        })
    }

    pub fn matches_bits(&self, bits: u64) -> bool {
        (bits & self.mask_bits) == (self.value_bits & self.mask_bits)
    }
}

/// Read `width` bits (1..=64) in LSB-first bit stream order starting at `byte_idx` + `bit_offset` (0..8).
pub fn read_bits(bytes: &[u8], byte_idx: usize, bit_offset: u8, width: u8) -> Option<u64> {
    if width == 0 || width > 64 || bit_offset >= 8 {
        return None;
    }
    let total_bits = bit_offset as usize + width as usize;
    let needed_bytes = total_bits.div_ceil(8);
    if byte_idx + needed_bytes > bytes.len() {
        return None;
    }
    let mut acc = 0u128;
    for i in 0..needed_bytes {
        acc |= (bytes[byte_idx + i] as u128) << (i * 8);
    }
    let shifted = acc >> bit_offset;
    let mask = if width == 64 { u64::MAX } else { (1u64 << width) - 1 };
    Some((shifted as u64) & mask)
}

pub fn scan_bitfield(
    bytes: &[u8],
    base: u64,
    pat: &BitfieldPattern,
    fixed_bit_offset: Option<u8>,
) -> Vec<BitfieldMatch> {
    let mut out = Vec::new();
    let bit_range = match fixed_bit_offset {
        Some(b) if b < 8 => b..=b,
        Some(_) => return out,
        None => 0..=7,
    };
    for byte_idx in 0..bytes.len() {
        for bit_off in bit_range.clone() {
            if let Some(val) = read_bits(bytes, byte_idx, bit_off, pat.width) {
                if pat.matches_bits(val) {
                    out.push(BitfieldMatch {
                        address: base + byte_idx as u64,
                        bit_offset: bit_off,
                        width: pat.width,
                        value: val,
                    });
                }
            }
        }
    }
    out
}

pub fn refine_bitfield(
    bytes: &[u8],
    base: u64,
    candidates: &[BitfieldMatch],
    pat: &BitfieldPattern,
) -> Vec<BitfieldMatch> {
    let mut out = Vec::new();
    for c in candidates {
        if c.address < base {
            continue;
        }
        let off = (c.address - base) as usize;
        if let Some(val) = read_bits(bytes, off, c.bit_offset, pat.width) {
            if pat.matches_bits(val) {
                out.push(BitfieldMatch {
                    address: c.address,
                    bit_offset: c.bit_offset,
                    width: pat.width,
                    value: val,
                });
            }
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
pub struct CustomType {
    pub name: String,
    pub byte_size: usize,
    pub big_endian: bool,
    pub mask: u64,
    pub shift: u8,
    pub signed: bool,
    pub scale: f64,
    pub offset: f64,
}

impl CustomType {
    pub fn new(
        name: impl Into<String>,
        byte_size: usize,
        big_endian: bool,
        mask: u64,
        shift: u8,
        signed: bool,
        scale: f64,
        offset: f64,
    ) -> Result<Self, String> {
        if byte_size == 0 || byte_size > 8 {
            return Err("CustomType byte_size must be 1..=8".into());
        }
        if shift >= 64 {
            return Err("CustomType shift must be < 64".into());
        }
        if !scale.is_finite() || scale == 0.0 || !offset.is_finite() {
            return Err("CustomType scale/offset must be finite and scale != 0".into());
        }
        Ok(Self {
            name: name.into(),
            byte_size,
            big_endian,
            mask,
            shift,
            signed,
            scale,
            offset,
        })
    }

    pub fn decode_f64(&self, raw: &[u8]) -> Option<f64> {
        if raw.len() < self.byte_size {
            return None;
        }
        let mut val = 0u64;
        if self.big_endian {
            for &b in &raw[..self.byte_size] {
                val = (val << 8) | (b as u64);
            }
        } else {
            for (i, &b) in raw[..self.byte_size].iter().enumerate() {
                val |= (b as u64) << (i * 8);
            }
        }
        let extracted = (val >> self.shift) & self.mask;
        let numeric = if self.signed {
            let bits = (64 - self.mask.leading_zeros()).max(1).min(64);
            let sign_bit = 1u64 << (bits - 1);
            if extracted & sign_bit != 0 && bits < 64 {
                (extracted | (!0u64 << bits)) as i64 as f64
            } else {
                extracted as i64 as f64
            }
        } else {
            extracted as f64
        };
        Some(numeric * self.scale + self.offset)
    }

    pub fn encode_bytes(&self, value: f64) -> Vec<u8> {
        let raw_num = ((value - self.offset) / self.scale).round() as i64 as u64;
        let encoded = (raw_num & self.mask) << self.shift;
        let mut out = vec![0u8; self.byte_size];
        if self.big_endian {
            for i in 0..self.byte_size {
                out[self.byte_size - 1 - i] = ((encoded >> (i * 8)) & 0xFF) as u8;
            }
        } else {
            for i in 0..self.byte_size {
                out[i] = ((encoded >> (i * 8)) & 0xFF) as u8;
            }
        }
        out
    }

    pub fn scan(&self, bytes: &[u8], base: u64, target: f64, tolerance: f64, align: usize) -> Vec<u64> {
        let step = align.max(1);
        let mut out = Vec::new();
        if bytes.len() < self.byte_size {
            return out;
        }
        let first = ((step - (base as usize % step)) % step).min(bytes.len());
        for off in (first..=bytes.len() - self.byte_size).step_by(step) {
            if let Some(v) = self.decode_f64(&bytes[off..off + self.byte_size]) {
                if (v - target).abs() <= tolerance {
                    out.push(base + off as u64);
                }
            }
        }
        out
    }

    pub fn refine(&self, bytes: &[u8], base: u64, candidates: &[u64], target: f64, tolerance: f64) -> Vec<u64> {
        let mut out = Vec::new();
        for &addr in candidates {
            if addr < base {
                continue;
            }
            let off = (addr - base) as usize;
            if off + self.byte_size <= bytes.len() {
                if let Some(v) = self.decode_f64(&bytes[off..off + self.byte_size]) {
                    if (v - target).abs() <= tolerance {
                        out.push(addr);
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitfield_scan_and_refine_with_wildcards() {
        let mut mem = vec![0u8; 8];
        // Place 5-bit value 0b10110 (22) at byte 1, bit offset 3
        mem[1] = 0b10110 << 3;
        let pat = BitfieldPattern::parse("101?0").unwrap();
        let hits = scan_bitfield(&mem, 0x1000, &pat, None);
        assert!(hits.iter().any(|h| h.address == 0x1001 && h.bit_offset == 3 && h.value == 0b10110));

        // Refine to exact signed/unsigned bitfield:5:u:22
        let exact = BitfieldPattern::parse("bitfield:5:u:22").unwrap();
        let refined = refine_bitfield(&mem, 0x1000, &hits, &exact);
        assert_eq!(refined.len(), 1);
        assert_eq!(refined[0].address, 0x1001);
        assert_eq!(refined[0].bit_offset, 3);
    }

    #[test]
    fn custom_type_q16_16_and_24bit_big_endian() {
        // 4-byte Q16.16 fixed point: value = raw / 65536.0
        let q16 = CustomType::new("Q16.16", 4, false, 0xFFFF_FFFF, 0, true, 1.0 / 65536.0, 0.0).unwrap();
        let encoded = q16.encode_bytes(12.5);
        assert!((q16.decode_f64(&encoded).unwrap() - 12.5).abs() < 1e-4);

        let mut mem = vec![0u8; 16];
        mem[4..8].copy_from_slice(&encoded);
        let hits = q16.scan(&mem, 0x2000, 12.5, 0.01, 4);
        assert_eq!(hits, vec![0x2004]);

        // 3-byte 24-bit big-endian integer
        let i24 = CustomType::new("24-bit BE", 3, true, 0xFF_FFFF, 0, false, 1.0, 0.0).unwrap();
        let b24 = i24.encode_bytes(0x123456 as f64);
        assert_eq!(b24, vec![0x12, 0x34, 0x56]);
        assert_eq!(i24.decode_f64(&b24), Some(0x123456 as f64));
    }
}

pub const LIMIT: usize = 512;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EditTypeHistory {
    kinds: Vec<(i64, i32)>,
}

impl EditTypeHistory {
    pub fn decode(encoded: Option<&str>) -> Self {
        let mut hist = Self::default();
        let Some(encoded) = encoded else {
            return hist;
        };
        for item in encoded.split(',') {
            let Some((a, k)) = item.trim_end_matches('=').split_once('=') else {
                continue;
            };
            if k.contains('=') {
                continue;
            }
            if let (Ok(addr), Ok(kind)) = (
                crate::java::parse_unsigned_long_hex(&a.encode_utf16().collect::<Vec<_>>()),
                crate::java::parse_int(&k.encode_utf16().collect::<Vec<_>>()),
            ) {
                hist.remember(addr as i64, kind);
            }
        }
        hist
    }

    pub fn remember(&mut self, address: i64, kind: i32) {
        if !(0..7).contains(&kind) {
            return;
        }
        self.kinds.retain(|(a, _)| *a != address);
        self.kinds.push((address, kind));
        while self.kinds.len() > LIMIT {
            self.kinds.remove(0);
        }
    }

    pub fn choose(&self, address: i64, available: &[i32], fallback: i32) -> i32 {
        if let Some((_, remembered)) = self.kinds.iter().find(|(a, _)| *a == address)
            && available.contains(remembered)
        {
            return *remembered;
        }
        if available.len() == 1 {
            return available[0];
        }
        if available.contains(&fallback) {
            return fallback;
        }
        available.first().copied().unwrap_or(fallback)
    }

    pub fn encode(&self) -> String {
        let mut out = String::new();
        for (addr, kind) in &self.kinds {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(&format!("{:x}={kind}", *addr as u64));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_and_chooses_edit_type() {
        let mut h = EditTypeHistory::decode(Some("1000=4,2000=2"));
        h.remember(0x1000, 3);
        assert_eq!(h.choose(0x1000, &[2, 3, 4], 2), 3);
        assert_eq!(h.choose(0x3000, &[2, 4], 4), 4);
        assert_eq!(h.encode(), "2000=2,1000=3");
    }
}

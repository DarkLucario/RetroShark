use crate::java::JavaError;

pub const V1_MAGIC: u32 = 0x4453_4131;
pub const V2_MAGIC: u32 = 0x4453_4132;
pub const MAX_FILES_TO_INSPECT: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub name: String,
    pub key: String,
    pub base: i64,
    pub modified: i64,
    pub bytes: Vec<u8>,
}

// helper: Android String.matches(".*[\\p{Cntrl}].*") matches the whole name.
// Neither dot can consume a line terminator, so only one may be matched by Cntrl.
fn matches_control(name: &str) -> bool {
    let mut breaks = name
        .chars()
        .filter(|c| matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}'));
    match breaks.next() {
        Some(c) => c.is_control() && breaks.next().is_none(),
        None => name.chars().any(char::is_control),
    }
}

pub fn validate_save(
    prefix: Option<&str>,
    name: Option<&str>,
    bytes: Option<&[u8]>,
    max_range: i32,
    max_name: i32,
) -> Result<Vec<u8>, JavaError> {
    let (Some(prefix), Some(name)) = (prefix, name) else {
        return Err(JavaError::new(
            "IOException",
            "Invalid snapshot directory, prefix, or name.",
        ));
    };
    if prefix.is_empty()
        || prefix.contains('/')
        || prefix.contains('\\')
        || name.trim_matches(|c: char| c <= ' ').is_empty()
        || matches_control(name)
    {
        return Err(JavaError::new(
            "IOException",
            "Invalid snapshot directory, prefix, or name.",
        ));
    }
    let label = name.as_bytes();
    let Some(bytes) = bytes else {
        return Err(JavaError::new(
            "IOException",
            "Snapshot name or byte range exceeds its limit.",
        ));
    };
    if label.is_empty()
        || label.len() as i64 > i64::from(max_name)
        || bytes.is_empty()
        || bytes.len() as i64 > i64::from(max_range)
    {
        return Err(JavaError::new(
            "IOException",
            "Snapshot name or byte range exceeds its limit.",
        ));
    }
    Ok(label.to_vec())
}

// java: saveAtomic
// kept-in-java: regularChild - Android canonical paths and NOFOLLOW_LINKS checks around file I/O.
pub fn encode_v2(
    prefix: &str,
    name: &str,
    base: i64,
    bytes: &[u8],
    max_range: i32,
    max_name: i32,
) -> Result<Vec<u8>, JavaError> {
    let label = validate_save(Some(prefix), Some(name), Some(bytes), max_range, max_name)?;
    let mut out = Vec::with_capacity(18 + label.len() + bytes.len());
    out.extend_from_slice(&V2_MAGIC.to_be_bytes());
    out.extend_from_slice(&(label.len() as u16).to_be_bytes());
    out.extend_from_slice(&label);
    out.extend_from_slice(&base.to_be_bytes());
    out.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(out)
}

// java: load
pub fn load(
    files: &[(String, i64)],
    prefix: &str,
    legacy_modified: Option<i64>,
    max_count: i32,
    max_range: i32,
    max_name: i32,
    mut read: impl FnMut(usize) -> Option<Vec<u8>>,
) -> Vec<Snapshot> {
    let limit = max_count.max(0) as usize;
    let mut order: Vec<_> = files
        .iter()
        .enumerate()
        .filter(|(_, (key, _))| key.starts_with(prefix) && key.ends_with(".bin"))
        .collect();
    order.sort_by(|(_, a), (_, b)| {
        b.1.cmp(&a.1)
            .then_with(|| b.0.encode_utf16().cmp(a.0.encode_utf16()))
    });
    let mut newest = std::collections::HashMap::new();
    for (i, (key, modified)) in order.into_iter().take(MAX_FILES_TO_INSPECT) {
        if newest.len() >= limit {
            break;
        }
        if let Some(data) = read(i)
            && let Some(entry) = decode_v2(&data, key, prefix, *modified, max_range, max_name)
        {
            newest.entry(entry.name.clone()).or_insert(entry);
        }
    }
    if let Some(modified) = legacy_modified
        && newest.len() < limit
        && !newest.contains_key("Baseline")
        && let Some(data) = read(files.len())
        && let Some(entry) = decode_v1(&data, modified, max_range)
    {
        newest.insert(entry.name.clone(), entry);
    }
    let mut result: Vec<_> = newest.into_values().collect();
    result.sort_by(|a, b| {
        a.modified
            .cmp(&b.modified)
            .then_with(|| a.name.encode_utf16().cmp(b.name.encode_utf16()))
    });
    result
}

// java: readV2
pub fn decode_v2(
    data: &[u8],
    key: &str,
    prefix: &str,
    modified: i64,
    max_range: i32,
    max_name: i32,
) -> Option<Snapshot> {
    if !key.starts_with(prefix) || !key.ends_with(".bin") || data.len() < 19 {
        return None;
    }
    let magic = u32::from_be_bytes(data[0..4].try_into().ok()?);
    if magic != V2_MAGIC {
        return None;
    }
    let name_len = usize::from(u16::from_be_bytes(data[4..6].try_into().ok()?));
    if name_len < 1 || name_len as i64 > i64::from(max_name) || data.len() < 6 + name_len + 12 {
        return None;
    }
    let name = decode_name(&data[6..6 + name_len])?;
    let base_at = 6 + name_len;
    let base = i64::from_be_bytes(data[base_at..base_at + 8].try_into().ok()?);
    let len = i32::from_be_bytes(data[base_at + 8..base_at + 12].try_into().ok()?);
    if len < 1 || len > max_range || data.len() != 18 + name_len + len as usize {
        return None;
    }
    let bytes = data[base_at + 12..].to_vec();
    Some(Snapshot {
        name,
        key: key.to_owned(),
        base,
        modified,
        bytes,
    })
}

// java: readV1
pub fn decode_v1(data: &[u8], modified: i64, max_range: i32) -> Option<Snapshot> {
    if data.len() < 17 || data.len() as i64 > i64::from(max_range) + 16 {
        return None;
    }
    let magic = u32::from_be_bytes(data[0..4].try_into().ok()?);
    if magic != V1_MAGIC {
        return None;
    }
    let base = i64::from_be_bytes(data[4..12].try_into().ok()?);
    let len = i32::from_be_bytes(data[12..16].try_into().ok()?);
    if len < 1 || len > max_range || data.len() != 16 + len as usize {
        return None;
    }
    Some(Snapshot {
        name: "Baseline".into(),
        key: "legacy".into(),
        base,
        modified,
        bytes: data[16..].to_vec(),
    })
}

pub fn decode_name(bytes: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(bytes).ok()?;
    if name.trim_matches(|c: char| c <= ' ').is_empty() || matches_control(name) {
        return None;
    }
    Some(name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_v2_and_reject_corrupt() {
        let raw = encode_v2("snap-", "Before", 0x1000, &[1, 2, 3, 4], 1024, 64).expect("encode");
        let snap = decode_v2(&raw, "snap-abc.bin", "snap-", 42, 1024, 64).expect("decode");
        assert_eq!(snap.name, "Before");
        assert_eq!(snap.base, 0x1000);
        assert_eq!(snap.bytes, vec![1, 2, 3, 4]);
        assert!(decode_v2(&raw[..raw.len() - 1], "snap-abc.bin", "snap-", 42, 1024, 64).is_none());
        assert!(decode_v2(&raw, "other-abc.bin", "snap-", 42, 1024, 64).is_none());
    }
}

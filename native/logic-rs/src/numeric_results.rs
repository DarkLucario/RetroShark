use crate::java::JavaError;

pub const RECORD: usize = 25;
pub const HEADER: usize = 29;
pub const CACHE: usize = RECORD * 256;
pub const DSR3_MAGIC: u32 = 0x3352_5344;
pub const MAX_RECORDS: i64 = (i64::MAX - HEADER as i64) / RECORD as i64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreHeader {
    pub read: i64,
    pub skipped: i64,
    pub count: i64,
    pub group_count: i64,
    pub types: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultRow {
    pub address: i64,
    pub kind: i32,
    pub value: [u8; 8],
    pub baseline: [u8; 8],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedStream {
    pub types: i32,
    pub read: i64,
    pub skipped: i64,
    pub rows: Vec<ResultRow>,
    pub group_edges: Vec<i64>,
    pub pages: Option<[i64; 4]>,
}

pub fn invalid(text: &str) -> JavaError {
    JavaError::new("IOException", text)
}

fn eof(text: &str) -> JavaError {
    JavaError::new("EOFException", text)
}

pub fn number(data: &[u8], at: usize, size: usize) -> i64 {
    let mut n = 0u64;
    for i in 0..size {
        n |= u64::from(data[at + i]) << (i * 8);
    }
    n as i64
}

pub fn read_little(data: &[u8], cursor: &mut usize, size: usize) -> Result<i64, JavaError> {
    let mut n = 0u64;
    for i in 0..size {
        let Some(&b) = data.get(*cursor) else {
            return Err(eof("Incomplete result stream"));
        };
        *cursor += 1;
        n |= u64::from(b) << (i * 8);
    }
    Ok(n as i64)
}

pub fn write_little(out: &mut Vec<u8>, n: i64, size: usize) {
    let bits = n as u64;
    for i in 0..size {
        out.push(((bits >> (8 * i)) & 255) as u8);
    }
}

pub fn validate_add(
    address: i64,
    kind: i32,
    value_len: usize,
    baseline_len: usize,
    count: i64,
    previous: i64,
) -> Result<bool, JavaError> {
    if !(0..7).contains(&kind) || value_len > 8 || baseline_len > 8 {
        return Err(invalid("Invalid result type or width"));
    }
    if count > MAX_RECORDS - 1 {
        return Err(invalid("Result file exceeds the filesystem offset range"));
    }
    if count > 0 && (address as u64) < (previous as u64) {
        return Err(invalid("Unsorted legacy results; start a new search"));
    }
    Ok(count == 0 || address != previous)
}

pub fn encode_header(read: i64, skipped: i64, count: i64, types: i32) -> [u8; HEADER] {
    let mut buf = Vec::with_capacity(HEADER);
    buf.extend_from_slice(b"DSR3");
    write_little(&mut buf, read, 8);
    write_little(&mut buf, skipped, 8);
    write_little(&mut buf, count, 8);
    buf.push(types as u8);
    let mut out = [0u8; HEADER];
    out.copy_from_slice(&buf);
    out
}

pub fn encode_record(address: i64, kind: i32, value: &[u8], baseline: &[u8]) -> [u8; RECORD] {
    let mut out = [0u8; RECORD];
    let addr = (address as u64).to_le_bytes();
    out[0..8].copy_from_slice(&addr);
    out[8] = kind as u8;
    let vlen = value.len().min(8);
    out[9..9 + vlen].copy_from_slice(&value[..vlen]);
    let blen = baseline.len().min(8);
    out[17..17 + blen].copy_from_slice(&baseline[..blen]);
    out
}

pub fn sort_order(addresses: &[i64]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..addresses.len()).collect();
    order.sort_by(|&x, &y| (addresses[x] as u64).cmp(&(addresses[y] as u64)));
    order
}

pub fn arrays(
    addresses: &[i64],
    kinds: &[u8],
    values: &[u8],
    read: i64,
    skipped: i64,
) -> Result<DecodedStream, JavaError> {
    let mut rows = Vec::with_capacity(addresses.len());
    let mut group_edges = Vec::new();
    let mut previous = 0;
    for i in sort_order(addresses) {
        let address = addresses[i];
        let kind = *kinds.get(i).ok_or_else(|| {
            JavaError::new(
                "ArrayIndexOutOfBoundsException",
                &format!("length={}; index={i}", kinds.len()),
            )
        })? as i8 as i32;
        let start = i * 8;
        let tail = values.get(start..).ok_or_else(|| {
            JavaError::new(
                "ArrayIndexOutOfBoundsException",
                &format!(
                    "src.length={} srcPos={start} dst.length=8 dstPos=0 length=-{}",
                    values.len(),
                    start - values.len()
                ),
            )
        })?;
        let mut value = [0; 8];
        let width = tail.len().min(8);
        value[..width].copy_from_slice(&tail[..width]);
        let count = rows.len() as i64;
        if validate_add(address, kind, 8, 8, count, previous).map_err(|e| {
            let message = String::from_utf16_lossy(e.message_for_android().unwrap_or_default());
            JavaError::new(
                "UncheckedIOException",
                &format!("java.io.IOException: {message}"),
            )
        })? {
            group_edges.push(count);
        }
        rows.push(ResultRow {
            address,
            kind,
            value,
            baseline: value,
        });
        previous = address;
    }
    group_edges.push(rows.len() as i64);
    Ok(DecodedStream {
        types: 127,
        read,
        skipped,
        rows,
        group_edges,
        pages: None,
    })
}

// java: decode
pub fn decode_stream(data: &[u8]) -> Result<DecodedStream, JavaError> {
    let mut bytes = data.iter().copied();
    let mut rows = Vec::new();
    let mut group_edges = Vec::new();
    let meta = decode_into(
        || Ok(bytes.next()),
        |row, edge| {
            rows.push(row);
            group_edges.extend(edge);
            Ok(())
        },
    )?;
    group_edges.push(meta.count);
    Ok(DecodedStream {
        types: meta.types,
        read: meta.read,
        skipped: meta.skipped,
        rows,
        group_edges,
        pages: meta.pages,
    })
}

pub struct StreamMetadata {
    pub types: i32,
    pub read: i64,
    pub skipped: i64,
    pub count: i64,
    pub pages: Option<[i64; 4]>,
}

// java: little
fn little(
    next: &mut impl FnMut() -> Result<Option<u8>, JavaError>,
    size: usize,
) -> Result<i64, JavaError> {
    let mut bytes = [0; 8];
    for b in &mut bytes[..size] {
        *b = next()?.ok_or_else(|| eof("Incomplete result stream"))?;
    }
    Ok(i64::from_le_bytes(bytes))
}

// java: decode
pub fn decode_into(
    mut next: impl FnMut() -> Result<Option<u8>, JavaError>,
    mut emit: impl FnMut(ResultRow, Option<i64>) -> Result<(), JavaError>,
) -> Result<StreamMetadata, JavaError> {
    let mut magic = [0u8; 4];
    for m in &mut magic {
        let Some(b) = next()? else {
            return Err(eof(""));
        };

        *m = b;
    }

    let mut types = 127i32;
    let mut count = 0i64;
    let mut previous = 0i64;
    let mut push_row = |address, kind, value| {
        let group = validate_add(address, kind, 8, 8, count, previous)?;
        emit(
            ResultRow {
                address,
                kind,
                value,
                baseline: value,
            },
            group.then_some(count),
        )?;
        previous = address;
        count += 1;
        Ok::<(), JavaError>(())
    };
    let (read, skipped) = if &magic == b"DSW2" || &magic == b"DSW3" {
        if magic[3] == b'3' {
            let Some(b) = next()? else {
                return Err(invalid("Invalid search type mask"));
            };

            types = i32::from(b);
            if types <= 0 || types > 127 {
                return Err(invalid("Invalid search type mask"));
            }
        }
        loop {
            let Some(b) = next()? else {
                return Err(eof("Scan did not complete"));
            };

            let kind = i32::from(b);
            if kind == 255 {
                break;
            }
            let at = little(&mut next, 8)?;
            let mut value = [0u8; 8];
            for v in &mut value {
                let Some(c) = next()? else {
                    return Err(eof(""));
                };

                *v = c;
            }
            push_row(at, kind, value)?;
        }
        let read = little(&mut next, 8)?;
        let skipped = little(&mut next, 8)?;
        let n = little(&mut next, 8)?;
        if n != count {
            return Err(invalid("Result count differs from trailer"));
        }
        (read, skipped)
    } else if &magic == b"DSW1" {
        let read = little(&mut next, 8)?;
        let skipped = little(&mut next, 8)?;
        let n = little(&mut next, 4)?;
        if n <= 65_536 {
            let cap = usize::try_from(n.max(0)).unwrap_or(0);
            let mut records: Vec<[u8; 17]> = Vec::with_capacity(cap.min(4096));
            for _ in 0..n {
                let mut row = [0u8; 17];
                for r in &mut row {
                    let Some(c) = next()? else {
                        return Err(eof(""));
                    };

                    *r = c;
                }
                records.push(row);
            }
            records.sort_by_key(|x| number(x, 0, 8) as u64);
            for row in records {
                let mut value = [0u8; 8];
                value.copy_from_slice(&row[9..17]);
                push_row(number(&row, 0, 8), i32::from(row[8] as i8), value)?;
            }
        } else {
            for _ in 0..n {
                let at = little(&mut next, 8)?;
                let Some(b) = next()? else {
                    return Err(eof(""));
                };

                let kind = i32::from(b);
                let mut value = [0u8; 8];
                for v in &mut value {
                    let Some(c) = next()? else {
                        return Err(eof(""));
                    };

                    *v = c;
                }
                push_row(at, kind, value)?;
            }
        }
        (read, skipped)
    } else {
        return Err(invalid("Invalid scan response"));
    };

    let mut pages = None;
    let mut extra = next()?.map(i32::from).unwrap_or(-1);

    if extra == i32::from(b'P') {
        let mut counted = [0i64; 4];
        for c in &mut counted {
            *c = little(&mut next, 8)?;
        }
        pages = Some(counted);
        extra = next()?.map(i32::from).unwrap_or(-1);
    }
    if extra != -1 {
        return Err(invalid("Trailing result data"));
    }

    Ok(StreamMetadata {
        types,
        read,
        skipped,
        count,
        pages,
    })
}

pub fn validate_store_header(
    header: &[u8],
    data_len: i64,
    idx_len: i64,
    first_group: i64,
    last_group: i64,
) -> Result<StoreHeader, JavaError> {
    let mut cursor = 0usize;
    if read_little(header, &mut cursor, 4)? != i64::from(DSR3_MAGIC) {
        return Err(invalid("Invalid result store"));
    }
    let read = read_little(header, &mut cursor, 8)?;
    let skipped = read_little(header, &mut cursor, 8)?;
    let n = read_little(header, &mut cursor, 8)?;
    let mask = header.get(cursor).copied().map(i32::from).unwrap_or(-1);
    if mask <= 0 || mask > 127 {
        return Err(invalid("Invalid stored type mask"));
    }
    if !(0..=MAX_RECORDS).contains(&n)
        || data_len != HEADER as i64 + n * RECORD as i64
        || idx_len < 8
        || idx_len % 8 != 0
    {
        return Err(invalid("Incomplete result store"));
    }
    let groups = idx_len / 8 - 1;
    if groups > n {
        return Err(invalid("Invalid group index"));
    }
    if first_group != 0 {
        return Err(invalid("Invalid first group"));
    }
    if last_group != n {
        return Err(invalid("Invalid final group"));
    }
    Ok(StoreHeader {
        read,
        skipped,
        count: n,
        group_count: groups,
        types: mask,
    })
}

pub fn record_offsets(index: i64, count: i64) -> Result<(i64, i64), JavaError> {
    if index < 0 || index >= count {
        return Err(JavaError::new("IndexOutOfBoundsException", ""));
    }
    let pos = HEADER as i64 + index * RECORD as i64;
    let cache_at = HEADER as i64 + (index / 256) * CACHE as i64;
    Ok((pos, cache_at))
}

pub fn group_of(group_count: i64, typed: i64, mut edge: impl FnMut(i64) -> i64) -> i64 {
    let mut a = 0i64;
    let mut b = group_count;
    while a + 1 < b {
        let m = (((a as u64).wrapping_add(b as u64)) >> 1) as i64;
        if edge(m) <= typed {
            a = m;
        } else {
            b = m;
        }
    }
    a
}

pub fn encode_checkpoint(types: i32, rows: &[ResultRow], read: i64, skipped: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + rows.len() * 17);
    out.extend_from_slice(b"DSW3");
    out.push(types as u8);
    for row in rows {
        out.push(row.kind as u8);
        write_little(&mut out, row.address, 8);
        out.extend_from_slice(&row.baseline);
    }
    out.push(255);
    write_little(&mut out, read, 8);
    write_little(&mut out, skipped, 8);
    write_little(&mut out, rows.len() as i64, 8);
    out
}

pub fn encode_modern_header(count: i64) -> [u8; 12] {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(b"DSQ2");
    write_little(&mut out, count, 8);
    let mut buf = [0u8; 12];
    buf.copy_from_slice(&out);
    buf
}

pub fn validate_legacy_send(count: i64) -> Result<(), JavaError> {
    if count > 0xffff_ffff {
        return Err(invalid(
            "Legacy transfer requires a smaller selection; numeric refinement uses the 64-bit protocol",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_dsw3_and_header() {
        let rows = vec![
            ResultRow {
                address: 0x1000,
                kind: 2,
                value: [1, 2, 3, 4, 0, 0, 0, 0],
                baseline: [1, 2, 3, 4, 0, 0, 0, 0],
            },
            ResultRow {
                address: 0x1000,
                kind: 3,
                value: [1, 2, 3, 4, 5, 6, 7, 8],
                baseline: [1, 2, 3, 4, 5, 6, 7, 8],
            },
            ResultRow {
                address: 0x2000,
                kind: 0,
                value: [9, 0, 0, 0, 0, 0, 0, 0],
                baseline: [9, 0, 0, 0, 0, 0, 0, 0],
            },
        ];
        let mut encoded = encode_checkpoint(127, &rows, 4096, 128);
        encoded.push(b'P');
        for p in [10i64, 20, 30, 40] {
            write_little(&mut encoded, p, 8);
        }
        let decoded = decode_stream(&encoded).expect("decode");
        assert_eq!(decoded.types, 127);
        assert_eq!(decoded.read, 4096);
        assert_eq!(decoded.skipped, 128);
        assert_eq!(decoded.rows.len(), 3);
        assert_eq!(decoded.group_edges, vec![0, 2, 3]);
        assert_eq!(decoded.pages, Some([10, 20, 30, 40]));

        let header = encode_header(4096, 128, 3, 127);
        let parsed = validate_store_header(&header, HEADER as i64 + 3 * RECORD as i64, 24, 0, 3)
            .expect("header");
        assert_eq!(parsed.group_count, 2);
        assert_eq!(group_of(2, 0, |g| decoded.group_edges[g as usize]), 0);
        assert_eq!(group_of(2, 1, |g| decoded.group_edges[g as usize]), 0);
        assert_eq!(group_of(2, 2, |g| decoded.group_edges[g as usize]), 1);
    }

    #[test]
    fn dsw1_sorts_unsigned_addresses() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"DSW1");
        write_little(&mut buf, 100, 8);
        write_little(&mut buf, 0, 8);
        write_little(&mut buf, 2, 4);
        // high unsigned address first
        write_little(&mut buf, -1i64, 8);
        buf.push(0);
        buf.extend_from_slice(&[7, 0, 0, 0, 0, 0, 0, 0]);
        // low address second
        write_little(&mut buf, 16, 8);
        buf.push(0);
        buf.extend_from_slice(&[3, 0, 0, 0, 0, 0, 0, 0]);
        let decoded = decode_stream(&buf).expect("decode");
        assert_eq!(decoded.rows[0].address, 16);
        assert_eq!(decoded.rows[1].address, -1i64);
    }
}

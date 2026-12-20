use crate::live_value;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    pub address: i64,
    pub kind: i32,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Updated {
    pub addresses: Vec<i64>,
    pub kinds: Vec<u8>,
    pub values: Vec<u8>,
    pub source: Vec<i32>,
}

fn overlaps(a: i64, an: usize, b: i64, bn: usize) -> bool {
    let (ua, ub) = (a as u64, b as u64);
    if ua <= ub {
        ub.wrapping_sub(ua) < an as u64
    } else {
        ua.wrapping_sub(ub) < bn as u64
    }
}

// helper: System.arraycopy into the shared result buffer.
fn copy_bytes(
    src: &[u8],
    start: usize,
    dst: &mut [u8],
    pos: usize,
    len: usize,
) -> Result<(), crate::java::JavaError> {
    if start + len > src.len() || pos + len > dst.len() {
        return Err(crate::java::JavaError::new(
            "ArrayIndexOutOfBoundsException",
            &format!(
                "src.length={} srcPos={start} dst.length={} dstPos={pos} length={len}",
                src.len(),
                dst.len()
            ),
        ));
    }
    dst[pos..pos + len].copy_from_slice(&src[start..start + len]);
    Ok(())
}

pub fn apply(
    addresses: &[i64],
    kinds: &[u8],
    values: &[u8],
    changes: &[Write],
) -> Result<Updated, crate::java::JavaError> {
    use crate::java::JavaError;
    let mut writes: BTreeMap<u64, &Write> = BTreeMap::new();
    for w in changes {
        writes.insert(w.address as u64, w);
    }
    let mut known = HashSet::new();
    let mut kept = HashSet::new();
    let mut first_source: HashMap<u64, i32> = HashMap::new();
    let mut out_a = Vec::with_capacity(addresses.len() + changes.len());
    let mut out_k = Vec::with_capacity(addresses.len() + changes.len());
    let mut out_v = vec![0; (addresses.len() + changes.len()) * 8];
    let mut out_s = Vec::with_capacity(addresses.len() + changes.len());

    for (i, &address) in addresses.iter().enumerate() {
        let ua = address as u64;
        let exact = writes.get(&ua).copied();
        if exact.is_some() {
            known.insert(ua);
            first_source.entry(ua).or_insert(i as i32);
        }
        let kind = *kinds
            .get(i)
            .ok_or_else(|| JavaError::index_out_of_bounds(i as i64, kinds.len()))?;
        let edited = exact.is_some_and(|w| w.kind == i32::from(kind as i8));
        if !edited {
            let width = *live_value::WIDTHS.get(usize::from(kind)).ok_or_else(|| {
                JavaError::index_out_of_bounds(i64::from(kind as i8), live_value::WIDTHS.len())
            })?;
            let floor = writes.range(..=ua).next_back();
            let ceil = writes.range(ua..).next();
            let hit_floor =
                floor.is_some_and(|(&fa, fw)| overlaps(address, width, fa as i64, fw.value.len()));
            let hit_ceil =
                ceil.is_some_and(|(&ca, cw)| overlaps(address, width, ca as i64, cw.value.len()));
            if hit_floor || hit_ceil {
                continue;
            }
        }
        out_a.push(address);
        out_k.push(kind);
        out_s.push(i as i32);
        let pos = (out_a.len() - 1) * 8;
        if let Some(w) = exact.filter(|_| edited) {
            copy_bytes(&w.value, 0, &mut out_v, pos, w.value.len())?;
            kept.insert(ua);
        } else {
            copy_bytes(values, i * 8, &mut out_v, pos, 8)?;
        }
    }

    for w in changes {
        let ua = w.address as u64;
        if known.contains(&ua) && !kept.contains(&ua) {
            out_a.push(w.address);
            out_k.push(w.kind as u8);
            out_s.push(first_source[&ua]);
            copy_bytes(
                &w.value,
                0,
                &mut out_v,
                (out_a.len() - 1) * 8,
                w.value.len(),
            )?;
            kept.insert(ua);
        }
    }

    out_v.truncate(out_a.len() * 8);
    Ok(Updated {
        addresses: out_a,
        kinds: out_k,
        values: out_v,
        source: out_s,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_edited_type_and_drops_overlapping_alias() {
        let addresses = [0x1000, 0x1000, 0x1002, 0x2000];
        let kinds = [2, 1, 1, 0];
        let mut values = [0u8; 32];
        values[24] = 9;
        let changes = vec![Write {
            address: 0x1000,
            kind: 2,
            value: vec![1, 2, 3, 4],
        }];
        let updated = apply(&addresses, &kinds, &values, &changes).unwrap();
        assert_eq!(updated.addresses, vec![0x1000, 0x2000]);
        assert_eq!(updated.kinds, vec![2, 0]);
        assert_eq!(&updated.values[0..4], &[1, 2, 3, 4]);
        assert_eq!(updated.values[8], 9);
    }
}

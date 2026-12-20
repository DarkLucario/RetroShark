use crate::java::JavaError;
use crate::live_value;

fn io(msg: &str) -> JavaError {
    JavaError::new("IOException", msg)
}

pub fn encode_request(addresses: &[i64], kinds: &[u8]) -> Result<Vec<u8>, JavaError> {
    if addresses.is_empty() || addresses.len() > 64 || kinds.len() != addresses.len() {
        return Err(io("Invalid live page."));
    }
    let mut out = Vec::with_capacity(4 + addresses.len() * 9);
    out.extend_from_slice(&(addresses.len() as i32).to_le_bytes());
    for (&addr, &kind) in addresses.iter().zip(kinds.iter()) {
        out.extend_from_slice(&addr.to_le_bytes());
        let width = live_value::WIDTHS
            .get(usize::from(kind))
            .copied()
            .ok_or_else(|| {
                JavaError::index_out_of_bounds(i64::from(kind as i8), live_value::WIDTHS.len())
            })?;
        out.push(width as u8);
    }
    Ok(out)
}

pub fn decode_response(
    data: &[u8],
    expected_count: usize,
) -> Result<Vec<Option<[u8; 8]>>, JavaError> {
    let eof = || io("Live reader disconnected. Reopen the target if it restarted.");
    if data.len() < 4 {
        return Err(eof());
    }
    let count = i32::from_le_bytes(data[0..4].try_into().unwrap());
    if count as usize != expected_count {
        return Err(io("Invalid live response."));
    }
    let mut p = 4usize;
    let mut rows = Vec::with_capacity(expected_count);
    for _ in 0..expected_count {
        let valid = *data.get(p).ok_or_else(eof)?;
        p += 1;
        if valid > 1 {
            return Err(io("Invalid live value."));
        }
        let mut value = [0u8; 8];
        for v in &mut value {
            *v = *data.get(p).ok_or_else(eof)?;
            p += 1;
        }
        rows.push(if valid == 1 { Some(value) } else { None });
    }
    Ok(rows)
}

// java: read. Fetch only this response, checking short or invalid frames as bytes arrive.
pub fn read(
    mut next: impl FnMut(usize) -> Result<Vec<u8>, JavaError>,
    count: usize,
) -> Result<Vec<Option<[u8; 8]>>, JavaError> {
    let size = 4 + count * 9;
    let mut data = Vec::with_capacity(size);
    while data.len() < size {
        let chunk = next(size - data.len())?;
        if chunk.is_empty() {
            break;
        }
        data.extend_from_slice(&chunk);
        if data.len() >= 4
            && (i32::from_le_bytes(data[..4].try_into().unwrap()) as usize != count
                || data[4..].iter().step_by(9).any(|&valid| valid > 1))
        {
            break;
        }
    }
    decode_response(&data, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_live_reader_wire() {
        let req = encode_request(&[0x1000, 0x2000], &[2, 0]).unwrap();
        assert_eq!(req.len(), 4 + 18);
        assert_eq!(req[12], 4);
        assert_eq!(req[21], 1);

        let mut resp = Vec::new();
        resp.extend_from_slice(&2i32.to_le_bytes());
        resp.push(1);
        resp.extend_from_slice(&[7, 0, 0, 0, 0, 0, 0, 0]);
        resp.push(0);
        resp.extend_from_slice(&[0; 8]);
        let rows = decode_response(&resp, 2).unwrap();
        assert_eq!(rows[0], Some([7, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(rows[1], None);
    }
}

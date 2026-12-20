use crate::java::JavaError;

pub const SOCKET: &str = "/data/local/tmp/retroshark-root-bridge/bridge.sock";

fn io(msg: &str) -> JavaError {
    JavaError::new("IOException", msg)
}

pub fn validate_helper(helper: Option<&str>) -> Result<(), JavaError> {
    if helper.is_none_or(|h| !h.ends_with("/retroshark-memory")) {
        return Err(io("Invalid helper."));
    }
    Ok(())
}

pub fn join_quoted(args: &[String]) -> String {
    let mut b = String::new();
    for arg in args {
        if !b.is_empty() {
            b.push(' ');
        }
        b.push('\'');
        b.push_str(&arg.replace('\'', "'\\''"));
        b.push('\'');
    }
    b
}

pub fn encode_request(args: &[String]) -> Result<Vec<u8>, JavaError> {
    let mut out = Vec::new();
    out.extend_from_slice(&(args.len() as i32).to_le_bytes());
    for arg in args {
        let bytes = arg.as_bytes();
        if bytes.is_empty() || bytes.len() > 4096 {
            return Err(io("Invalid root request."));
        }
        out.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

pub fn decode_frame_header(header: [u8; 4]) -> Result<Option<(bool, usize)>, JavaError> {
    let framed = i32::from_le_bytes(header);
    if framed == -1 {
        return Ok(None);
    }
    let is_err = framed < 0;
    let length = (framed & 0x7fff_ffff) as usize;
    if length > 1024 * 1024 {
        return Err(io("Invalid root bridge frame."));
    }
    Ok(Some((is_err, length)))
}

pub fn kill_getevent_command(pid: i32) -> String {
    format!("if [ \"$(cat /proc/{pid}/comm 2>/dev/null)\" = getevent ]; then kill -TERM {pid}; fi")
}

// Process ownership, deadline cancellation and Android stream cleanup stay with the caller.
pub fn read_stdout(
    mut read: impl FnMut() -> Result<Option<Vec<u8>>, JavaError>,
    wait: impl FnOnce() -> Result<i32, JavaError>,
    max_bytes: i32,
    label: &str,
) -> Result<Vec<u8>, JavaError> {
    let mut data = Vec::new();
    while let Some(page) = read()? {
        if (data.len() + page.len()) as i64 > i64::from(max_bytes) {
            return Err(io(&format!("{label} exceeds limit.")));
        }
        data.extend_from_slice(&page);
    }
    if wait()? != 0 {
        return Err(io(&String::from_utf8_lossy(&data)));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_root_request_and_validates_helper() {
        assert!(validate_helper(Some("/data/app/retroshark-memory")).is_ok());
        assert!(validate_helper(Some("/bin/sh")).is_err());
        assert_eq!(join_quoted(&["a'b".into(), "c".into()]), "'a'\\''b' 'c'");
        let req = encode_request(&["watch".into(), "123".into()]).unwrap();
        assert_eq!(&req[0..4], &2i32.to_le_bytes());
        assert_eq!(decode_frame_header((-1i32).to_le_bytes()).unwrap(), None);
        assert_eq!(
            decode_frame_header((16i32 | i32::MIN).to_le_bytes()).unwrap(),
            Some((true, 16))
        );
    }
}

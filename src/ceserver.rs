//! Cheat Engine `ceserver` wire-protocol codec & handler (Cheat Engine remote process attachment parity).

use std::io::{self, Read, Write};

const MAX_TRANSFER: u32 = 4 * 1024 * 1024;

pub const CESERVER_VERSION: u32 = 6;
pub const CMD_GETVERSION: u8 = 0;
pub const CMD_CLOSEHANDLE: u8 = 1;
pub const CMD_OPENPROCESS: u8 = 3;
pub const CMD_CREATETOOLHELP32SNAPSHOT: u8 = 4;
pub const CMD_PROCESS32FIRST: u8 = 5;
pub const CMD_PROCESS32NEXT: u8 = 6;
pub const CMD_MODULE32FIRST: u8 = 9;
pub const CMD_MODULE32NEXT: u8 = 10;
pub const CMD_READPROCESSMEMORY: u8 = 13;
pub const CMD_WRITEPROCESSMEMORY: u8 = 14;
pub const CMD_VIRTUALQUERYEX: u8 = 15;
pub const CMD_VIRTUALQUERYEXFULL: u8 = 23;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CeProcessInfo {
    pub pid: i32,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CeModuleInfo {
    pub base: u64,
    pub size: u32,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CeRegionInfo {
    pub base: u64,
    pub size: u64,
    pub protection: u32,
    pub mem_type: u32,
}

pub trait CeTarget {
    fn open_process(&mut self, pid: i32) -> Option<i32>;
    fn close_handle(&mut self, handle: i32);
    fn read_memory(&mut self, handle: i32, address: u64, size: u32) -> io::Result<Vec<u8>>;
    fn write_memory(&mut self, handle: i32, address: u64, data: &[u8]) -> io::Result<u32>;
    fn virtual_query(&mut self, handle: i32, address: u64) -> Option<CeRegionInfo>;
    fn list_processes(&mut self) -> Vec<CeProcessInfo>;
    fn list_modules(&mut self, pid: i32) -> Vec<CeModuleInfo>;
}

/// Handle a single `ceserver` command from `reader`, writing the binary response to `writer`.
/// Returns `Ok(false)` on clean EOF.
pub fn handle_command<R: Read, W: Write, T: CeTarget>(
    reader: &mut R,
    writer: &mut W,
    target: &mut T,
    snapshot_procs: &mut Vec<CeProcessInfo>,
    snapshot_mods: &mut Vec<CeModuleInfo>,
    proc_cursor: &mut usize,
    mod_cursor: &mut usize,
) -> io::Result<bool> {
    let mut cmd_buf = [0u8; 1];
    match reader.read_exact(&mut cmd_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e),
    }
    match cmd_buf[0] {
        CMD_GETVERSION => {
            let ver_str = b"RetroShark ceserver 0.1.0";
            writer.write_all(&CESERVER_VERSION.to_le_bytes())?;
            writer.write_all(&[ver_str.len() as u8])?;
            writer.write_all(ver_str)?;
        }
        CMD_CLOSEHANDLE => {
            let h = read_i32(reader)?;
            target.close_handle(h);
            writer.write_all(&1i32.to_le_bytes())?;
        }
        CMD_OPENPROCESS => {
            let pid = read_i32(reader)?;
            let handle = target.open_process(pid).unwrap_or(0);
            writer.write_all(&handle.to_le_bytes())?;
        }
        CMD_CREATETOOLHELP32SNAPSHOT => {
            let flags = read_u32(reader)?;
            let pid = read_i32(reader)?;
            if flags & 0x2 != 0 {
                *snapshot_procs = target.list_processes();
                *proc_cursor = 0;
            }
            if flags & 0x8 != 0 {
                *snapshot_mods = target.list_modules(pid);
                *mod_cursor = 0;
            }
            writer.write_all(&1i32.to_le_bytes())?;
        }
        CMD_PROCESS32FIRST | CMD_PROCESS32NEXT => {
            let _handle = read_i32(reader)?;
            if cmd_buf[0] == CMD_PROCESS32FIRST {
                *proc_cursor = 0;
            }
            if let Some(p) = snapshot_procs.get(*proc_cursor) {
                *proc_cursor += 1;
                let name_bytes = p.name.as_bytes();
                writer.write_all(&1i32.to_le_bytes())?;
                writer.write_all(&p.pid.to_le_bytes())?;
                writer.write_all(&(name_bytes.len() as u32).to_le_bytes())?;
                writer.write_all(name_bytes)?;
            } else {
                writer.write_all(&0i32.to_le_bytes())?;
            }
        }
        CMD_MODULE32FIRST | CMD_MODULE32NEXT => {
            let _handle = read_i32(reader)?;
            if cmd_buf[0] == CMD_MODULE32FIRST {
                *mod_cursor = 0;
            }
            if let Some(m) = snapshot_mods.get(*mod_cursor) {
                *mod_cursor += 1;
                let name_bytes = m.name.as_bytes();
                writer.write_all(&1i32.to_le_bytes())?;
                writer.write_all(&m.base.to_le_bytes())?;
                writer.write_all(&m.size.to_le_bytes())?;
                writer.write_all(&(name_bytes.len() as u32).to_le_bytes())?;
                writer.write_all(name_bytes)?;
            } else {
                writer.write_all(&0i32.to_le_bytes())?;
            }
        }
        CMD_READPROCESSMEMORY => {
            let handle = read_i32(reader)?;
            let addr = read_u64(reader)?;
            let size = read_u32(reader)?;
            if size > MAX_TRANSFER { return Err(io::Error::new(io::ErrorKind::InvalidData, "ceserver read exceeds 4 MiB")); }
            let _compress = read_u8(reader)?;
            match target.read_memory(handle, addr, size) {
                Ok(bytes) => {
                    writer.write_all(&(bytes.len() as u32).to_le_bytes())?;
                    writer.write_all(&bytes)?;
                }
                Err(_) => {
                    writer.write_all(&0u32.to_le_bytes())?;
                }
            }
        }
        CMD_WRITEPROCESSMEMORY => {
            let handle = read_i32(reader)?;
            let addr = read_u64(reader)?;
            let size = read_u32(reader)?;
            if size > MAX_TRANSFER { return Err(io::Error::new(io::ErrorKind::InvalidData, "ceserver write exceeds 4 MiB")); }
            let mut data = vec![0u8; size as usize];
            reader.read_exact(&mut data)?;
            let written = target.write_memory(handle, addr, &data).unwrap_or(0);
            writer.write_all(&written.to_le_bytes())?;
        }
        CMD_VIRTUALQUERYEX | CMD_VIRTUALQUERYEXFULL => {
            let handle = read_i32(reader)?;
            let addr = read_u64(reader)?;
            if let Some(r) = target.virtual_query(handle, addr) {
                writer.write_all(&[1u8])?;
                writer.write_all(&r.protection.to_le_bytes())?;
                writer.write_all(&r.mem_type.to_le_bytes())?;
                writer.write_all(&r.base.to_le_bytes())?;
                writer.write_all(&r.size.to_le_bytes())?;
            } else {
                writer.write_all(&[0u8])?;
            }
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported ceserver command {other}"),
            ));
        }
    }
    writer.flush()?;
    Ok(true)
}

fn read_u8<R: Read>(r: &mut R) -> io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}
fn read_i32<R: Read>(r: &mut R) -> io::Result<i32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(i32::from_le_bytes(b))
}
fn read_u32<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}
fn read_u64<R: Read>(r: &mut R) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct MockTarget {
        mem: Vec<u8>,
    }
    impl CeTarget for MockTarget {
        fn open_process(&mut self, pid: i32) -> Option<i32> { Some(pid + 100) }
        fn close_handle(&mut self, _handle: i32) {}
        fn read_memory(&mut self, _h: i32, addr: u64, size: u32) -> io::Result<Vec<u8>> {
            let start = addr as usize;
            let end = (start + size as usize).min(self.mem.len());
            Ok(self.mem[start..end].to_vec())
        }
        fn write_memory(&mut self, _h: i32, addr: u64, data: &[u8]) -> io::Result<u32> {
            let start = addr as usize;
            let n = data.len().min(self.mem.len().saturating_sub(start));
            self.mem[start..start + n].copy_from_slice(&data[..n]);
            Ok(n as u32)
        }
        fn virtual_query(&mut self, _h: i32, addr: u64) -> Option<CeRegionInfo> {
            Some(CeRegionInfo { base: addr & !0xFFF, size: 0x1000, protection: 0x04, mem_type: 0x20000 })
        }
        fn list_processes(&mut self) -> Vec<CeProcessInfo> {
            vec![CeProcessInfo { pid: 42, name: "game.bin".into() }]
        }
        fn list_modules(&mut self, _pid: i32) -> Vec<CeModuleInfo> {
            vec![CeModuleInfo { base: 0x400000, size: 0x10000, name: "libgame.so".into() }]
        }
    }

    #[test]
    fn ceserver_open_read_write_and_version_roundtrip() {
        let mut req = Vec::new();
        req.push(CMD_GETVERSION);
        req.push(CMD_OPENPROCESS);
        req.extend_from_slice(&42i32.to_le_bytes());
        req.push(CMD_WRITEPROCESSMEMORY);
        req.extend_from_slice(&142i32.to_le_bytes());
        req.extend_from_slice(&4u64.to_le_bytes());
        req.extend_from_slice(&4u32.to_le_bytes());
        req.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        req.push(CMD_READPROCESSMEMORY);
        req.extend_from_slice(&142i32.to_le_bytes());
        req.extend_from_slice(&4u64.to_le_bytes());
        req.extend_from_slice(&4u32.to_le_bytes());
        req.push(0);

        let mut reader = Cursor::new(req);
        let mut out = Vec::new();
        let mut target = MockTarget { mem: vec![0u8; 64] };
        let (mut procs, mut mods, mut pc, mut mc) = (Vec::new(), Vec::new(), 0, 0);
        while handle_command(&mut reader, &mut out, &mut target, &mut procs, &mut mods, &mut pc, &mut mc).unwrap() {}

        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), CESERVER_VERSION);
        assert_eq!(&target.mem[4..8], &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(out.ends_with(&[4, 0, 0, 0, 0xDE, 0xAD, 0xBE, 0xEF]));
    }
}

//! Target-process memory: `/proc/<pid>/mem`, plus dmabuf-backed mappings that the kernel will not read through it.
//!
//! Some emulators keep guest RAM in a dmabuf mapped straight into the process (HakuX maps the Xbox's 64 MiB this
//! way). Such mappings are PFN-mapped, so `/proc/<pid>/mem` answers EIO for them. Their contents are reached by
//! borrowing the target's own dmabuf file descriptor (`pidfd_getfd`) and mapping it here; reads and writes then go
//! through that shared mapping and land in the same buffer the emulator uses. Every other address keeps going
//! through `/proc/<pid>/mem`, so existing PID/token guards and error reporting are unchanged.
use std::{fs::{self, File, OpenOptions}, io::{self, Read, Seek, SeekFrom, Write}, sync::OnceLock};

/// One dmabuf mapping line of the target: target address range, its buffer inode and offset into the buffer.
#[derive(Clone, Debug, PartialEq)]
pub struct DmabufMap { pub start: u64, pub end: u64, pub inode: u64, pub offset: u64 }

/// dmabuf mapping lines of a `/proc/<pid>/maps` text, in address order.
pub fn dmabuf_maps(maps: &str) -> Vec<DmabufMap> {
    maps.lines().filter_map(|line| {
        let mut f = line.split_whitespace();
        let (bounds, _perms, offset, _dev, inode) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
        if !f.next()?.starts_with("/dmabuf") { return None; }
        let (a, b) = bounds.split_once('-')?;
        Some(DmabufMap { start: u64::from_str_radix(a, 16).ok()?, end: u64::from_str_radix(b, 16).ok()?,
            inode: inode.parse().ok()?, offset: u64::from_str_radix(offset, 16).ok()? })
    }).collect()
}

struct Window { map: DmabufMap, local: OnceLock<Option<(usize, bool)>> }

impl Drop for Window {
    fn drop(&mut self) {
        if let Some(Some((base, _))) = self.local.get() {
            sys::unmap(*base, (self.map.end - self.map.start) as usize);
        }
    }
}

pub struct TargetMem { file: File, pid: u32, pos: u64, windows: Vec<Window>, write: bool, fds: OnceLock<Vec<(u64, i32)>> }

// The windows are shared read/write mappings of the target's buffer; concurrent positional access is the same
// as concurrent pread/pwrite on /proc/<pid>/mem.
unsafe impl Sync for TargetMem {}
unsafe impl Send for TargetMem {}

impl TargetMem {
    pub fn open(pid: u32, write: bool) -> io::Result<TargetMem> {
        let file = OpenOptions::new().read(true).write(write).open(format!("/proc/{pid}/mem"))?;
        let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
        let windows = dmabuf_maps(&maps).into_iter().map(|map| Window { map, local: OnceLock::new() }).collect();
        Ok(TargetMem { file, pid, pos: 0, windows, write, fds: OnceLock::new() })
    }

    /// Re-reads `/proc/<pid>/maps` and `/proc/<pid>/fd` so newly mapped dmabufs become visible in long-lived sessions.
    pub fn refresh_windows(&mut self) {
        let maps = fs::read_to_string(format!("/proc/{}/maps", self.pid)).unwrap_or_default();
        self.windows = dmabuf_maps(&maps).into_iter().map(|map| Window { map, local: OnceLock::new() }).collect();
        self.fds = OnceLock::new();
    }

    fn window(&self, at: u64) -> Option<&Window> {
        let i = self.windows.partition_point(|w| w.map.end <= at);
        self.windows.get(i).filter(|w| w.map.start <= at)
    }

    /// Start of the first dmabuf window after `at`, so a /proc read never runs into one.
    fn next_window(&self, at: u64) -> Option<u64> {
        let i = self.windows.partition_point(|w| w.map.end <= at);
        self.windows.get(i).map(|w| w.map.start).filter(|&s| s > at)
    }

    /// Target fd number of each dmabuf inode, read once from /proc/<pid>/fd and fdinfo.
    fn fds(&self) -> &[(u64, i32)] {
        self.fds.get_or_init(|| {
            let mut out = Vec::new();
            let Ok(dir) = fs::read_dir(format!("/proc/{}/fd", self.pid)) else { return out };
            for entry in dir.flatten() {
                let Ok(link) = fs::read_link(entry.path()) else { continue };
                if !link.to_string_lossy().starts_with("/dmabuf") { continue; }
                let Some(fd) = entry.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
                let info = fs::read_to_string(format!("/proc/{}/fdinfo/{fd}", self.pid)).unwrap_or_default();
                let ino = info.lines().find_map(|l| l.strip_prefix("ino:")).and_then(|v| v.trim().parse::<u64>().ok());
                if let Some(ino) = ino { if !out.iter().any(|&(i, _)| i == ino) { out.push((ino, fd)); } }
            }
            out
        })
    }

    /// Local address of the window's mapping (and whether it is writable), mapped on first use.
    fn local(&self, w: &Window) -> Option<(usize, bool)> {
        *w.local.get_or_init(|| {
            let fd = self.fds().iter().find(|&&(ino, _)| ino == w.map.inode)?.1;
            sys::map(self.pid, fd, w.map.offset, (w.map.end - w.map.start) as usize, self.write)
        })
    }

    pub fn read_at(&self, buf: &mut [u8], at: u64) -> io::Result<usize> {
        if buf.is_empty() { return Ok(0); }
        if let Some(w) = self.window(at) {
            let (base, _) = self.local(w).ok_or_else(unreadable)?;
            let n = buf.len().min((w.map.end - at) as usize);
            unsafe { std::ptr::copy_nonoverlapping((base + (at - w.map.start) as usize) as *const u8, buf.as_mut_ptr(), n); }
            return Ok(n);
        }
        let n = self.next_window(at).map_or(buf.len(), |s| buf.len().min((s - at) as usize));
        sys::pread(&self.file, &mut buf[..n], at)
    }

    pub fn write_at(&self, buf: &[u8], at: u64) -> io::Result<usize> {
        if buf.is_empty() { return Ok(0); }
        if let Some(w) = self.window(at) {
            let (base, writable) = self.local(w).ok_or_else(unreadable)?;
            if !writable { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Memory buffer is read-only.")); }
            let n = buf.len().min((w.map.end - at) as usize);
            unsafe { std::ptr::copy_nonoverlapping(buf.as_ptr(), (base + (at - w.map.start) as usize) as *mut u8, n); }
            return Ok(n);
        }
        let n = self.next_window(at).map_or(buf.len(), |s| buf.len().min((s - at) as usize));
        sys::pwrite(&self.file, &buf[..n], at)
    }
}

fn unreadable() -> io::Error { io::Error::from_raw_os_error(5) }

impl Read for TargetMem {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> { let n = self.read_at(buf, self.pos)?; self.pos += n as u64; Ok(n) }
}
impl Write for TargetMem {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> { let n = self.write_at(buf, self.pos)?; self.pos += n as u64; Ok(n) }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
impl Seek for TargetMem {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.pos = match from {
            SeekFrom::Start(p) => p,
            SeekFrom::Current(d) => self.pos.checked_add_signed(d).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?,
            SeekFrom::End(_) => return Err(io::Error::from(io::ErrorKind::Unsupported)),
        };
        Ok(self.pos)
    }
}

#[cfg(unix)]
mod sys {
    use std::{fs::File, io, os::unix::fs::FileExt};
    unsafe extern "C" {
        fn syscall(number: i64, ...) -> i64;
        fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
        fn munmap(addr: *mut u8, len: usize) -> i32;
        fn close(fd: i32) -> i32;
    }
    #[cfg(target_arch = "aarch64")] const PIDFD_OPEN: i64 = 434;
    #[cfg(target_arch = "aarch64")] const PIDFD_GETFD: i64 = 438;
    #[cfg(target_arch = "x86_64")] const PIDFD_OPEN: i64 = 434;
    #[cfg(target_arch = "x86_64")] const PIDFD_GETFD: i64 = 438;
    #[cfg(target_arch = "arm")] const PIDFD_OPEN: i64 = 434;
    #[cfg(target_arch = "arm")] const PIDFD_GETFD: i64 = 438;
    pub fn pread(f: &File, b: &mut [u8], at: u64) -> io::Result<usize> { f.read_at(b, at) }
    pub fn pwrite(f: &File, b: &[u8], at: u64) -> io::Result<usize> { f.write_at(b, at) }
    /// Borrow the target's fd and map `len` bytes of the buffer from `offset`; read-write when asked and allowed.
    pub fn map(pid: u32, fd: i32, offset: u64, len: usize, write: bool) -> Option<(usize, bool)> {
        unsafe {
            let pidfd = syscall(PIDFD_OPEN, pid as i64, 0i64) as i32;
            if pidfd < 0 { return None; }
            let local = syscall(PIDFD_GETFD, pidfd as i64, fd as i64, 0i64) as i32;
            close(pidfd);
            if local < 0 { return None; }
            let attempt = |prot: i32| { let p = mmap(std::ptr::null_mut(), len, prot, 1, local, offset as i64); (p as isize != -1).then_some(p as usize) };
            let result = if write { attempt(3).map(|p| (p, true)).or_else(|| attempt(1).map(|p| (p, false))) } else { attempt(1).map(|p| (p, false)) };
            close(local); // the mapping keeps the buffer alive
            result
        }
    }
    pub fn unmap(addr: usize, len: usize) {
        if addr != 0 && len > 0 { unsafe { munmap(addr as *mut u8, len); } }
    }
}
#[cfg(not(unix))]
mod sys {
    use std::{fs::File, io};
    pub fn unmap(_: usize, _: usize) {}
    pub fn pread(_: &File, _: &mut [u8], _: u64) -> io::Result<usize> { Err(io::ErrorKind::Unsupported.into()) }
    pub fn pwrite(_: &File, _: &[u8], _: u64) -> io::Result<usize> { Err(io::ErrorKind::Unsupported.into()) }
    pub fn map(_: u32, _: i32, _: u64, _: usize, _: bool) -> Option<(usize, bool)> { None }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_dmabuf_mappings() {
        let maps = "792069b000-792469b000 rw-s 00000000 00:0f 1725956 /dmabuf:\n\
                    792769b000-792b69b000 rw-s 00000000 00:0f 1725956 /dmabuf:\n\
                    78976b8000-78b76b8000 rw-p 00000000 00:00 0 [anon:FEXAllocator]\n\
                    79ab6ac000-79ac2ef000 rw-s 00001000 00:0f 1725957 /dmabuf:system";
        let found = dmabuf_maps(maps);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0], DmabufMap { start: 0x792069b000, end: 0x792469b000, inode: 1725956, offset: 0 });
        assert_eq!(found[2].offset, 0x1000);
    }
}

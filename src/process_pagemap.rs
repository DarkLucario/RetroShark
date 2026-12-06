//! GG 102 "Skip memory areas" for first searches, decided per 4 KiB page from /proc/<pid>/pagemap.
//! Empty: the page was never populated (neither in RAM nor in swap) or is mapped to the kernel zero page.
//! Zygote: the page is still the zygote parent's physical page (inherited at fork and never written since).
//! Mode 0 searches everything, 1 skips Empty, 2 skips Empty and Zygote (GG's default).
use std::{fs::File, io::{Read, Seek, SeekFrom}};

const PAGE: u64 = 4096;
const PRESENT: u64 = 1 << 63;
const SWAPPED: u64 = 1 << 62;
const PFN: u64 = (1 << 55) - 1;
const KPF_ZERO_PAGE: u64 = 1 << 24;
const CHUNK: usize = 65536;

/// Page counts of the last apply: never populated, kernel zero page, shared with zygote, searched.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Pages { pub absent: u64, pub zero: u64, pub zygote: u64, pub kept: u64 }

pub struct Filter { own: File, zygote: Option<File>, flags: Option<File>, zero: Option<u64>, anonymous: Vec<(u64, u64)>, pub pages: Pages }

/// Private mappings without a backing file (inode 0). Only there does a page that is absent from this
/// process's page table hold nothing: shared memory (memfd, ashmem, shm) and file mappings keep their data in
/// the page cache, so an untouched page of an emulator's guest-RAM view still holds game data.
pub fn anonymous_private(maps: &str) -> Vec<(u64, u64)> {
    maps.lines().filter_map(|line| {
        let mut f = line.split_whitespace();
        let (bounds, perms, _offset, _dev, inode) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
        if perms.as_bytes().get(3) != Some(&b'p') || inode != "0" { return None; }
        let (a, b) = bounds.split_once('-')?;
        Some((u64::from_str_radix(a, 16).ok()?, u64::from_str_radix(b, 16).ok()?))
    }).collect()
}

impl Filter {
    /// None when nothing is skipped or the page map cannot be opened; the search then covers every page.
    pub fn open(pid: u32, mode: u8) -> Option<Filter> {
        if mode == 0 { return None; }
        let own = File::open(format!("/proc/{pid}/pagemap")).ok()?;
        let anonymous = anonymous_private(&std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?);
        let zygote = if mode >= 2 { zygote_parent(pid).and_then(|z| File::open(format!("/proc/{z}/pagemap")).ok()) } else { None };
        Some(Filter { own, zygote, flags: File::open("/proc/kpageflags").ok(), zero: None, anonymous, pages: Pages::default() })
    }

    /// The kept parts of each region, split at skipped pages; region edges are preserved.
    /// Regions outside private anonymous memory are kept whole.
    pub fn apply(&mut self, regions: &[(u64, u64)]) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut own_bytes = Vec::new();
        let mut own_words = Vec::new();
        let mut zyg_bytes = Vec::new();
        let mut zyg_words = Vec::new();
        for &(a, b) in regions {
            if a >= b { continue; }
            let idx = self.anonymous.partition_point(|&(s, _)| s <= a);
            if idx == 0 || self.anonymous[idx - 1].1 < b {
                self.pages.kept += (b.div_ceil(PAGE)).saturating_sub(a / PAGE);
                out.push((a, b));
                continue;
            }
            let first = a & !(PAGE - 1);
            let pages = ((b - first + PAGE - 1) / PAGE) as usize;
            let mut run: Option<u64> = None;
            let mut done = 0usize;
            while done < pages {
                let n = (pages - done).min(CHUNK);
                let base = first + done as u64 * PAGE;
                if !read_entries(&self.own, base, n, &mut own_bytes, &mut own_words) {
                    // Unreadable page map: keep this chunk rather than hide memory.
                    run.get_or_insert(base);
                    self.pages.kept += n as u64;
                    done += n;
                    continue;
                }
                let has_zygote = self.zygote.as_ref().is_some_and(|z| read_entries(z, base, n, &mut zyg_bytes, &mut zyg_words));
                for i in 0..n {
                    let page = base + i as u64 * PAGE;
                    let e = own_words[i];
                    let empty = self.empty(e);
                    let shared = !empty && has_zygote && same_frame(e, zyg_words[i]);
                    if empty { if e & PRESENT == 0 { self.pages.absent += 1 } else { self.pages.zero += 1 } }
                    else if shared { self.pages.zygote += 1 } else { self.pages.kept += 1 }
                    if empty || shared {
                        if let Some(s) = run.take() { push(&mut out, s.max(a), page.min(b)); }
                    } else if run.is_none() {
                        run = Some(page);
                    }
                }
                done += n;
            }
            if let Some(s) = run { push(&mut out, s.max(a), (first + pages as u64 * PAGE).min(b)); }
        }
        out
    }

    fn empty(&mut self, e: u64) -> bool {
        if e & PRESENT == 0 { return e & SWAPPED == 0; }
        let pfn = e & PFN;
        if pfn == 0 { return false; }
        if let Some(zero) = self.zero { return pfn == zero; }
        let Some(flags) = &self.flags else { return false; };
        let mut word = [0u8; 8];
        if read_at(flags, &mut word, pfn * 8) && u64::from_le_bytes(word) & KPF_ZERO_PAGE != 0 {
            self.zero = Some(pfn);
            return true;
        }
        false
    }
}

fn read_at(mut file: &File, bytes: &mut [u8], offset: u64) -> bool {
    file.seek(SeekFrom::Start(offset)).is_ok() && file.read_exact(bytes).is_ok()
}

fn same_frame(own: u64, zygote: u64) -> bool {
    own & PRESENT != 0 && zygote & PRESENT != 0 && own & PFN != 0 && own & PFN == zygote & PFN
}

fn push(out: &mut Vec<(u64, u64)>, a: u64, b: u64) { if a < b { out.push((a, b)); } }

fn read_entries(file: &File, start: u64, pages: usize, bytes: &mut Vec<u8>, words: &mut Vec<u64>) -> bool {
    bytes.resize(pages * 8, 0);
    if !read_at(file, bytes, start / PAGE * 8) { return false; }
    words.clear();
    words.extend(bytes.chunks_exact(8).map(|c| u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])));
    true
}

/// The zygote (or USAP) parent of an Android app process.
fn zygote_parent(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let parent: u32 = stat.get(stat.rfind(')')? + 2..)?.split_whitespace().nth(1)?.parse().ok()?;
    let cmdline = std::fs::read(format!("/proc/{parent}/cmdline")).ok()?;
    (cmdline.starts_with(b"zygote") || cmdline.starts_with(b"usap")).then_some(parent)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frames_and_runs() {
        assert!(same_frame(PRESENT | 42, PRESENT | 42));
        assert!(!same_frame(PRESENT | 42, PRESENT | 43));
        assert!(!same_frame(PRESENT, PRESENT));
        assert!(!same_frame(SWAPPED | 42, PRESENT | 42));
        let mut out = Vec::new();
        push(&mut out, 5, 5);
        push(&mut out, 5, 9);
        assert_eq!(out, vec![(5, 9)]);
    }
    #[test]
    fn only_private_anonymous_maps_can_be_empty() {
        let maps = "1000-2000 rw-p 00000000 00:00 0 [anon:libc_malloc]\n\
                    3000-5000 rw-s 00000000 00:01 4242 /memfd:guest-ram (deleted)\n\
                    6000-7000 rw-p 00000000 00:00 0\n\
                    8000-9000 rw-s 00000000 00:05 0 /dev/ashmem/dalvik (deleted)\n\
                    a000-b000 rw-p 00002000 fd:05 1234 /data/app/x/lib.so";
        assert_eq!(anonymous_private(maps), vec![(0x1000, 0x2000), (0x6000, 0x7000)]);
    }
}

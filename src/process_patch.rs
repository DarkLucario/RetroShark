use std::io::{self, Read, Seek, SeekFrom, Write};

pub struct Patch {
    pub address: u64,
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}

pub fn read(input: &mut impl Read) -> io::Result<Vec<Patch>> {read_limited(input,128)}
pub fn read_sequence(input: &mut impl Read) -> io::Result<Vec<Patch>> {read_limited(input,65536)}
fn read_limited(input: &mut impl Read,limit:usize) -> io::Result<Vec<Patch>> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let count = u32::from_le_bytes(header) as usize;
    if count == 0 || count > limit {
        return Err(io::Error::other("Selected write exceeds the operation limit."));
    }
    let mut patches = Vec::with_capacity(count);
    for _ in 0..count {
        let mut address = [0; 8];
        let mut size = [0];
        input.read_exact(&mut address)?;
        input.read_exact(&mut size)?;
        if ![1, 2, 4, 8].contains(&size[0]) {
            return Err(io::Error::other("Invalid field width."));
        }
        let mut before = vec![0; size[0] as usize];
        let mut after = vec![0; size[0] as usize];
        input.read_exact(&mut before)?;
        input.read_exact(&mut after)?;
        patches.push(Patch { address: u64::from_le_bytes(address), before, after });
    }
    Ok(patches)
}

pub fn apply(memory: &mut (impl Read + Write + Seek), patches: &[Patch]) -> io::Result<()> {
    let mut ranges = Vec::new();
    for patch in patches {
        let end = patch.address.checked_add(patch.before.len() as u64)
            .ok_or_else(|| io::Error::other("Invalid address."))?;
        ranges.push((patch.address, end));
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(io::Error::other("Selected values overlap. Choose one type at each address."));
    }
    // Check every original before committing the first change.
    for patch in patches {
        let mut current = vec![0; patch.before.len()];
        memory.seek(SeekFrom::Start(patch.address))?;
        memory.read_exact(&mut current)?;
        if current != patch.before { return Err(io::Error::other("A value changed. Refresh and try again.")); }
    }
    for (index,patch) in patches.iter().enumerate() {
        let mut current=vec![0;patch.before.len()];
        let check=memory.seek(SeekFrom::Start(patch.address)).and_then(|_|memory.read_exact(&mut current));
        if let Err(error)=check {
            if let Err(rollback)=rollback(memory,&patches[..index]) {return Err(io::Error::other(format!("Write precheck failed ({error}); rollback failed ({rollback}).")));}
            return Err(io::Error::other(format!("Write precheck failed; earlier bytes restored: {error}")));
        }
        if current!=patch.before {
            if let Err(rollback)=rollback(memory,&patches[..index]) {return Err(io::Error::other(format!("A value changed and rollback failed: {rollback}")));}
            return Err(io::Error::other("A value changed during the patch; earlier bytes were restored."));
        }
        if let Err(error)=memory.seek(SeekFrom::Start(patch.address)) {
            if let Err(rollback)=rollback(memory,&patches[..index]) {return Err(io::Error::other(format!("Seek failed ({error}); rollback failed ({rollback}).")));}
            return Err(io::Error::other(format!("Seek failed; earlier bytes restored: {error}")));
        }
        if let Err(error)=memory.write_all(&patch.after) {
            if let Err(rollback)=rollback(memory,&patches[..=index]) {
                return Err(io::Error::other(format!("Write failed ({error}); rollback failed ({rollback}). Refresh before retrying.")));
            }
            return Err(io::Error::other(format!("Write failed and original bytes were restored: {error}")));
        }
    }
    for patch in patches {
        let mut current = vec![0; patch.after.len()];
        let readback=memory.seek(SeekFrom::Start(patch.address)).and_then(|_|memory.read_exact(&mut current));
        if let Err(error)=readback {
            if let Err(rollback)=rollback(memory,patches) {
                return Err(io::Error::other(format!("Readback failed ({error}); rollback failed ({rollback}). Refresh before retrying.")));
            }
            return Err(io::Error::other(format!("Readback failed; original bytes were restored: {error}")));
        }
        if current != patch.after {
            if let Err(rollback)=rollback(memory,patches) {
                return Err(io::Error::other(format!("Readback differs and rollback failed: {rollback}")));
            }
            return Err(io::Error::other("Readback differs; original bytes were restored."));
        }
    }
    Ok(())
}

fn rollback(memory:&mut(impl Read+Write+Seek),patches:&[Patch])->io::Result<()>{
    for patch in patches.iter().rev(){memory.seek(SeekFrom::Start(patch.address))?;memory.write_all(&patch.before)?;}
    for patch in patches{
        let mut current=vec![0;patch.before.len()];memory.seek(SeekFrom::Start(patch.address))?;memory.read_exact(&mut current)?;
        if current!=patch.before{return Err(io::Error::other("rollback readback mismatch"));}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn batch_checks_all_originals_and_rejects_overlaps() {
        let mut memory = io::Cursor::new(vec![7, 8, 9, 10]);
        let first = Patch { address: 0, before: vec![7], after: vec![99] };
        let stale = Patch { address: 2, before: vec![4], after: vec![11] };
        assert!(apply(&mut memory, &[first, stale]).is_err());
        assert_eq!(memory.get_ref(), &[7, 8, 9, 10]);
        let first = Patch { address: 0, before: vec![7], after: vec![99] };
        let second = Patch { address: 2, before: vec![9], after: vec![11] };
        apply(&mut memory, &[first, second]).unwrap();
        assert_eq!(memory.get_ref(), &[99, 8, 11, 10]);
        let a = Patch { address: 0, before: vec![99, 8], after: vec![1, 2] };
        let b = Patch { address: 1, before: vec![8], after: vec![3] };
        assert!(apply(&mut memory, &[a, b]).is_err());
        assert_eq!(memory.get_ref(), &[99, 8, 11, 10]);
    }
}

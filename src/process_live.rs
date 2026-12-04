use std::io::{self, Read, Seek, SeekFrom};
pub fn request(input: &mut impl Read) -> io::Result<Option<Vec<(u64,usize)>>> {
    let mut count=[0;4];
    match input.read(&mut count[..1])? { 0=>return Ok(None), _=>input.read_exact(&mut count[1..])? }
    let count=u32::from_le_bytes(count) as usize;
    if !(1..=64).contains(&count) { return Err(io::ErrorKind::InvalidInput.into()); }
    let mut rows=Vec::with_capacity(count);
    for _ in 0..count {
        let mut address=[0;8];let mut width=[0;1];
        input.read_exact(&mut address)?;input.read_exact(&mut width)?;
        let address=u64::from_le_bytes(address);let width=width[0] as usize;
        if !matches!(width,1|2|4|8) || address.checked_add(width as u64).is_none() {return Err(io::ErrorKind::InvalidInput.into());}
        rows.push((address,width));
    }
    Ok(Some(rows))
}
pub fn response(mem:&mut (impl Read+Seek), rows:&[(u64,usize)], regions:&[(u64,u64)])->Vec<u8> {
    let mut out=(rows.len() as u32).to_le_bytes().to_vec();
    for &(address,width) in rows {
        let index=regions.partition_point(|&(_,end)|end<=address);
        let covered=regions.get(index).is_some_and(|&(a,b)|address>=a && address+width as u64<=b);
        let mut bytes=[0;8];
        let valid=covered && mem.seek(SeekFrom::Start(address)).and_then(|_|mem.read_exact(&mut bytes[..width])).is_ok();
        out.push(valid as u8);out.extend_from_slice(&bytes);
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;use std::io::Cursor;
    #[test] fn bounded_requests_and_unmapped_rows() {
        assert!(request(&mut Cursor::new(Vec::<u8>::new())).unwrap().is_none());
        assert!(request(&mut Cursor::new(65u32.to_le_bytes())).is_err());
        let mut data=1u32.to_le_bytes().to_vec();data.extend_from_slice(&2u64.to_le_bytes());data.push(4);
        assert_eq!(request(&mut Cursor::new(data)).unwrap().unwrap(),vec![(2,4)]);
        let mut mem=Cursor::new(vec![1,2,3,4,5,6,7,8]);
        let reply=response(&mut mem,&[(2,4),(7,2)],&[(0,8)]);
        assert_eq!(&reply[..4],&2u32.to_le_bytes());assert_eq!(&reply[4..9],&[1,3,4,5,6]);assert_eq!(reply[13],0);
    }
    #[test] fn repeated_reads_see_external_changes() {
        let mut mem=Cursor::new(vec![4,0,0,0,0,0,0,0]);
        let rows=[(0,1),(0,2),(0,4),(0,8)];
        assert_eq!(response(&mut mem,&rows,&[(0,8)])[5],4);
        mem.get_mut()[0]=99;
        let reply=response(&mut mem,&rows,&[(0,8)]);
        for index in 0..4 {assert_eq!(reply[4+index*9],1);assert_eq!(reply[5+index*9],99);}
    }
}

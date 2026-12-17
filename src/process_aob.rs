use std::io::{self,Read,Seek,SeekFrom};
use crate::process_scan::{Match,Report,LIMIT};
unsafe extern "C"{fn memchr(bytes:*const std::ffi::c_void,value:i32,count:usize)->*mut std::ffi::c_void;}
pub fn pattern(input:&mut impl Read)->io::Result<Vec<(u8,u8)>>{
    let mut n=[0];input.read_exact(&mut n)?;if n[0]==0||n[0]>64{return Err(io::Error::other("AoB must contain1–64 bytes."));}
    let mut p=Vec::new();for _ in 0..n[0]{let mut pair=[0;2];input.read_exact(&mut pair)?;p.push((pair[0]&pair[1],pair[1]));}
    if p.iter().all(|&(_,mask)|mask==0){return Err(io::Error::other("AoB needs at least one fixed nibble."));}Ok(p)
}
fn hit(bytes:&[u8],p:&[(u8,u8)])->bool{bytes.len()>=p.len()&&p.iter().zip(bytes).all(|(&(v,m),b)|*b&m==v)}
fn push(rows:&mut Vec<Match>,at:u64,first:u8)->io::Result<()>{if rows.len()>=LIMIT{return Err(io::Error::other("Over2 million AoB matches. Narrow the range or set first N."));}let mut value=[0;8];value[0]=first;rows.push(Match{address:at,kind:0,value});Ok(())}
fn collect(bytes:&[u8],starts:usize,base:u64,p:&[(u8,u8)],rows:&mut Vec<Match>,limit:Option<usize>,filter:&impl Fn(u64)->bool)->io::Result<bool>{
    let count=starts.min(bytes.len().saturating_sub(p.len()).saturating_add(1));
    if bytes.len()<p.len(){return Ok(false);}
    if let Some(anchor)=p.iter().position(|&(_,m)|m==255){
        let mut pos=anchor;let end=count+anchor;
        while pos<end{
            let found=unsafe{memchr(bytes.as_ptr().add(pos).cast(),p[anchor].0 as i32,end-pos)};if found.is_null(){break;}
            let offset=unsafe{(found as *const u8).offset_from(bytes.as_ptr())} as usize;let at=offset-anchor;
            if hit(&bytes[at..],p)&&filter(base+at as u64){push(rows,base+at as u64,bytes[at])?;if limit.is_some_and(|n|rows.len()>=n){return Ok(true);}}
            pos=offset+1;
        }
    }else{for at in 0..count{if hit(&bytes[at..],p)&&filter(base+at as u64){push(rows,base+at as u64,bytes[at])?;if limit.is_some_and(|n|rows.len()>=n){return Ok(true);}}}}
    Ok(false)
}
pub fn first(mem:&mut(impl Read+Seek),regions:&[(u64,u64)],p:&[(u8,u8)],limit:Option<usize>)->io::Result<Report>{
    first_filtered(mem,regions,p,limit,&|_|true)
}
pub fn first_filtered(mem:&mut(impl Read+Seek),regions:&[(u64,u64)],p:&[(u8,u8)],limit:Option<usize>,filter:&impl Fn(u64)->bool)->io::Result<Report>{
    let original=crate::process_scan::parent();let mut report=Report{rows:Vec::new(),read:0,skipped:0};let mut bytes=vec![0;1024*1024+63];
    for &(start,end) in regions{let mut at=start;
        while at<end{
            crate::process_scan::check_parent(original)?;
            let size=(end-at).min(1024*1024) as usize;let tail=(end-at-size as u64).min((p.len()-1) as u64) as usize;
            if mem.seek(SeekFrom::Start(at)).and_then(|_|mem.read_exact(&mut bytes[..size+tail])).is_ok(){
                report.read+=size as u64;if collect(&bytes[..size+tail],size,at,p,&mut report.rows,limit,filter)?{return Ok(report);}
            }else{
                let mut page=at;while page<at+size as u64{
                    let n=(at+size as u64-page).min(4096) as usize;let extra=(end-page-n as u64).min((p.len()-1) as u64) as usize;
                    let full=mem.seek(SeekFrom::Start(page)).and_then(|_|mem.read_exact(&mut bytes[..n+extra])).is_ok();
                    let readable=full||mem.seek(SeekFrom::Start(page)).and_then(|_|mem.read_exact(&mut bytes[..n])).is_ok();
                    if readable{report.read+=n as u64;if collect(&bytes[..if full{n+extra}else{n}],n,page,p,&mut report.rows,limit,filter)?{return Ok(report);}}
                    else{report.skipped+=n as u64;}page+=n as u64;
                }
            }at+=size as u64;
        }
    }Ok(report)
}
pub fn refine(mem:&mut(impl Read+Seek),regions:&[(u64,u64)],p:&[(u8,u8)],rows:&[Match])->io::Result<Report>{
    let original=crate::process_scan::parent();let mut report=Report{rows:Vec::new(),read:0,skipped:0};let mut bytes=[0;64];
    for (ordinal,row) in rows.iter().enumerate(){
        if ordinal%4096==0{crate::process_scan::check_parent(original)?;}
        let i=regions.partition_point(|&(_,end)|end<=row.address);
        let covered=regions.get(i).is_some_and(|&(a,b)|row.address>=a&&row.address.checked_add(p.len() as u64).is_some_and(|end|end<=b));
        if !covered||mem.seek(SeekFrom::Start(row.address)).and_then(|_|mem.read_exact(&mut bytes[..p.len()])).is_err(){report.skipped+=p.len() as u64;continue;}
        report.read+=p.len() as u64;if hit(&bytes,p){push(&mut report.rows,row.address,bytes[0])?;}
    }Ok(report)
}
#[cfg(test)]mod tests{
    use super::*;use std::io::Cursor;
    #[test]fn signatures_cross_chunk_edges_mask_nibbles_and_refine(){
        let mut data=vec![0;2*1024*1024];let at=1024*1024-2;data[at..at+4].copy_from_slice(&[0xab,0xcd,0x12,0x34]);
        let p=vec![(0xa0,0xf0),(0xcd,255),(0,0),(0x34,255)];
        let r=first(&mut Cursor::new(&data),&[(0,data.len() as u64)],&p,None).unwrap();assert_eq!(r.rows.len(),1);assert_eq!(r.rows[0].address,at as u64);
        data[at+3]=0;assert!(refine(&mut Cursor::new(&data),&[(0,data.len() as u64)],&p,&r.rows).unwrap().rows.is_empty());
        assert!(pattern(&mut Cursor::new(vec![1,0,0])).is_err());
    }
}

use std::io::{self,Read,Seek,SeekFrom};
use crate::process_scan::{self as scan,Match,Report,Compare};
fn bad(s:&str)->io::Error{io::Error::other(s)}
pub struct Group{parts:Vec<(u8,Vec<u8>)>,window:usize}
pub fn parse(text:&str,kind:&str,big:bool)->io::Result<Group>{
 let (values,window)=match text.split_once("::"){Some((s,n))=>(s,n.parse::<usize>().map_err(|_|bad("Invalid group window."))?),None=>(text,0)};
 let mut parts=Vec::new();for value in values.split(';'){
  let value=value.trim();let suffix=value.as_bytes().last().copied();
  let selected=match suffix{Some(b'B')=>Some("0"),Some(b'W')=>Some("1"),Some(b'D')=>Some("2"),Some(b'Q')=>Some("3"),Some(b'F')=>Some("4"),Some(b'E')=>Some("5"),_=>None};
  let raw=if selected.is_some(){&value[..value.len()-1]}else{value};let selected=selected.unwrap_or(kind);
  if selected=="auto"||selected=="6"{return Err(bad("Choose an explicit numeric type for groups."));}
  let mut p=scan::patterns_ordered(raw,selected,big)?;parts.push(p.remove(0));
 }
 if parts.len()<2||parts.len()>16{return Err(bad("Groups require2 to16 ordered values."));}
 let minimum:usize=parts.iter().map(|(_,p)|p.len()).sum();let window=if window==0{minimum}else{window};
 if window<minimum||window>4096{return Err(bad("Group window must fit its values and be at most4096 bytes."));}Ok(Group{parts,window})
}
/// Switches the group's values to the 16-bit swapped host layout (Genesis / Saturn).
pub fn half_swapped(mut group:Group,half:bool)->Group{if half{for(_,p)in &mut group.parts{scan::half_swap(p);}}group}
fn select(mem:&mut(impl Read+Seek),regions:&[(u64,u64)],group:&Group,mut report:Report,limit:Option<usize>)->io::Result<Report>{
 let parent=scan::parent();let mut kept=Vec::new();let mut bytes=vec![0;group.window];
 for (ordinal,row) in report.rows.into_iter().enumerate(){
  if ordinal%1024==0{scan::check_parent(parent)?;}
  let i=regions.partition_point(|&(_,end)|end<=row.address);let Some(&(start,end))=regions.get(i) else{continue;};
  if row.address<start{continue;}let size=group.window.min((end-row.address) as usize);
  if mem.seek(SeekFrom::Start(row.address)).and_then(|_|mem.read_exact(&mut bytes[..size])).is_err(){report.skipped+=size as u64;continue;}report.read+=size as u64;
  let first=&group.parts[0].1;if !bytes[..size].starts_with(first){continue;}let mut cursor=first.len();let mut matched=true;
  for (_,pattern) in group.parts.iter().skip(1){
   if cursor+pattern.len()>size{matched=false;break;}
   match bytes[cursor..size].windows(pattern.len()).position(|p|p==pattern){Some(offset)=>cursor+=offset+pattern.len(),None=>{matched=false;break;}}
  }
  if matched{let mut value=[0;8];value[..first.len()].copy_from_slice(first);kept.push(Match{address:row.address,kind:group.parts[0].0,value});if limit.is_some_and(|n|kept.len()>=n){break;}}
 }report.rows=kept;Ok(report)
}
pub fn first(mem:&mut(impl Read+Seek),regions:&[(u64,u64)],group:&Group,aligned:bool,limit:Option<usize>)->io::Result<Report>{
 let report=scan::first_query(mem,regions,&group.parts[..1],aligned,None,Compare::EXACT)?;select(mem,regions,group,report,limit)
}
pub fn refine(mem:&mut(impl Read+Seek),regions:&[(u64,u64)],group:&Group,rows:&[Match])->io::Result<Report>{
 let report=scan::refine(mem,rows,&group.parts[..1],regions)?;select(mem,regions,group,report,None)
}
#[cfg(test)]mod tests{use super::*;use std::io::Cursor;
 #[test]fn ordered_mixed_groups_and_boundaries(){let mut m=Cursor::new(vec![1,0,2,0,3,1,9,2,0,3]);let g=parse("1B;2W;3B::5","0",false).unwrap();let r=first(&mut m,&[(0,10)],&g,false,None).unwrap();assert_eq!(r.rows.len(),2);assert_eq!(r.rows[1].address,5);m.get_mut()[9]=4;assert_eq!(refine(&mut m,&[(0,10)],&g,&r.rows).unwrap().rows.len(),1);assert_eq!(first(&mut m,&[(0,3),(3,10)],&g,false,None).unwrap().rows.len(),0);assert!(parse("1;2::1","0",false).is_err());}
}

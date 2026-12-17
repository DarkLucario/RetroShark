use std::{collections::BTreeMap,io::{self,Read,Seek,SeekFrom}};
use crate::{process_query::Numeric,process_options::Options,process_scan::{self as scan,Match,StreamStats,WIDTHS,TYPE_FLAGS}};
fn bad(s:&str)->io::Error{io::Error::other(s)}
pub struct Text {pub bytes:Vec<(u8,u8)>,pub kind:u8,pub unknown:bool}
impl Text{
 pub fn parse(text:&str)->io::Result<Self>{
  let mut bytes=Vec::new();let mut kind=0;let mut unknown=false;
  let raw=text.strip_prefix(':').map(|s|{unknown=s.trim()=="?";if unknown{Vec::new()}else{s.as_bytes().to_vec()}}).or_else(||text.strip_prefix(';').map(|s|{kind=1;unknown=s.trim()=="?";if unknown{Vec::new()}else{s.encode_utf16().flat_map(u16::to_le_bytes).collect()}}));
  if let Some(raw)=raw{bytes.extend(raw.into_iter().map(|b|(b,255)));}
  else if text.starts_with(['Q','h']){
   let mut chars=text[1..].chars().peekable();let mut hex=String::new();
   while let Some(c)=chars.next(){if c.is_whitespace(){continue;}if matches!(c,'\''|'"')&&text.starts_with('Q'){
    if !hex.is_empty(){return Err(bad("Incomplete hex byte before text."));}let mut value=String::new();let mut closed=false;for next in chars.by_ref(){if next==c{closed=true;break;}value.push(next);}if !closed{return Err(bad("Unclosed text literal."));}
    let raw:Vec<u8>=if c=='\''{value.into_bytes()}else{value.encode_utf16().flat_map(u16::to_le_bytes).collect()};bytes.extend(raw.into_iter().map(|b|(b,255)));
   }else if c.is_ascii_hexdigit()||c=='?'{hex.push(c);if hex.len()==2{let mut value=0;let mut mask=0;for c in hex.chars(){value<<=4;mask<<=4;if c!='?'{value|=c.to_digit(16).unwrap()as u8;mask|=15;}}bytes.push((value,mask));hex.clear();}}
   else{return Err(bad("Invalid hex/text character."));}}
   if !hex.is_empty(){return Err(bad("Hex needs complete byte pairs."));}if !bytes.is_empty()&&bytes.iter().all(|p|p.1==0){unknown=true;bytes.clear();}
  }else{return Err(bad("Text requires :, ;, h or Q prefix."));}
  if (!unknown&&bytes.is_empty())||bytes.len()>65536||(!unknown&&bytes.iter().all(|p|p.1==0)){return Err(bad("Text/pattern must contain 1–65536 bytes and a fixed nibble."));}Ok(Self{bytes,kind,unknown})
 }
 fn rows(&self,data:&[u8],base:u64)->Vec<Match>{let mut rows=BTreeMap::new();let step=WIDTHS[self.kind as usize];if self.unknown{for at in(0..data.len().saturating_sub(step-1)).step_by(step){let address=base+at as u64;if self.kind==1&&address%2!=0{continue;}let mut value=[0;8];value[..step].copy_from_slice(&data[at..at+step]);rows.insert((address,self.kind),Match{address,kind:self.kind,value});}return rows.into_values().collect();}if data.len()<self.bytes.len(){return Vec::new();}for at in 0..=data.len()-self.bytes.len(){if self.kind==1&&(base+at as u64)%2!=0{continue;}if self.bytes.iter().zip(&data[at..]).all(|(&(v,m),b)|b&m==v){for offset in(0..self.bytes.len()).step_by(step){let mut value=[0;8];value[..step].copy_from_slice(&data[at+offset..at+offset+step]);let address=base+(at+offset)as u64;rows.insert((address,self.kind),Match{address,kind:self.kind,value});}}}rows.into_values().collect()}
}
pub struct Group{parts:Vec<Numeric>,window:usize,ordered:bool,exclude:bool}
#[derive(Clone)]struct Event{row:Match,mask:u64}
impl Group{
 pub fn parse(text:&str,kind:&str,big:bool,op:u8,encrypted:bool)->io::Result<Self>{
  if encrypted{return Err(bad("Encrypted group searches are not supported."));}if !matches!(op,0|3){return Err(bad("Groups support Equal or Not Equal."));}
  let ordered=text.contains("::");let separator=if ordered{"::"}else{":"};let(values,size)=text.split_once(separator).unwrap_or((text,""));if size.contains(':'){return Err(bad("Too many group size separators."));}
  let window=if size.trim().is_empty(){512}else{crate::process_query::literal(size)?.parse().map_err(|_|bad("Invalid group size."))?};if !(2..=65536).contains(&window){return Err(bad("Group size must be 2–65536 bytes."));}
  let mut parts=Vec::new();for value in values.split(';'){let value=value.trim();let mut chars=value.chars();let suffix=chars.next_back().map(|c|c.to_ascii_uppercase());let selected=match suffix{Some('A')=>Some("auto"),Some('B')=>Some("0"),Some('W')=>Some("1"),Some('D')=>Some("2"),Some('Q')=>Some("3"),Some('F')=>Some("4"),Some('E')=>Some("5"),Some('X')=>Some("6"),_=>None};let raw=if selected.is_some(){&value[..value.len()-1]}else{value};let n=Numeric::parse(raw,selected.unwrap_or(kind),0,big,true,None,false)?;if n.compare.distance>0{return Err(bad("XOR-distance is not supported in groups."));}parts.push(n);}
  if !(2..=64).contains(&parts.len()){return Err(bad("Groups require 2–64 values."));}Ok(Self{parts,window,ordered,exclude:op==3})
 }
 fn rows(&self,data:&[u8],base:u64,aligned:bool)->io::Result<Vec<Match>>{
  let mut events:BTreeMap<(u64,u8),Event>=BTreeMap::new();
  for(part,numeric)in self.parts.iter().enumerate(){let mut kinds=0;for(kind,_)in &numeric.plan.patterns{kinds|=TYPE_FLAGS[*kind as usize];}for kind in 0..7{if kinds&TYPE_FLAGS[kind]==0{continue;}let width=WIDTHS[kind];if data.len()<width{continue;}for at in 0..=data.len()-width{let address=base+at as u64;if aligned&&address%scan::alignment(kind as u8)!=0{continue;}if scan::query_hit(numeric.compare,kind as u8,address,&data[at..at+width],&numeric.plan.patterns){let e=events.entry((address,kind as u8)).or_insert_with(||{let mut value=[0;8];value[..width].copy_from_slice(&data[at..at+width]);Event{row:Match{address,kind:kind as u8,value},mask:0}});e.mask|=1u64<<part;}}}}
  let events:Vec<_>=events.into_values().collect();let all=if self.parts.len()==64{u64::MAX}else{(1u64<<self.parts.len())-1};let mut result=Vec::new();let parent=scan::parent();
  for(target,event)in events.iter().enumerate(){if target%128==0{scan::check_parent(parent)?;}let earliest=event.row.address.saturating_sub(self.window as u64-1);let first=events.partition_point(|e|e.row.address<earliest);let last=events.partition_point(|e|e.row.address<=event.row.address);let mut supported=false;
   for anchor in first..last{if anchor%128==0{scan::check_parent(parent)?;}if anchor>first&&events[anchor].row.address==events[anchor-1].row.address{continue;}let start=events[anchor].row.address;let end=start.saturating_add(self.window as u64);if event.row.address>=end{continue;}
    let stop=events.partition_point(|e|e.row.address<end);let pool:Vec<_>=(anchor..stop).collect();let union=pool.iter().fold(0,|m,&i|m|events[i].mask);if union!=all{continue;}
    if !self.ordered{
     let mut nodes:Vec<Event>=Vec::new();for&i in &pool{if let Some(last)=nodes.last_mut().filter(|n|n.row.address==events[i].row.address){last.mask|=events[i].mask;}else{nodes.push(events[i].clone());}}let mut counts=BTreeMap::new();for node in &nodes{*counts.entry(node.mask).or_insert(0usize)+=1;}let masks:Vec<u64>=counts.keys().copied().collect();let disjoint=masks.iter().enumerate().all(|(i,m)|masks.iter().skip(i+1).all(|n|m&n==0));
     if disjoint{supported=counts.iter().all(|(mask,count)|*count>=mask.count_ones()as usize);}
     else{for part in 0..self.parts.len(){if event.mask&(1u64<<part)==0{continue;}let forced=nodes.iter().position(|n|n.row.address==event.row.address).unwrap();let ids:Vec<_>=(0..nodes.len()).collect();let mut assigned=vec![None;nodes.len()];assigned[forced]=Some(part);let mut valid=true;for p in 0..self.parts.len(){if p==part{continue;}let mut visited=vec![false;nodes.len()];visited[forced]=true;if !assign(p,&ids,&nodes,&mut assigned,&mut visited){valid=false;break;}}if valid{supported=true;break;}}}
    }else{for part in 0..self.parts.len(){if event.mask&(1u64<<part)==0{continue;}let mut cursor=start;let mut valid=true;for p in 0..self.parts.len(){if p==part{if cursor>event.row.address{valid=false;break;}cursor=event.row.address+WIDTHS[event.row.kind as usize]as u64;continue;}let next=pool.iter().copied().find(|&i|events[i].mask&(1u64<<p)!=0&&events[i].row.address>=cursor&&(p>part||events[i].row.address+WIDTHS[events[i].row.kind as usize]as u64<=event.row.address));if let Some(i)=next{cursor=events[i].row.address+WIDTHS[events[i].row.kind as usize]as u64;}else{valid=false;break;}}if valid{supported=true;break;}}}
    if supported{break;}
   }if supported{result.push(event.row.clone());}
  }if self.exclude{let mut all_rows=Vec::new();for at in 0..data.len(){for kind in 0..7{let width=WIDTHS[kind];let address=base+at as u64;if at+width>data.len()||aligned&&address%scan::alignment(kind as u8)!=0{continue;}if result.binary_search_by_key(&(address,kind as u8),|r|(r.address,r.kind)).is_ok(){continue;}let mut value=[0;8];value[..width].copy_from_slice(&data[at..at+width]);all_rows.push(Match{address,kind:kind as u8,value});}}return Ok(all_rows);}Ok(result)
 }
}
fn assign(part:usize,pool:&[usize],events:&[Event],assigned:&mut[Option<usize>],visited:&mut[bool])->bool{for&i in pool{if visited[i]||events[i].mask&(1u64<<part)==0{continue;}visited[i]=true;if assigned[i].is_none()||assign(assigned[i].unwrap(),pool,events,assigned,visited){assigned[i]=Some(part);return true;}}false}
pub enum Query{Numeric(Numeric),Text(Text),Group(Group)}
impl Query{
 pub fn parse(text:&str,o:&Options)->io::Result<Self>{if text.starts_with([':', ';','h','Q']){return Text::parse(text).map(Self::Text);}if text.contains(';'){return Group::parse(text,o.kind,o.big_endian,o.op,o.encrypted).map(|mut g|{g.parts=g.parts.into_iter().map(|n|n.half_swapped(o.half_swapped)).collect();Self::Group(g)});}Numeric::parse(text,o.kind,o.op,o.big_endian,o.signed,o.types,o.encrypted).map(|n|Self::Numeric(n.half_swapped(o.half_swapped)))}
 pub fn types(&self)->u8{match self{Self::Numeric(n)=>n.plan.types,Self::Text(t)=>TYPE_FLAGS[t.kind as usize],Self::Group(g)=>if g.exclude{127}else{g.parts.iter().fold(0,|m,p|m|p.plan.types)}}}
 fn halo(&self)->usize{match self{Self::Text(t)=>if t.unknown{0}else{t.bytes.len()-1},Self::Group(g)=>g.window+6,_=>7}}
 fn rows(&self,data:&[u8],base:u64,aligned:bool)->io::Result<Vec<Match>>{match self{Self::Text(t)=>Ok(t.rows(data,base)),Self::Group(g)=>g.rows(data,base,aligned),_=>Err(bad("Internal query kind"))}}
}
fn joined(readable:&[(u64,u64)])->Vec<(u64,u64)>{let mut out:Vec<(u64,u64)>=Vec::new();for&(a,b)in readable{if let Some(last)=out.last_mut(){if a<=last.1{last.1=last.1.max(b);continue;}}out.push((a,b));}out}
pub fn first(q:&Query,mem:&mut(impl Read+Seek),regions:&[(u64,u64)],readable:&[(u64,u64)],o:&Options,mut sink:impl FnMut(&[Match])->io::Result<()>)->io::Result<StreamStats>{
 if let Query::Numeric(n)=q{return scan::first_stream_in_filtered(mem,regions,readable,&n.plan.patterns,o.aligned,o.limit,n.compare,o.fast_align,o.fast_last_digits.as_deref(),sink);}
 let maps=joined(readable);let mut stats=StreamStats::default();let parent=scan::parent();
 for&(a,b)in regions{let mut at=a;while at<b{scan::check_parent(parent)?;let end=b.min(at.saturating_add(16384));let index=maps.partition_point(|&(_,b)|b<=at);if let Some(&(start,stop))=maps.get(index).filter(|&&(start,_)|at>=start){let left=start.max(at.saturating_sub(q.halo()as u64));let right=stop.min(end.saturating_add(q.halo()as u64));let mut bytes=vec![0;(right-left)as usize];let mut spans=Vec::new();if mem.seek(SeekFrom::Start(left)).and_then(|_|mem.read_exact(&mut bytes)).is_ok(){stats.read+=bytes.len()as u64;spans.push((0,bytes.len()));}
 else{let mut offset=0;while offset<bytes.len(){scan::check_parent(parent)?;let address=left+offset as u64;let size=(4096-(address%4096)as usize).min(bytes.len()-offset);if mem.seek(SeekFrom::Start(address)).and_then(|_|mem.read_exact(&mut bytes[offset..offset+size])).is_ok(){stats.read+=size as u64;if let Some(last)=spans.last_mut().filter(|last|last.1==offset){last.1=offset+size;}else{spans.push((offset,offset+size));}}else{stats.skipped+=size as u64;}offset+=size;}}
 for(start,stop)in spans{let mut rows=q.rows(&bytes[start..stop],left+start as u64,o.aligned)?;rows.retain(|r|r.address>=at&&r.address<end&&crate::process_options::fast_scan_matches(r.address,o.fast_align,o.fast_last_digits.as_deref()));if let Some(limit)=o.limit{rows.truncate(limit.saturating_sub(stats.count as usize));}sink(&rows)?;stats.count+=rows.len()as u64;if o.limit.is_some_and(|n|stats.count>=n as u64){return Ok(stats);}}}at=end;}}
 Ok(stats)
}
pub fn refine(q:&Query,mem:&mut(impl Read+Seek),input:&mut impl Read,regions:&[(u64,u64)],readable:&[(u64,u64)],o:&Options,mut sink:impl FnMut(&[Match])->io::Result<()>)->io::Result<StreamStats>{
 if let Query::Numeric(n)=q{let alignment=o.fast_align;let digits=o.fast_last_digits.as_deref();return scan::refine_stream_in(mem,input,regions,readable,&n.plan.patterns,n.compare,o.aligned,|rows|{let kept:Vec<_>=rows.iter().filter(|r|crate::process_options::fast_scan_matches(r.address,alignment,digits)).cloned().collect();sink(&kept)});}
 let mut magic=[0;4];input.read_exact(&mut magic)?;if &magic!=b"DSQ2"{return Err(bad("Advanced refinement requires DSQ2."));}let mut count=[0;8];input.read_exact(&mut count)?;let mut remaining=u64::from_le_bytes(count);let mut stats=StreamStats::default();
 while remaining>0{let n=remaining.min(4096);let mut old=Vec::new();for _ in 0..n{let mut address=[0;8];let mut kind=[0];let mut value=[0;8];input.read_exact(&mut address)?;input.read_exact(&mut kind)?;input.read_exact(&mut value)?;if kind[0]>6{return Err(bad("Invalid candidate kind"));}old.push((u64::from_le_bytes(address),kind[0],value));}
 if let(Some(first),Some(last))=(old.first(),old.last()){let from=first.0;let to=last.0.checked_add(WIDTHS[last.1 as usize]as u64).ok_or_else(||bad("Address overflow"))?;let scope:Vec<_>=regions.iter().filter_map(|&(a,b)|{let a=a.max(from);let b=b.min(to);(a<b).then_some((a,b))}).collect();let mut options=crate::process_options::parse("auto")?;options.aligned=o.aligned;options.fast_align=o.fast_align;options.fast_last_digits=o.fast_last_digits.clone();let r=self::first(q,mem,&scope,readable,&options,|rows|{let kept:Vec<_>=rows.iter().filter(|r|{if crate::process_options::fast_scan_matches(r.address,o.fast_align,o.fast_last_digits.as_deref()){if let Ok(i)=old.binary_search_by_key(&(r.address,r.kind),|v|(v.0,v.1)){let before=&old[i].2[..WIDTHS[r.kind as usize]];let after=&r.value[..WIDTHS[r.kind as usize]];if (4..=7).contains(&o.op){scan::Compare{op:o.op,signed:o.signed,..scan::Compare::EXACT}.matches(r.kind,r.address,after,before)}else{true}}else{false}}else{false}}).cloned().collect();stats.count+=kept.len()as u64;sink(&kept)})?;stats.read+=r.read;stats.skipped+=r.skipped;}
 remaining-=n;}Ok(stats)
}
#[cfg(test)]mod gg_tests{
 use super::*;use std::io::Cursor;
 struct Virtual{base:u64,data:Cursor<Vec<u8>>}
 impl Read for Virtual{fn read(&mut self,out:&mut[u8])->io::Result<usize>{self.data.read(out)}}
 impl Seek for Virtual{fn seek(&mut self,p:SeekFrom)->io::Result<u64>{if let SeekFrom::Start(at)=p{self.data.seek(SeekFrom::Start(at.checked_sub(self.base).ok_or(io::ErrorKind::InvalidInput)?)).map(|n|n+self.base)}else{Err(io::ErrorKind::InvalidInput.into())}}}
 #[test]fn immutable_gg_advanced_oracle(){let mut base=0;let mut data=Vec::new();let mut errors=Vec::new();let mut tested=0;
  for line in include_str!("../references/advanced/gg102-page-oracle.tsv").lines(){let f:Vec<_>=line.split('\t').collect();match f[0]{"base"=>base=u64::from_str_radix(f[1],16).unwrap(),"snapshot"=>data=f[1].as_bytes().chunks_exact(2).map(|b|u8::from_str_radix(std::str::from_utf8(b).unwrap(),16).unwrap()).collect(),
   "case"=>{let mode=format!("{}ac{}s",f[3],f[4]);let options=crate::process_options::parse(&mode).unwrap();let query=Query::parse(f[2],&options).unwrap();let from=f[5].parse::<u64>().unwrap();let to=f[6].parse::<u64>().unwrap();let mut mem=Virtual{base,data:Cursor::new(data.clone())};let mut rows=Vec::new();first(&query,&mut mem,&[(base+from,base+to)],&[(base,base+data.len()as u64)],&options,|r|{rows.extend(r.iter().map(|v|format!("{:x}:{}",v.address-base,v.kind)));Ok(())}).unwrap();let actual=rows.join(",");let expected=f.get(7).copied().unwrap_or("");if actual!=expected{errors.push(format!("{} actual={actual} expected={expected}",f[1]));}tested+=1;},
   "reject"=>{let mode=format!("{}a{}",f[2],if f.get(5)==Some(&"e"){"e"}else{""});let options=crate::process_options::parse(&mode).unwrap();assert!(Query::parse(f[1],&options).is_err());tested+=1;},
   "change"=>{let before=[269488148i32,1004,4,0,12345,-1,i32::MAX,i32::MIN];let after=[269488151i32,1007,7,7,12346,-2,i32::MIN,i32::MAX];let mut memory=data.clone();for(i,v)in after.iter().enumerate(){memory[2048+i*4..2052+i*4].copy_from_slice(&v.to_le_bytes());}let mode=format!("2a{}c{:x}s",if f[1]=="encrypted-refine"{"e"}else{""},f[2].parse::<u8>().unwrap());let options=crate::process_options::parse(&mode).unwrap();let query=Query::parse(f[3],&options).unwrap();let mut input=b"DSQ2".to_vec();input.extend_from_slice(&8u64.to_le_bytes());for(i,v)in before.iter().enumerate(){input.extend_from_slice(&(base+2048+(i*4)as u64).to_le_bytes());input.push(2);input.extend_from_slice(&v.to_le_bytes());input.extend_from_slice(&[0;4]);}let mut rows=Vec::new();refine(&query,&mut Virtual{base,data:Cursor::new(memory)},&mut Cursor::new(input),&[(base+2048,base+2080)],&[(base+2048,base+2080)],&options,|r|{rows.extend(r.iter().map(|v|format!("{:x}:{}",v.address-base,v.kind)));Ok(())}).unwrap();let actual=rows.join(",");if actual!=f.get(4).copied().unwrap_or(""){errors.push(format!("{} actual={actual} expected={}",f[1],f.get(4).unwrap_or(&"")));}tested+=1;},_=>{}}
  }assert_eq!(tested,45);assert!(errors.is_empty(),"{}",errors.join("\n"));
 }
 #[test]fn fast_scan_alignment_and_last_digits_apply_before_result_limit(){
  let mut options=crate::process_options::parse("0c0s").unwrap();options.limit=Some(1);options.fast_last_digits=Some("a".into());
  let query=Query::parse("1",&options).unwrap();let mut mem=Virtual{base:0x1000,data:Cursor::new(vec![1;16])};let mut rows=Vec::new();
  first(&query,&mut mem,&[(0x1000,0x1010)],&[(0x1000,0x1010)],&options,|r|{rows.extend_from_slice(r);Ok(())}).unwrap();assert_eq!(rows.iter().map(|r|r.address).collect::<Vec<_>>(),vec![0x100a]);
  options.fast_last_digits=None;options.fast_align=3;let mut mem=Virtual{base:0x1000,data:Cursor::new(vec![1;16])};let mut rows=Vec::new();
  first(&query,&mut mem,&[(0x1000,0x1010)],&[(0x1000,0x1010)],&options,|r|{rows.extend_from_slice(r);Ok(())}).unwrap();assert_eq!(rows.iter().map(|r|r.address).collect::<Vec<_>>(),vec![0x1002]);
 }
 #[test]fn unknown_aob_and_text_baselines_refine_against_captured_values(){
  let base=0x1000;let before=vec![1,2,3,4,5,6,7,8];let mut old_mem=Virtual{base,data:Cursor::new(before.clone())};
  for (query,expected) in [(":?",[vec![1,3],vec![0,2,4,5,6,7],vec![1,3],vec![]]),(";?",[vec![0,2],vec![4,6],vec![0,2],vec![]])]{
   let initial_options=crate::process_options::parse("autoc8s").unwrap();
   let initial=Query::parse(query,&initial_options).unwrap();assert!(matches!(&initial,Query::Text(t)if t.unknown));
   let mut rows=Vec::new();first(&initial,&mut old_mem,&[(base,base+before.len()as u64)],&[(base,base+before.len()as u64)],&initial_options,|r|{rows.extend_from_slice(r);Ok(())}).unwrap();
   assert_eq!(rows.len(),if query==";?"{4}else{8});let mut encoded=b"DSQ2".to_vec();encoded.extend_from_slice(&(rows.len()as u64).to_le_bytes());for row in &rows{encoded.extend_from_slice(&row.address.to_le_bytes());encoded.push(row.kind);encoded.extend_from_slice(&row.value);}
   let mut after=before.clone();after[1]=20;after[3]=40;
   for (op,wanted) in [6,7,4,5].into_iter().zip(expected){let mode=format!("autoc{op:x}s");let options=crate::process_options::parse(&mode).unwrap();let refined=Query::parse(query,&options).unwrap();let mut found=Vec::new();
    refine(&refined,&mut Virtual{base,data:Cursor::new(after.clone())},&mut Cursor::new(encoded.clone()),&[(base,base+before.len()as u64)],&[(base,base+before.len()as u64)],&options,|r|{found.extend(r.iter().map(|v|v.address-base));Ok(())}).unwrap();
    assert_eq!(found,wanted,"query={query} comparison={op}");
   }
  }
 }
 #[test]fn unknown_byte_refinement_respects_signedness(){
  let base=0x3000;let before=vec![250];let after=vec![5];let initial_options=crate::process_options::parse("autoc0u").unwrap();let query=Query::parse(":?",&initial_options).unwrap();let mut rows=Vec::new();
  first(&query,&mut Virtual{base,data:Cursor::new(before)},&[(base,base+1)],&[(base,base+1)],&initial_options,|r|{rows.extend_from_slice(r);Ok(())}).unwrap();assert_eq!(rows.len(),1);
  let mut encoded=b"DSQ2".to_vec();encoded.extend_from_slice(&(rows.len()as u64).to_le_bytes());for row in &rows{encoded.extend_from_slice(&row.address.to_le_bytes());encoded.push(row.kind);encoded.extend_from_slice(&row.value);}
  let run_refine=|mode:&str|{let options=crate::process_options::parse(mode).unwrap();let query=Query::parse(":?",&options).unwrap();let mut found=Vec::new();super::refine(&query,&mut Virtual{base,data:Cursor::new(after.clone())},&mut Cursor::new(encoded.clone()),&[(base,base+1)],&[(base,base+1)],&options,|r|{found.extend_from_slice(r);Ok(())}).unwrap();found};
  assert_eq!(run_refine("autoc5u").iter().map(|r|r.address).collect::<Vec<_>>(),vec![base]);
  assert!(run_refine("autoc5s").is_empty());
 }
}

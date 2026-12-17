use std::io::{self,Read,Write,Seek,SeekFrom};
#[cfg(unix)]
unsafe extern "C" { fn getppid()->i32; }
pub(crate) fn parent()->i32 {
    #[cfg(unix)] {unsafe {getppid()}}
    #[cfg(not(unix))] {0}
}
pub(crate) fn check_parent(original:i32)->io::Result<()> {
    if parent()!=original {return Err(io::Error::other("Search canceled."));}Ok(())
}
pub const LIMIT:usize=2_000_000;
pub const WIDTHS:[usize;7]=[1,2,4,8,4,8,4];
#[derive(Clone,Debug)]
pub struct Match {pub address:u64,pub kind:u8,pub value:[u8;8]}
pub struct Report {pub rows:Vec<Match>,pub read:u64,pub skipped:u64}
fn invalid(text:&str)->io::Error{io::Error::other(text)}
fn nonzero_mantissa(text:&str)->bool{text.split(['e','E']).next().is_some_and(|m|m.chars().any(|c|matches!(c,'1'..='9')))}
pub fn auto_float_query(kind:&str,text:&str)->bool{kind=="auto"&&!text.contains(':')&&text.parse::<i128>().is_ok()}
pub fn patterns(text:&str,kind:&str)->io::Result<Vec<(u8,Vec<u8>)>> { patterns_ordered(text,kind,false) }
/// Host position of logical little-endian byte `i` in a `width`-byte value. `half` is a big-endian guest
/// kept as host-native 16-bit words (Genesis Plus GX, PicoDrive, Saturn cores): the words are in
/// most-significant-first order and each word is little endian, so 1- and 2-byte values are unchanged.
#[inline] pub fn host_index(big:bool,half:bool,width:usize,i:usize)->usize{if half&&width>2{i^(width-1)^1}else if big{width-1-i}else{i}}
/// Converts a little-endian value to the 16-bit swapped host layout (the mapping is its own inverse).
pub fn half_swap(value:&mut [u8]){let width=value.len();if width>2{let copy=value.to_vec();for (i,b) in copy.into_iter().enumerate(){value[host_index(false,true,width,i)]=b;}}}
pub fn patterns_ordered(text:&str,kind:&str,big_endian:bool)->io::Result<Vec<(u8,Vec<u8>)>> {
    let (text,key)=if let Some((value,key))=text.split_once(':'){(value,Some(key.parse::<u64>().map_err(|_|invalid("Invalid known XOR key."))?))}else{(text,None)};
    let kinds:Vec<u8>=if kind=="auto"{(0..7).collect()}else{vec![kind.parse().map_err(|_|invalid("Invalid type."))?]};
    let mut result=Vec::new();
    for kind in kinds {
        let value=match kind {
            0..=3 | 6=>text.parse::<i128>().ok().filter(|&n|n>=-(1i128<<(WIDTHS[kind as usize]*8-1)) && n<(1i128<<(WIDTHS[kind as usize]*8)))
                .map(|n|(n as u64).to_le_bytes()[..WIDTHS[kind as usize]].to_vec()),
            4=>text.parse::<f32>().ok().filter(|v|v.is_finite()&&(*v!=0.0||!nonzero_mantissa(text))).map(|v|if v==0.0{0.0f32}else{v}.to_le_bytes().to_vec()),
            5=>text.parse::<f64>().ok().filter(|v|v.is_finite()&&(*v!=0.0||!nonzero_mantissa(text))).map(|v|if v==0.0{0.0f64}else{v}.to_le_bytes().to_vec()),
            _=>return Err(invalid("Invalid type.")),
        };
        if let Some(mut value)=value{
            if let Some(key)=key {for (i,byte) in value.iter_mut().enumerate(){*byte^=(key>>(i*8)) as u8;}}
            if big_endian && kind!=6 {value.reverse();}
            result.push((kind,value));
        }
    }
    if result.is_empty(){return Err(invalid("Value does not fit the selected types."));}
    Ok(result)
}
fn push(rows:&mut Vec<Match>,address:u64,kind:u8,bytes:&[u8])->io::Result<()> {
    let mut value=[0;8];value[..bytes.len()].copy_from_slice(bytes);rows.push(Match{address,kind,value});Ok(())
}
pub fn ranges(maps:&str)->io::Result<Vec<(u64,u64)>>{ ranges_scoped(maps,false) }
pub fn ranges_scoped(maps:&str,writable_data:bool)->io::Result<Vec<(u64,u64)>>{ ranges_filtered(maps,writable_data,false) }
pub fn ranges_filtered(maps:&str,writable_data:bool,game_data:bool)->io::Result<Vec<(u64,u64)>>{
    ranges_filtered_with_protection(maps,writable_data,game_data,None,None,None)
}
pub fn ranges_filtered_with_protection(maps:&str,writable_data:bool,game_data:bool,prot_w:Option<bool>,prot_x:Option<bool>,prot_private:Option<bool>)->io::Result<Vec<(u64,u64)>>{
    let mut buffers:Vec<(String,String)>=Vec::new();
    let protection=crate::process_options::ProtectionFilter{writable:prot_w,executable:prot_x,private:prot_private};
    maps.lines().filter_map(|line|{
        let mut parts=line.split_whitespace();let bounds=parts.next()?;let access=parts.next()?;
        if !access.starts_with('r') || (writable_data && (!access.contains('w') || access.contains('x'))) {return None;}
        if !protection.matches(access){return None;}
        let fields:Vec<&str>=line.split_whitespace().collect();
        let name=fields.get(5..).map(|f|f.join(" ")).unwrap_or_default();
        if name.starts_with("/dmabuf") {
            // A buffer mapped more than once (HakuX maps the Xbox RAM twice) is searched through its first view only.
            let key=(fields.get(4).copied().unwrap_or("").to_string(),fields.get(2).copied().unwrap_or("").to_string());
            if buffers.contains(&key) {return None;}
            buffers.push(key);
        }
        if game_data && excluded_runtime(&name) && !emulator_dmabuf(&name,bounds) {return None;}
        Some((||{let (a,b)=bounds.split_once('-').ok_or_else(||invalid("Invalid map."))?;
            let start=u64::from_str_radix(a,16).map_err(|_|invalid("Invalid map."))?;
            let end=u64::from_str_radix(b,16).map_err(|_|invalid("Invalid map."))?;
            if start>=end{return Err(invalid("Invalid map."));}Ok((start,end))})())
    }).collect()
}
// Permission-based game-data preset, informed by the supplied GG region labels.
// This is not a complete implementation of GG's native region classifier.
fn is_emulator_ashmem(name:&str)->bool {
    let low=name.to_ascii_lowercase();
    !low.contains("cursorwindow") && !low.contains("gralloc") && !low.contains("surfaceflinger") && !low.contains("binder")
}
/// Console RAM kept in a dmabuf (HakuX's 64 MiB Xbox RAM); GPU buffers are smaller and stay excluded.
fn emulator_dmabuf(name:&str,bounds:&str)->bool {
    name.starts_with("/dmabuf") && bounds.split_once('-').and_then(|(a,b)|u64::from_str_radix(b,16).ok()?.checked_sub(u64::from_str_radix(a,16).ok()?)).is_some_and(|n|n>=32<<20)
}
fn excluded_runtime(name:&str)->bool {
    let java_heap=["dalvik-main space", "dalvik-free list large object space", "dalvik-allocation stack",
        "dalvik-large object free list space allocation info map", "dalvik-large marked objects", "dalvik-large live objects"];
    (name.contains("dalvik-") && !java_heap.iter().any(|part|name.contains(part)))
        || name.contains("jit-cache") || name.contains("jit-zygote-cache")
        || name.starts_with("[stack") || name.contains("thread signal stack")
        || name.starts_with("/dev/kgsl") || name.starts_with("/dev/dri/")
        || name.starts_with("/dev/mali") || name.starts_with("/dmabuf")
        || (name.starts_with("/dev/ashmem") && !is_emulator_ashmem(name))
}

#[cfg(test)]
pub fn first(mem:&mut (impl Read+Seek),regions:&[(u64,u64)],patterns:&[(u8,Vec<u8>)])->io::Result<Report>{
    first_with_alignment(mem,regions,patterns,false)
}
pub fn first_with_alignment(mem:&mut (impl Read+Seek),regions:&[(u64,u64)],patterns:&[(u8,Vec<u8>)],aligned:bool)->io::Result<Report>{
    first_limited(mem,regions,patterns,aligned,None)
}
#[derive(Clone,Copy)]
pub struct Compare {pub range_narrow:bool,pub range_integer:Option<(i128,i128)>,pub range_float:Option<(f64,f64)>,pub distance:usize,pub op:u8,pub big_endian:bool,pub signed:bool,pub key:u64,pub auto_float:bool,pub half:bool}
impl Compare {
 pub const EXACT:Self=Self{range_narrow:false,range_integer:None,range_float:None,distance:0,op:0,big_endian:false,signed:true,key:0,auto_float:false,half:false};
 /// Host position of logical little-endian byte `i`; XOR-address values (kind 6) are always host little endian.
 #[inline] fn at(self,kind:u8,width:usize,i:usize)->usize{if kind==6{i}else{host_index(self.big_endian,self.half,width,i)}}
 pub(crate) fn matches(self,kind:u8,address:u64,raw:&[u8],pattern:&[u8])->bool {
  if self.auto_float&&matches!(kind,4|5)&&matches!(self.op,0|1|2){
    let decode=|b:&[u8]|{let mut bytes=[0u8;8];for i in 0..b.len(){bytes[i]=b[self.at(kind,b.len(),i)];}u64::from_le_bytes(bytes)};
    let (above,below,finite)=if kind==4{let actual=f32::from_bits(decode(raw) as u32);let wanted=f32::from_bits(decode(pattern) as u32);(actual>wanted-1.0,actual<wanted+1.0,actual.is_finite())}
      else{let actual=f64::from_bits(decode(raw));let wanted=f64::from_bits(decode(pattern));(actual>wanted-1.0,actual<wanted+1.0,actual.is_finite())};
    return finite&&match self.op{1=>above,2=>below,_=>above&&below};
  }
  if self.op==0{
    if matches!(kind,4|5){let decode=|b:&[u8]|{let mut bytes=[0u8;8];for i in 0..b.len(){bytes[i]=b[self.at(kind,b.len(),i)];}u64::from_le_bytes(bytes)^self.key};
      return if kind==4{f32::from_bits(decode(raw)as u32)==f32::from_bits(decode(pattern)as u32)}else{f64::from_bits(decode(raw))==f64::from_bits(decode(pattern))};
    }
    return matches_value(kind,address,raw,pattern);
  }
  if self.op==8{return true;}
  if self.op==6{return raw!=pattern;}
  if self.op==7{return raw==pattern;}
  let decode=|b:&[u8],actual:bool| {let mut bytes=[0u8;8];let width=b.len();for i in 0..width{bytes[i]=b[self.at(kind,width,i)];}let mut v=u64::from_le_bytes(bytes)^self.key;if actual&&kind==6{v^=address&0xffffffff;}if width<8{v&=(1u64<<(width*8))-1;}v};
  let a=decode(raw,true);let b=decode(pattern,self.op>=4);
  let order=if kind==4{let a=f32::from_bits(a as u32);let b=f32::from_bits(b as u32);if !a.is_finite()||!b.is_finite(){return false;}a.partial_cmp(&b)}
   else if kind==5{let a=f64::from_bits(a);let b=f64::from_bits(b);if !a.is_finite()||!b.is_finite(){return false;}a.partial_cmp(&b)}
   else {let shift=64-raw.len()*8;let (a,b)=if self.signed{(((a<<shift) as i64>>shift) as i128,((b<<shift) as i64>>shift) as i128)}else{(a as i128,b as i128)};Some(a.cmp(&b))};
  match self.op{1=>order.is_some_and(|x|!x.is_lt()),2=>order.is_some_and(|x|!x.is_gt()),3=>order.is_some_and(|x|!x.is_eq()),4=>order.is_some_and(|x|x.is_gt()),5=>order.is_some_and(|x|x.is_lt()),_=>false}
 }
}
pub fn first_limited(mem:&mut (impl Read+Seek),regions:&[(u64,u64)],patterns:&[(u8,Vec<u8>)],aligned:bool,limit:Option<usize>)->io::Result<Report>{first_query(mem,regions,patterns,aligned,limit,Compare::EXACT)}
pub fn first_query(mem:&mut (impl Read+Seek),regions:&[(u64,u64)],patterns:&[(u8,Vec<u8>)],aligned:bool,limit:Option<usize>,compare:Compare)->io::Result<Report>{
    let mut buffer=Vec::new();
    first_query_buf(mem,regions,patterns,aligned,limit,compare,&mut buffer)
}
fn first_query_buf(mem:&mut (impl Read+Seek),regions:&[(u64,u64)],patterns:&[(u8,Vec<u8>)],aligned:bool,limit:Option<usize>,compare:Compare,buffer:&mut Vec<u8>)->io::Result<Report>{
    if limit.is_some_and(|n|n==0){return Err(invalid("Invalid result limit."));}
    let original=parent();
    let mut report=Report{rows:Vec::new(),read:0,skipped:0};
    let need=regions.iter().map(|(a,b)|b-a).max().unwrap_or(0).min(1024*1024) as usize+7;
    if buffer.len()<need{buffer.resize(need,0);}
    for &(start,end) in regions {
        let mut at=start;
        while at<end {
            check_parent(original)?;
            let count=(end-at).min(if limit.is_some(){128*1024}else{1024*1024}) as usize;
            let overlap=(end-at-count as u64).min(7) as usize;
            let read=mem.seek(SeekFrom::Start(at)).and_then(|_|mem.read_exact(&mut buffer[..count+overlap]));
            if read.is_err(){
                // Reattempt page by page so a single inaccessible page cannot discard a whole chunk.
                let mut page=at;
                while page<at+count as u64 {
                    check_parent(original)?;
                    let size=(at+count as u64-page).min(4096) as usize;
                    let tail=(end-page-size as u64).min(7) as usize;
                    let with_tail=mem.seek(SeekFrom::Start(page)).and_then(|_|mem.read_exact(&mut buffer[..size+tail])).is_ok();
                    let readable=with_tail || mem.seek(SeekFrom::Start(page)).and_then(|_|mem.read_exact(&mut buffer[..size])).is_ok();
                    if readable {
                        let available=if with_tail {size+tail}else{size};
                        append_matches(&buffer[..available],size,page,patterns,aligned,&mut report.rows,limit,compare)?;report.read+=size as u64;
                        if limit.is_some_and(|n|report.rows.len()>=n){return Ok(report);}
                    }else{report.skipped+=size as u64;}
                    page+=size as u64;
                }
            }else{
                append_matches(&buffer[..count+overlap],count,at,patterns,aligned,&mut report.rows,limit,compare)?;report.read+=count as u64;
                if limit.is_some_and(|n|report.rows.len()>=n){return Ok(report);}
            }
            at+=count as u64;
        }
    }
    Ok(report)
}
pub(crate) fn query_hit(compare:Compare,kind:u8,address:u64,raw:&[u8],patterns:&[(u8,Vec<u8>)])->bool {
 if matches!(compare.op,9|10) {
  if compare.range_float.is_some(){let mut bytes=[0;8];for i in 0..raw.len(){bytes[i]=raw[compare.at(kind,raw.len(),i)];}let mut value=u64::from_le_bytes(bytes)^compare.key;if kind==6{value^=address&0xffffffff;}
   let inside=if matches!(kind,4|5){let(a,b)=compare.range_float.unwrap();let(v,a,b)=if kind==4{(f32::from_bits(value as u32)as f64,(a as f32)as f64,(b as f32)as f64)}else{(f64::from_bits(value),a,b)};if !v.is_finite(){return false;}if compare.op==9{v>=a&&v<=b}else{v<=a||v>=b}}
   else{let shift=64-raw.len()*8;let value=((value<<shift)as i64>>shift)as i128;let Some((mut a,mut b))=compare.range_integer else{return false;};let mut outside=compare.op==10;if compare.range_narrow{a=(((a as u64)<<shift)as i64>>shift)as i128;b=(((b as u64)<<shift)as i64>>shift)as i128;if a>=0&&b<0{std::mem::swap(&mut a,&mut b);outside=!outside;}}if !outside{value>=a&&value<=b}else{value<=a||value>=b}};return inside;
  }

  let mut bounds=patterns.iter().filter(|(k,_)|*k==kind);
  if let (Some((_,lo)),Some((_,hi)))=(bounds.next(),bounds.next()) {
   return if compare.op==9{Compare{op:1,auto_float:false,signed:true,..compare}.matches(kind,address,raw,lo)&&Compare{op:2,auto_float:false,signed:true,..compare}.matches(kind,address,raw,hi)}else{Compare{op:2,auto_float:false,signed:true,..compare}.matches(kind,address,raw,lo)||Compare{op:1,auto_float:false,signed:true,..compare}.matches(kind,address,raw,hi)};
  }return false;
 }
 patterns.iter().any(|(k,p)|*k==kind&&compare.matches(kind,address,raw,p))
}
fn append_matches(bytes:&[u8],starts:usize,base:u64,patterns:&[(u8,Vec<u8>)],aligned:bool,rows:&mut Vec<Match>,limit:Option<usize>,compare:Compare)->io::Result<()>{
    if let Some(limit)=limit {
        let mut chunk=Vec::new();collect_query(bytes,starts,base,patterns,aligned,&mut chunk,compare)?;
        rows.extend(chunk.into_iter().take(limit.saturating_sub(rows.len())));Ok(())
    }else{collect_query(bytes,starts,base,patterns,aligned,rows,compare)}
}
fn collect_query(bytes:&[u8],starts:usize,base:u64,patterns:&[(u8,Vec<u8>)],aligned:bool,rows:&mut Vec<Match>,compare:Compare)->io::Result<()>{
 if compare.distance>0{
  for at in 0..starts.min(bytes.len()){for(kind,pattern)in patterns{let width=pattern.len();if at<compare.distance||at+width>bytes.len()||compare.distance as u64%alignment(*kind)!=0||(aligned&&(base+at as u64)%alignment(*kind)!=0){continue;}let mut decoded=[0;8];for i in 0..width{decoded[i]=bytes[at+i]^bytes[at-compare.distance+i];}if query_hit(compare,*kind,base+at as u64,&decoded[..width],patterns){if !rows.last().is_some_and(|r|r.address==base+at as u64&&r.kind==*kind){push(rows,base+at as u64,*kind,&bytes[at..at+width])?;}}}}
  return Ok(());
 }

 let needs_scalar=|kind:u8,p:&[u8]|{
    if !matches!(kind,4|5){return false;}if compare.auto_float{return true;}
    let mut b=[0u8;8];for i in 0..p.len(){b[i]=p[compare.at(kind,p.len(),i)];}
    let bits=u64::from_le_bytes(b)^compare.key;
    if kind==4{bits as u32&0x7fffffff==0||!f32::from_bits(bits as u32).is_finite()}else{bits&0x7fffffffffffffff==0||!f64::from_bits(bits).is_finite()}
 };
 if compare.op==0{
    let begin=rows.len();
    if patterns.iter().all(|(k,p)|!needs_scalar(*k,p)){
      collect(bytes,starts,base,patterns,aligned,rows)?;
    }else{
      let integer:Vec<_>=patterns.iter().filter(|(k,p)|!needs_scalar(*k,p)).cloned().collect();
      collect(bytes,starts,base,&integer,aligned,rows)?;
    }
    for(kind,pattern)in patterns.iter().filter(|(k,p)|needs_scalar(*k,p)){
      let width=pattern.len();if bytes.len()<width{continue;}let count=starts.min(bytes.len()-width+1);
      let step=if aligned{alignment(*kind) as usize}else{1};let first=(step-base as usize%step)%step;
      // IEEE encodings are monotone within one sign. A shared high byte of
      // finite interval endpoints is a safe memchr anchor, never a heuristic filter.
      let anchor=if compare.auto_float{
        let mut p=[0u8;8];for i in 0..width{p[i]=pattern[compare.at(*kind,width,i)];}
        let bits=u64::from_le_bytes(p);
        let (lo,hi,valid)=if *kind==4{let v=f32::from_bits(bits as u32);let a=v-1.0;let b=v+1.0;(a.to_bits() as u64,b.to_bits() as u64,a.is_finite()&&b.is_finite()&&a.is_sign_negative()==b.is_sign_negative())}
          else{let v=f64::from_bits(bits);let a=v-1.0;let b=v+1.0;(a.to_bits(),b.to_bits(),a.is_finite()&&b.is_finite()&&a.is_sign_negative()==b.is_sign_negative())};
        let shift=(width-1)*8;if valid&&(lo>>shift)==(hi>>shift){Some((compare.at(*kind,width,width-1),(lo>>shift)as u8))}else{None}
      }else{None};
      if let Some((offset,byte))=anchor{
        let mut pos=offset;while pos<count+offset{
          let hit=unsafe{memchr(bytes.as_ptr().add(pos).cast(),byte as i32,count+offset-pos)};if hit.is_null(){break;}
          let found=unsafe{(hit as *const u8).offset_from(bytes.as_ptr())}as usize;let at=found-offset;
          if (!aligned||(base+at as u64)%step as u64==0)&&compare.matches(*kind,base+at as u64,&bytes[at..at+width],pattern){push(rows,base+at as u64,*kind,&bytes[at..at+width])?;}
          pos=found+1;
        }
      }else{for at in(first..count).step_by(step){if compare.matches(*kind,base+at as u64,&bytes[at..at+width],pattern){push(rows,base+at as u64,*kind,&bytes[at..at+width])?;}}}
    }
    rows[begin..].sort_unstable_by_key(|r|(r.address,r.kind));return Ok(());
 }
 let begin=rows.len();let mut seen=0u32;for (kind,pattern) in patterns {if (*kind as u32)<32{let bit=1u32<<*kind;if seen&bit!=0{continue;}seen|=bit;}let width=pattern.len();if bytes.len()<width{continue;}let count=starts.min(bytes.len()-width+1);let step=if aligned{alignment(*kind) as usize}else{1};let first=(step-base as usize%step)%step;
 for at in (first..count).step_by(step){if query_hit(compare,*kind,base+at as u64,&bytes[at..at+width],patterns){push(rows,base+at as u64,*kind,&bytes[at..at+width])?;}}
 }rows[begin..].sort_unstable_by_key(|r|(r.address,r.kind));Ok(())
}
unsafe extern "C" { fn memchr(bytes:*const std::ffi::c_void, value:i32, count:usize)->*mut std::ffi::c_void; }
fn collect(bytes:&[u8],starts:usize,base:u64,patterns:&[(u8,Vec<u8>)],aligned:bool,rows:&mut Vec<Match>)->io::Result<()>{
    let begin=rows.len();
    // Sample frequencies only select an anchor byte; every potential match is still verified.
    let mut frequency=[0usize;256];
    for &byte in bytes.iter().take(4096) {frequency[byte as usize]+=1;}
    for (kind,pattern) in patterns {
        let width=pattern.len();
        if bytes.len()<width {continue;}
        let count=starts.min(bytes.len()-width+1);
        let step=if aligned {alignment(*kind) as usize}else{1};
        if *kind==6 {
            let first=((step-base as usize%step)%step).min(count);
            let wanted=u32::from_le_bytes(pattern.as_slice().try_into().unwrap());
            for at in (first..count).step_by(step) {
                let raw=u32::from_le_bytes(bytes[at..at+4].try_into().unwrap());
                if raw ^ (base+at as u64) as u32 == wanted {push(rows,base+at as u64,*kind,&bytes[at..at+4])?;}
            }
        } else {
            let anchor=(0..width).min_by_key(|&i|frequency[pattern[i] as usize]).unwrap();
            let mut pos=anchor;
            let end=count+anchor;
            while pos<end {
                // libc's vectorized memchr skips nonmatching bytes in bulk (NEON on ARM64).
                let found=unsafe {memchr(bytes.as_ptr().add(pos).cast(),pattern[anchor] as i32,end-pos)};
                if found.is_null() {break;}
                let hit=unsafe {(found as *const u8).offset_from(bytes.as_ptr())} as usize;
                let at=hit-anchor;
                if (!aligned || (base+at as u64)%step as u64==0) && bytes[at..at+width]==pattern[..] {
                    push(rows,base+at as u64,*kind,&bytes[at..at+width])?;
                }
                pos=hit+1;
            }
        }
    }
    rows[begin..].sort_unstable_by_key(|r|(r.address,r.kind));
    Ok(())
}
pub fn alignment(kind:u8)->u64 {match kind {0=>1,1=>2,_=>4}}
fn matches_value(kind:u8,address:u64,bytes:&[u8],pattern:&[u8])->bool {
    if kind==6 {
        let Some(raw)=bytes.get(..4) else{return false;};
        let decoded=u32::from_le_bytes(raw.try_into().unwrap()) ^ address as u32;
        decoded.to_le_bytes().as_slice()==pattern
    }else{bytes.starts_with(pattern)}
}
fn reread(mem:&mut (impl Read+Seek),rows:&[Match],regions:&[(u64,u64)],patterns:Option<&[(u8,Vec<u8>)]>,compare:Compare)->io::Result<Report>{
    let original=parent();
    let mut report=Report{rows:Vec::new(),read:0,skipped:0};
    let sparse_exact=rows.len()<=16 && compare.distance==0;
    let cache_cap=if sparse_exact{0}else if rows.len()<=256{4096}else{64*1024};
    let mut cache=vec![0;cache_cap];let mut cache_base=0u64;let mut cache_len=0usize;
    for (ordinal,row) in rows.iter().enumerate() {
        if ordinal%4096==0 {check_parent(original)?;}
        let size=*WIDTHS.get(row.kind as usize).ok_or_else(||invalid("Invalid candidate type."))?;
        let index=regions.partition_point(|&(_,end)|end<=row.address);
        let Some(&(a,b))=regions.get(index) else{report.skipped+=size as u64;continue;};
        if row.address<a || !row.address.checked_add(size as u64).is_some_and(|e|e<=b) {report.skipped+=size as u64;continue;}
        let cached=cache_len>0 && row.address>=cache_base && row.address-cache_base+size as u64<=cache_len as u64;
        if !cached && cache_cap>0 {
            check_parent(original)?;
            cache_base=(row.address & !4095).max(a);
            cache_len=(b-cache_base).min(cache.len() as u64) as usize;
            if mem.seek(SeekFrom::Start(cache_base)).and_then(|_|mem.read_exact(&mut cache[..cache_len])).is_ok() {
                report.read+=cache_len as u64;
            }else{cache_len=0;}
        }
        let mut value=[0;8];
        if cache_len>0 {
            let offset=(row.address-cache_base) as usize;
            if offset+size<=cache_len {value[..size].copy_from_slice(&cache[offset..offset+size]);}
            else {cache_len=0;}
        }
        if cache_len==0 {
            if mem.seek(SeekFrom::Start(row.address)).and_then(|_|mem.read_exact(&mut value[..size])).is_err(){report.skipped+=size as u64;continue;}
            report.read+=size as u64;
        }
        let mut decoded=value;
        if compare.distance>0 {
            let Some(key_at)=row.address.checked_sub(compare.distance as u64)else{continue;};let i=regions.partition_point(|&(_,end)|end<=key_at);
            if compare.distance as u64%alignment(row.kind)!=0||!regions.get(i).is_some_and(|&(a,b)|key_at>=a&&key_at.checked_add(size as u64).is_some_and(|end|end<=b)){continue;}
            let mut key=[0;8];if mem.seek(SeekFrom::Start(key_at)).and_then(|_|mem.read_exact(&mut key[..size])).is_err(){report.skipped+=size as u64;continue;}report.read+=size as u64;for i in 0..size{decoded[i]^=key[i];}
        }
        let keep=if compare.op>=11{advanced_refine(compare,row.kind,row.address,&value[..size],&row.value[..size],patterns.unwrap_or(&[]))}else if (4..=7).contains(&compare.op){compare.matches(row.kind,row.address,&value[..size],&row.value[..size])}else{patterns.is_none_or(|p|query_hit(compare,row.kind,row.address,&decoded[..size],p))};
        if keep {
            report.rows.push(Match{address:row.address,kind:row.kind,value});
        }
    }
    Ok(report)
}
pub fn refresh(mem:&mut (impl Read+Seek),rows:&[Match],regions:&[(u64,u64)])->io::Result<Report>{reread(mem,rows,regions,None,Compare::EXACT)}
pub fn refine(mem:&mut (impl Read+Seek),rows:&[Match],patterns:&[(u8,Vec<u8>)],regions:&[(u64,u64)])->io::Result<Report>{reread(mem,rows,regions,Some(patterns),Compare::EXACT)}
pub fn refine_query(mem:&mut (impl Read+Seek),rows:&[Match],patterns:&[(u8,Vec<u8>)],regions:&[(u64,u64)],compare:Compare)->io::Result<Report>{reread(mem,rows,regions,Some(patterns),compare)}
pub fn read_rows(input:&mut impl Read)->io::Result<Vec<Match>>{
    let mut n=[0;4];input.read_exact(&mut n)?;let count=u32::from_le_bytes(n) as usize;
    if count>LIMIT{return Err(invalid("Candidate limit exceeded."));}
    let mut rows=Vec::with_capacity(count);
    for _ in 0..count{
        let mut address=[0;8];let mut kind=[0];let mut value=[0;8];
        input.read_exact(&mut address)?;input.read_exact(&mut kind)?;input.read_exact(&mut value)?;
        if kind[0]>=7{return Err(invalid("Invalid candidate type."));}
        rows.push(Match{address:u64::from_le_bytes(address),kind:kind[0],value});
    }Ok(rows)
}
pub fn write_report(out:&mut impl Write,report:&Report)->io::Result<()>{
    out.write_all(b"DSW1")?;out.write_all(&report.read.to_le_bytes())?;out.write_all(&report.skipped.to_le_bytes())?;
    out.write_all(&(report.rows.len() as u32).to_le_bytes())?;
    for row in &report.rows{out.write_all(&row.address.to_le_bytes())?;out.write_all(&[row.kind])?;out.write_all(&row.value)?;}Ok(())
}
#[cfg(test)]
mod tests{
    #[test]
    fn first_n_is_a_sorted_prefix_and_known_xor_big_endian_are_explicit(){
        let mut bytes=vec![0;300000];
        let p=patterns("0","auto").unwrap();
        let result=first_limited(&mut io::Cursor::new(&bytes),&[(0,bytes.len() as u64)],&p,true,Some(100)).unwrap();
        assert_eq!(result.rows.len(),100);assert!(result.read<bytes.len() as u64);
        let mut all=Vec::new();collect(&bytes[..1024],1017,0,&p,true,&mut all).unwrap();
        assert_eq!(result.rows.iter().map(|r|(r.address,r.kind)).collect::<Vec<_>>(),all[..100].iter().map(|r|(r.address,r.kind)).collect::<Vec<_>>());
        bytes[100..104].copy_from_slice(&(6u32^123).to_be_bytes());
        let p=patterns_ordered("6:123","2",true).unwrap();
        let r=first_with_alignment(&mut io::Cursor::new(&bytes),&[(0,bytes.len() as u64)],&p,true).unwrap();
        assert_eq!(r.rows.len(),1);assert_eq!(r.rows[0].address,100);
    }
    #[test]
    fn optimized_matcher_equals_scalar_for_all_types_alignment_and_edges() {
        let mut bytes=vec![0;8192+7];let mut state=42u64;
        for b in &mut bytes {state=state.wrapping_mul(6364136223846793005).wrapping_add(1);*b=(state>>32) as u8;}
        for (i,b) in 6u64.to_le_bytes().iter().enumerate(){bytes[4094+i]=*b;}
        for text in ["6","0","-1","1.25"] {let patterns=patterns(text,"auto").unwrap();
            for base in [0,1,0x776269e58c] {for aligned in [false,true] {
                let mut expected=Vec::new();let mut actual=Vec::new();
                for at in 0..8192 {for (kind,p) in &patterns {
                    if (!aligned || (base+at as u64)%alignment(*kind)==0) && matches_value(*kind,base+at as u64,&bytes[at..],p) {
                        expected.push((base+at as u64,*kind));
                    }
                }}
                collect(&bytes,8192,base,&patterns,aligned,&mut actual).unwrap();
                assert_eq!(actual.iter().map(|r|(r.address,r.kind)).collect::<Vec<_>>(),expected);
            }}
        }
    }
    #[test]
    fn refinement_batches_reads_and_preserves_unsorted_order() {
        struct Counted {data:io::Cursor<Vec<u8>>,reads:usize}
        impl Read for Counted {fn read(&mut self,b:&mut[u8])->io::Result<usize>{self.reads+=1;self.data.read(b)}}
        impl Seek for Counted {fn seek(&mut self,p:SeekFrom)->io::Result<u64>{self.data.seek(p)}}
        let mut mem=Counted{data:io::Cursor::new(vec![6;65536]),reads:0};
        let mut rows=Vec::new();
        for a in (0..4096).rev(){rows.push(Match{address:a,kind:0,value:[5;8]});}
        let report=refine(&mut mem,&rows,&patterns("6","0").unwrap(),&[(0,65536)]).unwrap();
        assert_eq!(report.rows.len(),4096);assert_eq!(report.rows[0].address,4095);
        assert!(mem.reads<=2,"{} reads",mem.reads);
    }
    #[test]
    fn game_data_preserves_game_heap_and_excludes_observed_runtime_maps() {
        let names=["[anon:dalvik-main space (region space)]","[anon:scudo:primary]","",
            "[anon:dalvik-/system/framework/boot.art]","[anon:dalvik-LinearAlloc]",
            "/dev/kgsl-3d0","[stack]","[anon:thread signal stack]","/dev/ashmem/PPSSPP_RAM",
            "/dev/ashmem/dolphin-emu (deleted)","/dev/ashmem/CursorWindow"];
        let maps=names.iter().enumerate().map(|(i,name)|format!("{:x}-{:x} rw-p 0 00:00 0 {name}
",(i+1)*4096,(i+2)*4096)).collect::<String>();
        assert_eq!(ranges_filtered(&maps,true,true).unwrap(),vec![(4096,8192),(8192,12288),(12288,16384),(36864,40960),(40960,45056)]);
        assert_eq!(ranges_filtered(&maps,true,false).unwrap().len(),11);
    }
    #[test]
    fn game_data_keeps_one_view_of_large_emulator_dmabuf() {
        let maps="792069b000-792469b000 rw-s 00000000 00:0f 1725956 /dmabuf:
792769b000-792b69b000 rw-s 00000000 00:0f 1725956 /dmabuf:
79ab6ac000-79ac2ef000 rw-s 00000000 00:0f 1725957 /dmabuf:
";
        assert_eq!(ranges_filtered(maps,true,true).unwrap(),vec![(0x792069b000,0x792469b000)]);
        assert_eq!(ranges_filtered(maps,true,false).unwrap(),vec![(0x792069b000,0x792469b000),(0x79ab6ac000,0x79ac2ef000)]);
    }
    #[test]
    fn writable_scope_excludes_code_and_read_only_data() {
        let maps="1000-2000 rw-p 0 00:00 0 [anon:game]\n2000-3000 r--p 0 00:00 0 file\n3000-4000 rwxp 0 00:00 0 jit\n4000-5000 -w-p 0 00:00 0 hidden\n";
        assert_eq!(super::ranges(maps).unwrap(),vec![(0x1000,0x2000),(0x2000,0x3000),(0x3000,0x4000)]);
        assert_eq!(super::ranges_scoped(maps,true).unwrap(),vec![(0x1000,0x2000)]);
    }

    use super::*;
    #[test]
    fn address_xor_alignment_and_refresh(){
        let mut data=vec![0;128];let address=68u64;
        data[68..72].copy_from_slice(&(7u32 ^ address as u32).to_le_bytes());
        let p=patterns("7","6").unwrap();
        let report=first_with_alignment(&mut io::Cursor::new(&data),&[(0,128)],&p,true).unwrap();
        assert_eq!(report.rows.len(),1);assert_eq!(report.rows[0].address,address);
        data[68..72].copy_from_slice(&(6u32 ^ address as u32).to_le_bytes());
        assert_eq!(refine(&mut io::Cursor::new(&data),&report.rows,&patterns("6","6").unwrap(),&[(0,128)]).unwrap().rows.len(),1);
        let fresh=refresh(&mut io::Cursor::new(&data),&report.rows,&[(0,128)]).unwrap();
        assert_ne!(fresh.rows[0].value,report.rows[0].value);
        data[3..7].copy_from_slice(&99u32.to_le_bytes());
        let p=patterns("99","2").unwrap();
        assert_eq!(first(&mut io::Cursor::new(&data),&[(0,128)],&p).unwrap().rows.len(),1);
        assert!(first_with_alignment(&mut io::Cursor::new(&data),&[(0,128)],&p,true).unwrap().rows.is_empty());
    }
    #[test]
    fn candidate_protocol_keeps_absolute_addresses_and_types(){
        let report=Report{rows:vec![Match{address:0x776269e58c,kind:2,value:[3,0,0,0,0,0,0,0]},
            Match{address:0x776269e58c,kind:0,value:[3,0,0,0,0,0,0,0]}],read:8,skipped:4};
        let mut bytes=Vec::new();write_report(&mut bytes,&report).unwrap();
        assert_eq!(&bytes[..4],b"DSW1");
        let rows=read_rows(&mut io::Cursor::new(&bytes[20..])).unwrap();
        assert_eq!(rows.len(),2);assert_eq!(rows[0].address,0x776269e58c);
        assert_eq!(rows[0].kind,2);assert_eq!(rows[1].kind,0);
        let mut invalid=Vec::new();invalid.extend_from_slice(&((LIMIT+1) as u32).to_le_bytes());
        assert!(read_rows(&mut io::Cursor::new(invalid)).is_err());
    }
    #[test]
    fn scans_past_16mib_across_regions_and_chunk_edges(){
        let mut data=vec![0;20*1024*1024+32];let edge=1024*1024-2;let far=19*1024*1024;
        data[edge..edge+4].copy_from_slice(&7u32.to_le_bytes());data[far..far+4].copy_from_slice(&7u32.to_le_bytes());
        let regions=[(0,2*1024*1024),(18*1024*1024,data.len() as u64)];
        let p=patterns("7","2").unwrap();
        let first=first(&mut io::Cursor::new(&data),&regions,&p).unwrap();
        assert_eq!(first.rows.iter().map(|r|r.address).collect::<Vec<_>>(),[edge as u64,far as u64]);
        let mut previous=first.rows;
        for value in [6,5,4,3]{data[far..far+4].copy_from_slice(&(value as u32).to_le_bytes());
            previous=refine(&mut io::Cursor::new(&data),&previous,&patterns(&value.to_string(),"auto").unwrap(),&regions).unwrap().rows;
            assert_eq!(previous.len(),1);assert_eq!(previous[0].address,far as u64);}
        assert_eq!(refine(&mut io::Cursor::new(&data),&previous,&p,&[(0,2*1024*1024)]).unwrap().skipped,4);
    }
}

#[cfg(test)]mod comparison_tests{
 use super::*;use std::io::Cursor;
 #[test]fn signed_unsigned_float_endian_and_xor_predicates(){
  let ge=Compare{op:1,..Compare::EXACT};let le=Compare{op:2,..Compare::EXACT};let ne=Compare{op:3,..Compare::EXACT};
  assert!(ge.matches(0,0,&[7],&[6]));assert!(!ge.matches(0,0,&[255],&[6]));assert!(le.matches(0,0,&[255],&[6]));assert!(ne.matches(0,0,&[7],&[6]));assert!(!ne.matches(0,0,&[6],&[6]));
  assert!(Compare{signed:false,..ge}.matches(0,0,&[255],&[6]));
  assert!(Compare{big_endian:true,..ge}.matches(1,0,&[1,0],&[0,255]));
  assert!(ge.matches(4,0,&7f32.to_le_bytes(),&6f32.to_le_bytes()));assert!(!ne.matches(4,0,&f32::NAN.to_le_bytes(),&6f32.to_le_bytes()));
  assert!(ge.matches(3,0,&i64::MAX.to_le_bytes(),&(-1i64).to_le_bytes()));
  assert!(Compare{key:42,..ge}.matches(0,0,&[7^42],&[6^42]));
  assert!(ge.matches(6,0x1200,&(0x1200u32^7).to_le_bytes(),&6u32.to_le_bytes()));
 }
 #[test]fn comparator_first_scan_and_refinement_keep_typed_snapshots(){
  let mut bytes=Cursor::new(vec![3,4,5,6,7,8]);let patterns=patterns("6","0").unwrap();let query=Compare{op:1,..Compare::EXACT};
  let first=first_query(&mut bytes,&[(0,6)],&patterns,false,Some(2),query).unwrap();assert_eq!(first.rows.iter().map(|r|r.address).collect::<Vec<_>>(),vec![3,4]);assert_eq!(first.rows[1].value[0],7);
  let refined=refine_query(&mut bytes,&first.rows,&patterns,&[(0,6)],Compare{op:3,..Compare::EXACT}).unwrap();assert_eq!(refined.rows.len(),1);assert_eq!(refined.rows[0].address,4);
 }
}

#[cfg(test)] mod fuzzy_tests {
 use super::*;
 #[test] fn baseline_comparisons_and_unknown_capture() {
  let mut mem=io::Cursor::new(vec![10,20,30,40]);let p=patterns("0","0").unwrap();
  let baseline=first_query(&mut mem,&[(0,4)],&p,false,None,Compare{op:8,..Compare::EXACT}).unwrap();
  assert_eq!(baseline.rows.len(),4);mem.get_mut().copy_from_slice(&[11,19,30,40]);
  for (op,want) in [(4,vec![0]),(5,vec![1]),(6,vec![0,1]),(7,vec![2,3])] {
   let result=refine_query(&mut mem,&baseline.rows,&p,&[(0,4)],Compare{op,..Compare::EXACT}).unwrap();
   assert_eq!(result.rows.iter().map(|r|r.address).collect::<Vec<_>>(),want);
  }
  assert_eq!(baseline.rows[0].value[0],10);
 }
 #[test] fn signed_endian_and_address_xor_baselines() {
  assert!(Compare{op:4,big_endian:true,..Compare::EXACT}.matches(1,0,&[0,128],&[0,127]));
  // 16-bit swapped (Genesis/Saturn) 32-bit values: 0x00010000 is stored as 01 00 00 00, 0x0000FFFF as 00 00 FF FF.
  let mut big=0x00010000u32.to_le_bytes();half_swap(&mut big);assert_eq!(big,[1,0,0,0]);let mut small=0x0000FFFFu32.to_le_bytes();half_swap(&mut small);assert_eq!(small,[0,0,255,255]);
  assert!(Compare{op:4,half:true,..Compare::EXACT}.matches(2,0,&big,&small));assert!(!Compare{op:4,signed:false,..Compare::EXACT}.matches(2,0,&big,&small));
  let mut w=[1u8,2];half_swap(&mut w);assert_eq!(w,[1,2]);let mut q=0x0102030405060708u64.to_le_bytes();half_swap(&mut q);assert_eq!(q,[2,1,4,3,6,5,8,7]);
  assert!(Compare{op:5,..Compare::EXACT}.matches(0,0,&[255],&[0]));
  let at=0x1234;let old=(10u32^at as u32).to_le_bytes();let new=(11u32^at as u32).to_le_bytes();
  assert!(Compare{op:4,..Compare::EXACT}.matches(6,at,&new,&old));
 }
}

#[cfg(test)] mod range_tests {
 use super::*;
 #[test]fn inclusive_range_and_refinement() {
  let mut mem=io::Cursor::new(vec![0,1,2,3,4,255]);let mut p=patterns("1","0").unwrap();p.extend(patterns("3","0").unwrap());
  let compare=Compare{op:9,signed:false,..Compare::EXACT};
  let first=first_query(&mut mem,&[(0,6)],&p,false,None,compare).unwrap();assert_eq!(first.rows.iter().map(|r|r.address).collect::<Vec<_>>(),vec![1,2,3]);
  mem.get_mut()[2]=9;let refined=refine_query(&mut mem,&first.rows,&p,&[(0,6)],compare).unwrap();assert_eq!(refined.rows.len(),2);
  p.reverse();assert!(first_query(&mut mem,&[(0,6)],&p,false,None,compare).unwrap().rows.is_empty());
 }
}
#[derive(Default,Debug)]
pub struct StreamStats {pub read:u64,pub skipped:u64,pub count:u64}
/// Bounded candidate batches; the sink owns persistence and may apply backpressure.
pub fn first_stream(mem:&mut (impl Read+Seek),regions:&[(u64,u64)],patterns:&[(u8,Vec<u8>)],aligned:bool,limit:Option<usize>,compare:Compare,sink:impl FnMut(&[Match])->io::Result<()>)->io::Result<StreamStats>{
    first_stream_in(mem,regions,regions,patterns,aligned,limit,compare,sink)
}
/// Search bounds constrain candidate starts; readable selected mappings constrain value bytes.
pub fn first_stream_in(mem:&mut (impl Read+Seek),regions:&[(u64,u64)],readable:&[(u64,u64)],patterns:&[(u8,Vec<u8>)],aligned:bool,limit:Option<usize>,compare:Compare,sink:impl FnMut(&[Match])->io::Result<()>)->io::Result<StreamStats>{
    first_stream_in_filtered(mem,regions,readable,patterns,aligned,limit,compare,0,None,sink)
}
pub fn first_stream_in_filtered(mem:&mut (impl Read+Seek),regions:&[(u64,u64)],readable:&[(u64,u64)],patterns:&[(u8,Vec<u8>)],aligned:bool,limit:Option<usize>,compare:Compare,fast_align:usize,last_digits:Option<&str>,mut sink:impl FnMut(&[Match])->io::Result<()>)->io::Result<StreamStats>{
    if limit==Some(0){return Err(invalid("Invalid result limit."));}
    let original=parent();let mut stats=StreamStats::default();
    let step_bytes:u64=if limit.is_some(){16*1024}else{256*1024};
    let mut buffer=Vec::new();
    // Include lookahead, but emit each candidate start exactly once.
    for &(start,end) in regions {
        let mut at=start;
        while at<end {
            check_parent(original)?;
            let count=(end-at).min(step_bytes);
            let (left,tail_end)=chunk_window(at,count,readable,compare.distance);
            let mut batch=first_query_buf(mem,&[(left,tail_end)],patterns,aligned,None,compare,&mut buffer)?;
            batch.rows.retain(|row|row.address>=at&&row.address<at+count&&crate::process_options::fast_scan_matches(row.address,fast_align,last_digits));
            if let Some(n)=limit {batch.rows.truncate(n.saturating_sub(stats.count as usize));}
            for chunk in batch.rows.chunks(16*1024){sink(chunk)?;}
            stats.count=stats.count.checked_add(batch.rows.len() as u64).ok_or_else(||invalid("Result count overflow."))?;
            stats.read=stats.read.checked_add(batch.read).ok_or_else(||invalid("Read count overflow."))?;
            stats.skipped=stats.skipped.checked_add(batch.skipped).ok_or_else(||invalid("Skipped count overflow."))?;
            if limit.is_some_and(|n|stats.count>=n as u64){return Ok(stats);}
            at+=count;
        }
    }Ok(stats)
}
fn chunk_window(at:u64,count:u64,readable:&[(u64,u64)],distance:usize)->(u64,u64){
    let index=readable.partition_point(|&(_,b)|b<=at);
    let mut readable_start=readable.get(index).map_or(at,|&(a,_)|a);
    for &(a,b)in readable[..index].iter().rev(){if b!=readable_start{break;}readable_start=a;}
    let left=at.saturating_sub(distance as u64).max(readable_start);
    let mut readable_end=readable.get(index).filter(|&&(a,b)|at>=a&&at<b).map_or(at,|&(_,b)|b);
    for &(a,b) in readable.iter().skip(index+1){if a!=readable_end||readable_end>=at.saturating_add(count).saturating_add(7){break;}readable_end=b;}
    let lookahead=readable_end.saturating_sub(at+count).min(7);
    (left,at+count+lookahead)
}
#[cfg(unix)]
struct FileAt<'a>{file:&'a crate::process_target::TargetMem,pos:u64}
#[cfg(unix)]
impl<'a> Read for FileAt<'a>{
    fn read(&mut self,buf:&mut [u8])->io::Result<usize>{
        let n=self.file.read_at(buf,self.pos)?;self.pos+=n as u64;Ok(n)
    }
}
#[cfg(unix)]
impl<'a> Seek for FileAt<'a>{
    fn seek(&mut self,from:SeekFrom)->io::Result<u64>{
        self.pos=match from{SeekFrom::Start(p)=>p,SeekFrom::Current(d)=>self.pos.saturating_add_signed(d),SeekFrom::End(_)=>return Err(invalid("Unsupported seek."))};
        Ok(self.pos)
    }
}
#[cfg(unix)]
pub fn first_stream_parallel(mem:&crate::process_target::TargetMem,regions:&[(u64,u64)],readable:&[(u64,u64)],patterns:&[(u8,Vec<u8>)],aligned:bool,limit:Option<usize>,compare:Compare,mut sink:impl FnMut(&[Match])->io::Result<()>)->io::Result<StreamStats>{
    let total:u64=regions.iter().map(|&(a,b)|b.saturating_sub(a)).sum();
    let threads=std::thread::available_parallelism().map(|n|n.get().clamp(2,6)).unwrap_or(4);
    if limit.is_some() || total < 512*1024 || threads <= 1 {
        let mut reader=FileAt{file:mem,pos:0};
        return first_stream_in(&mut reader,regions,readable,patterns,aligned,limit,compare,sink);
    }
    let original=parent();
    let step_bytes=256*1024u64;
    let mut chunks:Vec<(u64,u64)>=Vec::new();
    for &(start,end) in regions {
        let mut at=start;
        while at<end { let count=(end-at).min(step_bytes); chunks.push((at,count)); at+=count; }
    }
    let mut stats=StreamStats::default();
    let next=std::sync::atomic::AtomicUsize::new(0);
    let slots:std::sync::Mutex<Vec<Option<io::Result<Report>>>>=std::sync::Mutex::new((0..chunks.len()).map(|_|None).collect());
    let ready=std::sync::Condvar::new();
    std::thread::scope(|s|{
        for _ in 0..threads.min(chunks.len()) {
            s.spawn(||{
                let mut buffer=Vec::new();
                let mut reader=FileAt{file:mem,pos:0};
                loop {
                    let idx=next.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
                    if idx>=chunks.len(){break;}
                    let (at,count)=chunks[idx];
                    let (left,tail_end)=chunk_window(at,count,readable,compare.distance);
                    let res=first_query_buf(&mut reader,&[(left,tail_end)],patterns,aligned,None,compare,&mut buffer).map(|mut r|{
                        r.rows.retain(|row|row.address>=at&&row.address<at+count);
                        r
                    });
                    slots.lock().unwrap()[idx]=Some(res);
                    ready.notify_one();
                }
            });
        }
        for idx in 0..chunks.len() {
            if idx%threads==0 { if let Err(e)=check_parent(original) { next.store(chunks.len(),std::sync::atomic::Ordering::Relaxed); return Err(e); } }
            let report={
                let mut guard=slots.lock().unwrap();
                while guard[idx].is_none() { guard=ready.wait(guard).unwrap(); }
                guard[idx].take().unwrap()
            }?;
            for chunk in report.rows.chunks(16*1024){sink(chunk)?;}
            stats.count=stats.count.checked_add(report.rows.len() as u64).ok_or_else(||invalid("Result count overflow."))?;
            stats.read=stats.read.checked_add(report.read).ok_or_else(||invalid("Read count overflow."))?;
            stats.skipped=stats.skipped.checked_add(report.skipped).ok_or_else(||invalid("Skipped count overflow."))?;
        }
        Ok(())
    })?;
    Ok(stats)
}
#[cfg(any(target_os="android",target_os="linux"))]
#[repr(C)]
struct IoVec{iov_base:*mut std::ffi::c_void,iov_len:usize}
#[cfg(any(target_os="android",target_os="linux"))]
unsafe extern "C" {
    fn process_vm_readv(pid:i32,local_iov:*const IoVec,liovcnt:usize,remote_iov:*const IoVec,riovcnt:usize,flags:usize)->isize;
}
#[cfg(any(target_os="android",target_os="linux"))]
fn readv_batch(pid:i32,addrs:&[(u64,usize)])->Option<Vec<[u8;8]>>{
    if addrs.is_empty() || addrs.len()>128 {return None;}
    let mut out=vec![[0u8;8];addrs.len()];
    let mut local=Vec::with_capacity(addrs.len());
    let mut remote=Vec::with_capacity(addrs.len());
    let mut expected=0usize;
    for (i,&(addr,size)) in addrs.iter().enumerate(){
        if size==0 || size>8 {return None;}
        local.push(IoVec{iov_base:out[i].as_mut_ptr().cast(),iov_len:size});
        remote.push(IoVec{iov_base:addr as usize as *mut std::ffi::c_void,iov_len:size});
        expected+=size;
    }
    let got=unsafe{process_vm_readv(pid,local.as_ptr(),local.len(),remote.as_ptr(),remote.len(),0)};
    if got == expected as isize {Some(out)} else {None}
}
#[cfg(any(target_os="android",target_os="linux"))]
pub fn refine_stream_pid(pid:i32,mem:&crate::process_target::TargetMem,input:&mut impl Read,regions:&[(u64,u64)],readable:&[(u64,u64)],patterns:&[(u8,Vec<u8>)],compare:Compare,aligned:bool,mut sink:impl FnMut(&[Match])->io::Result<()>)->io::Result<StreamStats>{
    if compare.distance>0 || pid<=0 {
        let mut reader=FileAt{file:mem,pos:0};
        return refine_stream_in(&mut reader,input,regions,readable,patterns,compare,aligned,sink);
    }
    let mut joined:Vec<(u64,u64)>=Vec::new();for &(a,b)in readable{if let Some(last)=joined.last_mut(){if a<=last.1{last.1=last.1.max(b);continue;}}joined.push((a,b));}
    let mut n=[0;4];input.read_exact(&mut n)?;let count=if &n==b"DSQ2"{let mut n=[0;8];input.read_exact(&mut n)?;u64::from_le_bytes(n)}else{u32::from_le_bytes(n) as u64};
    let mut remaining=count;let mut stats=StreamStats::default();let original=parent();
    let mut reader=FileAt{file:mem,pos:0};
    let mut readv_ok=true;
    while remaining>0 {
        check_parent(original)?;let take=remaining.min(4096) as usize;let mut rows=Vec::with_capacity(take);
        for _ in 0..take {
            let mut address=[0;8];let mut kind=[0];let mut value=[0;8];
            input.read_exact(&mut address)?;input.read_exact(&mut kind)?;input.read_exact(&mut value)?;
            if kind[0]>=WIDTHS.len() as u8{return Err(invalid("Invalid candidate type."));}
            let row=Match{address:u64::from_le_bytes(address),kind:kind[0],value};
            let region=regions.partition_point(|&(_,end)|end<=row.address);
            let within=regions.get(region).is_some_and(|&(a,b)|row.address>=a&&row.address<b);
            if within&&(!aligned||row.address%alignment(row.kind)==0) {rows.push(row);}
        }
        // Scatter-gather via process_vm_readv for sparse batches; fall back to cached FileAt on dense or restricted targets.
        let sparse=rows.len()<=128 && rows.windows(2).all(|w|w[1].address.abs_diff(w[0].address)>4096);
        let mut handled=false;
        if readv_ok && sparse && !rows.is_empty() {
            let mut valid_reqs=Vec::with_capacity(rows.len());
            let mut valid_idx=Vec::with_capacity(rows.len());
            for (i,row) in rows.iter().enumerate() {
                let size=WIDTHS[row.kind as usize];
                let idx=joined.partition_point(|&(_,end)|end<=row.address);
                if joined.get(idx).is_some_and(|&(a,b)|row.address>=a&&row.address.checked_add(size as u64).is_some_and(|e|e<=b)){
                    valid_reqs.push((row.address,size));valid_idx.push(i);
                }else{stats.skipped+=size as u64;}
            }
            if valid_reqs.is_empty(){handled=true;}
            else if let Some(vals)=readv_batch(pid,&valid_reqs) {
                let mut kept=Vec::new();
                for (k,&ri) in valid_idx.iter().enumerate() {
                    let row=&rows[ri];let size=WIDTHS[row.kind as usize];let value=vals[k];
                    stats.read+=size as u64;
                    let keep=if compare.op>=11{advanced_refine(compare,row.kind,row.address,&value[..size],&row.value[..size],patterns)}else if (4..=7).contains(&compare.op){compare.matches(row.kind,row.address,&value[..size],&row.value[..size])}else{query_hit(compare,row.kind,row.address,&value[..size],patterns)};
                    if keep{kept.push(Match{address:row.address,kind:row.kind,value});}
                }
                sink(&kept)?;stats.count+=kept.len() as u64;handled=true;
            }else{readv_ok=false;}
        }
        if !handled {
            let batch=refine_query(&mut reader,&rows,patterns,&joined,compare)?;sink(&batch.rows)?;
            stats.read+=batch.read;stats.skipped+=batch.skipped;stats.count+=batch.rows.len() as u64;
        }
        remaining-=take as u64;
    }Ok(stats)
}
/// Consume old-format candidate input in fixed batches instead of loading the full baseline.
pub fn refine_stream(mem:&mut (impl Read+Seek),input:&mut impl Read,regions:&[(u64,u64)],patterns:&[(u8,Vec<u8>)],compare:Compare,aligned:bool,sink:impl FnMut(&[Match])->io::Result<()>)->io::Result<StreamStats>{
    refine_stream_in(mem,input,regions,regions,patterns,compare,aligned,sink)
}
pub fn refine_stream_in(mem:&mut (impl Read+Seek),input:&mut impl Read,regions:&[(u64,u64)],readable:&[(u64,u64)],patterns:&[(u8,Vec<u8>)],compare:Compare,aligned:bool,mut sink:impl FnMut(&[Match])->io::Result<()>)->io::Result<StreamStats>{
    let mut joined:Vec<(u64,u64)>=Vec::new();for &(a,b)in readable{if let Some(last)=joined.last_mut(){if a<=last.1{last.1=last.1.max(b);continue;}}joined.push((a,b));}
    let mut n=[0;4];input.read_exact(&mut n)?;let count=if &n==b"DSQ2"{let mut n=[0;8];input.read_exact(&mut n)?;u64::from_le_bytes(n)}else{u32::from_le_bytes(n) as u64};
    let mut remaining=count;let mut stats=StreamStats::default();let original=parent();
    while remaining>0 {
        check_parent(original)?;let take=remaining.min(4096) as usize;let mut rows=Vec::with_capacity(take);
        for _ in 0..take {
            let mut address=[0;8];let mut kind=[0];let mut value=[0;8];
            input.read_exact(&mut address)?;input.read_exact(&mut kind)?;input.read_exact(&mut value)?;
            if kind[0]>=WIDTHS.len() as u8{return Err(invalid("Invalid candidate type."));}
            let row=Match{address:u64::from_le_bytes(address),kind:kind[0],value};
            let region=regions.partition_point(|&(_,end)|end<=row.address);
            let within=regions.get(region).is_some_and(|&(a,b)|row.address>=a&&row.address<b);
            if within&&(!aligned||row.address%alignment(row.kind)==0) {rows.push(row);}
        }
        let batch=refine_query(mem,&rows,patterns,&joined,compare)?;sink(&batch.rows)?;
        stats.read+=batch.read;stats.skipped+=batch.skipped;stats.count+=batch.rows.len() as u64;remaining-=take as u64;
    }Ok(stats)
}
pub fn stream_rows(out:&mut impl Write,rows:&[Match])->io::Result<()> {
    for row in rows {out.write_all(&[row.kind])?;out.write_all(&row.address.to_le_bytes())?;out.write_all(&row.value)?;}Ok(())
}
pub fn stream_end(out:&mut impl Write,stats:&StreamStats)->io::Result<()> {
    out.write_all(&[255])?;out.write_all(&stats.read.to_le_bytes())?;out.write_all(&stats.skipped.to_le_bytes())?;out.write_all(&stats.count.to_le_bytes())?;Ok(())
}
#[cfg(test)] mod stream_tests {
 use super::*;
 #[test]fn streams_past_old_ceiling_and_keeps_chunk_boundaries(){
  let data=vec![7u8;2_100_017];let mut seen=0u64;let mut largest=0;
  let stats=first_stream(&mut io::Cursor::new(&data),&[(0,data.len() as u64)],&patterns("7","0").unwrap(),true,None,Compare::EXACT,|rows|{largest=largest.max(rows.len());for row in rows{assert_eq!(row.address,seen);seen+=1;}Ok(())}).unwrap();
  assert_eq!(stats.count,data.len() as u64);assert!(largest<=16*1024);
  let mut edge=vec![0u8;32778];edge[16382..16390].copy_from_slice(&1234567890123u64.to_le_bytes());
  let mut hits=Vec::new();first_stream(&mut io::Cursor::new(&edge),&[(0,edge.len() as u64)],&patterns("1234567890123","3").unwrap(),false,None,Compare::EXACT,|rows|{hits.extend(rows.iter().map(|r|r.address));Ok(())}).unwrap();assert_eq!(hits,vec![16382]);
 }
 #[test]fn stream_first_n_and_refine_preserve_typed_values(){
  let data=vec![7u8;100000];let patterns=patterns("7","0").unwrap();let mut rows=Vec::new();
  let stats=first_stream(&mut io::Cursor::new(&data),&[(0,data.len() as u64)],&patterns,true,Some(17001),Compare::EXACT,|batch|{rows.extend_from_slice(batch);Ok(())}).unwrap();assert_eq!(stats.count,17001);
  let report=Report{rows,read:stats.read,skipped:0};let mut encoded=Vec::new();write_report(&mut encoded,&report).unwrap();
  let mut changed=data;changed[4096]=8;let mut total=0;
  let stats=refine_stream(&mut io::Cursor::new(changed),&mut io::Cursor::new(&encoded[20..]),&[(0,100000)],&patterns,Compare::EXACT,true,|batch|{assert!(batch.iter().all(|r|r.address!=4096));total+=batch.len();Ok(())}).unwrap();assert_eq!(total,17000);assert_eq!(stats.count,17000);
 }
}
#[cfg(test)] mod gg_reference_tests {
 use super::*;
 struct Virtual{base:u64,offset:usize,data:Vec<u8>}
 impl Read for Virtual{fn read(&mut self,out:&mut[u8])->io::Result<usize>{if self.offset>self.data.len(){return Ok(0);}let n=out.len().min(self.data.len()-self.offset);out[..n].copy_from_slice(&self.data[self.offset..self.offset+n]);self.offset+=n;Ok(n)}}
 impl Seek for Virtual{fn seek(&mut self,pos:SeekFrom)->io::Result<u64>{match pos{SeekFrom::Start(at)=>{self.offset=usize::try_from(at.checked_sub(self.base).ok_or(io::ErrorKind::InvalidInput)?).map_err(|_|io::ErrorKind::InvalidInput)?;Ok(at)},_=>Err(io::ErrorKind::InvalidInput.into())}}}
 #[test]fn immutable_gg102_full_typed_candidate_sets(){
  let fixture=include_str!("../references/numeric/gg102-page-oracle.tsv");let mut base=0;let mut data=Vec::new();let mut end=4096;let mut tested=0;let mut differences=Vec::new();
  for line in fixture.lines(){let fields:Vec<_>=line.split('\t').collect();match fields[0]{
   "base"=>base=u64::from_str_radix(fields[1],16).unwrap(),
   "snapshot"=>data=fields[1].as_bytes().chunks_exact(2).map(|b|u8::from_str_radix(std::str::from_utf8(b).unwrap(),16).unwrap()).collect(),
   "end"=>end=fields[1].parse::<u64>().unwrap(),
   "case"=>{let query=fields[1];let kind=fields[2];let p=patterns(query,kind).unwrap();let op=fields[3].parse().unwrap();let compare=Compare{op,auto_float:auto_float_query(kind,query),..Compare::EXACT};let mut found=Vec::new();
    first_stream_in(&mut Virtual{base,offset:0,data:data.clone()},&[(base,base+end)],&[(base,base+data.len() as u64)],&p,true,None,compare,|rows|{found.extend(rows.iter().map(|r|(r.address-base,r.kind)));Ok(())}).unwrap();
    let expected:Vec<(u64,u8)>=if fields.get(4).is_none_or(|s|s.is_empty()){Vec::new()}else{fields[4].split(',').map(|s|{let(a,k)=s.split_once(':').unwrap();(u64::from_str_radix(a,16).unwrap(),k.parse().unwrap())}).collect()};
    if found!=expected{let extra:Vec<_>=found.iter().filter(|r|!expected.contains(r)).take(12).collect();let missing:Vec<_>=expected.iter().filter(|r|!found.contains(r)).take(12).collect();differences.push(format!("{query}/{kind}/op{op}: actual={} expected={} extra={extra:?} missing={missing:?}",found.len(),expected.len()));}tested+=1;
   },"refine"=>{
    let before_plan=numeric_plan(fields[1],fields[2],false,None).unwrap();let mask=before_plan.types;let p=before_plan.patterns;let cmp=Compare{auto_float:before_plan.auto_float,..Compare::EXACT};let mut before=Vec::new();
    first_stream_in(&mut Virtual{base,offset:0,data:data.clone()},&[(base,base+end)],&[(base,base+data.len()as u64)],&p,true,None,cmp,|batch|{before.extend_from_slice(batch);Ok(())}).unwrap();
    let mut input=b"DSQ2".to_vec();input.extend_from_slice(&(before.len()as u64).to_le_bytes());for row in before{input.extend_from_slice(&row.address.to_le_bytes());input.push(row.kind);input.extend_from_slice(&row.value);}
    let after_plan=numeric_plan(fields[3],fields[4],false,Some(mask)).unwrap();let after=after_plan.patterns;let cmp=Compare{auto_float:after_plan.auto_float,..Compare::EXACT};let mut found=Vec::new();
    refine_stream_in(&mut Virtual{base,offset:0,data:data.clone()},&mut io::Cursor::new(input),&[(base,base+end)],&[(base,base+data.len()as u64)],&after,cmp,true,|batch|{found.extend(batch.iter().map(|r|(r.address-base,r.kind)));Ok(())}).unwrap();
    let expected:Vec<(u64,u8)>=if fields.get(5).is_none_or(|v|v.is_empty()){Vec::new()}else{fields[5].split(',').map(|v|{let(a,k)=v.split_once(':').unwrap();(u64::from_str_radix(a,16).unwrap(),k.parse().unwrap())}).collect()};assert_eq!(found,expected,"Refinement {} -> {}",fields[1],fields[3]);tested+=1;
   },"reject"=>{assert!(patterns(fields[1],fields[2]).is_err(),"GG rejected {}/{}",fields[1],fields[2]);tested+=1;},_=>{}
  }}assert_eq!(tested,119);assert!(differences.is_empty(),"{}",differences.join("\n"));
 }
}
#[cfg(test)]mod numeric_regression_tests{
 use super::*;
 #[test]fn modern_refinement_count_is_64_bit_and_empty_is_valid(){
  let p=patterns("6","auto").unwrap();let regions=[(0,16)];
  let mut bytes=b"DSQ2".to_vec();bytes.extend_from_slice(&(1u64<<32).to_le_bytes());
  let result=refine_stream(&mut io::Cursor::new(vec![0;16]),&mut io::Cursor::new(bytes),&regions,&p,Compare::EXACT,true,|_|Ok(()));assert_eq!(result.unwrap_err().kind(),io::ErrorKind::UnexpectedEof);
  let mut bytes=b"DSQ2".to_vec();bytes.extend_from_slice(&0u64.to_le_bytes());let r=refine_stream(&mut io::Cursor::new(vec![0;16]),&mut io::Cursor::new(bytes),&regions,&p,Compare::EXACT,true,|_|Ok(())).unwrap();assert_eq!(r.count,0);
 }
 #[test]fn stream_failures_never_return_success_and_reads_stay_within_selected_maps(){
  let error=first_stream(&mut io::Cursor::new(vec![7;40000]),&[(0,40000)],&patterns("7","0").unwrap(),true,None,Compare::EXACT,|_|Err(io::Error::new(io::ErrorKind::StorageFull,"disk full"))).unwrap_err();assert_eq!(error.kind(),io::ErrorKind::StorageFull);
  struct Bounded{data:io::Cursor<Vec<u8>>,end:u64}
  impl Read for Bounded{fn read(&mut self,out:&mut[u8])->io::Result<usize>{assert!(self.data.position()+out.len()as u64<=self.end);self.data.read(out)}}
  impl Seek for Bounded{fn seek(&mut self,p:SeekFrom)->io::Result<u64>{self.data.seek(p)}}
  let mut mem=Bounded{data:io::Cursor::new(vec![0;16384]),end:16384};first_stream_in(&mut mem,&[(0,16384)],&[(0,16384)],&patterns("0","3").unwrap(),true,None,Compare::EXACT,|_|Ok(())).unwrap();
 }
 #[test]fn anchored_auto_ranges_equal_scalar_for_negative_positive_endian_and_alignment(){
  let mut state=99u64;let mut data=vec![0u8;16007];for b in &mut data{state=state.wrapping_mul(6364136223846793005).wrapping_add(1);*b=(state>>32)as u8;}
  for q in ["-100","-6","-1","0","1","6","100","16777216"]{for big in[false,true]{for aligned in[false,true]{
   let p=patterns_ordered(q,"auto",big).unwrap();let cmp=Compare{big_endian:big,auto_float:true,..Compare::EXACT};let mut actual=Vec::new();collect_query(&data,16000,0x1001,&p,aligned,&mut actual,cmp).unwrap();let mut expected=Vec::new();
   for at in 0..16000{for(kind,pattern)in&p{if(!aligned||(0x1001+at as u64)%alignment(*kind)==0)&&cmp.matches(*kind,0x1001+at as u64,&data[at..at+pattern.len()],pattern){expected.push((0x1001+at as u64,*kind));}}}
   assert_eq!(actual.iter().map(|r|(r.address,r.kind)).collect::<Vec<_>>(),expected);
  }}}
 }
}
#[cfg(test)]mod fast_scan_filter_tests{
 use super::*;
 struct Virtual{base:u64,pos:usize,data:Vec<u8>}
 impl Read for Virtual{fn read(&mut self,out:&mut[u8])->io::Result<usize>{let n=out.len().min(self.data.len().saturating_sub(self.pos));out[..n].copy_from_slice(&self.data[self.pos..self.pos+n]);self.pos+=n;Ok(n)}}
 impl Seek for Virtual{fn seek(&mut self,p:SeekFrom)->io::Result<u64>{match p{SeekFrom::Start(a)=>{self.pos=usize::try_from(a.checked_sub(self.base).ok_or(io::ErrorKind::InvalidInput)?).map_err(|_|io::ErrorKind::InvalidInput)?;Ok(a)},_=>Err(io::ErrorKind::InvalidInput.into())}}}
 #[test]fn address_fast_modes_filter_before_result_limit(){let patterns=patterns("1","0").unwrap();let run=|align,last|{let mut found=Vec::new();let mut mem=Virtual{base:0x1000,pos:0,data:vec![1;16]};first_stream_in_filtered(&mut mem,&[(0x1000,0x1010)],&[(0x1000,0x1010)],&patterns,true,Some(1),Compare::EXACT,align,last,|rows|{found.extend(rows.iter().map(|r|r.address));Ok(())}).unwrap();found};assert_eq!(run(0,Some("a")),vec![0x100a]);assert_eq!(run(3,None),vec![0x1002]);}
}
pub const TYPE_FLAGS:[u8;7]=[1,2,4,32,16,64,8];
pub struct NumericPlan{pub patterns:Vec<(u8,Vec<u8>)>,pub types:u8,pub auto_float:bool}
/// GG intersects the requested type with its current search mask before parsing.
/// In the mixed Float|Double state (80), integer tokens are raw double bits;
/// explicit Float/Double modes instead perform the usual numeric conversion.
pub fn numeric_plan(text:&str,kind:&str,big:bool,previous:Option<u8>)->io::Result<NumericPlan>{
    let requested=if kind=="auto"{127}else{*TYPE_FLAGS.get(kind.parse::<usize>().map_err(|_|invalid("Invalid type"))?).ok_or_else(||invalid("Invalid type"))?};
    let effective=requested&previous.unwrap_or(127);
    if effective==0{return Err(invalid("No compatible search types remain."));}
    let single=TYPE_FLAGS.iter().position(|&flag|flag==effective);
    let mut patterns=if let Some(k)=single{patterns_ordered(text,&k.to_string(),big)?}
    else if effective==80&&!text.contains(':')&&text.parse::<i128>().is_ok(){
        let bits=text.parse::<i128>().unwrap()as u64;let value=f64::from_bits(bits);let mut p=Vec::new();
        // Nonfinite mixed-state internal values cannot compare equal to finite values.
        for(kind,mut bytes)in[(4,(value as f32).to_le_bytes().to_vec()),(5,bits.to_le_bytes().to_vec())]{if big{bytes.reverse();}p.push((kind,bytes));}p
    }else{patterns_ordered(text,"auto",big)?};
    patterns.retain(|(k,_)|TYPE_FLAGS[*k as usize]&effective!=0);
    let types=if effective==80{80}else{patterns.iter().fold(0,|mask,(k,_)|mask|TYPE_FLAGS[*k as usize])};
    if types==0{return Err(invalid("Value does not fit the remaining search types."));}
    let auto_float=kind=="auto"&&(effective&47)!=0&&auto_float_query(kind,text);
    Ok(NumericPlan{patterns,types,auto_float})
}

// Delta arithmetic is widened before subtraction; signed end-point transitions
// must not wrap in the candidate's storage width.
fn advanced_refine(c:Compare,kind:u8,address:u64,raw:&[u8],before:&[u8],patterns:&[(u8,Vec<u8>)])->bool{
 let bounds:Vec<_>=patterns.iter().filter(|(k,_)|*k==kind).map(|(_,p)|p.as_slice()).collect();if bounds.is_empty(){return false;}
 let bits=|b:&[u8]|{let mut v=[0;8];for i in 0..b.len(){v[i]=b[c.at(kind,b.len(),i)];}u64::from_le_bytes(v)};
 if c.op==13{return bits(raw)^bits(before)==bits(bounds[0]);}
 let numeric=|b:&[u8]|{let mut v=bits(b)^c.key;if kind==6{v^=address&0xffffffff;}v};
 let wanted=|b:&[u8]|bits(b)^c.key;
 let inside=if matches!(kind,4|5){let float=|v:u64|if kind==4{f32::from_bits(v as u32)as f64}else{f64::from_bits(v)};
  let a=float(numeric(raw));let b=float(numeric(before));let delta=if kind==4{((a as f32)-(b as f32))as f64}else{a-b};let lo=float(wanted(bounds[0]));let hi=float(wanted(*bounds.get(1).unwrap_or(&bounds[0])));
  if !delta.is_finite()||!lo.is_finite()||!hi.is_finite(){return false;}if c.op==14{return delta>lo;}if c.op==15{return delta<lo;}if c.op==12&&bounds.len()>1{return delta<=lo||delta>=hi;}delta>=lo&&delta<=hi
 }else{let signed=|v:u64|{let shift=64-raw.len()*8;((v<<shift)as i64>>shift)as i128};let delta=signed(numeric(raw))-signed(numeric(before));let lo=signed(wanted(bounds[0]));let hi=signed(wanted(*bounds.get(1).unwrap_or(&bounds[0])));if c.op==14{return delta>lo;}if c.op==15{return delta<lo;}if c.op==12&&bounds.len()>1{return delta<=lo||delta>=hi;}delta>=lo&&delta<=hi};
 if c.op==12{!inside}else{inside}
}


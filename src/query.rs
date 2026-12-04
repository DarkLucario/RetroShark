use crate::{local_tools::MaskedBytes, mixed_group::MixedGroup};
use mlua::{Lua, Value};
use std::borrow::Cow;

pub const LABELS: [&str; 11] = ["Signed integer", "Decimal float", "UTF-8 text", "Mixed group", "UTF-16LE text", "Masked hex", "Pointer to offset", "Infer fixed XOR key", "RetroShark query", "Mixed hex / text", "Auto numeric"];
pub const HINTS: [&str; 11] = ["Decimal, hex suffix h/r, or = arithmetic expression", "Decimal or = arithmetic expression", "Case-sensitive Unicode text", "Example: 7B;2W::300", "Case-sensitive UTF-16 little endian", "Example: A? ?? 0F", "Destination + maximum offset (hex), e.g. 80+10", "Scan a known plaintext, edit the data, then refine with its new plaintext", "Use :text, ;text, h bytes, Q mixed bytes/text, typed numbers, ranges or groups", "Hex bytes and quoted text", "Search Byte, Word, Dword, Qword, Float and Double together"];

pub fn number(text: &str, width: u8) -> Result<Cow<'_, str>, &'static str> {
    let text = text.trim();
    if let Some(expr) = text.strip_prefix('=') {
        if expr.is_empty() || expr.len() > 192 || !expr.bytes().all(|b| b.is_ascii_digit() ||
            b"abcdefABCDEFxX.eE +-*/%^()&|~<>".contains(&b)) || expr.contains("--") {
            return Err("Use a numeric arithmetic or bitwise expression after =.");
        }
        let lua = Lua::new();
        let value: Value = lua.load(format!("return ({expr})")).set_environment(lua.create_table().map_err(|_| "Formula error.")?)
            .eval().map_err(|_| "Invalid arithmetic expression.")?;
        return match value {
            Value::Integer(n) => Ok(Cow::Owned(n.to_string())),
            Value::Number(n) if n.is_finite() => Ok(Cow::Owned(n.to_string())),
            _ => Err("Formula must produce a finite number."),
        };
    }
    if let Some(raw) = text.strip_suffix('h').or_else(|| text.strip_suffix('r')) {
        let mut bits = u64::from_str_radix(raw.trim(), 16).map_err(|_| "Invalid hex value.")?;
        if width < 64 && bits >= 1u64 << width { return Err("Hex value exceeds selected width."); }
        if text.ends_with('r') { bits = bits.swap_bytes() >> (64-width); }
        return Ok(Cow::Owned(bits.to_string()));
    }
    Ok(Cow::Borrowed(text))
}

fn mixed_text(text:&str)->Result<Vec<u8>, &'static str> {
    let mut result=Vec::new();
    let mut input=text.chars().peekable();
    while let Some(ch)=input.next() {
        if ch.is_ascii_whitespace() {continue;}
        if ch==char::from(39) || ch=='"' {
            let mut literal=String::new();
            loop {
                let c=input.next().ok_or("Close the quoted text.")?;
                if c==ch {break;}
                literal.push(c);
            }
            if ch=='"' {result.extend(literal.encode_utf16().flat_map(u16::to_le_bytes));}
            else {result.extend(literal.bytes());}
        } else {
            let a=ch.to_digit(16).ok_or("Use hex byte pairs or quoted text.")?;
            let b=input.next().and_then(|ch|ch.to_digit(16)).ok_or("Use two digits per hex byte.")?;
            result.push((16*a+b) as u8);
        }
    }
    if result.is_empty() {return Err("Enter bytes or quoted text.");}
    Ok(result)
}

fn suffix(text:&str)->Option<(usize,u8)> {
    match text.chars().last()? {
        'B'=>Some((0,8)), 'W'=>Some((0,16)), 'D'=>Some((0,32)), 'Q'=>Some((0,64)),
        'F'=>Some((1,32)), 'E'=>Some((1,64)), _=>None,
    }
}
pub struct Hits {
    pub offsets: Vec<u32>,
    pub types: Option<Vec<(usize,u8)>>,
    snapshot: std::sync::Arc<[u8]>,
    xor_observation: Option<std::sync::Arc<[u8]>>,
    span: usize,
    pub kind: usize,
    pub width: u8,
    plain: u64,
}
impl Hits {
    fn clone_for_type(&self,kind:usize,width:u8)->Self {
        let offsets=self.offsets.iter().zip(self.types.as_ref().unwrap()).filter_map(|(&at,&t)|(t==(kind,width)).then_some(at)).collect();
        Self{offsets,types:None,snapshot:self.snapshot.clone(),xor_observation:None,span:usize::from(width/8),kind,width,plain:0}
    }
    pub fn row_type(&self,index:usize)->(usize,u8){self.types.as_ref().map_or((self.kind,self.width),|t|t[index])}
    pub fn row_label(&self,index:usize,base:u64)->String {
        let (kind,width)=self.row_type(index);
        let at=self.offsets[index] as usize;
        let name=if kind==1 {if width==32 {"Float"}else{"Double"}}else {match width{8=>"Byte",16=>"Word",32=>"Dword",_=>"Qword"}};
        let value=if matches!(kind,0|1|6|7|10) {
            let mut raw=[0;8];let n=usize::from(width/8);
            raw[..n].copy_from_slice(&self.snapshot[at..at+n]);
            let bits=u64::from_le_bytes(raw);
            if kind==1 {if width==32 {(f32::from_bits(bits as u32)).to_string()}else{f64::from_bits(bits).to_string()}}
            else {bits.to_string()}
        }else{"match".into()};
        format!("0x{:X}   {}   {}",base+at as u64,value,name)
    }

    pub fn compare(&self,data:&[u8],changed:bool,mut canceled:impl FnMut()->bool)->Result<Self,&'static str> {
        if self.snapshot.len()!=data.len() {return Err("The buffer size changed. Start a new scan.");}
        let mut offsets=Vec::new();
        let mut types=self.types.as_ref().map(|_|Vec::new());
        for (i,&offset) in self.offsets.iter().enumerate() {
            if i%256==0 && canceled() {return Err("Search canceled.");}
            let start=offset as usize;
            let end=start+self.types.as_ref().map_or(self.span,|t|usize::from(t[i].1/8));
            if (self.snapshot[start..end]!=data[start..end])==changed {offsets.push(offset);if let Some(t)=types.as_mut(){t.push(self.types.as_ref().unwrap()[i]);}}
        }
        Ok(Self{offsets,types,snapshot:data.into(),xor_observation:self.xor_observation.clone(),span:self.span,kind:self.kind,width:self.width,plain:self.plain})
    }
}

pub fn run(kind: usize, width: u8, text: &str, data: &[u8], previous: Option<&Hits>,
           mut canceled: impl FnMut() -> bool) -> Result<Hits, &'static str> {
    run_inner(kind,width,text,data,previous,&mut canceled)
}
fn run_inner(kind:usize,width:u8,text:&str,data:&[u8],previous:Option<&Hits>,mut canceled:&mut dyn FnMut()->bool)->Result<Hits,&'static str> {
    if kind==10 {
        if previous.is_some_and(|p|p.types.is_none()){return Err("Start an Auto scan first.");}
        let mut rows=Vec::new();
        for (k,w) in [(0,8),(0,16),(0,32),(0,64),(1,32),(1,64)] {
            let prev=previous.map(|p| {
                let mut subset=p.clone_for_type(k,w);subset.types=None;subset
            });
            match run_inner(k,w,text,data,prev.as_ref(),canceled) {
                Ok(hits)=>rows.extend(hits.offsets.into_iter().map(|at|(at,k,w))),
                Err("Search canceled.")=>return Err("Search canceled."),
                Err(_) => {}
            }
        }
        // Validate the expression even if every individual type rejects it.
        number(text,64)?.parse::<f64>().ok().filter(|v|v.is_finite()).ok_or("Enter a finite numeric value.")?;
        rows.sort_unstable();
        let offsets=rows.iter().map(|r|r.0).collect();
        let types=Some(rows.iter().map(|r|(r.1,r.2)).collect());
        return Ok(Hits{offsets,types,snapshot:data.into(),xor_observation:None,span:1,kind,width,plain:0});
    }
    let (kind,width,text) = if kind==8 {
        let input=text.trim_start();
        if let Some(t)=input.strip_prefix(':') {(2,width,t)}
        else if let Some(t)=input.strip_prefix(';') {(4,width,t)}
        else if let Some(t)=input.strip_prefix('h') {(5,width,t)}
        else if let Some(t)=input.strip_prefix('Q') {(9,width,t)}
        else if input.contains(';') {(3,width,input)}
        else if let Some((k,w))=suffix(input) {(k,w,&input[..input.len()-1])}
        else {(0,width,input)}
    } else {(kind,width,text)};
    let size = usize::from(width / 8);
    if ![1,2,4,8].contains(&size) { return Err("Choose a supported width."); }
    let mut bytes = Vec::new();
    let mut mask = None;
    let mut group = None;
    let mut pointer = None;
    let mut plain = 0;
    let mut range=None;
    let required = match kind {
        0|1 if !text.trim_start().starts_with('=') && text.contains('~') => {
            let outside=text.contains("~~");
            let (a,b)=text.split_once(if outside {"~~"} else {"~"}).ok_or("Invalid range.")?;
            let parse=|t:&str| {
                let t=if suffix(t).is_some() {&t[..t.len()-1]} else {t};
                let k=if kind==0 {crate::byte_scan::Kind::Signed} else {crate::byte_scan::Kind::Float};
                k.parse(width,&number(t,width)?,false)
            };
            let low=parse(a)?;let high=parse(b)?;
            if low>high {return Err("The lower bound exceeds the upper bound.");}
            range=Some((low,high,outside));size
        }
        9 => {bytes=mixed_text(text)?;bytes.len()}
        0 | 7 => {
            let value = number(text,width)?.parse::<i128>().map_err(|_| "Invalid integer.")?;
            let raw = kind == 7 || text.trim_end().ends_with(['h','r']);
            let max = if raw {1i128 << width} else {1i128 << (width-1)};
            if value < -(1i128 << (width-1)) || value >= max { return Err("Value exceeds width."); }
            plain = value as u64;
            bytes.extend_from_slice(&plain.to_le_bytes()[..size]); size
        }
        1 => {
            let value = number(text,width)?;
            if width == 32 { bytes.extend(value.parse::<f32>().ok().filter(|v|v.is_finite()).ok_or("Invalid float.")?.to_le_bytes()); }
            else if width == 64 { bytes.extend(value.parse::<f64>().ok().filter(|v|v.is_finite()).ok_or("Invalid double.")?.to_le_bytes()); }
            else { return Err("Choose 32 or 64 bits."); }
            size
        }
        2 | 4 => {
            if text.is_empty() { return Err("Enter text to search for."); }
            bytes = if kind == 2 { text.as_bytes().to_vec() } else { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
            bytes.len()
        }
        3 => { group = Some(MixedGroup::parse(text)?); group.as_ref().unwrap().min_width() }
        5 => { mask = Some(MaskedBytes::parse(text)?); mask.as_ref().unwrap().len() }
        6 => {
            let (dest, limit) = text.split_once('+').unwrap_or((text,"0"));
            let dest = crate::local_tools::hex(dest)?;
            if dest >= data.len() { return Err("Destination is outside the buffer."); }
            pointer = Some((dest.saturating_sub(crate::local_tools::hex(limit)?),dest)); size
        }
        _ => return Err("Unknown search type.")
    };
    let old = previous.filter(|p|p.kind==7);
    if kind == 7 && previous.is_some() && old.is_none_or(|p|p.snapshot.len()!=data.len() || p.width!=width) {
        return Err("Start a new XOR scan for this width.");
    }
    let indexed = group.as_ref().map(|g| g.index(data,&mut canceled)).transpose()?;
    let count = previous.map_or_else(|| data.len().checked_sub(required).map_or(0,|last|last+1), |p|p.offsets.len());
    let mut offsets = Vec::new();
    for i in 0..count {
        if i % 256 == 0 && canceled() { return Err("Search canceled."); }
        let at = previous.map_or(i, |p|p.offsets[i] as usize);
        let Some(field) = data.get(at..at+required) else { continue; };
        let matched = if let Some((low,high,outside))=range {
                use crate::byte_scan::Number;
                let mut raw=[0;8];raw[..size].copy_from_slice(field);
                let bits=u64::from_le_bytes(raw);
                let value=if kind==0 {Number::Signed(((bits<<(64-width)) as i64)>>(64-width))}
                    else if width==32 {Number::Float(f32::from_bits(bits as u32) as f64)}
                    else {Number::Float(f64::from_bits(bits))};
                value.partial_cmp(&low).is_some() && ((low<=value && value<=high)^outside)
            } else if let Some(group) = &indexed { group.matches(at) }
            else if let Some(mask) = &mask { mask.matches(field) }
            else if let Some((low,high)) = pointer {
                let mut raw = [0;8]; raw[..size].copy_from_slice(field);
                let value = u64::from_le_bytes(raw); (low as u64..=high as u64).contains(&value)
            } else if kind == 7 {
                old.is_none_or(|p| {
                    let delta = (p.plain ^ plain).to_le_bytes();
                    (0..size).all(|j| p.xor_observation.as_ref().unwrap()[at+j] ^ field[j] == delta[j])
                })
            } else { field == bytes };
        if matched { offsets.push(at as u32); }
    }
    let snapshot:std::sync::Arc<[u8]>=data.into();
    let xor_observation=(kind==7).then(||snapshot.clone());
    Ok(Hits { offsets,types:None,snapshot,xor_observation, span:required,kind,width,plain })
}

pub fn lua_string(text: &str) -> String {
    let mut result = String::from("\"");
    for b in text.bytes() {
        use std::fmt::Write;
        let _ = write!(result,"\\{b:03}");
    }
    result.push('"');
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scan(k:usize,w:u8,t:&str,b:&[u8],prev:Option<&Hits>)->Hits {run(k,w,t,b,prev,||false).unwrap()}
    #[test]
    fn auto_refinement_preserves_types_at_the_same_address() {
        let mut bytes=vec![0;64];
        bytes[24]=7;bytes[8]=7;
        let first=scan(10,32,"7",&bytes,None);
        assert!(first.offsets.iter().filter(|&&at|at==24).count()>=4);
        bytes[24]=6;bytes[8]=9;
        let next=scan(10,32,"6",&bytes,Some(&first));
        assert!(next.offsets.iter().all(|&at|at==24));
        assert_eq!(next.types.as_ref().unwrap().len(),next.offsets.len());
        bytes[24]=5;
        let last=scan(10,32,"5",&bytes,Some(&next));
        assert_eq!(last.offsets,next.offsets);
        bytes[24]=4;
        let fourth=scan(10,32,"4",&bytes,Some(&last));
        bytes[24]=3;
        let third=scan(10,32,"3",&bytes,Some(&fourth));
        assert_eq!(third.offsets,last.offsets);
        assert!(last.row_label(0,0x1000).contains("0x1018"));
    }
    #[test]
    fn whole_file_unicode_masks_and_pointers() {
        let mut bytes=vec![0;1_048_576];
        let at=bytes.len()-8;
        bytes[at..at+4].copy_from_slice("🐟".as_bytes());
        let tail:Vec<_>="🐟".encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes[at+4..].copy_from_slice(&tail);
        assert_eq!(scan(2,8,"🐟",&bytes,None).offsets,[at as u32]);
        let hits=scan(4,8,"🐟",&bytes,None);
        assert_eq!(hits.offsets,[(at+4) as u32]);
        assert_eq!(scan(5,8,"3? D8 ?? DC",&bytes,Some(&hits)).offsets,hits.offsets);
        bytes[at+4]=0;
        assert_eq!(hits.compare(&bytes,true,||false).unwrap().offsets,hits.offsets);
        assert!(hits.compare(&bytes,false,||false).unwrap().offsets.is_empty());
        assert!(scan(4,8,"🐟",&bytes,Some(&hits)).offsets.is_empty());
        bytes[9000..9004].copy_from_slice(&0x1240u32.to_le_bytes());
        assert!(scan(6,32,"1245+5",&bytes,None).offsets.contains(&9000));
        assert!(!scan(6,32,"1245+4",&bytes,None).offsets.contains(&9000));
    }

    #[test]
    fn unknown_xor_key_requires_consistent_observations() {
        let first=scan(7,8,"27",&[42,27^93,7],None);
        let next=scan(7,8,"31",&[42,31^93,7],Some(&first));
        assert_eq!(next.offsets,[1]);
        let changed=first.compare(&[42,31^93,7],true,||false).unwrap();
        assert_eq!(scan(7,8,"31",&[42,31^93,7],Some(&changed)).offsets,[1]);
        assert_eq!(scan(7,8,"10",&[42,10^93,8],Some(&next)).offsets,[1]);
    }

    #[test]
    fn indexed_groups_formulas_and_reverse_hex() {
        assert_eq!(number("=2 + 2 * 3",32).unwrap(),"8");
        assert_eq!(number("= (7 << 4) | 2",32).unwrap(),"114");
        assert!(number("= 1/0",32).is_err());
        assert!(number("= os.time()",32).is_err());
        assert_eq!(scan(8,32,"Q 01 'A' \"B\" FF",&[1,65,66,0,255],None).offsets,[0]);
        assert_eq!(scan(8,32,";Hi",&[72,0,105,0],None).offsets,[0]);
        assert_eq!(scan(8,32,"2B~~7B",&[1,4,8],None).offsets,[0,2]);
        assert_eq!(scan(0,16,"1234r",&[0x12,0x34],None).offsets,[0]);
        let mut data=vec![0;32769];data[32000]=11;data[32299]=7;
        assert_eq!(scan(3,8,"7B;11B:300",&data,None).offsets,[32000]);
        assert!(scan(3,8,"7B;11B::300",&data,None).offsets.is_empty());
        assert_eq!(scan(3,8,"10B~12B;6B~~6B::300",&[11,7],None).offsets,[0]);
    }
}

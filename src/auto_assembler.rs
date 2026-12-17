//! Cheat Engine Auto Assembler ([ENABLE] / [DISABLE], aobscan, alloc, label, db/dd/dq, instructions).

use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AaPatch {
    pub address: u64,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AaPlan {
    pub enable: Vec<AaPatch>,
    pub disable: Vec<AaPatch>,
}

pub fn compile_auto_assembler(
    script: &str,
    arch: usize,
    aob_resolver: &mut dyn FnMut(Option<&str>, &str) -> Option<u64>,
    alloc_resolver: &mut dyn FnMut(&str, usize, Option<u64>) -> Option<u64>,
) -> Result<AaPlan, String> {
    let mut enable_lines = Vec::new();
    let mut disable_lines = Vec::new();
    let mut section = 0u8; // 0=none, 1=enable, 2=disable

    for raw in script.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let low = line.to_ascii_lowercase();
        if low == "[enable]" {
            section = 1;
            continue;
        }
        if low == "[disable]" {
            section = 2;
            continue;
        }
        match section {
            1 => enable_lines.push(line.to_string()),
            2 => disable_lines.push(line.to_string()),
            _ => enable_lines.push(line.to_string()),
        }
    }

    let mut symbols: HashMap<String, u64> = HashMap::new();
    let enable = assemble_section(&enable_lines, arch, &mut symbols, aob_resolver, alloc_resolver)?;
    let disable = assemble_section(&disable_lines, arch, &mut symbols, aob_resolver, alloc_resolver)?;
    Ok(AaPlan { enable, disable })
}

fn assemble_section(
    lines: &[String],
    arch: usize,
    symbols: &mut HashMap<String, u64>,
    aob_resolver: &mut dyn FnMut(Option<&str>, &str) -> Option<u64>,
    alloc_resolver: &mut dyn FnMut(&str, usize, Option<u64>) -> Option<u64>,
) -> Result<Vec<AaPatch>, String> {
    let mut patches = Vec::new();
    let mut cursor: Option<u64> = None;

    for line in lines {
        let low = line.to_ascii_lowercase();
        if let Some(inner) = strip_call(&low, line, "aobscan(") {
            let (name, pat) = inner.split_once(',').ok_or("aobscan expects (name, pattern)")?;
            let addr = aob_resolver(None,pat.trim()).ok_or_else(|| format!("aobscan failed for '{}'", name.trim()))?;
            symbols.insert(name.trim().to_string(), addr);
            continue;
        }
        if let Some(inner) = strip_call(&low, line, "aobscanmodule(") {
            let parts: Vec<&str> = inner.splitn(3, ',').collect();
            if parts.len() != 3 {
                return Err("aobscanmodule expects (name, module, pattern)".into());
            }
            let addr = aob_resolver(Some(parts[1].trim()),parts[2].trim()).ok_or_else(|| format!("aobscanmodule failed for '{}'", parts[0].trim()))?;
            symbols.insert(parts[0].trim().to_string(), addr);
            continue;
        }
        if let Some(inner) = strip_call(&low, line, "alloc(") {
            let mut parts=inner.split(',');let name=parts.next().ok_or("alloc expects (name, size)")?.trim();let size_s=parts.next().ok_or("alloc expects (name, size)")?;
            let size = usize::try_from(parse_num(size_s.trim())?).map_err(|_|"alloc size is too large")?;
            let near=parts.next().map(str::trim).map(|s|symbols.get(s).copied().map(Ok).unwrap_or_else(||parse_num(s))).transpose()?;
            if parts.next().is_some(){return Err("alloc accepts at most name, size, and near address".into());}
            let addr = alloc_resolver(name, size, near).ok_or_else(|| format!("alloc failed for '{}'", name))?;
            symbols.insert(name.to_string(), addr);
            continue;
        }
        if strip_call(&low, line, "dealloc(").is_some() || strip_call(&low, line, "label(").is_some() {
            continue;
        }
        if let Some(target) = line.strip_suffix(':') {
            let key = target.trim();
            let addr = if let Some(&sym) = symbols.get(key) {
                sym
            } else {
                parse_num(key)?
            };
            cursor = Some(addr);
            continue;
        }

        let at = cursor.ok_or_else(|| format!("No active address before '{line}'"))?;
        let bytes = if let Some(rest) = low.strip_prefix("db ") {
            let mut out = Vec::new();
            for tok in rest.split(|c: char| c.is_whitespace() || c == ',').filter(|s| !s.is_empty()) {
                out.push(u8::from_str_radix(tok.trim_start_matches("0x"), 16).map_err(|_| format!("Invalid db byte '{tok}'"))?);
            }
            out
        } else if let Some(rest) = low.strip_prefix("dd ") {
            let v = parse_num(rest.trim())? as u32;
            v.to_le_bytes().to_vec()
        } else if let Some(rest) = low.strip_prefix("dq ") {
            let v = parse_num(rest.trim())?;
            v.to_le_bytes().to_vec()
        } else {
            // Substitute known symbols in instruction operands (e.g. b myAlloc)
            let mut resolved = line.to_string();
            for (k, &v) in symbols.iter() {
                if resolved.contains(k) {
                    resolved = resolved.replace(k, &format!("0x{v:X}"));
                }
            }
            crate::assembler::assemble(arch, at, &resolved)?
        };
        cursor = Some(at + bytes.len() as u64);
        patches.push(AaPatch { address: at, bytes });
    }
    Ok(patches)
}

fn strip_call<'a>(low: &str, orig: &'a str, prefix: &str) -> Option<&'a str> {
    if low.starts_with(prefix) && orig.ends_with(')') {
        Some(&orig[prefix.len()..orig.len() - 1])
    } else {
        None
    }
}

fn parse_num(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).map_err(|_| format!("Invalid hex '{t}'"))
    } else {
        u64::from_str_radix(t, 16).or_else(|_| t.parse::<u64>()).map_err(|_| format!("Invalid number '{t}'"))
    }
}

pub fn parse_aob(text:&str)->Result<Vec<(u8,u8)>,String>{
    let mut out=Vec::new();
    for token in text.split_whitespace(){
        if out.len()>=64{return Err("AoB patterns are limited to 64 bytes.".into());}
        if token.len()!=2{return Err(format!("Invalid AoB byte '{token}'."));}
        let mut value=0u8;let mut mask=0u8;
        for (i,c) in token.bytes().enumerate(){let shift=if i==0{4}else{0};if c==b'?' {continue;}let n=(c as char).to_digit(16).ok_or_else(||format!("Invalid AoB nibble '{token}'."))? as u8;value|=n<<shift;mask|=0xf<<shift;}
        out.push((value,mask));
    }
    if out.is_empty()||out.iter().all(|x|x.1==0){return Err("AoB needs at least one fixed nibble.".into());}Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_enable_and_disable_auto_assembler_script() {
        let script = r#"
[ENABLE]
aobscan(hpHit, 1F 20 03 D5)
alloc(cave, 64)
hpHit:
nop
cave:
mov w0, #99

[DISABLE]
hpHit:
db 1F 20 03 D5
dealloc(cave)
"#;
        let plan = compile_auto_assembler(
            script,
            0,
            &mut |_,_| Some(0x1000),
            &mut |_, _, _| Some(0x8000),
        )
        .unwrap();

        assert_eq!(plan.enable.len(), 2);
        assert_eq!(plan.enable[0], AaPatch { address: 0x1000, bytes: vec![0x1F, 0x20, 0x03, 0xD5] });
        assert_eq!(plan.enable[1].address, 0x8000);
        assert_eq!(plan.disable, vec![AaPatch { address: 0x1000, bytes: vec![0x1F, 0x20, 0x03, 0xD5] }]);
    }
}

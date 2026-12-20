#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub address: i64,
    pub pointer_base: String,
    pub pointer_width: i32,
    pub pointer_offsets: Vec<i64>,
    pub value: Vec<u8>,
}

pub fn generate_lua(title: &str, entries: &[Entry]) -> String {
    let mut out = String::new();
    out.push_str("-- ");
    out.push_str(&lua(&title.replace(['\n', '\r'], " ")));
    out.push_str(" Cheat Engine trainer\n");
    out.push_str("-- Call trainerEnable() to apply saved values and trainerDisable() to restore the bytes captured at activation.\n");
    out.push_str("local trainerEntries = {\n");
    for e in entries {
        let base = if !e.pointer_offsets.is_empty() && !e.pointer_base.is_empty() {
            e.pointer_base.clone()
        } else {
            format!("0x{:x}", e.address as u64)
        };
        let width = if e.pointer_width == 4 { 4 } else { 8 };
        out.push_str("  {name=\"");
        out.push_str(&lua(&e.name));
        out.push_str("\", base=\"");
        out.push_str(&lua(&base));
        out.push_str(&format!("\", width={width}, offsets={{"));
        for (i, off) in e.pointer_offsets.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&off.to_string());
        }
        out.push_str("}, enable=");
        out.push_str(&bytes(&e.value));
        out.push_str("},\n");
    }
    out.push_str(TRAINER_RUNTIME);
    out
}

fn bytes(raw: &[u8]) -> String {
    let mut out = String::from("{");
    for (i, b) in raw.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&b.to_string());
    }
    out.push('}');
    out
}

fn lua(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match u32::from(ch) {
            0x5c => out.push_str("\\\\"),
            0x22 => out.push_str("\\\""),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            c if c < 32 || c == 127 => out.push_str(&format!("\\{c:03}")),
            _ => out.push(ch),
        }
    }
    out
}

const TRAINER_RUNTIME: &str = "\
}

local function trainerAddress(entry)
  local address = getAddressSafe(entry.base)
  if not address or address == 0 then error('Address not found: ' .. entry.base) end
  for _, offset in ipairs(entry.offsets) do
    local pointer
    if entry.width == 4 then
      pointer = readInteger(address)
      if pointer and pointer < 0 then pointer = pointer + 4294967296 end
    else
      pointer = readQword(address)
    end
    if not pointer or pointer == 0 then error('Pointer resolution failed: ' .. entry.name) end
    address = pointer + offset
  end
  return address
end

local function trainerRead(address, count, name)
  local bytes = readBytes(address, count, true)
  if type(bytes) ~= 'table' or #bytes ~= count then error('Could not read original bytes: ' .. name) end
  return bytes
end

local function trainerEqual(a, b)
  if #a ~= #b then return false end
  for i = 1, #a do if a[i] ~= b[i] then return false end end
  return true
end

local function trainerWrite(address, bytes, name)
  writeBytes(address, bytes)
  local after = trainerRead(address, #bytes, name)
  if not trainerEqual(after, bytes) then error('Write verification failed: ' .. name) end
end

function trainerEnable()
  local pending = {}
  for _, entry in ipairs(trainerEntries) do
    if #entry.enable > 0 then
      if entry.original then error('Trainer is already enabled: ' .. entry.name) end
      local address = trainerAddress(entry)
      local original = trainerRead(address, #entry.enable, entry.name)
      pending[#pending + 1] = {entry=entry, address=address, original=original}
    end
  end
  local attempted = {}
  for _, item in ipairs(pending) do
    attempted[#attempted + 1] = item
    local ok, err = pcall(trainerWrite, item.address, item.entry.enable, item.entry.name)
    if not ok then
      for i = #attempted, 1, -1 do
        local rollback = attempted[i]
        local restored = pcall(trainerWrite, rollback.address, rollback.original, rollback.entry.name)
        if restored then rollback.entry.original = nil; rollback.entry.appliedAddress = nil else rollback.entry.original = rollback.original; rollback.entry.appliedAddress = rollback.address end
      end
      error(err)
    end
    item.entry.original = item.original
    item.entry.appliedAddress = item.address
  end
end

function trainerDisable()
  local pending = {}
  for _, entry in ipairs(trainerEntries) do
    if entry.original then
      local current = trainerRead(entry.appliedAddress, #entry.original, entry.name)
      pending[#pending + 1] = {entry=entry, address=entry.appliedAddress, original=entry.original, current=current}
    end
  end
  local attempted = {}
  for _, item in ipairs(pending) do
    attempted[#attempted + 1] = item
    local ok, err = pcall(trainerWrite, item.address, item.original, item.entry.name)
    if not ok then
      for i = #attempted, 1, -1 do pcall(writeBytes, attempted[i].address, attempted[i].current) end
      error(err)
    end
  end
  for _, item in ipairs(pending) do item.entry.original = nil; item.entry.appliedAddress = nil end
end
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_escaped_trainer_script() {
        let script = generate_lua(
            "My\n\"Game\"",
            &[Entry {
                name: "HP".into(),
                address: 0x1000,
                pointer_base: "lib.so+40".into(),
                pointer_width: 4,
                pointer_offsets: vec![16, 4],
                value: vec![100, 0, 0, 0],
            }],
        );
        assert!(script.starts_with("-- My \\\"Game\\\" Cheat Engine trainer\n"));
        assert!(script.contains("base=\"lib.so+40\", width=4, offsets={16,4}, enable={100,0,0,0}"));
        assert!(script.contains("function trainerEnable()"));
        assert!(script.contains("function trainerDisable()"));
    }
}

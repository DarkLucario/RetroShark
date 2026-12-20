use crate::java::JavaError;
use crate::json::{self, Value};
use crate::live_value;

pub const LIMIT: usize = 16_384;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hotkey {
    pub key_code: i32,
    pub action: i32,
    pub modifiers: i32,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub address: i64,
    pub kind: i32,
    pub original: Vec<u8>,
    pub value: Vec<u8>,
    pub pinned: bool,
    pub interval: i32,
    pub xor_key: String,
    pub freeze_mode: i32,
    pub byte_order: i32,
    pub signed: bool,
    pub low: Option<Vec<u8>>,
    pub high: Option<Vec<u8>>,
    pub pointer_base: String,
    pub pointer_offsets: Option<Vec<i64>>,
    pub pointer_width: i32,
    pub hotkey_key_code: i32,
    pub hotkey_action: i32,
    pub hotkey_modifiers: i32,
    pub hotkey_value: String,
    pub hotkeys: Vec<Hotkey>,
    pub dropdown_spec: String,
    pub dropdown_read_only: bool,
    pub dropdown_description_only: bool,
    pub display_value_as_item: bool,
    pub table_group_path: String,
    pub table_activation_hint: bool,
}

fn err(msg: &str) -> JavaError {
    JavaError::new("Exception", msg)
}

fn decode_bytes(val: &Value, size: usize) -> Result<Vec<u8>, JavaError> {
    let arr = val
        .as_arr()
        .ok_or_else(|| err("Invalid saved value length."))?;
    if arr.len() != size {
        return Err(err("Invalid saved value length."));
    }
    let mut out = Vec::with_capacity(size);
    for item in arr {
        let v = item.as_i32().ok_or_else(|| err("Invalid saved byte."))?;
        if !(0..=255).contains(&v) {
            return Err(err("Invalid saved byte."));
        }
        out.push(v as u8);
    }
    Ok(out)
}

fn encode_bytes(bytes: &[u8]) -> Value {
    Value::Arr(bytes.iter().map(|&b| Value::Num(b.to_string())).collect())
}

pub fn decode(text: &str) -> Result<Vec<Entry>, JavaError> {
    let root = json::parse(text)?;
    let rows = root.as_arr().ok_or_else(|| err("Expected JSON array."))?;
    if rows.len() > LIMIT {
        return Err(err(&format!("Saved list exceeds {LIMIT} values.")));
    }
    let mut loaded = Vec::with_capacity(rows.len());
    for row in rows {
        let kind = row
            .get("kind")
            .and_then(Value::as_i32)
            .ok_or_else(|| err("Invalid saved type."))?;
        let Some(&width) = live_value::WIDTHS.get(kind as usize) else {
            return Err(err("Invalid saved type."));
        };
        let val_node = row
            .get("value")
            .ok_or_else(|| err("Invalid saved value length."))?;
        let value = decode_bytes(val_node, width)?;
        let name = row
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| err("Invalid saved name."))?
            .to_owned();
        if name.encode_utf16().count() > 64 {
            return Err(err("Invalid saved name."));
        }
        let addr_s = row
            .get("address")
            .and_then(Value::as_str)
            .ok_or_else(|| err("Invalid saved address."))?;
        let address = addr_s
            .parse::<u64>()
            .map_err(|_| JavaError::new("NumberFormatException", addr_s))?
            as i64;
        let orig_node = row
            .get("original")
            .ok_or_else(|| err("Invalid saved value length."))?;
        let original = decode_bytes(orig_node, width)?;
        let mut interval = row.opt_i32("interval", 1000);
        if !matches!(interval, 500 | 1000 | 2000 | 5000) {
            interval = 1000;
        }
        let pinned = row.opt_bool("pinned", false);
        let xor_key = row.opt_str("xorKey", "");
        let signed = row.opt_bool("signed", true);
        let low = if row.has("low") {
            Some(decode_bytes(row.get("low").unwrap(), width)?)
        } else {
            None
        };
        let high = if row.has("high") {
            Some(decode_bytes(row.get("high").unwrap(), width)?)
        } else {
            None
        };
        let byte_order = if row.has("byteOrder") {
            live_value::order(row.opt_i32("byteOrder", 0))
        } else if row.opt_bool("bigEndian", false) {
            live_value::BIG
        } else {
            live_value::LITTLE
        };
        let mut freeze_mode = row.opt_i32("freezeMode", 0).clamp(0, 3);
        if freeze_mode == 3 && (low.is_none() || high.is_none()) {
            freeze_mode = 0;
        }
        let pointer_base = row.opt_str("pointerBase", "");
        let pointer_width = if row.opt_i32("pointerWidth", 8) == 4 {
            4
        } else {
            8
        };
        let pointer_offsets = if let Some(po) = row.get("pointerOffsets").and_then(Value::as_arr) {
            let mut offs = Vec::with_capacity(po.len());
            for item in po {
                let s = item
                    .as_str()
                    .ok_or_else(|| err("Invalid pointer offset."))?;
                offs.push(
                    s.parse::<i64>()
                        .map_err(|_| JavaError::new("NumberFormatException", s))?,
                );
            }
            Some(offs)
        } else {
            None
        };
        let mut hotkey_key_code = row.opt_i32("hotkeyKeyCode", 0);
        let mut hotkey_action = row.opt_i32("hotkeyAction", 0).clamp(0, 7);
        let mut hotkey_modifiers = row.opt_i32("hotkeyModifiers", 0) & 7;
        let mut hotkey_value = row.opt_str("hotkeyValue", "");
        let mut hotkeys = Vec::new();
        if let Some(arr) = row.get("hotkeys").and_then(Value::as_arr) {
            for item in arr.iter().take(32) {
                let key = item.opt_i32("key", 0);
                let action = item.opt_i32("action", 0).clamp(0, 7);
                if key <= 0 || key > 512 {
                    continue;
                }
                hotkeys.push(Hotkey {
                    key_code: key,
                    action,
                    modifiers: item.opt_i32("modifiers", 0) & 7,
                    value: item.opt_str("value", ""),
                });
            }
        }
        if hotkeys.is_empty() && hotkey_key_code > 0 {
            hotkeys.push(Hotkey {
                key_code: hotkey_key_code,
                action: hotkey_action,
                modifiers: hotkey_modifiers & 7,
                value: hotkey_value.clone(),
            });
        }
        if let Some(first) = hotkeys.first() {
            hotkey_key_code = first.key_code;
            hotkey_action = first.action;
            hotkey_modifiers = first.modifiers;
            hotkey_value = first.value.clone();
        }
        loaded.push(Entry {
            name,
            address,
            kind,
            original,
            value,
            pinned,
            interval,
            xor_key,
            freeze_mode,
            byte_order,
            signed,
            low,
            high,
            pointer_base,
            pointer_offsets,
            pointer_width,
            hotkey_key_code,
            hotkey_action,
            hotkey_modifiers,
            hotkey_value,
            hotkeys,
            dropdown_spec: row.opt_str("dropdownSpec", ""),
            dropdown_read_only: row.opt_bool("dropdownReadOnly", false),
            dropdown_description_only: row.opt_bool("dropdownDescriptionOnly", false),
            display_value_as_item: row.opt_bool("displayValueAsItem", false),
            table_group_path: row.opt_str("tableGroupPath", ""),
            table_activation_hint: row.opt_bool("tableActivationHint", false),
        });
    }
    Ok(loaded)
}

pub fn encode(entries: &[Entry]) -> String {
    let mut rows = Vec::with_capacity(entries.len());
    for e in entries {
        let mut obj = vec![
            ("name".into(), Value::Str(e.name.clone())),
            ("address".into(), Value::Str((e.address as u64).to_string())),
            ("kind".into(), Value::Num(e.kind.to_string())),
            ("value".into(), encode_bytes(&e.value)),
            ("original".into(), encode_bytes(&e.original)),
            ("interval".into(), Value::Num(e.interval.to_string())),
        ];
        if e.pinned {
            obj.push(("pinned".into(), Value::Bool(true)));
        }
        obj.push(("xorKey".into(), Value::Str(e.xor_key.clone())));
        obj.push(("signed".into(), Value::Bool(e.signed)));
        if let Some(low) = &e.low {
            obj.push(("low".into(), encode_bytes(low)));
        }
        if let Some(high) = &e.high {
            obj.push(("high".into(), encode_bytes(high)));
        }
        obj.push((
            "bigEndian".into(),
            Value::Bool(e.byte_order == live_value::BIG),
        ));
        obj.push(("byteOrder".into(), Value::Num(e.byte_order.to_string())));
        obj.push(("freezeMode".into(), Value::Num(e.freeze_mode.to_string())));
        if let Some(offs) = &e.pointer_offsets
            && !offs.is_empty()
        {
            obj.push(("pointerBase".into(), Value::Str(e.pointer_base.clone())));
            obj.push((
                "pointerWidth".into(),
                Value::Num(e.pointer_width.to_string()),
            ));
            obj.push((
                "pointerOffsets".into(),
                Value::Arr(offs.iter().map(|o| Value::Str(o.to_string())).collect()),
            ));
        }
        if !e.hotkeys.is_empty() {
            let hks = e
                .hotkeys
                .iter()
                .map(|h| {
                    Value::Obj(vec![
                        ("key".into(), Value::Num(h.key_code.to_string())),
                        ("action".into(), Value::Num(h.action.to_string())),
                        ("modifiers".into(), Value::Num(h.modifiers.to_string())),
                        ("value".into(), Value::Str(h.value.clone())),
                    ])
                })
                .collect();
            obj.push(("hotkeys".into(), Value::Arr(hks)));
            let h = &e.hotkeys[0];
            obj.push(("hotkeyKeyCode".into(), Value::Num(h.key_code.to_string())));
            obj.push(("hotkeyAction".into(), Value::Num(h.action.to_string())));
            obj.push((
                "hotkeyModifiers".into(),
                Value::Num(h.modifiers.to_string()),
            ));
            if !h.value.is_empty() {
                obj.push(("hotkeyValue".into(), Value::Str(h.value.clone())));
            }
        } else if e.hotkey_key_code != 0 {
            obj.push((
                "hotkeyKeyCode".into(),
                Value::Num(e.hotkey_key_code.to_string()),
            ));
            obj.push((
                "hotkeyAction".into(),
                Value::Num(e.hotkey_action.to_string()),
            ));
            obj.push((
                "hotkeyModifiers".into(),
                Value::Num(e.hotkey_modifiers.to_string()),
            ));
            if !e.hotkey_value.is_empty() {
                obj.push(("hotkeyValue".into(), Value::Str(e.hotkey_value.clone())));
            }
        }
        if !e.dropdown_spec.is_empty() {
            obj.push(("dropdownSpec".into(), Value::Str(e.dropdown_spec.clone())));
        }
        if e.dropdown_read_only {
            obj.push(("dropdownReadOnly".into(), Value::Bool(true)));
        }
        if e.dropdown_description_only {
            obj.push(("dropdownDescriptionOnly".into(), Value::Bool(true)));
        }
        if e.display_value_as_item {
            obj.push(("displayValueAsItem".into(), Value::Bool(true)));
        }
        if !e.table_group_path.is_empty() {
            obj.push((
                "tableGroupPath".into(),
                Value::Str(e.table_group_path.clone()),
            ));
        }
        if e.table_activation_hint {
            obj.push(("tableActivationHint".into(), Value::Bool(true)));
        }
        rows.push(Value::Obj(obj));
    }
    // Android's JSONStringer escapes every slash inside a string.
    Value::Arr(rows).to_json().replace('/', "\\/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_saved_list_json() {
        let input = vec![Entry {
            name: "HP".into(),
            address: 0x1000,
            kind: 2,
            original: vec![1, 0, 0, 0],
            value: vec![100, 0, 0, 0],
            pinned: true,
            interval: 500,
            xor_key: String::new(),
            freeze_mode: 3,
            byte_order: 0,
            signed: true,
            low: Some(vec![10, 0, 0, 0]),
            high: Some(vec![200, 0, 0, 0]),
            pointer_base: "lib.so+20".into(),
            pointer_offsets: Some(vec![4, 16]),
            pointer_width: 8,
            hotkey_key_code: 131,
            hotkey_action: 1,
            hotkey_modifiers: 2,
            hotkey_value: "99".into(),
            hotkeys: vec![Hotkey {
                key_code: 131,
                action: 1,
                modifiers: 2,
                value: "99".into(),
            }],
            dropdown_spec: "1:On;0:Off".into(),
            dropdown_read_only: true,
            dropdown_description_only: false,
            display_value_as_item: true,
            table_group_path: "Player".into(),
            table_activation_hint: true,
        }];
        let json = encode(&input);
        let decoded = decode(&json).expect("decode");
        assert_eq!(decoded, input);
    }
}

//! JNI transport for Android DOM trees and Cheat Engine records.
use ct::{CtEntry, XmlElement, XmlNode};
use retroshark_logic::{cheat_table_xml as ct, java::JavaError};

fn invalid() -> JavaError {
    JavaError::illegal_argument("Invalid table data.")
}
struct Fields(std::vec::IntoIter<String>);
impl Fields {
    fn text(&mut self) -> Result<String, JavaError> {
        self.0.next().ok_or_else(invalid)
    }
    fn number<T: std::str::FromStr>(&mut self) -> Result<T, JavaError> {
        self.text()?.parse().map_err(|_| invalid())
    }
    fn done(&self) -> bool {
        self.0.len() == 0
    }
}

// An open token is followed by tag, attribute count and name/value pairs.
// Closing a subtree transfers ownership to its parent, without recursive decoding.
fn tree(mut fields: Fields) -> Result<XmlElement, JavaError> {
    let mut stack: Vec<XmlElement> = Vec::new();
    loop {
        match fields.text()?.as_str() {
            "E" => {
                if stack.len() > 256 {
                    return Err(JavaError::illegal_argument("XML nesting too deep"));
                }
                let name = fields.text()?;
                let mut attrs = Vec::new();
                for _ in 0..fields.number::<usize>()? {
                    attrs.push((fields.text()?, fields.text()?));
                }
                stack.push(XmlElement {
                    name,
                    attrs,
                    children: vec![],
                });
            }
            "T" => stack
                .last_mut()
                .ok_or_else(invalid)?
                .children
                .push(XmlNode::Text(fields.text()?)),
            "/" => {
                let node = stack.pop().ok_or_else(invalid)?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(XmlNode::Element(node));
                } else if fields.done() {
                    return Ok(node);
                } else {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        }
    }
}

fn push_entry(out: &mut Vec<String>, e: CtEntry) {
    out.extend([
        e.description,
        e.variable_type,
        e.address,
        e.show_as_hex.to_string(),
        e.drop_down_spec,
        e.drop_down_read_only.to_string(),
        e.drop_down_description_only.to_string(),
        e.display_value_as_item.to_string(),
        e.hotkey_key_code.to_string(),
        e.hotkey_action.to_string(),
        e.hotkey_modifiers.to_string(),
        e.hotkey_value,
        e.hotkey_overflow.to_string(),
        e.assembler_script,
        e.last_value,
        e.active.to_string(),
        e.signed.to_string(),
        e.group_path,
    ]);
    if let Some(offsets) = e.offsets {
        out.push(offsets.len().to_string());
        out.extend(offsets.into_iter().map(|n| n.to_string()));
    } else {
        out.push("-1".into());
    }
    out.push(e.hotkeys.len().to_string());
    for h in e.hotkeys {
        out.extend([
            h.key_code.to_string(),
            h.action.to_string(),
            h.modifiers.to_string(),
            h.value,
        ]);
    }
}

pub(super) fn decode(tokens: Vec<String>, structures: bool) -> Result<Vec<String>, JavaError> {
    let root = tree(Fields(tokens.into_iter()))?;
    let mut out = vec![];
    if structures {
        for s in ct::structures_from_dom(root)? {
            out.extend([s.name, s.size.to_string(), s.fields.len().to_string()]);
            for f in s.fields {
                out.extend([
                    f.name,
                    f.field_type,
                    f.display,
                    f.offset.to_string(),
                    f.width.to_string(),
                    f.child_type,
                    f.child_start.to_string(),
                    f.bit_start.to_string(),
                    f.bit_size.to_string(),
                ]);
            }
        }
    } else {
        let table = ct::import_from_dom(root)?;
        out.extend([table.skipped.to_string(), table.first_skipped]);
        for e in table.entries {
            push_entry(&mut out, e);
        }
    }
    Ok(out)
}

pub(super) fn saved(tokens: Vec<String>) -> Result<Vec<u8>, JavaError> {
    let mut input = Fields(tokens.into_iter());
    let mut entries = vec![];
    while !input.done() {
        let mut e = CtEntry {
            description: input.text()?,
            variable_type: input.text()?,
            address: input.text()?,
            last_value: input.text()?,
            signed: input.number()?,
            group_path: input.text()?,
            active: input.number()?,
            drop_down_spec: input.text()?,
            drop_down_read_only: input.number()?,
            drop_down_description_only: input.number()?,
            display_value_as_item: input.number()?,
            hotkey_key_code: input.number()?,
            hotkey_action: input.number()?,
            hotkey_value: input.text()?,
            ..CtEntry::default()
        };
        let mut offsets = vec![];
        for _ in 0..input.number::<usize>()? {
            offsets.push(input.number()?);
        }
        if !offsets.is_empty() {
            e.offsets = Some(offsets);
        }
        for _ in 0..input.number::<usize>()? {
            e.hotkeys.push(ct::Hotkey {
                key_code: input.number()?,
                action: input.number()?,
                modifiers: input.number()?,
                value: input.text()?,
            });
        }
        entries.push(ct::to_saved_entry(&e)?);
    }
    Ok(super::saved_list_wire::pack(&entries))
}

pub(super) fn export(packed: &[u8], state: &[i64]) -> Result<String, JavaError> {
    let entries = super::saved_list_wire::unpack(packed).ok_or_else(invalid)?;
    if state.len() != entries.len() * 2 {
        return Err(invalid());
    }
    let rows: Vec<_> = entries
        .iter()
        .zip(state.as_chunks::<2>().0)
        .map(|(e, [address, held])| (e, *address, *held != 0))
        .collect();
    ct::to_xml(&rows)
}

//! Private, big-endian JNI transport. On disk, saved lists remain Android JSON.
use retroshark_logic::live_saved_list::{Entry, Hotkey};

fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as i32).to_be_bytes());
    out.extend(bytes);
}
fn optional(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
    if let Some(bytes) = bytes {
        blob(out, bytes)
    } else {
        out.extend((-1i32).to_be_bytes());
    }
}
pub(super) fn pack(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        blob(&mut out, entry.name.as_bytes());
        out.extend(entry.address.to_be_bytes());
        out.extend(entry.kind.to_be_bytes());
        blob(&mut out, &entry.value);
        blob(&mut out, &entry.original);
        out.push(u8::from(entry.pinned));
        out.extend(entry.interval.to_be_bytes());
        blob(&mut out, entry.xor_key.as_bytes());
        out.extend(entry.freeze_mode.to_be_bytes());
        out.extend(entry.byte_order.to_be_bytes());
        out.push(u8::from(entry.signed));
        optional(&mut out, entry.low.as_deref());
        optional(&mut out, entry.high.as_deref());
        blob(&mut out, entry.pointer_base.as_bytes());
        if let Some(offsets) = &entry.pointer_offsets {
            out.extend((offsets.len() as i32).to_be_bytes());
            for off in offsets {
                out.extend(off.to_be_bytes());
            }
        } else {
            out.extend((-1i32).to_be_bytes());
        }
        out.extend(entry.pointer_width.to_be_bytes());
        out.extend(entry.hotkey_key_code.to_be_bytes());
        out.extend(entry.hotkey_action.to_be_bytes());
        out.extend(entry.hotkey_modifiers.to_be_bytes());
        blob(&mut out, entry.hotkey_value.as_bytes());
        out.extend((entry.hotkeys.len() as i32).to_be_bytes());
        for h in &entry.hotkeys {
            out.extend(h.key_code.to_be_bytes());
            out.extend(h.action.to_be_bytes());
            out.extend(h.modifiers.to_be_bytes());
            blob(&mut out, h.value.as_bytes());
        }
        blob(&mut out, entry.dropdown_spec.as_bytes());
        out.push(u8::from(entry.dropdown_read_only));
        out.push(u8::from(entry.dropdown_description_only));
        out.push(u8::from(entry.display_value_as_item));
        blob(&mut out, entry.table_group_path.as_bytes());
        out.push(u8::from(entry.table_activation_hint));
    }
    out
}
struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn int(&mut self) -> Option<i32> {
        Some(i32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn long(&mut self) -> Option<i64> {
        Some(i64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn flag(&mut self) -> Option<bool> {
        Some(self.take(1)?[0] != 0)
    }
    fn blob(&mut self) -> Option<Vec<u8>> {
        let n = usize::try_from(self.int()?).ok()?;
        Some(self.take(n)?.to_vec())
    }
    fn text(&mut self) -> Option<String> {
        String::from_utf8(self.blob()?).ok()
    }
    fn optional(&mut self) -> Option<Option<Vec<u8>>> {
        let n = self.int()?;
        if n == -1 {
            Some(None)
        } else {
            Some(Some(self.take(usize::try_from(n).ok()?)?.to_vec()))
        }
    }
}
pub(super) fn unpack(bytes: &[u8]) -> Option<Vec<Entry>> {
    let mut rd = Reader(bytes);
    let mut rows = Vec::new();
    while !rd.0.is_empty() {
        rows.push(Entry {
            name: rd.text()?,
            address: rd.long()?,
            kind: rd.int()?,
            value: rd.blob()?,
            original: rd.blob()?,
            pinned: rd.flag()?,
            interval: rd.int()?,
            xor_key: rd.text()?,
            freeze_mode: rd.int()?,
            byte_order: rd.int()?,
            signed: rd.flag()?,
            low: rd.optional()?,
            high: rd.optional()?,
            pointer_base: rd.text()?,
            pointer_offsets: {
                let n = rd.int()?;
                if n == -1 {
                    None
                } else {
                    Some(
                        (0..usize::try_from(n).ok()?)
                            .map(|_| rd.long())
                            .collect::<Option<_>>()?,
                    )
                }
            },
            pointer_width: rd.int()?,
            hotkey_key_code: rd.int()?,
            hotkey_action: rd.int()?,
            hotkey_modifiers: rd.int()?,
            hotkey_value: rd.text()?,
            hotkeys: {
                let n = usize::try_from(rd.int()?).ok()?;
                (0..n)
                    .map(|_| {
                        Some(Hotkey {
                            key_code: rd.int()?,
                            action: rd.int()?,
                            modifiers: rd.int()?,
                            value: rd.text()?,
                        })
                    })
                    .collect::<Option<_>>()?
            },
            dropdown_spec: rd.text()?,
            dropdown_read_only: rd.flag()?,
            dropdown_description_only: rd.flag()?,
            display_value_as_item: rd.flag()?,
            table_group_path: rd.text()?,
            table_activation_hint: rd.flag()?,
        });
    }
    Some(rows)
}

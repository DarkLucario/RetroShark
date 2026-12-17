//! Cheat Engine Lua API compatibility layer (`readInteger`, `writeInteger`, `AOBScan`, `createForm`, etc.).

use mlua::{Lua, Result, Table, Value};
use std::{cell::RefCell, rc::Rc};

pub fn install_ce_api(lua: &Lua, memory: Rc<RefCell<Vec<u8>>>, messages: Rc<RefCell<Vec<String>>>) -> Result<()> {
    let globals = lua.globals();

    {
        let mem = memory.clone();
        globals.set(
            "readInteger",
            lua.create_function(move |_, addr: usize| {
                let buf = mem.borrow();
                let end = addr.checked_add(4).ok_or_else(|| mlua::Error::RuntimeError("Address overflow".into()))?;
                let slice = buf.get(addr..end).ok_or_else(|| mlua::Error::RuntimeError("Out of bounds".into()))?;
                Ok(i32::from_le_bytes(slice.try_into().unwrap()))
            })?,
        )?;
    }

    {
        let mem = memory.clone();
        globals.set(
            "readQword",
            lua.create_function(move |_, addr: usize| {
                let buf = mem.borrow();
                let end = addr.checked_add(8).ok_or_else(|| mlua::Error::RuntimeError("Address overflow".into()))?;
                let slice = buf.get(addr..end).ok_or_else(|| mlua::Error::RuntimeError("Out of bounds".into()))?;
                Ok(i64::from_le_bytes(slice.try_into().unwrap()))
            })?,
        )?;
    }

    {
        let mem = memory.clone();
        globals.set(
            "readFloat",
            lua.create_function(move |_, addr: usize| {
                let buf = mem.borrow();
                let end = addr.checked_add(4).ok_or_else(|| mlua::Error::RuntimeError("Address overflow".into()))?;
                let slice = buf.get(addr..end).ok_or_else(|| mlua::Error::RuntimeError("Out of bounds".into()))?;
                Ok(f32::from_le_bytes(slice.try_into().unwrap()) as f64)
            })?,
        )?;
    }

    {
        let mem = memory.clone();
        globals.set(
            "readDouble",
            lua.create_function(move |_, addr: usize| {
                let buf = mem.borrow();
                let end = addr.checked_add(8).ok_or_else(|| mlua::Error::RuntimeError("Address overflow".into()))?;
                let slice = buf.get(addr..end).ok_or_else(|| mlua::Error::RuntimeError("Out of bounds".into()))?;
                Ok(f64::from_le_bytes(slice.try_into().unwrap()))
            })?,
        )?;
    }

    {
        let mem = memory.clone();
        globals.set(
            "readBytes",
            lua.create_function(move |lua, (addr, count): (usize, usize)| {
                let buf = mem.borrow();
                let end = addr.checked_add(count).ok_or_else(|| mlua::Error::RuntimeError("Address overflow".into()))?;
                let slice = buf.get(addr..end).ok_or_else(|| mlua::Error::RuntimeError("Out of bounds".into()))?;
                let tbl = lua.create_table()?;
                for (i, &b) in slice.iter().enumerate() {
                    tbl.set(i + 1, b as i64)?;
                }
                Ok(tbl)
            })?,
        )?;
    }

    {
        let mem = memory.clone();
        globals.set(
            "writeInteger",
            lua.create_function(move |_, (addr, val): (usize, i32)| {
                let mut buf = mem.borrow_mut();
                let end = addr.checked_add(4).ok_or_else(|| mlua::Error::RuntimeError("Address overflow".into()))?;
                let slice = buf.get_mut(addr..end).ok_or_else(|| mlua::Error::RuntimeError("Out of bounds".into()))?;
                slice.copy_from_slice(&val.to_le_bytes());
                Ok(true)
            })?,
        )?;
    }

    {
        let mem = memory.clone();
        globals.set(
            "writeFloat",
            lua.create_function(move |_, (addr, val): (usize, f64)| {
                let mut buf = mem.borrow_mut();
                let end = addr.checked_add(4).ok_or_else(|| mlua::Error::RuntimeError("Address overflow".into()))?;
                let slice = buf.get_mut(addr..end).ok_or_else(|| mlua::Error::RuntimeError("Out of bounds".into()))?;
                slice.copy_from_slice(&(val as f32).to_le_bytes());
                Ok(true)
            })?,
        )?;
    }

    {
        let mem = memory.clone();
        globals.set(
            "writeBytes",
            lua.create_function(move |_, (addr, bytes): (usize, Table)| {
                let mut buf = mem.borrow_mut();
                let mut raw = Vec::new();
                for pair in bytes.sequence_values::<i64>() {
                    raw.push((pair? & 0xFF) as u8);
                }
                let end = addr.checked_add(raw.len()).ok_or_else(|| mlua::Error::RuntimeError("Address overflow".into()))?;
                let slice = buf.get_mut(addr..end).ok_or_else(|| mlua::Error::RuntimeError("Out of bounds".into()))?;
                slice.copy_from_slice(&raw);
                Ok(true)
            })?,
        )?;
    }

    {
        let mem = memory.clone();
        globals.set(
            "AOBScan",
            lua.create_function(move |lua, pattern: String| {
                let mut parsed = Vec::new();
                for tok in pattern.split_whitespace() {
                    if tok == "?" || tok == "??" {
                        parsed.push(None);
                    } else {
                        let b = u8::from_str_radix(tok, 16).map_err(|_| mlua::Error::RuntimeError("Invalid AoB byte".into()))?;
                        parsed.push(Some(b));
                    }
                }
                if parsed.is_empty() {
                    return Ok(Value::Nil);
                }
                let buf = mem.borrow();
                let tbl = lua.create_table()?;
                let mut idx = 1usize;
                for i in 0..=buf.len().saturating_sub(parsed.len()) {
                    if parsed.iter().enumerate().all(|(k, p)| p.is_none_or(|b| buf[i + k] == b)) {
                        tbl.set(idx, format!("{i:X}"))?;
                        idx += 1;
                        if idx > 256 {
                            break;
                        }
                    }
                }
                if idx == 1 { Ok(Value::Nil) } else { Ok(Value::Table(tbl)) }
            })?,
        )?;
    }

    {
        let msgs = messages.clone();
        globals.set(
            "showMessage",
            lua.create_function(move |_, msg: String| {
                msgs.borrow_mut().push(msg);
                Ok(())
            })?,
        )?;
    }

    globals.set(
        "createForm",
        lua.create_function(|lua, visible: Option<bool>| {
            let form = lua.create_table()?;
            form.set("Visible", visible.unwrap_or(true))?;
            form.set("Caption", "RetroShark Form")?;
            form.set("show", lua.create_function(|_, t: Table| { t.set("Visible", true)?; Ok(()) })?)?;
            form.set("hide", lua.create_function(|_, t: Table| { t.set("Visible", false)?; Ok(()) })?)?;
            Ok(form)
        })?,
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ce_lua_read_write_aob_and_form() {
        let lua = Lua::new();
        let mem = Rc::new(RefCell::new(vec![0u8; 64]));
        mem.borrow_mut()[8..12].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let msgs = Rc::new(RefCell::new(Vec::new()));
        install_ce_api(&lua, mem.clone(), msgs.clone()).unwrap();

        lua.load(
            r#"
            local hits = AOBScan("DE ?? BE EF")
            assert(hits ~= nil and hits[1] == "8")
            writeInteger(16, 1337)
            assert(readInteger(16) == 1337)
            writeFloat(20, 3.5)
            assert(readFloat(20) == 3.5)
            local f = createForm(true)
            assert(f.Visible == true)
            showMessage("ok")
        "#,
        )
        .exec()
        .unwrap();

        assert_eq!(msgs.borrow().as_slice(), &["ok"]);
    }
}

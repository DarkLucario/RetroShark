use mlua::{ChunkMode, Error, Function, HookTriggers, Lua, LuaOptions, StdLib, VmState};
use std::{cell::{Cell, RefCell}, rc::Rc};

pub const EXAMPLE: &str = "if length() > 16 then write8(16, (read8(16) + 1) % 256) end";
pub const GG_EXAMPLE: &str = "if length() >= 32 then local t = gg.getValues({{address=16, flags=gg.TYPE_DWORD}}) t[1].value = t[1].value + 1 gg.setValues(t) end";
pub const MAX_SCRIPT: usize = 65_536;

pub fn preview(source: &str, buffer: &[u8]) -> Result<Vec<u8>, String> {
    execute(source, buffer).map_err(|error| error.to_string())
}

fn failure(message: &str) -> Error { Error::RuntimeError(message.into()) }

fn execute(source: &str, buffer: &[u8]) -> mlua::Result<Vec<u8>> {
    if source.len() > MAX_SCRIPT { return Err(failure("Lua scripts are limited to 64 KiB.")); }
    let lua = Lua::new_with(StdLib::NONE, LuaOptions::default())?;
    lua.set_memory_limit(2 * 1024 * 1024)?;
    let env = lua.create_table()?;
    for name in ["assert", "tonumber", "tostring", "type"] {
        env.set(name, lua.globals().get::<Function>(name)?)?;
    }
    let ticks = Rc::new(Cell::new(100_000usize));
    lua.set_hook(HookTriggers::new().every_nth_instruction(1_000), move |_, _| {
        let remaining = ticks.get().saturating_sub(1_000);
        ticks.set(remaining);
        if remaining == 0 { Err(failure("Lua instruction limit reached.")) } else { Ok(VmState::Continue) }
    })?;
    let bytes = Rc::new(RefCell::new(buffer.to_vec()));
    let length = buffer.len();
    env.set("length", lua.create_function(move |_, ()| Ok(length))?)?;
    let read = Rc::clone(&bytes);
    env.set("read8", lua.create_function(move |_, offset: usize| {
        read.borrow().get(offset).copied().ok_or_else(|| failure("Read is outside the buffer."))
    })?)?;
    let write = Rc::clone(&bytes);
    env.set("write8", lua.create_function(move |_, (offset, value): (usize, u8)| {
        let mut bytes = write.borrow_mut();
        *bytes.get_mut(offset).ok_or_else(|| failure("Write is outside the buffer."))? = value;
        Ok(())
    })?)?;
    for (width, read_name, write_name) in [(2usize, "read16", "write16"), (4, "read32", "write32")] {
        let read = Rc::clone(&bytes);
        env.set(read_name, lua.create_function(move |_, offset: usize| {
            let end = offset.checked_add(width).ok_or_else(|| failure("Read is outside the buffer."))?;
            let bytes = read.borrow();
            let data = bytes.get(offset..end).ok_or_else(|| failure("Read is outside the buffer."))?;
            let mut value = [0; 4];
            value[..width].copy_from_slice(data);
            Ok(u32::from_le_bytes(value))
        })?)?;
        let write = Rc::clone(&bytes);
        env.set(write_name, lua.create_function(move |_, (offset, value): (usize, u32)| {
            if width == 2 && value > u32::from(u16::MAX) { return Err(failure("The value exceeds 16 bits.")); }
            let end = offset.checked_add(width).ok_or_else(|| failure("Write is outside the buffer."))?;
            let mut bytes = write.borrow_mut();
            bytes.get_mut(offset..end).ok_or_else(|| failure("Write is outside the buffer."))?
                .copy_from_slice(&value.to_le_bytes()[..width]);
            Ok(())
        })?)?;
    }
    let search = Rc::clone(&bytes);
    let budget = Rc::new(Cell::new(16usize * 1024 * 1024));
    crate::gg_lua::install(&lua, &env, &bytes, &budget)?;
    let hits = Rc::new(RefCell::new(None::<crate::query::Hits>));
    let compare = hits.clone();
    let compare_bytes = bytes.clone();
    let compare_budget=budget.clone();
    env.set("dsCompare",lua.create_function(move |_,changed:bool| {
        let data=compare_bytes.borrow();
        compare_budget.set(compare_budget.get().checked_sub(data.len()).ok_or_else(||failure("Lua search limit reached."))?);
        let mut session=compare.borrow_mut();
        let filtered=session.as_ref().ok_or_else(||failure("Start a scan first."))?.compare(&data,changed,||false).map_err(failure)?;
        let count=filtered.offsets.len();
        *session=Some(filtered);
        Ok(count)
    })?)?;
    let selected = hits.clone();
    env.set("dsSelected",lua.create_function(move |_, address:u32|
        Ok(selected.borrow().as_ref().is_some_and(|h|h.offsets.binary_search(&address).is_ok())))?)?;
    let query_data = bytes.clone();
    let query_budget = budget.clone();
    env.set("dsQuery",lua.create_function(move |_, (kind,width,text,refine):(usize,u8,String,bool)| {
        let data = query_data.borrow();
        let cost = data.len().saturating_mul(if kind == 3 { 8 } else { 1 });
        query_budget.set(query_budget.get().checked_sub(cost).ok_or_else(||failure("Lua search limit reached."))?);
        if text.len()>512 { return Err(failure("Query too long.")); }
        let mut session = hits.borrow_mut();
        let prev = if refine { Some(session.as_ref().ok_or_else(||failure("Start a scan first."))?) } else { None };
        let result = crate::query::run(kind,width,&text,&data,prev,||false).map_err(failure)?;
        let count = result.offsets.len();
        *session = Some(result);
        Ok(count)
    })?)?;
    env.set("find8", lua.create_function(move |_, (value, start): (u8, Option<usize>)| {
        let bytes = search.borrow();
        let start = start.unwrap_or(0);
        let tail = bytes.get(start..).ok_or_else(|| failure("Search is outside the buffer."))?;
        let remaining = budget.get().checked_sub(tail.len()).ok_or_else(|| failure("Lua search limit reached."))?;
        budget.set(remaining);
        Ok(tail.iter().position(|&byte| byte == value).map(|index| start + index))
    })?)?;
    lua.load(source).set_mode(ChunkMode::Text).set_environment(env).exec()?;
    Ok(bytes.borrow().clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replays_search_refine_select_and_edit() {
        let query=crate::query::lua_string("A");
        let source=format!("dsQuery(2,8,{query},false) write8(2,66) dsQuery(5,8,'41',true) assert(dsSelected(0)) assert(not dsSelected(2)) write8(0,9)");
        assert_eq!(preview(&source,b"ABA").unwrap(),[9,66,66]);
    }
    #[test]
    fn gg_result_lists_and_pointer_search() {
        let source=r#"gg.loadResults({{address=8,flags=gg.TYPE_BYTE}})
            gg.searchPointer(2)
            local r=gg.getResults(1)
            assert(r[1].address==0)
            r[1].name="pointer"
            gg.addListItems(r)
            assert(gg.getListItems()[1].name=="pointer")
            assert(gg.editAll("9",gg.TYPE_DWORD)==1)
            gg.removeResults(r)
            assert(gg.getResultsCount()==0)
            gg.removeListItems(r)
            assert(#gg.getListItems()==0)
            gg.clearList()"#;
        assert_eq!(preview(source,&[6,0,0,0,0,0,0,0,4]).unwrap()[0],9);
    }
    #[test]
    fn gg_example_previews_changes() {
        let data: Vec<u8> = (0..=255).collect();
        let result = preview(GG_EXAMPLE, &data).unwrap();
        assert_eq!(result[16], 17);
        assert_eq!(result[17..], data[17..]);
        assert_eq!(data[16], 16);
        assert_eq!(preview(EXAMPLE, &data).unwrap(), result);
    }

    #[test]
    fn gg_search_refine_and_edit_a_saved_result() {
        let script = r#"
            gg.searchNumber("7", gg.TYPE_BYTE)
            assert(gg.getResultsCount() == 2)
            write8(1, 8)
            gg.refineNumber("7", gg.TYPE_BYTE)
            local rows = gg.getResults(2)
            assert(#rows == 1 and rows[1].address == 3)
            rows[1].value = -8
            gg.setValues(rows)
            gg.clearResults()
            assert(gg.getResultsCount() == 0)
        "#;
        assert_eq!(preview(script, &[1, 7, 3, 7]).unwrap(), [1, 8, 3, 248]);
    }

    #[test]
    fn sandbox_rejects_out_of_bounds_and_unavailable_apis() {
        let data = [1, 2, 3, 4];
        assert!(preview("write8(0, 42) write16(3, 4)", &data).is_err());
        assert!(preview("gg.getValues({{address=4,flags=gg.TYPE_BYTE}})", &data).is_err());
        assert!(preview("os.execute('echo')", &data).is_err());
        assert!(preview("while true do end", &data).is_err());
        assert_eq!(data, [1, 2, 3, 4]);
    }
}

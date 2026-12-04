use crate::byte_scan::{Kind, Number};
use mlua::{Error, Lua, Table, Value};
use std::{cell::{Cell, RefCell}, rc::Rc};

const RESULT_LIMIT: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Item { address: usize, flags: u32 }

fn error(message: &str) -> Error { Error::RuntimeError(message.into()) }

fn layout(flags: u32) -> mlua::Result<(Kind, u8)> {
    Ok(match flags {
        1 => (Kind::Signed, 8), 2 => (Kind::Signed, 16), 4 => (Kind::Signed, 32),
        16 => (Kind::Float, 32), 32 => (Kind::Signed, 64), 64 => (Kind::Float, 64),
        _ => return Err(error("Unsupported local gg value type.")),
    })
}

impl Item {
    fn read(self, buffer: &[u8]) -> mlua::Result<Value> {
        let (kind, width) = layout(self.flags)?;
        let size = usize::from(width / 8);
        let end = self.address.checked_add(size).ok_or_else(|| error("Address is outside the buffer."))?;
        let bytes = buffer.get(self.address..end).ok_or_else(|| error("Address is outside the buffer."))?;
        let mut raw = [0; 8];
        raw[..size].copy_from_slice(bytes);
        let bits = u64::from_le_bytes(raw);
        Ok(match kind {
            Kind::Float if width == 32 => Value::Number(f64::from(f32::from_bits(bits as u32))),
            Kind::Float => Value::Number(f64::from_bits(bits)),
            _ => {
                let shift = 64 - width;
                Value::Integer(((bits << shift) as i64) >> shift)
            }
        })
    }

    fn write(self, buffer: &mut [u8], value: &str) -> mlua::Result<()> {
        let (kind, width) = layout(self.flags)?;
        let size = usize::from(width / 8);
        let end = self.address.checked_add(size).ok_or_else(|| error("Address is outside the buffer."))?;
        let bytes = buffer.get_mut(self.address..end).ok_or_else(|| error("Address is outside the buffer."))?;
        let bits = match kind.parse(width, value, false).map_err(error)? {
            Number::Signed(n) => n as u64,
            Number::Float(n) if width == 32 => u64::from((n as f32).to_bits()),
            Number::Float(n) => n.to_bits(),
            Number::Unsigned(n) => n,
        };
        bytes.copy_from_slice(&bits.to_le_bytes()[..size]);
        Ok(())
    }

    fn from_row(row: &Table) -> mlua::Result<Self> {
        Ok(Self { address: row.get("address")?, flags: row.get("flags")? })
    }

    fn row(self, lua: &Lua, bytes: &[u8]) -> mlua::Result<Table> {
        let row = lua.create_table()?;
        row.set("address", self.address)?;
        row.set("flags", self.flags)?;
        row.set("value", self.read(bytes)?)?;
        Ok(row)
    }
}

fn pattern(flags: u32, input: &str) -> mlua::Result<Vec<u8>> {
    let (_, width) = layout(flags)?;
    let mut target = vec![0; usize::from(width / 8)];
    Item { address: 0, flags }.write(&mut target, input)?;
    Ok(target)
}

fn debit(budget: &Cell<usize>, count: usize) -> mlua::Result<()> {
    let remaining = budget.get().checked_sub(count).ok_or_else(|| error("Lua search limit reached."))?;
    budget.set(remaining);
    Ok(())
}

pub fn install(lua: &Lua, env: &Table, data: &Rc<RefCell<Vec<u8>>>, budget: &Rc<Cell<usize>>) -> mlua::Result<()> {
    let gg = lua.create_table()?;
    for (name, flags) in [("TYPE_BYTE", 1), ("TYPE_WORD", 2), ("TYPE_DWORD", 4),
        ("TYPE_FLOAT", 16), ("TYPE_QWORD", 32), ("TYPE_DOUBLE", 64)] {
        gg.set(name, flags)?;
    }
    let results = Rc::new(RefCell::new(Vec::<Item>::new()));
    let bytes = Rc::clone(data);
    let scan_results = Rc::clone(&results);
    let scan_budget = Rc::clone(budget);
    gg.set("searchNumber", lua.create_function(move |_, (input, flags): (String, u32)| {
        let target = pattern(flags, &input)?;
        let bytes = bytes.borrow();
        debit(&scan_budget, bytes.len())?;
        let mut result = Vec::new();
        for (index, field) in bytes.chunks_exact(target.len()).enumerate() {
            if field == target.as_slice() {
                if result.len() == RESULT_LIMIT {
                    return Err(error("The local gg search found over 4096 values. Use a narrower value."));
                }
                result.push(Item { address: index * target.len(), flags });
            }
        }
        *scan_results.borrow_mut() = result;
        Ok(true)
    })?)?;
    let bytes = Rc::clone(data);
    let scan_results = Rc::clone(&results);
    let scan_budget = Rc::clone(budget);
    gg.set("refineNumber", lua.create_function(move |_, (input, flags): (String, u32)| {
        let target = pattern(flags, &input)?;
        let bytes = bytes.borrow();
        let mut result = scan_results.borrow_mut();
        debit(&scan_budget, result.len() * target.len())?;
        result.retain(|item| item.flags == flags && bytes[item.address..].starts_with(&target));
        Ok(true)
    })?)?;
    let bytes = Rc::clone(data);
    let list = Rc::clone(&results);
    gg.set("getResults", lua.create_function(move |lua, (count, skip): (usize, Option<usize>)| {
        let table = lua.create_table()?;
        let bytes = bytes.borrow();
        for (index, &item) in list.borrow().iter().skip(skip.unwrap_or(0)).take(count.min(RESULT_LIMIT)).enumerate() {
            table.raw_set(index + 1, item.row(lua, &bytes)?)?;
        }
        Ok(table)
    })?)?;
    for load in [true,false] {
        let rows = results.clone();
        let bytes = data.clone();
        let work = budget.clone();
        gg.set(if load { "loadResults" } else { "removeResults" }, lua.create_function(move |_, entries:Table| {
            if entries.raw_len()>RESULT_LIMIT { return Err(error("Result limit exceeded.")); }
            let mut items = Vec::new();
            for row in entries.sequence_values::<Table>() {
                if items.len() >= RESULT_LIMIT { return Err(error("Result limit exceeded.")); }
                let item = Item::from_row(&row?)?;
                item.read(&bytes.borrow())?;
                items.push(item);
            }
            debit(&work,items.len()+rows.borrow().len())?;
            if load { *rows.borrow_mut() = items; }
            else {
                let removed: std::collections::HashSet<_> = items.into_iter().collect();
                rows.borrow_mut().retain(|item|!removed.contains(item));
            }
            Ok(true)
        })?)?;
    }
    let all = results.clone();
    let bytes = data.clone();
    let work = budget.clone();
    gg.set("editAll",lua.create_function(move |_, (value,flags):(String,u32)| {
        let target = pattern(flags,&value)?;
        let rows = all.borrow();
        let mut bytes = bytes.borrow_mut();
        debit(&work,rows.len()*target.len())?;
        let mut count = 0;
        for item in rows.iter().filter(|item|item.flags==flags) {
            bytes[item.address..item.address+target.len()].copy_from_slice(&target);
            count += 1;
        }
        Ok(count)
    })?)?;
    let pointer_results=results.clone();
    let bytes=data.clone();
    let work=budget.clone();
    gg.set("searchPointer",lua.create_function(move |_, delta:usize| {
        let bytes=bytes.borrow();
        let mut dest:Vec<_>=pointer_results.borrow().iter().map(|r|r.address).collect();
        dest.sort_unstable(); dest.dedup();
        debit(&work,bytes.len())?;
        let mut found=Vec::new();
        for (i,chunk) in bytes.chunks_exact(4).enumerate() {
            let base=u32::from_le_bytes(chunk.try_into().unwrap()) as usize;
            let first=dest.partition_point(|&p|p<base);
            if dest.get(first).is_some_and(|&p|p-base<=delta) {
                if found.len()==RESULT_LIMIT {return Err(error("Pointer result limit exceeded."));}
                found.push(Item{address:i*4,flags:4});
            }
        }
        *pointer_results.borrow_mut()=found;
        Ok(true)
    })?)?;
    let saved=Rc::new(RefCell::new(Vec::<(Item,String)>::new()));
    let list=saved.clone();
    let bytes=data.clone();
    let work=budget.clone();
    gg.set("addListItems",lua.create_function(move |_, entries:Table| {
        let mut updates=Vec::new();
        let rows=list.borrow();
        let mut known:std::collections::HashSet<_>=rows.iter().map(|(item,_)|*item).collect();
        drop(rows);
        for row in entries.sequence_values::<Table>() {
            debit(&work,1)?;
            let row=row?;
            if row.get::<Option<bool>>("freeze")?.unwrap_or(false) {return Err(error("Script list freeze is unavailable."));}
            let item=Item::from_row(&row)?;
            item.read(&bytes.borrow())?;
            let name=row.get::<Option<String>>("name")?.unwrap_or_default();
            if name.len()>128 || updates.len()>=RESULT_LIMIT {return Err(error("Script list limit exceeded."));}
            known.insert(item);
            if known.len()>RESULT_LIMIT {return Err(error("Script list is full."));}
            updates.push((item,name));
        }
        let mut rows=list.borrow_mut();
        let mut idx:std::collections::HashMap<_,_>=rows.iter().enumerate().map(|(i,(item,_))|(*item,i)).collect();
        for (item,name) in updates {
            if let Some(&i)=idx.get(&item) { rows[i].1=name; }
            else {idx.insert(item,rows.len());rows.push((item,name));}
        }
        Ok(true)
    })?)?;
    let list=saved.clone();
    let bytes=data.clone();
    gg.set("getListItems",lua.create_function(move |lua,()| {
        let out=lua.create_table()?;
        for (i,(item,name)) in list.borrow().iter().enumerate() {
            let row=item.row(lua,&bytes.borrow())?;
            row.set("name",name.as_str())?;row.set("freeze",false)?;out.raw_set(i+1,row)?;
        }
        Ok(out)
    })?)?;
    let list=saved.clone();
    gg.set("removeListItems",lua.create_function(move |_,entries:Table| {
        let mut remove=std::collections::HashSet::new();
        for (i,row) in entries.sequence_values::<Table>().enumerate() {
            if i>=RESULT_LIMIT {return Err(error("List limit exceeded."));}
            remove.insert(Item::from_row(&row?)?);
        }
        list.borrow_mut().retain(|(item,_)|!remove.contains(item));
        Ok(true)
    })?)?;
    gg.set("clearList",lua.create_function(move |_,()|{saved.borrow_mut().clear();Ok(true)})?)?;
    let count = Rc::clone(&results);
    gg.set("getResultsCount", lua.create_function(move |_, ()| Ok(count.borrow().len()))?)?;
    gg.set("clearResults", lua.create_function(move |_, ()| {
        results.borrow_mut().clear();
        Ok(())
    })?)?;
    let bytes = Rc::clone(data);
    gg.set("getValues", lua.create_function(move |lua, entries: Table| {
        if entries.raw_len() > RESULT_LIMIT { return Err(error("Too many local gg values.")); }
        let table = lua.create_table()?;
        let bytes = bytes.borrow();
        for (index, entry) in entries.sequence_values::<Table>().enumerate() {
            table.raw_set(index + 1, Item::from_row(&entry?)?.row(lua, &bytes)?)?;
        }
        Ok(table)
    })?)?;
    let bytes = Rc::clone(data);
    gg.set("setValues", lua.create_function(move |_, entries: Table| {
        if entries.raw_len() > RESULT_LIMIT { return Err(error("Too many local gg values.")); }
        let mut bytes = bytes.borrow_mut();
        for entry in entries.sequence_values::<Table>() {
            let entry = entry?;
            let item = Item::from_row(&entry)?;
            let value: String = entry.get("value")?;
            item.write(&mut bytes, &value)?;
        }
        Ok(true)
    })?)?;
    env.set("gg", gg)
}

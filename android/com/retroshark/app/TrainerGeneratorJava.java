package com.retroshark.app;

import java.util.List;

/** Generates an explicit Cheat Engine Lua enable/restore trainer. */
final class TrainerGeneratorJava {
    private TrainerGeneratorJava() {}

    static String generateLua(String title,List<LiveSavedList.Entry> entries){
        StringBuilder out=new StringBuilder();
        out.append("-- ").append(lua(title.replace('\n',' ').replace('\r',' '))).append(" Cheat Engine trainer\n")
           .append("-- Call trainerEnable() to apply saved values and trainerDisable() to restore the bytes captured at activation.\n")
           .append("local trainerEntries = {\n");
        for(LiveSavedList.Entry e:entries){
            String base=e.pointerOffsets!=null&&e.pointerOffsets.length>0&&!e.pointerBase.isEmpty()?e.pointerBase:("0x"+Long.toHexString(e.address));
            out.append("  {name=\"").append(lua(e.name)).append("\", base=\"").append(lua(base)).append("\", width=")
               .append(e.pointerWidth==4?4:8).append(", offsets={");
            if(e.pointerOffsets!=null)for(int i=0;i<e.pointerOffsets.length;i++){if(i>0)out.append(',');out.append(Long.toString(e.pointerOffsets[i]));}
            out.append("}, enable=").append(bytes(e.value)).append("},\n");
        }
        out.append("}\n\nlocal function trainerAddress(entry)\n")
           .append("  local address = getAddressSafe(entry.base)\n")
           .append("  if not address or address == 0 then error('Address not found: ' .. entry.base) end\n")
           .append("  for _, offset in ipairs(entry.offsets) do\n    local pointer\n")
           .append("    if entry.width == 4 then\n      pointer = readInteger(address)\n      if pointer and pointer < 0 then pointer = pointer + 4294967296 end\n    else\n      pointer = readQword(address)\n    end\n")
           .append("    if not pointer or pointer == 0 then error('Pointer resolution failed: ' .. entry.name) end\n")
           .append("    address = pointer + offset\n  end\n  return address\nend\n\n")
           .append("local function trainerRead(address, count, name)\n  local bytes = readBytes(address, count, true)\n")
           .append("  if type(bytes) ~= 'table' or #bytes ~= count then error('Could not read original bytes: ' .. name) end\n  return bytes\nend\n\n")
           .append("local function trainerEqual(a, b)\n  if #a ~= #b then return false end\n  for i = 1, #a do if a[i] ~= b[i] then return false end end\n  return true\nend\n\n")
           .append("local function trainerWrite(address, bytes, name)\n  writeBytes(address, bytes)\n  local after = trainerRead(address, #bytes, name)\n")
           .append("  if not trainerEqual(after, bytes) then error('Write verification failed: ' .. name) end\nend\n\n")
           .append("function trainerEnable()\n  local pending = {}\n  for _, entry in ipairs(trainerEntries) do\n    if #entry.enable > 0 then\n")
           .append("      if entry.original then error('Trainer is already enabled: ' .. entry.name) end\n      local address = trainerAddress(entry)\n")
           .append("      local original = trainerRead(address, #entry.enable, entry.name)\n      pending[#pending + 1] = {entry=entry, address=address, original=original}\n")
           .append("    end\n  end\n  local attempted = {}\n  for _, item in ipairs(pending) do\n    attempted[#attempted + 1] = item\n")
           .append("    local ok, err = pcall(trainerWrite, item.address, item.entry.enable, item.entry.name)\n    if not ok then\n")
           .append("      for i = #attempted, 1, -1 do\n        local rollback = attempted[i]\n        local restored = pcall(trainerWrite, rollback.address, rollback.original, rollback.entry.name)\n")
           .append("        if restored then rollback.entry.original = nil; rollback.entry.appliedAddress = nil else rollback.entry.original = rollback.original; rollback.entry.appliedAddress = rollback.address end\n      end\n      error(err)\n    end\n")
           .append("    item.entry.original = item.original\n    item.entry.appliedAddress = item.address\n  end\nend\n\n")
           .append("function trainerDisable()\n  local pending = {}\n  for _, entry in ipairs(trainerEntries) do\n    if entry.original then\n")
           .append("      local current = trainerRead(entry.appliedAddress, #entry.original, entry.name)\n")
           .append("      pending[#pending + 1] = {entry=entry, address=entry.appliedAddress, original=entry.original, current=current}\n")
           .append("    end\n  end\n  local attempted = {}\n  for _, item in ipairs(pending) do\n    attempted[#attempted + 1] = item\n")
           .append("    local ok, err = pcall(trainerWrite, item.address, item.original, item.entry.name)\n    if not ok then\n")
           .append("      for i = #attempted, 1, -1 do pcall(writeBytes, attempted[i].address, attempted[i].current) end\n      error(err)\n    end\n")
           .append("  end\n  for _, item in ipairs(pending) do item.entry.original = nil; item.entry.appliedAddress = nil end\nend\n");
        return out.toString();
    }

    private static String bytes(byte[] raw){StringBuilder out=new StringBuilder("{");for(int i=0;i<raw.length;i++){if(i>0)out.append(',');out.append(raw[i]&255);}return out.append('}').toString();}
    private static String lua(String value){StringBuilder out=new StringBuilder();for(int i=0;i<value.length();i++){char c=value.charAt(i);switch(c){case '\\':out.append("\\\\");break;case '"':out.append("\\\"");break;case '\n':out.append("\\n");break;case '\r':out.append("\\r");break;case '\t':out.append("\\t");break;default:if(c<32||c==127)out.append(String.format(java.util.Locale.ROOT,"\\%03d",(int)c));else out.append(c);}}return out.toString();}
}

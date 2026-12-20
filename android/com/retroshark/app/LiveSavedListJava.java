package com.retroshark.app;

import android.content.Context;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;

final class LiveSavedListJava {
    /** SL-07: was 128. Bounded by list paging, batched freezes and the 32 MiB store below. */
    static final int LIMIT = 16384;

    static final class Hotkey {
        final int keyCode,action,modifiers; final String value;
        Hotkey(int key,int act,int mods,String v){keyCode=key;action=act;modifiers=mods&7;value=v==null?"":v;}
    }

    static final class Entry {
        String name;
        final long address;
        final int kind;
        final byte[] original;
        byte[] value;
        volatile byte[] held;
        boolean available = true;
        boolean pinned;
        int interval = 1000;
        long nextCheck;
        String xorKey="";int freezeMode,byteOrder;boolean signed=true;byte[] low,high;
        // Cheat Engine parity: live multi-level pointer chain, per-entry hotkey, and dropdown value presets.
        String pointerBase = "";
        long[] pointerOffsets;
        int pointerWidth = 8;
        transient long resolvedAddress;
        int hotkeyKeyCode;
        int hotkeyAction; // 0=Toggle Freeze, 1=Set, 2=Increase, 3=Decrease, 4/5=toggle with allow-increase/decrease, 6/7=activate/deactivate
        int hotkeyModifiers; // CE-compatible modifier mask: shift=1, ctrl=2, alt=4
        String hotkeyValue = "";
        final ArrayList<Hotkey> hotkeys=new ArrayList<>();
        String dropdownSpec = "";
        boolean dropdownReadOnly,dropdownDescriptionOnly,displayValueAsItem;
        // Imported CE table hierarchy/activation hints are metadata only; loading never starts a freeze.
        String tableGroupPath = "";
        boolean tableActivationHint;

        long effectiveAddress() {
            return (pointerOffsets != null && pointerOffsets.length > 0 && resolvedAddress != 0) ? resolvedAddress : address;
        }

        Entry(String name, long address, int kind, byte[] value) {
            this.name = name;
            this.address = address;
            this.kind = kind;
            this.original = value.clone();
            this.value = value.clone();
        }
    }

    private final File file;
    final ArrayList<Entry> entries = new ArrayList<>();

    LiveSavedListJava(Context context, String pid, String token) {
        file = new File(context.getFilesDir(), "live-saved-" + pid + "-" + token + ".json");
    }

    void load() throws Exception {
        if (!file.isFile()) return;
        if (file.length() > 32L * 1024 * 1024) throw new Exception("Saved list is too large.");
        JSONArray rows = new JSONArray(new String(Files.readAllBytes(file.toPath()), java.nio.charset.StandardCharsets.UTF_8));
        ArrayList<Entry> loaded = decode(rows);
        entries.clear();
        entries.addAll(loaded);
    }
    /** Shared by the per-process file and SL-08 session export/import. */
    static ArrayList<Entry> decode(JSONArray rows) throws Exception {
        if (rows.length() > LIMIT) throw new Exception("Saved list exceeds " + LIMIT + " values.");
        ArrayList<Entry> loaded = new ArrayList<>();
        for (int i = 0; i < rows.length(); i++) {
            JSONObject row = rows.getJSONObject(i);
            int kind = row.getInt("kind");
            if (kind < 0 || kind >= LiveValue.WIDTHS.length) throw new Exception("Invalid saved type.");
            byte[] value = bytes(row.getJSONArray("value"), LiveValue.WIDTHS[kind]);
            String name = row.getString("name");
            if (name.length() > 64) throw new Exception("Invalid saved name.");
            Entry entry = new Entry(name, Long.parseUnsignedLong(row.getString("address")), kind, value);
            byte[] original = bytes(row.getJSONArray("original"), value.length);
            System.arraycopy(original, 0, entry.original, 0, value.length);
            int interval = row.optInt("interval", 1000);
            if (interval != 500 && interval != 1000 && interval != 2000 && interval != 5000) interval = 1000;
            entry.interval = interval;
            entry.pinned=row.optBoolean("pinned",false);
            entry.xorKey=row.optString("xorKey","");entry.signed=row.optBoolean("signed",true);
            if(row.has("low"))entry.low=bytes(row.getJSONArray("low"),value.length);
            if(row.has("high"))entry.high=bytes(row.getJSONArray("high"),value.length);entry.byteOrder=row.has("byteOrder")?LiveValue.order(row.optInt("byteOrder",0)):row.optBoolean("bigEndian",false)?LiveValue.BIG:LiveValue.LITTLE;entry.freezeMode=Math.max(0,Math.min(3,row.optInt("freezeMode",0)));if(entry.freezeMode==3&&(entry.low==null||entry.high==null))entry.freezeMode=0;
            entry.pointerBase=row.optString("pointerBase","");
            entry.pointerWidth=row.optInt("pointerWidth",8)==4?4:8;
            if(row.has("pointerOffsets")){JSONArray po=row.getJSONArray("pointerOffsets");entry.pointerOffsets=new long[po.length()];for(int j=0;j<po.length();j++)entry.pointerOffsets[j]=Long.parseLong(po.getString(j));}
            entry.hotkeyKeyCode=row.optInt("hotkeyKeyCode",0);
            entry.hotkeyAction=Math.max(0,Math.min(7,row.optInt("hotkeyAction",0)));
            entry.hotkeyModifiers=row.optInt("hotkeyModifiers",0)&7;
            entry.hotkeyValue=row.optString("hotkeyValue","");
            JSONArray hotkeys=row.optJSONArray("hotkeys");
            if(hotkeys!=null){for(int j=0;j<Math.min(hotkeys.length(),32);j++){JSONObject h=hotkeys.optJSONObject(j);if(h==null)continue;int key=h.optInt("key",0),action=Math.max(0,Math.min(7,h.optInt("action",0)));if(key<=0||key>512)continue;entry.hotkeys.add(new Hotkey(key,action,h.optInt("modifiers",0),h.optString("value","")));}}
            if(entry.hotkeys.isEmpty()&&entry.hotkeyKeyCode>0)entry.hotkeys.add(new Hotkey(entry.hotkeyKeyCode,entry.hotkeyAction,entry.hotkeyModifiers,entry.hotkeyValue));
            if(!entry.hotkeys.isEmpty()){Hotkey h=entry.hotkeys.get(0);entry.hotkeyKeyCode=h.keyCode;entry.hotkeyAction=h.action;entry.hotkeyModifiers=h.modifiers;entry.hotkeyValue=h.value;}
            entry.dropdownSpec=row.optString("dropdownSpec","");
            entry.dropdownReadOnly=row.optBoolean("dropdownReadOnly",false);
            entry.dropdownDescriptionOnly=row.optBoolean("dropdownDescriptionOnly",false);
            entry.displayValueAsItem=row.optBoolean("displayValueAsItem",false);
            entry.tableGroupPath=row.optString("tableGroupPath","");
            entry.tableActivationHint=row.optBoolean("tableActivationHint",false);
            loaded.add(entry);
        }
        return loaded;
    }

    void save() throws Exception {
        JSONArray rows = encode(entries);
        File temporary = new File(file.getPath() + ".tmp");
        Files.write(temporary.toPath(), rows.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Files.move(temporary.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }
    static JSONArray encode(java.util.List<Entry> entries) throws Exception {
        JSONArray rows = new JSONArray();
        for (Entry entry : entries) {
            JSONObject row = new JSONObject();
            row.put("name", entry.name);
            row.put("address", Long.toUnsignedString(entry.address));
            row.put("kind", entry.kind);
            row.put("value", array(entry.value));
            row.put("original", array(entry.original));
            row.put("interval", entry.interval);
            if(entry.pinned)row.put("pinned",true);
            row.put("xorKey",entry.xorKey);row.put("signed",entry.signed);if(entry.low!=null)row.put("low",array(entry.low));if(entry.high!=null)row.put("high",array(entry.high));row.put("bigEndian",entry.byteOrder==LiveValue.BIG);row.put("byteOrder",entry.byteOrder);row.put("freezeMode",entry.freezeMode);
            if(entry.pointerOffsets!=null&&entry.pointerOffsets.length>0){row.put("pointerBase",entry.pointerBase);row.put("pointerWidth",entry.pointerWidth);JSONArray po=new JSONArray();for(long off:entry.pointerOffsets)po.put(Long.toString(off));row.put("pointerOffsets",po);}
            if(!entry.hotkeys.isEmpty()){JSONArray hotkeys=new JSONArray();for(Hotkey h:entry.hotkeys){JSONObject item=new JSONObject();item.put("key",h.keyCode);item.put("action",h.action);item.put("modifiers",h.modifiers);item.put("value",h.value);hotkeys.put(item);}row.put("hotkeys",hotkeys);Hotkey h=entry.hotkeys.get(0);row.put("hotkeyKeyCode",h.keyCode);row.put("hotkeyAction",h.action);row.put("hotkeyModifiers",h.modifiers);if(!h.value.isEmpty())row.put("hotkeyValue",h.value);}
            else if(entry.hotkeyKeyCode!=0){row.put("hotkeyKeyCode",entry.hotkeyKeyCode);row.put("hotkeyAction",entry.hotkeyAction);row.put("hotkeyModifiers",entry.hotkeyModifiers);if(!entry.hotkeyValue.isEmpty())row.put("hotkeyValue",entry.hotkeyValue);}
            if(!entry.dropdownSpec.isEmpty())row.put("dropdownSpec",entry.dropdownSpec);
            if(entry.dropdownReadOnly)row.put("dropdownReadOnly",true);
            if(entry.dropdownDescriptionOnly)row.put("dropdownDescriptionOnly",true);
            if(entry.displayValueAsItem)row.put("displayValueAsItem",true);
            if(!entry.tableGroupPath.isEmpty())row.put("tableGroupPath",entry.tableGroupPath);
            if(entry.tableActivationHint)row.put("tableActivationHint",true);
            rows.put(row);
        }
        return rows;
    }

    private static JSONArray array(byte[] bytes) {
        JSONArray array = new JSONArray();
        for (byte value : bytes) array.put(value & 255);
        return array;
    }

    private static byte[] bytes(JSONArray array, int size) throws Exception {
        if (array.length() != size) throw new Exception("Invalid saved value length.");
        byte[] bytes = new byte[size];
        for (int i = 0; i < size; i++) {
            int value = array.getInt(i);
            if (value < 0 || value > 255) throw new Exception("Invalid saved byte.");
            bytes[i] = (byte)value;
        }
        return bytes;
    }
}

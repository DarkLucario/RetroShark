package com.retroshark.app;

import android.content.Context;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;

final class LiveSavedList {
    /** SL-07: was 128. Bounded by list paging, batched freezes and the 32 MiB store below. */
    static final int LIMIT = 16384;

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

    LiveSavedList(Context context, String pid, String token) {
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

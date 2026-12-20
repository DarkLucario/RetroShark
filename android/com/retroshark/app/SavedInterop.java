package com.retroshark.app;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Locale;

/**
 * SL-06/SL-08 interchange with GameGuardian, Android-free.
 * Export: a GG Lua script using the documented gg.loadResults / gg.addListItems API, so GG itself restores the
 * results and saved list. Import: GG "Save list" (native, hex) and "Save as text" layouts, see parseGgList.
 */
final class SavedInterop {
    private SavedInterop() { }

    static final class Row {
        final String name; final long address; final int kind; final byte[] value;
        final boolean freeze; final int freezeMode; final String low, high;
        Row(String name, long address, int kind, byte[] value, boolean freeze, int freezeMode, String low, String high) {
            this.name = name; this.address = address; this.kind = kind; this.value = value;
            this.freeze = freeze; this.freezeMode = freezeMode; this.low = low; this.high = high;
        }
    }
    /** RetroShark freeze modes 0 Normal, 1 May decrease, 2 May increase, 3 Within range → GG constant names. */
    static final String[] GG_FREEZE = {"gg.FREEZE_NORMAL", "gg.FREEZE_MAY_DECREASE", "gg.FREEZE_MAY_INCREASE", "gg.FREEZE_IN_RANGE"};
    /** GG numeric freezeType 0..3 (normal, may increase, may decrease, in range) → RetroShark mode. */
    static int modeFromGg(int ggType) { return NativeLogic.savedInteropModeFromGg(ggType); }
    static final String[] GG_TYPE_CONSTANTS = {"gg.TYPE_BYTE", "gg.TYPE_WORD", "gg.TYPE_DWORD", "gg.TYPE_QWORD", "gg.TYPE_FLOAT", "gg.TYPE_DOUBLE", "gg.TYPE_XOR"};
    static int kindFromFlags(int flags) { return NativeLogic.savedInteropKindFromFlags(flags); }

    static String lua(String text) { return NativeLogic.savedInteropLua(text); }
    /** Lua numeric literal for a decoded value: integers exact, floats with full precision, non-finite via arithmetic. */
    static String luaNumber(String decoded) { return NativeLogic.savedInteropLuaNumber(decoded); }

    /** One GG script restoring results (gg.loadResults) and the saved list (gg.addListItems, with freezes). */
    static String ggScript(String app, String pid, Iterable<Row> results, long resultCount, Iterable<Row> saved) {
        long[] pairs = new long[2*(int)Math.min(1000000, Math.max(0,resultCount))];
        int at = 0;
        for (Row r : results) {
            if (at == pairs.length) pairs = java.util.Arrays.copyOf(pairs, Math.max(16,at*2));
            pairs[at++] = r.address;
            pairs[at++] = r.kind;
        }
        if (at != pairs.length) pairs = java.util.Arrays.copyOf(pairs,at);
        return NativeLogic.savedInteropExport(app,pid,pairs,pack(saved),false);
    }

    static final String[] GG_TYPE_NAMES = {"Byte", "Word", "Dword", "Qword", "Float", "Double", "Xor"};
    private static String[] pack(Iterable<Row> rows) {
        ArrayList<String> fields = new ArrayList<>();
        for (Row row : rows) {
            fields.add(row.name);
            fields.add(Long.toString(row.address));
            fields.add(Integer.toString(row.kind));
            fields.add(new String(row.value,java.nio.charset.StandardCharsets.ISO_8859_1));
            fields.add(Boolean.toString(row.freeze));
            fields.add(Integer.toString(row.freezeMode));
            fields.add(row.low);
            fields.add(row.high);
        }
        return fields.toArray(new String[0]);
    }

    /**
     * Parses a GG saved list in either layout, checked against GG 102 captures (work/thor-acceptance-20261130/continued):
     * native "Save list": a PID line, then name|address|flags|value|freeze|freezeType|from|to|... with flags, value and
     * bounds as hex raw bits (Xor already address-encoded); text "Save as text": "A; ADDR; name; value; Type" with a
     * decimal, comma-grouped value and no freeze state. Lines with neither layout are skipped.
     */
    static ArrayList<Row> parseGgList(String text, int limit) throws IOException {
        String[] fields = NativeLogic.savedInteropParse(text,limit);
        ArrayList<Row> rows = new ArrayList<>(fields.length/8);
        for (int i=0;i<fields.length;i+=8) {
            rows.add(new Row(fields[i],Long.parseLong(fields[i+1]),Integer.parseInt(fields[i+2]),
                fields[i+3].getBytes(java.nio.charset.StandardCharsets.ISO_8859_1),
                Boolean.parseBoolean(fields[i+4]),Integer.parseInt(fields[i+5]),
                fields[i+6].isEmpty()?null:fields[i+6],fields[i+7].isEmpty()?null:fields[i+7]));
        }
        return rows;
    }

    /** GG freezeType (0 normal, 1 may increase, 2 may decrease, 3 range) for a RetroShark mode. */
    static int ggFromMode(int mode) { return NativeLogic.savedInteropGgFromMode(mode); }
    // List value conversion and decimal grouping are performed by saved_interop.rs.
    /**
     * gg.saveList output in GG 102's layouts: native (PID line, name|address|flags hex|raw hex|freeze|type|from|to|||0)
     * or SAVE_AS_TEXT ("A; ADDR; name; value; Type", comma-grouped integers, no freeze state).
     */
    static String ggListText(String pid, Iterable<Row> rows, boolean asText) {
        return NativeLogic.savedInteropExport(null,pid,null,pack(rows),asText);
    }
}

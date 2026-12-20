package com.retroshark.app;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Locale;

/**
 * SL-06/SL-08 interchange with GameGuardian, Android-free.
 * Export: a GG Lua script using the documented gg.loadResults / gg.addListItems API, so GG itself restores the
 * results and saved list. Import: GG "Save list" (native, hex) and "Save as text" layouts, see parseGgList.
 */
final class SavedInteropJava {
    private SavedInteropJava() { }

    static final class Row {
        final String name; final long address; final int kind; final byte[] value;
        final boolean freeze; final int freezeMode; final String low, high;
        Row(String name, long address, int kind, byte[] value, boolean freeze, int freezeMode, String low, String high) {
            this.name = name; this.address = address; this.kind = kind; this.value = value;
            this.freeze = freeze; this.freezeMode = freezeMode; this.low = low; this.high = high;
        }
    }
    /** RetroShark freeze modes 0 Normal, 1 May decrease, 2 May increase, 3 Within range â†’ GG constant names. */
    static final String[] GG_FREEZE = {"gg.FREEZE_NORMAL", "gg.FREEZE_MAY_DECREASE", "gg.FREEZE_MAY_INCREASE", "gg.FREEZE_IN_RANGE"};
    /** GG numeric freezeType 0..3 (normal, may increase, may decrease, in range) â†’ RetroShark mode. */
    static int modeFromGg(int ggType) { return ggType == 1 ? 2 : ggType == 2 ? 1 : ggType == 3 ? 3 : 0; }
    static final String[] GG_TYPE_CONSTANTS = {"gg.TYPE_BYTE", "gg.TYPE_WORD", "gg.TYPE_DWORD", "gg.TYPE_QWORD", "gg.TYPE_FLOAT", "gg.TYPE_DOUBLE", "gg.TYPE_XOR"};
    static int kindFromFlags(int flags) {
        for (int k = 0; k < Diagnostics.GG_FLAGS.length; k++) if (Diagnostics.GG_FLAGS[k] == flags) return k;
        return -1;
    }

    static String lua(String text) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : text.toCharArray()) {
            if (c == '\\' || c == '"') out.append('\\').append(c);
            else if (c < 32 || c == 127) out.append(String.format(Locale.ROOT, "\\%03d", (int)c));
            else out.append(c);
        }
        return out.append('"').toString();
    }
    /** Lua numeric literal for a decoded value: integers exact, floats with full precision, non-finite via arithmetic. */
    static String luaNumber(String decoded) {
        if (decoded.equals("NaN")) return "0/0";
        if (decoded.equals("Infinity")) return "1/0";
        if (decoded.equals("-Infinity")) return "-1/0";
        return decoded;
    }

    /** One GG script restoring results (gg.loadResults) and the saved list (gg.addListItems, with freezes). */
    static String ggScript(String app, String pid, Iterable<Row> results, long resultCount, Iterable<Row> saved) {
        StringBuilder out = new StringBuilder();
        out.append("-- RetroShark export for GameGuardian. App: ").append(app.replace('\n', ' ')).append(" (PID ").append(pid).append(")\n");
        out.append("-- Select the same process in GameGuardian before running. Addresses are only valid for that process instance.\n");
        out.append("local r = {}\n");
        for (Row row : results) out.append("r[#r+1] = {address = 0x").append(Long.toHexString(row.address).toUpperCase(Locale.ROOT))
                .append(", flags = ").append(GG_TYPE_CONSTANTS[row.kind]).append("}\n");
        out.append("gg.clearResults()\nif #r > 0 then gg.loadResults(r) end\n");
        out.append("local s = {}\n");
        for (Row row : saved) {
            out.append("s[#s+1] = {name = ").append(lua(row.name)).append(", address = 0x").append(Long.toHexString(row.address).toUpperCase(Locale.ROOT))
                    .append(", flags = ").append(GG_TYPE_CONSTANTS[row.kind]).append(", value = ").append(luaNumber(LiveValue.display(row.value, row.kind, row.address, true)))
                    .append(", freeze = ").append(row.freeze).append(", freezeType = ").append(GG_FREEZE[row.freezeMode]);
            if (row.freezeMode == 3 && row.low != null && row.high != null) out.append(", freezeFrom = ").append(luaNumber(row.low)).append(", freezeTo = ").append(luaNumber(row.high));
            out.append("}\n");
        }
        out.append("if #s > 0 then gg.addListItems(s) end\n");
        out.append("gg.toast(\"RetroShark: \" .. #r .. \" results, \" .. #s .. \" saved values\")\n");
        return out.toString();
    }

    static final String[] GG_TYPE_NAMES = {"Byte", "Word", "Dword", "Qword", "Float", "Double", "Xor"};
    private static final java.util.regex.Pattern TEXT_ITEM = java.util.regex.Pattern.compile("^\\s*[A-Za-z]{0,3};\\s*([0-9A-Fa-f]{1,16});\\s?(.*);\\s*([^;]*?);\\s*([A-Za-z]+)\\s*$");

    private static byte[] rawBytes(String hex, int kind) {
        long bits = hex.startsWith("-") ? Long.parseLong(hex, 16) : Long.parseUnsignedLong(hex, 16);
        byte[] value = new byte[LiveValue.WIDTHS[kind]];
        for (int i = 0; i < value.length; i++) value[i] = (byte)(bits >>> (8 * i));
        return value;
    }
    private static String clip(String name, long address) {
        name = name.length() > 64 ? name.substring(0, 64) : name;
        return name.isEmpty() ? "Var #" + Long.toHexString(address).toUpperCase(Locale.ROOT) : name;
    }

    /**
     * Parses a GG saved list in either layout, checked against GG 102 captures (work/thor-acceptance-20261130/continued):
     * native "Save list": a PID line, then name|address|flags|value|freeze|freezeType|from|to|... with flags, value and
     * bounds as hex raw bits (Xor already address-encoded); text "Save as text": "A; ADDR; name; value; Type" with a
     * decimal, comma-grouped value and no freeze state. Lines with neither layout are skipped.
     */
    static ArrayList<Row> parseGgList(String text, int limit) throws IOException {
        ArrayList<Row> out = new ArrayList<>();
        int number = 0;
        for (String raw : text.split("\r?\n")) {
            number++;
            String[] f = raw.split("\\|", -1);
            java.util.regex.Matcher m;
            if (f.length >= 5 && f[1].matches("[0-9A-Fa-f]{1,16}") && f[2].matches("[0-9A-Fa-f]{1,3}") && f[3].matches("-?[0-9A-Fa-f]{1,16}")) {
                int kind = kindFromFlags(Integer.parseInt(f[2], 16));
                if (kind < 0) throw new IOException("Line " + number + ": unsupported GameGuardian type flags 0x" + f[2] + ".");
                long address = Long.parseUnsignedLong(f[1], 16);
                byte[] value = rawBytes(f[3], kind);
                boolean freeze = f[4].equals("1");
                int mode = f.length > 5 && f[5].matches("[0-3]") ? modeFromGg(Integer.parseInt(f[5])) : 0;
                String low = null, high = null;
                if (mode == 3) {
                    if (f.length > 7 && f[6].matches("-?[0-9A-Fa-f]{1,16}") && f[7].matches("-?[0-9A-Fa-f]{1,16}")) {
                        low = LiveValue.display(rawBytes(f[6], kind), kind, address, true);
                        high = LiveValue.display(rawBytes(f[7], kind), kind, address, true);
                    } else mode = 0;
                }
                out.add(new Row(clip(f[0], address), address, kind, value, freeze, mode, low, high));
            } else if ((m = TEXT_ITEM.matcher(raw)).matches()) {
                int kind = -1;
                for (int k = 0; k < GG_TYPE_NAMES.length; k++) if (GG_TYPE_NAMES[k].equalsIgnoreCase(m.group(4))) kind = k;
                if (kind < 0) throw new IOException("Line " + number + ": unsupported GameGuardian type " + m.group(4) + ".");
                long address = Long.parseUnsignedLong(m.group(1), 16);
                byte[] value;
                try { value = LiveValue.encode(m.group(3).replace(",", "").trim(), kind, address); }
                catch (RuntimeException bad) { throw new IOException("Line " + number + ": bad " + GG_TYPE_NAMES[kind] + " value " + m.group(3) + "."); }
                out.add(new Row(clip(m.group(2).trim(), address), address, kind, value, false, 0, null, null));
            } else continue;
            if (out.size() > limit) throw new IOException("The list has more than " + limit + " values.");
        }
        if (out.isEmpty()) throw new IOException("No GameGuardian list items were found.");
        return out;
    }

    /** GG freezeType (0 normal, 1 may increase, 2 may decrease, 3 range) for a RetroShark mode. */
    static int ggFromMode(int mode) { return mode == 1 ? 2 : mode == 2 ? 1 : mode == 3 ? 3 : 0; }
    private static String rawHex(byte[] value) {
        long bits = 0;
        for (int i = 0; i < value.length; i++) bits |= (long)(value[i] & 255) << (8 * i);
        return Long.toHexString(bits);
    }
    private static String grouped(String decimal) {
        boolean negative = decimal.startsWith("-"); String digits = negative ? decimal.substring(1) : decimal;
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < digits.length(); i++) { if (i > 0 && (digits.length() - i) % 3 == 0) out.append(','); out.append(digits.charAt(i)); }
        return (negative ? "-" : "") + out;
    }
    /**
     * gg.saveList output in GG 102's layouts: native (PID line, name|address|flags hex|raw hex|freeze|type|from|to|||0)
     * or SAVE_AS_TEXT ("A; ADDR; name; value; Type", comma-grouped integers, no freeze state).
     */
    static String ggListText(String pid, Iterable<Row> rows, boolean asText) {
        StringBuilder out = new StringBuilder();
        if (!asText) out.append(pid).append('\n');
        for (Row row : rows) {
            String name = row.name.replace('\n', ' ').replace('\r', ' ');
            if (asText) {
                String value = LiveValue.display(row.value, row.kind, row.address, true);
                out.append("A; ").append(Long.toHexString(row.address).toUpperCase(Locale.ROOT)).append("; ").append(name).append("; ")
                        .append(row.kind == 4 || row.kind == 5 ? value : grouped(value)).append("; ").append(GG_TYPE_NAMES[row.kind]).append('\n');
                continue;
            }
            String low = "0", high = "0";
            if (row.freezeMode == 3 && row.low != null && row.high != null) {
                try { low = rawHex(LiveValue.encode(row.low, row.kind, row.address)); high = rawHex(LiveValue.encode(row.high, row.kind, row.address)); } catch (RuntimeException ignored) { }
            }
            out.append(name.replace('|', '/')).append('|').append(Long.toHexString(row.address)).append('|').append(Integer.toHexString(Diagnostics.GG_FLAGS[row.kind]))
                    .append('|').append(rawHex(row.value)).append('|').append(row.freeze ? 1 : 0).append('|').append(ggFromMode(row.freezeMode))
                    .append('|').append(low).append('|').append(high).append("|||0\n");
        }
        return out.toString();
    }
}

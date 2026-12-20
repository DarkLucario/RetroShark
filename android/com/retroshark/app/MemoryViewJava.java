package com.retroshark.app;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Android-free model behind the live memory browser (MB-06 to MB-08).
 * Region catalog lines come from the root helper's "regions" command:
 * label, start (hex), end (hex), permissions, mapping name, tab separated.
 */
final class MemoryViewJava {
    private MemoryViewJava() { }

    /** Pointer destination classes, following the GG help: executable, writable, read-only, rare writable+executable. */
    static final int NO_POINTER = 0, READ_ONLY = 1, WRITABLE = 2, EXECUTABLE = 3, WRITE_EXECUTE = 4;
    static final String[] POINTER_NAMES = {"No pointer", "Read-only", "Writable", "Executable", "Writable + executable"};
    /** Text colors drawn for pointer bytes: GG 102 res/values/colors.xml pointer_unknown, pointer_readable,
     *  pointer_writable, pointer_executable and pointer_executable_writable. */
    static final int[] POINTER_COLORS = {0xffffffff, 0xffffff55, 0xffaa55ff, 0xffff55aa, 0xffff55ff};

    /** Browser display formats. Byte uses the existing Hex/Decimal/ASCII toggles. */
    static final int BYTES = 0, WORD = 1, DWORD = 2, QWORD = 3, FLOAT = 4, DOUBLE = 5, ARM64 = 6, ARM = 7, THUMB = 8, X86 = 9, X64 = 10;
    static final String[] FORMAT_NAMES = {"Bytes", "Word", "Dword", "Qword", "Float", "Double", "ARM64 code", "ARM code", "Thumb code", "x86 code", "x64 code"};
    static final int[] FORMAT_WIDTHS = {1, 2, 4, 8, 4, 8, 4, 4, 2, 1, 1};
    /** LiveValue kind for typed formats; -1 for bytes/code. */
    static final int[] FORMAT_KIND = {-1, 1, 2, 3, 4, 5, -1, -1, -1, -1, -1};
    /** disasm.rs architecture index for code formats; -1 otherwise. */
    static final int[] FORMAT_ARCH = {-1, -1, -1, -1, -1, -1, 0, 1, 2, 3, 4};
    static boolean code(int format) { return FORMAT_ARCH[format] >= 0; }

    static final class Region {
        final String label, access, name;
        final long start, end;
        Region(String label, long start, long end, String access, String name) {
            this.label = label; this.start = start; this.end = end; this.access = access; this.name = name;
        }
        boolean readable() { return access.length() > 0 && access.charAt(0) == 'r'; }
        boolean contains(long address) { return Long.compareUnsigned(address, start) >= 0 && Long.compareUnsigned(address, end) < 0; }
        /** GG 102 RegionList order: w+x, then x, then w, then r; anything else (for example ---p) is no pointer. */
        int pointerClass() {
            boolean write = access.length() > 1 && access.charAt(1) == 'w', exec = access.length() > 2 && access.charAt(2) == 'x';
            return write && exec ? WRITE_EXECUTE : exec ? EXECUTABLE : write ? WRITABLE : readable() ? READ_ONLY : NO_POINTER;
        }
        String describe() {
            return label + " · " + hex(start) + "-" + hex(end) + " · " + access + (name.isEmpty() ? "" : " · " + name);
        }
    }

    static final class Map {
        final Region[] regions;
        final boolean wide;
        Map(Region[] regions) {
            this.regions = regions;
            boolean w = false;
            for (Region r : regions) if (Long.compareUnsigned(r.end, 0x100000000L) > 0) { w = true; break; }
            wide = w;
        }
        static Map parse(String catalog) {
            ArrayList<Region> out = new ArrayList<>();
            for (String line : catalog.split("\n")) {
                String[] f = line.split("\t", 5);
                if (f.length < 4) continue;
                try {
                    long a = Long.parseUnsignedLong(f[1].trim(), 16), b = Long.parseUnsignedLong(f[2].trim(), 16);
                    if (Long.compareUnsigned(a, b) >= 0) continue;
                    out.add(new Region(f[0].trim(), a, b, f[3].trim(), f.length > 4 ? f[4].trim() : ""));
                } catch (NumberFormatException ignored) { }
            }
            Region[] sorted = out.toArray(new Region[0]);
            Arrays.sort(sorted, (x, y) -> Long.compareUnsigned(x.start, y.start));
            return new Map(sorted);
        }
        /** Index of the last region starting at or before address, or -1. */
        private int floor(long address) {
            int lo = 0, hi = regions.length - 1, found = -1;
            while (lo <= hi) {
                int mid = (lo + hi) >>> 1;
                if (Long.compareUnsigned(regions[mid].start, address) <= 0) { found = mid; lo = mid + 1; } else hi = mid - 1;
            }
            return found;
        }
        Region at(long address) {
            int i = floor(address);
            return i >= 0 && regions[i].contains(address) ? regions[i] : null;
        }
        /** First readable region starting after the region (or hole) holding address. */
        Region nextReadable(long address) {
            for (int i = floor(address) + 1; i < regions.length; i++) if (regions[i].readable()) return regions[i];
            return null;
        }
        /** Last readable region that ends at or before address and is not the region holding it. */
        Region previousReadable(long address) {
            int i = floor(address);
            if (i >= 0 && regions[i].contains(address)) i--;
            for (; i >= 0; i--) if (regions[i].readable()) return regions[i];
            return null;
        }
        /** Readable [start,end) pieces of [base, base+length), split at mapping edges. */
        long[] readableSpans(long base, int length) {
            long end = base + length;
            ArrayList<long[]> out = new ArrayList<>();
            int i = Math.max(0, floor(base));
            for (; i < regions.length; i++) {
                Region r = regions[i];
                if (Long.compareUnsigned(r.start, end) >= 0) break;
                if (!r.readable() || Long.compareUnsigned(r.end, base) <= 0) continue;
                long a = Long.compareUnsigned(r.start, base) > 0 ? r.start : base, b = Long.compareUnsigned(r.end, end) < 0 ? r.end : end;
                if (Long.compareUnsigned(a, b) < 0) {
                    if (!out.isEmpty() && out.get(out.size() - 1)[1] == a) out.get(out.size() - 1)[1] = b;
                    else out.add(new long[]{a, b});
                }
            }
            long[] flat = new long[out.size() * 2];
            for (int j = 0; j < out.size(); j++) { flat[2 * j] = out.get(j)[0]; flat[2 * j + 1] = out.get(j)[1]; }
            return flat;
        }
        /** GG-style destination class of a possible pointer value; unallocated or unreadable targets are "no pointer". */
        int pointerClass(long value) {
            if (value == 0) return NO_POINTER;
            Region r = at(value);
            if (r == null && wide) {
                // Android ARM64 heap pointers may carry a top-byte tag (TBI); compare their untagged address.
                long untagged = value & 0x00ffffffffffffffL;
                if (untagged != value) r = at(untagged);
            }
            return r == null ? NO_POINTER : r.pointerClass();
        }
    }

    /** Readable mask for one window, filled from spans. */
    static boolean[] mask(long base, int length, long[] spans) {
        boolean[] valid = new boolean[length];
        for (int i = 0; i + 1 < spans.length; i += 2) {
            int a = (int)(spans[i] - base), b = (int)(spans[i + 1] - base);
            for (int j = Math.max(0, a); j < Math.min(length, b); j++) valid[j] = true;
        }
        return valid;
    }
    static boolean allValid(boolean[] valid, int from, int width) {
        if (valid == null) return true;
        if (from < 0 || from + width > valid.length) return false;
        for (int i = from; i < from + width; i++) if (!valid[i]) return false;
        return true;
    }
    static boolean any(boolean[] valid) { if (valid == null) return true; for (boolean v : valid) if (v) return true; return false; }

    /** Per-byte pointer classes for aligned cells of a window. Like GG 102's memory editor, 4-byte values are
     *  always tested (ART heap references are 32-bit); in 64-bit processes an 8-byte pointer takes precedence. */
    static byte[] pointerClasses(Map map, byte[] bytes, boolean[] valid, long base, int byteOrder) {
        byte[] out = new byte[bytes.length];
        if (map == null) return out;
        for (int i = (int)((4 - (base % 4)) % 4); i + 4 <= bytes.length; i += 4) {
            if (!allValid(valid, i, 4)) continue;
            int kind = map.pointerClass(value(bytes, i, 4, byteOrder));
            if (kind != NO_POINTER) Arrays.fill(out, i, i + 4, (byte)kind);
        }
        if (map.wide) for (int i = (int)((8 - (base % 8)) % 8); i + 8 <= bytes.length; i += 8) {
            if (!allValid(valid, i, 8)) continue;
            int kind = map.pointerClass(value(bytes, i, 8, byteOrder));
            if (kind != NO_POINTER) Arrays.fill(out, i, i + 8, (byte)kind);
        }
        return out;
    }
    private static long value(byte[] bytes, int at, int width, int byteOrder) {
        long value = 0;
        for (int j = 0; j < width; j++) value |= (long)(bytes[at + LiveValue.hostIndex(byteOrder, width, j)] & 255) << (8 * j);
        return value;
    }

    /** Typed cell label for bytes[from, from+width) in a data format, "??" when unreadable. */
    static String cell(byte[] bytes, boolean[] valid, int from, int format, long address, boolean signed, int byteOrder) {
        int width = FORMAT_WIDTHS[format];
        if (from + width > bytes.length || !allValid(valid, from, width)) return "?";
        byte[] value = Arrays.copyOfRange(bytes, from, from + width);
        value = LiveValue.toOrder(value, byteOrder);
        long bits = 0;
        for (int i = 0; i < width; i++) bits |= (long)(value[i] & 255) << (8 * i);
        if (format == FLOAT) return compact(Float.intBitsToFloat((int)bits));
        if (format == DOUBLE) return compact(Double.longBitsToDouble(bits));
        return LiveValue.display(value, FORMAT_KIND[format], address, signed);
    }
    /** Short floating text that fits a narrow cell; exact values stay available through Edit. */
    static String compact(double value) {
        if (Double.isNaN(value)) return "NaN";
        if (Double.isInfinite(value)) return value > 0 ? "Inf" : "-Inf";
        if (value == 0) return (1 / value < 0) ? "-0" : "0";
        double magnitude = Math.abs(value);
        String text = magnitude >= 1e-4 && magnitude < 1e7 ? String.format(Locale.ROOT, "%.6g", value) : String.format(Locale.ROOT, "%.3e", value);
        if (text.contains("e")) {
            String[] parts = text.split("e");
            String mantissa = parts[0].contains(".") ? parts[0].replaceAll("0+$", "").replaceAll("\\.$", "") : parts[0];
            return mantissa + "E" + Integer.parseInt(parts[1]);
        }
        return text.contains(".") ? text.replaceAll("0+$", "").replaceAll("\\.$", "") : text;
    }

    /** One decoded instruction or raw unit for code formats. */
    static final class Instruction {
        final long address; final int offset, length; final String bytes, text;
        Instruction(long address, int offset, int length, String bytes, String text) {
            this.address = address; this.offset = offset; this.length = length; this.bytes = bytes; this.text = text;
        }
    }
    interface Decoder { String decode(byte[] code, int architecture, long address); }

    /**
     * Decodes the readable parts of a window. Capstone stops at the first invalid unit, so
     * undecodable units become ".inst"/".short" rows and decoding resumes after them.
     */
    static ArrayList<Instruction> disassemble(byte[] bytes, boolean[] valid, long base, int format, Decoder decoder) {
        ArrayList<Instruction> out = new ArrayList<>();
        int unit = FORMAT_WIDTHS[format], arch = FORMAT_ARCH[format];
        int at = (int)((unit - Math.floorMod(base, unit)) % unit);
        while (at + unit <= bytes.length) {
            if (!allValid(valid, at, unit)) { out.add(new Instruction(base + at, at, unit, "", "??")); at += unit; continue; }
            int end = at;
            while (end + unit <= bytes.length && allValid(valid, end, unit)) end += unit;
            int decodedTo = at;
            String text = decoder.decode(Arrays.copyOfRange(bytes, at, end), arch, base + at);
            if (text != null) for (String line : text.split("\n")) {
                Instruction insn = parseLine(line, base);
                if (insn == null || insn.offset != decodedTo || insn.offset + insn.length > end) continue;
                out.add(insn); decodedTo += insn.length;
            }
            // disasm.rs caps one call at 128 rows; resume after a capped batch instead of marking it invalid.
            boolean capped = text != null && text.contains("more instruction(s) omitted") && decodedTo > at;
            if (decodedTo < end && !capped) {
                out.add(raw(bytes, decodedTo, unit, base, format));
                decodedTo += unit;
            }
            at = decodedTo;
        }
        return out;
    }
    private static Instruction raw(byte[] bytes, int offset, int unit, long base, int format) {
        long value = 0;
        for (int i = 0; i < unit; i++) value |= (long)(bytes[offset + i] & 255) << (8 * i);
        return new Instruction(base + offset, offset, unit, hexBytes(bytes, offset, unit),
                (unit == 2 ? ".short 0x" + String.format(Locale.ROOT, "%04X", value) : ".inst 0x" + String.format(Locale.ROOT, "%08X", value)) + "  (undecodable)");
    }
    /** Parses "%016X  AA BB CC DD   mnemonic ops" rows from disasm.rs. */
    static Instruction parseLine(String line, long base) {
        if (line.length() < 18 || !line.substring(0, 16).matches("[0-9A-F]{16}")) return null;
        long address = Long.parseUnsignedLong(line.substring(0, 16), 16);
        String rest = line.substring(16).trim();
        int length = 0, i = 0;
        while (i + 1 < rest.length() && isHex(rest.charAt(i)) && isHex(rest.charAt(i + 1)) && (i + 2 == rest.length() || rest.charAt(i + 2) == ' ')) { length++; i += 3; }
        if (length == 0) return null;
        String bytes = rest.substring(0, Math.min(rest.length(), i)).trim();
        String text = rest.substring(Math.min(rest.length(), i)).trim().replaceAll("\\s+", " ");
        return new Instruction(address, (int)(address - base), length, bytes, text);
    }
    private static boolean isHex(char c) { return c >= '0' && c <= '9' || c >= 'A' && c <= 'F'; }

    /**
     * GG memory-editor filter: ^ anchors the start, $ the end, * matches any run, ? one character.
     * Without anchors the filter matches anywhere in the row. Matching ignores letter case.
     */
    static Pattern filter(String pattern) {
        if (pattern == null || pattern.trim().isEmpty()) return null;
        String p = pattern.trim();
        boolean start = p.startsWith("^"), end = p.endsWith("$") && p.length() > (start ? 1 : 0);
        if (start) p = p.substring(1);
        if (end) p = p.substring(0, p.length() - 1);
        StringBuilder regex = new StringBuilder(start ? "^" : "");
        for (char c : p.toCharArray()) {
            if (c == '*') regex.append(".*");
            else if (c == '?') regex.append('.');
            else regex.append(Pattern.quote(Character.toString(c)));
        }
        if (end) regex.append('$');
        return Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    }
    static boolean matches(Pattern filter, String row) { return filter == null || filter.matcher(row).find(); }

    /** Plain text of one 16-byte data row, used for filtering and copying. */
    static String rowText(byte[] bytes, boolean[] valid, int start, long base, int format, boolean decimal, boolean ascii, boolean signed, int byteOrder) {
        StringBuilder out = new StringBuilder(hex(base + start));
        int width = FORMAT_WIDTHS[format];
        if (format == BYTES) {
            for (int i = start; i < Math.min(bytes.length, start + 16); i++) {
                out.append(' ');
                if (!allValid(valid, i, 1)) { out.append("??"); continue; }
                int v = bytes[i] & 255;
                out.append(decimal ? Integer.toString(v) : String.format(Locale.ROOT, "%02X", v));
            }
            if (ascii) {
                out.append(' ');
                for (int i = start; i < Math.min(bytes.length, start + 16); i++) {
                    int v = bytes[i] & 255;
                    out.append(!allValid(valid, i, 1) ? '?' : v >= 32 && v <= 126 ? (char)v : '.');
                }
            }
        } else for (int i = start; i + width <= Math.min(bytes.length, start + 16); i += width)
            out.append(' ').append(cell(bytes, valid, i, format, base + i, signed, byteOrder));
        return out.toString();
    }

    static String hexBytes(byte[] bytes, int from, int length) {
        StringBuilder out = new StringBuilder();
        for (int i = from; i < from + length; i++) { if (out.length() > 0) out.append(' '); out.append(String.format(Locale.ROOT, "%02X", bytes[i] & 255)); }
        return out.toString();
    }
    static String hex(long value) { return Long.toHexString(value).toUpperCase(Locale.ROOT); }
}

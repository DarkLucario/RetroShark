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
final class MemoryView {
    private MemoryView() { }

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
        /** Catalog text of the regions; native calls re-parse it so they see the same map. */
        final String catalog;
        Map(Region[] regions, String catalog) {
            this.regions = regions;
            this.catalog = catalog;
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
            return new Map(sorted, catalog);
        }
        /** One native line "label\tSTART\tEND\taccess[\tname]" as a Region; null when no region matched. */
        private static Region region(String line) {
            if (line == null) return null;
            String[] f = line.split("\t", 5);
            return new Region(f[0], Long.parseUnsignedLong(f[1], 16), Long.parseUnsignedLong(f[2], 16), f[3], f.length > 4 ? f[4] : "");
        }
        Region at(long address) { return region(NativeLogic.memoryViewRegion(catalog, address, 0)); }
        /** First readable region starting after the region (or hole) holding address. */
        Region nextReadable(long address) { return region(NativeLogic.memoryViewRegion(catalog, address, 1)); }
        /** Last readable region that ends at or before address and is not the region holding it. */
        Region previousReadable(long address) { return region(NativeLogic.memoryViewRegion(catalog, address, 2)); }
        /** Readable [start,end) pieces of [base, base+length), split at mapping edges. */
        long[] readableSpans(long base, int length) { return NativeLogic.memoryViewSpans(catalog, base, length); }
        /** GG-style destination class of a possible pointer value; unallocated or unreadable targets are "no pointer". */
        int pointerClass(long value) { return NativeLogic.memoryViewPointerClass(catalog, value); }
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
        if (map == null) return new byte[bytes.length];
        return NativeLogic.memoryViewPointers(map.catalog, bytes, validity(valid), base, byteOrder);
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
    static String compact(double value) { return NativeLogic.memoryViewCompact(value); }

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
        String row = NativeLogic.memoryViewLine(line, base);
        if (row == null) return null;
        String[] f = row.split("\t", 5);
        return new Instruction(Long.parseUnsignedLong(f[0]), Integer.parseInt(f[1]), Integer.parseInt(f[2]), f[3], f[4]);
    }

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

    /** Row texts of [start, end) plus a per-row match bitmap in ONE native call, never one call per row. */
    static String[] rows(byte[] bytes, boolean[] valid, int start, int end, long base, int format, boolean decimal, boolean ascii, boolean signed, int byteOrder, String pattern, boolean[] outMatches) {
        return NativeLogic.memoryViewBatch(bytes, validity(valid), start, end, base, format, decimal, ascii, signed, byteOrder, pattern, outMatches);
    }
    /** The readable mask as 0/1 bytes for native calls; null stays null. */
    private static byte[] validity(boolean[] valid) {
        if (valid == null) return null;
        byte[] out = new byte[valid.length];
        for (int i = 0; i < valid.length; i++) out[i] = (byte)(valid[i] ? 1 : 0);
        return out;
    }
    static String hexBytes(byte[] bytes, int from, int length) {
        StringBuilder out = new StringBuilder();
        for (int i = from; i < from + length; i++) { if (out.length() > 0) out.append(' '); out.append(String.format(Locale.ROOT, "%02X", bytes[i] & 255)); }
        return out.toString();
    }
    static String hex(long value) { return Long.toHexString(value).toUpperCase(Locale.ROOT); }
}

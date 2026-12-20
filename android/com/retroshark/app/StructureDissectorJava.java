package com.retroshark.app;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Locale;

/** Cheat-Engine-style Structure Dissector with automatic type guessing and optional baseline diffing. */
final class StructureDissectorJava {
    private StructureDissectorJava() {}

    static final class Field {
        final int offset;
        final int size;
        final String guessedType;
        final String value;
        final String compareValue;
        final boolean changed;

        Field(int offset, int size, String guessedType, String value, String compareValue, boolean changed) {
            this.offset = offset;
            this.size = size;
            this.guessedType = guessedType;
            this.value = value;
            this.compareValue = compareValue;
            this.changed = changed;
        }
    }

    static ArrayList<Field> dissect(byte[] bytes, long base, MemoryView.Map map, int byteOrder, int pointerSize, byte[] compareBytes) {
        ArrayList<Field> fields = new ArrayList<>();
        if (bytes == null || bytes.length == 0) return fields;
        ByteOrder order = byteOrder == LiveValue.BIG ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;
        int ptrWidth = (pointerSize == 8) ? 8 : 4;
        int i = 0;
        while (i < bytes.length) {
            int rem = bytes.length - i;
            // 1. Check printable ASCII/UTF-8 string of length >= 4
            int strLen = printableAsciiRun(bytes, i, Math.min(rem, 64));
            if (strLen >= 4) {
                String text = new String(bytes, i, strLen, StandardCharsets.UTF_8);
                int step = strLen + (i + strLen < bytes.length && bytes[i + strLen] == 0 ? 1 : 0);
                String cmp = compareBytes != null && i + step <= compareBytes.length
                        ? formatRawHex(compareBytes, i, Math.min(step, 8)) : null;
                boolean diff = compareBytes != null && !sliceEquals(bytes, compareBytes, i, step);
                fields.add(new Field(i, step, "String[" + strLen + "]", "\"" + text + "\"", cmp, diff));
                i += step;
                continue;
            }

            // 2. Check aligned pointer (4 or 8 bytes) pointing into a mapped region
            if ((i % ptrWidth == 0) && rem >= ptrWidth && map != null) {
                long addr = readUnsigned(bytes, i, ptrWidth, order);
                MemoryView.Region target = findRegion(map, addr);
                if (target != null) {
                    String val = String.format(Locale.ROOT, "0x%X (%s)", addr, target.label);
                    String cmp = null;
                    boolean diff = false;
                    if (compareBytes != null && i + ptrWidth <= compareBytes.length) {
                        long cmpAddr = readUnsigned(compareBytes, i, ptrWidth, order);
                        diff = cmpAddr != addr;
                        cmp = String.format(Locale.ROOT, "0x%X", cmpAddr);
                    }
                    fields.add(new Field(i, ptrWidth, "Pointer", val, cmp, diff));
                    i += ptrWidth;
                    continue;
                }
            }

            // 3. Check aligned 8-byte Double if finite and non-trivial
            if ((i % 8 == 0) && rem >= 8) {
                double d = ByteBuffer.wrap(bytes, i, 8).order(order).getDouble();
                if (Double.isFinite(d) && d != 0.0 && Math.abs(d) > 1e-9 && Math.abs(d) < 1e9 && !looksLikeSmallIntPair(bytes, i, order)) {
                    String val = String.format(Locale.ROOT, "%.6g", d);
                    String cmp = null;
                    boolean diff = false;
                    if (compareBytes != null && i + 8 <= compareBytes.length) {
                        double cd = ByteBuffer.wrap(compareBytes, i, 8).order(order).getDouble();
                        diff = Double.compare(d, cd) != 0;
                        cmp = String.format(Locale.ROOT, "%.6g", cd);
                    }
                    fields.add(new Field(i, 8, "Double", val, cmp, diff));
                    i += 8;
                    continue;
                }
            }

            // 4. Check aligned 4-byte Float vs Dword
            if ((i % 4 == 0) && rem >= 4) {
                float f = ByteBuffer.wrap(bytes, i, 4).order(order).getFloat();
                int d = ByteBuffer.wrap(bytes, i, 4).order(order).getInt();
                if (Float.isFinite(f) && f != 0.0f && Math.abs(f) > 1e-5f && Math.abs(f) < 1e7f && (d & 0x7F800000) != 0) {
                    String val = String.format(Locale.ROOT, "%.5g", f);
                    String cmp = null;
                    boolean diff = false;
                    if (compareBytes != null && i + 4 <= compareBytes.length) {
                        float cf = ByteBuffer.wrap(compareBytes, i, 4).order(order).getFloat();
                        diff = Float.compare(f, cf) != 0;
                        cmp = String.format(Locale.ROOT, "%.5g", cf);
                    }
                    fields.add(new Field(i, 4, "Float", val, cmp, diff));
                    i += 4;
                    continue;
                }
                String val = d + " (0x" + Integer.toHexString(d).toUpperCase(Locale.ROOT) + ")";
                String cmp = null;
                boolean diff = false;
                if (compareBytes != null && i + 4 <= compareBytes.length) {
                    int cd = ByteBuffer.wrap(compareBytes, i, 4).order(order).getInt();
                    diff = cd != d;
                    cmp = Integer.toString(cd);
                }
                fields.add(new Field(i, 4, "Dword", val, cmp, diff));
                i += 4;
                continue;
            }

            // 5. Fallback 2-byte Word or 1-byte Byte
            if ((i % 2 == 0) && rem >= 2) {
                short w = ByteBuffer.wrap(bytes, i, 2).order(order).getShort();
                String cmp = null;
                boolean diff = false;
                if (compareBytes != null && i + 2 <= compareBytes.length) {
                    short cw = ByteBuffer.wrap(compareBytes, i, 2).order(order).getShort();
                    diff = cw != w;
                    cmp = Short.toString(cw);
                }
                fields.add(new Field(i, 2, "Word", Short.toString(w), cmp, diff));
                i += 2;
                continue;
            }

            int b = bytes[i] & 0xFF;
            String cmp = null;
            boolean diff = false;
            if (compareBytes != null && i < compareBytes.length) {
                int cb = compareBytes[i] & 0xFF;
                diff = cb != b;
                cmp = String.format(Locale.ROOT, "%02X", cb);
            }
            fields.add(new Field(i, 1, "Byte", String.format(Locale.ROOT, "%d (0x%02X)", b, b), cmp, diff));
            i += 1;
        }
        return fields;
    }

    static String formatReport(long base, ArrayList<Field> fields, boolean hasCompare) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format(Locale.ROOT, "Structure Dissector @ 0x%X (%d fields)\n\n", base, fields.size()));
        int shown = 0;
        for (Field f : fields) {
            sb.append(String.format(Locale.ROOT, "+%03X  %-10s  %s", f.offset, f.guessedType, f.value));
            if (hasCompare && f.compareValue != null) {
                sb.append(f.changed ? "  [WAS " + f.compareValue + "]" : "  [same]");
            }
            sb.append('\n');
            if (++shown >= 200) {
                sb.append("\n... (" + (fields.size() - shown) + " more fields)");
                break;
            }
        }
        return sb.toString();
    }

    private static int printableAsciiRun(byte[] bytes, int start, int max) {
        int len = 0;
        for (int k = 0; k < max; k++) {
            int c = bytes[start + k] & 0xFF;
            if (c >= 0x20 && c <= 0x7E) len++;
            else break;
        }
        return len;
    }

    private static boolean looksLikeSmallIntPair(byte[] bytes, int i, ByteOrder order) {
        int lo = ByteBuffer.wrap(bytes, i, 4).order(order).getInt();
        int hi = ByteBuffer.wrap(bytes, i + 4, 4).order(order).getInt();
        return (lo >= -100000 && lo <= 100000) && (hi >= -100000 && hi <= 100000);
    }

    private static long readUnsigned(byte[] bytes, int i, int width, ByteOrder order) {
        if (width == 4) return ByteBuffer.wrap(bytes, i, 4).order(order).getInt() & 0xFFFFFFFFL;
        return ByteBuffer.wrap(bytes, i, 8).order(order).getLong();
    }

    private static MemoryView.Region findRegion(MemoryView.Map map, long addr) {
        if (addr == 0 || map == null || map.regions == null) return null;
        for (MemoryView.Region r : map.regions) {
            if (r.readable() && r.contains(addr)) return r;
        }
        return null;
    }

    private static boolean sliceEquals(byte[] a, byte[] b, int off, int len) {
        if (off + len > a.length || off + len > b.length) return false;
        for (int k = 0; k < len; k++) if (a[off + k] != b[off + k]) return false;
        return true;
    }

    private static String formatRawHex(byte[] b, int off, int len) {
        StringBuilder sb = new StringBuilder();
        for (int k = 0; k < len && off + k < b.length; k++) {
            if (k > 0) sb.append(' ');
            sb.append(String.format(Locale.ROOT, "%02X", b[off + k] & 0xFF));
        }
        return sb.toString();
    }
}

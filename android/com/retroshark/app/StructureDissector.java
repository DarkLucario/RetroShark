package com.retroshark.app;

import java.util.ArrayList;

/** Cheat-Engine-style Structure Dissector with automatic type guessing and optional baseline diffing. */
final class StructureDissector {
    private StructureDissector() {}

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
        String[] rows = NativeLogic.structureDissectorFields(bytes, map == null ? null : map.catalog,
            byteOrder, pointerSize, compareBytes, base, false);
        ArrayList<Field> fields = new ArrayList<>(rows.length / 6);
        for (int i = 0; i < rows.length; i += 6) {
            fields.add(new Field(Integer.parseInt(rows[i]), Integer.parseInt(rows[i+1]),
                rows[i+2], rows[i+3], rows[i+4].isEmpty() ? null : rows[i+4],
                Boolean.parseBoolean(rows[i+5])));
        }
        return fields;
    }

    static String formatReport(long base, ArrayList<Field> fields, boolean hasCompare) {
        String[] rows = new String[fields.size() * 6];
        int i = 0;
        for (Field f : fields) {
            rows[i++] = Integer.toString(f.offset);
            rows[i++] = Integer.toString(f.size);
            rows[i++] = f.guessedType;
            rows[i++] = f.value;
            rows[i++] = f.compareValue;
            rows[i++] = Boolean.toString(f.changed);
        }
        return NativeLogic.structureDissectorFormat(base, rows, hasCompare);
    }

    static String report(byte[] bytes, long base, MemoryView.Map map, int order, int width, byte[] compare) {
        return NativeLogic.structureDissectorFields(bytes, map == null ? null : map.catalog,
            order, width, compare, base, true)[0];
    }
}

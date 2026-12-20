package com.retroshark.app;

import android.content.Context;
import org.json.JSONArray;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;

final class LiveSavedList {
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

    LiveSavedList(Context context, String pid, String token) {
        file = new File(context.getFilesDir(), "live-saved-" + pid + "-" + token + ".json");
    }

    void load() throws Exception {
        if (!file.isFile()) return;
        if (file.length() > 32L * 1024 * 1024) throw new Exception("Saved list is too large.");
        String raw = new String(Files.readAllBytes(file.toPath()), java.nio.charset.StandardCharsets.UTF_8);
        JSONArray rows = new JSONArray(raw);
        ArrayList<Entry> loaded = decode(rows);
        entries.clear();
        entries.addAll(loaded);
    }
    /** Shared by the per-process file and SL-08 session export/import. */
    static ArrayList<Entry> decode(JSONArray rows) throws Exception {
        return SavedListWire.unpack(NativeLogic.liveSavedListDecode(rows.toString()));
    }

    void save() throws Exception {
        String rows = NativeLogic.liveSavedListEncode(SavedListWire.pack(entries));
        File temporary = new File(file.getPath() + ".tmp");
        Files.write(temporary.toPath(), rows.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Files.move(temporary.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }
    static JSONArray encode(java.util.List<Entry> entries) throws Exception {
        return new JSONArray(NativeLogic.liveSavedListEncode(SavedListWire.pack(entries)));
    }
}

package com.retroshark.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import com.retroshark.app.LiveSavedList.Entry;
import com.retroshark.app.LiveSavedList.Hotkey;

/** One JNI transfer per list. Field order matches src/saved_list_wire.rs. */
final class SavedListWire {
    private SavedListWire() {}
    private static void blob(DataOutputStream out,byte[] b)throws IOException{
        out.writeInt(b==null?-1:b.length);
        if(b!=null)out.write(b);
    }
    private static void text(DataOutputStream out,String s)throws IOException{
        blob(out,s.getBytes(StandardCharsets.UTF_8));
    }
    private static byte[] blob(DataInputStream in)throws IOException{
        int n=in.readInt();
        if(n==-1)return null;
        if(n<0||n>in.available())throw new IOException("Invalid saved list transfer");
        byte[] data=new byte[n];
        in.readFully(data);
        return data;
    }
    private static String text(DataInputStream in)throws IOException{
        return new String(blob(in),StandardCharsets.UTF_8);
    }
    static byte[] pack(List<Entry> entries)throws IOException{
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        DataOutputStream out=new DataOutputStream(bytes);
        for(Entry e:entries){
            text(out,e.name);
            out.writeLong(e.address);
            out.writeInt(e.kind);
            blob(out,e.value);
            blob(out,e.original);
            out.writeBoolean(e.pinned);
            out.writeInt(e.interval);
            text(out,e.xorKey);
            out.writeInt(e.freezeMode);
            out.writeInt(e.byteOrder);
            out.writeBoolean(e.signed);
            blob(out,e.low);
            blob(out,e.high);
            text(out,e.pointerBase);
            out.writeInt(e.pointerOffsets==null?-1:e.pointerOffsets.length);
            if(e.pointerOffsets!=null) for(long offset:e.pointerOffsets) out.writeLong(offset);
            out.writeInt(e.pointerWidth);
            out.writeInt(e.hotkeyKeyCode);
            out.writeInt(e.hotkeyAction);
            out.writeInt(e.hotkeyModifiers);
            text(out,e.hotkeyValue);
            out.writeInt(e.hotkeys.size());
            for(Hotkey h:e.hotkeys){
                out.writeInt(h.keyCode);
                out.writeInt(h.action);
                out.writeInt(h.modifiers);
                text(out,h.value);
            }
            text(out,e.dropdownSpec);
            out.writeBoolean(e.dropdownReadOnly);
            out.writeBoolean(e.dropdownDescriptionOnly);
            out.writeBoolean(e.displayValueAsItem);
            text(out,e.tableGroupPath);
            out.writeBoolean(e.tableActivationHint);
        }
        return bytes.toByteArray();
    }
    static ArrayList<Entry> unpack(byte[] bytes)throws IOException{
        DataInputStream in=new DataInputStream(new ByteArrayInputStream(bytes));
        ArrayList<Entry> result=new ArrayList<>();
        while(in.available()>0){
            Entry e=new Entry(text(in),in.readLong(),in.readInt(),blob(in));
            byte[] original=blob(in);
            System.arraycopy(original,0,e.original,0,original.length);
            e.pinned=in.readBoolean();
            e.interval=in.readInt();
            e.xorKey=text(in);
            e.freezeMode=in.readInt();
            e.byteOrder=in.readInt();
            e.signed=in.readBoolean();
            e.low=blob(in);
            e.high=blob(in);
            e.pointerBase=text(in);
            int offsets=in.readInt();
            if(offsets>=0){
                e.pointerOffsets=new long[offsets];
                for(int i=0;i<offsets;i++)e.pointerOffsets[i]=in.readLong();
            }
            e.pointerWidth=in.readInt();
            e.hotkeyKeyCode=in.readInt();
            e.hotkeyAction=in.readInt();
            e.hotkeyModifiers=in.readInt();
            e.hotkeyValue=text(in);
            int keys=in.readInt();
            for(int i=0;i<keys;i++)e.hotkeys.add(new Hotkey(in.readInt(),in.readInt(),in.readInt(),text(in)));
            e.dropdownSpec=text(in);
            e.dropdownReadOnly=in.readBoolean();
            e.dropdownDescriptionOnly=in.readBoolean();
            e.displayValueAsItem=in.readBoolean();
            e.tableGroupPath=text(in);
            e.tableActivationHint=in.readBoolean();
            result.add(e);
        }
        return result;
    }
}

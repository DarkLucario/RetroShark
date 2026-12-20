package com.retroshark.app;

import android.content.SharedPreferences;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;

/** Small per-target symbol/type database with CE-style symbol+hex-offset resolution. */
final class LiveSymbols {
    static final class Entry {
        final String name, type;
        final long address;
        final int size;
        final String modulePath;final long moduleOffset,moduleBiasDelta;
        Entry(String name,long address,String type,int size){this(name,address,type,size,"",0,0);}
        Entry(String name,long address,String type,int size,String modulePath,long moduleOffset,long moduleBiasDelta) {
            this.name=name;this.address=address;this.type=type;this.size=size;this.modulePath=modulePath;this.moduleOffset=moduleOffset;this.moduleBiasDelta=moduleBiasDelta;
        }
    }

    private final SharedPreferences preferences;
    private final String key;

    LiveSymbols(SharedPreferences preferences, String pid, String token) {
        this.preferences=preferences;
        this.key="symbols."+pid+"."+token;
    }

    private String stored() {
        try { return preferences.getString(key,"[]"); }
        catch (ClassCastException invalid) { return "[]"; }
    }

    LinkedHashMap<String,Entry> entries() {
        String[] data=NativeLogic.liveSymbolsEntries(stored());
        LinkedHashMap<String,Entry> rows=new LinkedHashMap<>();
        for(int i=0;i<data.length;i+=7) {
            rows.put(data[i],new Entry(data[i],Long.parseLong(data[i+1]),data[i+2],Integer.parseInt(data[i+3]),
                    data[i+4],Long.parseLong(data[i+5]),Long.parseLong(data[i+6])));
        }
        return rows;
    }

    void put(String name,long address,String type,int size) throws IOException {
        save(NativeLogic.liveSymbolsUpdate(stored(),1,name,address,type,size,null));
    }

    void remove(String name) {
        try { save(NativeLogic.liveSymbolsUpdate(stored(),2,name,0,null,0,null)); }
        catch(IOException unexpected) { throw new IllegalStateException(unexpected); }
    }

    /** Import CE-style name=address rows and nm-style address [type] name rows atomically. */
    int importText(String text) throws IOException {
        return save(NativeLogic.liveSymbolsUpdate(stored(),3,text,0,null,0,null));
    }

    int putAll(List<Entry> imported) throws IOException {
        String[] data=new String[imported==null?0:imported.size()*7];
        int i=0;
        if(imported!=null)for(Entry e:imported) {
            if(e==null){i+=7;continue;}
            data[i++]=e.name; data[i++]=Long.toString(e.address); data[i++]=e.type;
            data[i++]=Integer.toString(e.size); data[i++]=e.modulePath;
            data[i++]=Long.toString(e.moduleOffset); data[i++]=Long.toString(e.moduleBiasDelta);
        }
        return save(NativeLogic.liveSymbolsUpdate(stored(),4,null,0,null,0,data));
    }

    // Address parsing is shared by the two resolveAddress overloads.

    long resolveAddress(String expression)throws IOException{return resolveAddress(expression,null);}
    long resolveAddress(String expression,String maps) throws IOException {
        return NativeLogic.liveSymbolsResolve(stored(),expression,maps);
    }

    // Persist only after validation of the entire batch.

    private int save(String[] result) {
        preferences.edit().putString(key,result[0]).apply();
        return Integer.parseInt(result[1]);
    }
}

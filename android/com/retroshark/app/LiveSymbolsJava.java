package com.retroshark.app;

import android.content.SharedPreferences;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Small per-target symbol/type database with CE-style symbol+hex-offset resolution. */
final class LiveSymbolsJava {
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
    private static final Pattern NAME=Pattern.compile("[A-Za-z_?$@][A-Za-z0-9_.$?@:#\\[\\]]{0,127}");
    private final SharedPreferences preferences;
    private final String key;

    LiveSymbolsJava(SharedPreferences preferences, String pid, String token) {
        this.preferences=preferences;
        this.key="symbols."+pid+"."+token;
    }

    LinkedHashMap<String,Entry> entries() {
        LinkedHashMap<String,Entry> out=new LinkedHashMap<>();
        try {
            JSONArray rows=new JSONArray(preferences.getString(key,"[]"));
            for(int i=0;i<rows.length();i++) {
                JSONObject row=rows.getJSONObject(i);String name=row.getString("name");
                if(!validName(name))continue;
                long address=Long.parseUnsignedLong(row.getString("address"),16);
                String type=row.optString("type","byte[]");int size=row.optInt("size",1);
                if(size<1||size>1024*1024)continue;
                out.put(name,new Entry(name,address,type,size,row.optString("modulePath",""),Long.parseUnsignedLong(row.optString("moduleOffset","0")),Long.parseLong(row.optString("moduleBiasDelta","0"))));
            }
        } catch(Exception ignored) {}
        return out;
    }

    void put(String name,long address,String type,int size) throws IOException {
        name=name.trim();type=type.trim();
        if(!validName(name))throw new IOException("Use a symbol name with letters, digits, _, ., :: or common linker punctuation.");
        if(type.isEmpty()||type.length()>96)throw new IOException("Enter a type label up to 96 characters.");
        if(size<1||size>1024*1024)throw new IOException("Symbol size must be 1 byte to 1 MiB.");
        LinkedHashMap<String,Entry> rows=entries();rows.put(name,new Entry(name,address,type,size));save(rows);
    }

    void remove(String name) { LinkedHashMap<String,Entry> rows=entries();rows.remove(name);save(rows); }

    /** Import CE-style name=address rows and nm-style address [type] name rows atomically. */
    int importText(String text) throws IOException {
        if(text==null||text.length()>8*1024*1024)throw new IOException("Symbol file exceeds 8 MiB.");
        LinkedHashMap<String,Entry> merged=entries();ArrayList<Entry> parsed=new ArrayList<>();int lineNo=0;
        for(String raw:text.split("\\r?\\n",-1)){
            lineNo++;String line=raw.trim();if(line.isEmpty()||line.startsWith("#")||line.startsWith(";")||line.startsWith("//"))continue;
            String name=null,addressText=null;
            int equals=line.indexOf('=');
            if(equals>0){name=line.substring(0,equals).trim();addressText=line.substring(equals+1).trim();}
            else {
                String[] parts=line.split("\\s+",3);
                if(parts.length>=2&&isAddress(parts[0])){
                    addressText=parts[0];
                    if(parts.length==3&&parts[1].matches("[A-Za-z?]"))name=parts[2].trim();
                    else name=line.substring(parts[0].length()).trim();
                } else if(parts.length==2&&isAddress(parts[1])) {name=parts[0];addressText=parts[1];}
            }
            try{
                if(!validName(name))throw new IllegalArgumentException();
                String hex=addressText.trim().replaceFirst("(?i)^0x","");
                if(hex.isEmpty()||hex.length()>16||!hex.matches("(?i)[0-9a-f]+"))throw new IllegalArgumentException();
                long address=Long.parseUnsignedLong(hex,16);parsed.add(new Entry(name,address,"symbol",1));
                if(parsed.size()>20000)throw new IOException("Symbol file exceeds 20,000 entries.");
            }catch(Exception invalid){if(invalid instanceof IOException)throw(IOException)invalid;throw new IOException("Invalid symbol row "+lineNo+"; expected name=hex-address or hex-address name.");}
        }
        if(parsed.isEmpty())throw new IOException("The symbol file contains no supported entries.");
        for(Entry entry:parsed)merged.put(entry.name,entry);save(merged);return parsed.size();
    }

    int putAll(List<Entry> imported)throws IOException{
        if(imported==null||imported.isEmpty())throw new IOException("No symbols were loaded.");
        LinkedHashMap<String,Entry> merged=entries();if((long)merged.size()+imported.size()>50000)throw new IOException("Per-process symbol database is limited to 50,000 entries.");
        for(Entry entry:imported){if(entry==null||!validName(entry.name)||entry.type==null||entry.type.length()>96||entry.size<1||entry.size>1024*1024)throw new IOException("Invalid loaded symbol metadata.");merged.put(entry.name,entry);}save(merged);return imported.size();
    }

    private static boolean isAddress(String text){String hex=text.replaceFirst("(?i)^0x","");return !hex.isEmpty()&&hex.length()<=16&&hex.matches("(?i)[0-9a-f]+");}

    long resolveAddress(String expression)throws IOException{return resolveAddress(expression,null);}
    long resolveAddress(String expression,String maps) throws IOException {
        String text=expression.trim();
        try { return Long.parseUnsignedLong(text.replaceFirst("(?i)^0x",""),16); }
        catch(NumberFormatException ignored) {}
        int split=-1;for(int i=1;i<text.length();i++)if(text.charAt(i)=='+'||text.charAt(i)=='-'){split=i;break;}
        String name=split<0?text:text.substring(0,split);Entry entry=entries().get(name);
        if(entry==null)throw new IOException("Unknown symbol: "+name);
        long symbolAddress=entry.address;
        if(!entry.modulePath.isEmpty()&&maps!=null){long header=findModuleHeader(maps,entry.modulePath);try{symbolAddress=Math.addExact(Math.addExact(header,entry.moduleBiasDelta),entry.moduleOffset);}catch(ArithmeticException overflow){throw new IOException("Relocated symbol address overflow.");}}
        if(split<0)return symbolAddress;
        String offsetText=text.substring(split+1).trim().replaceFirst("(?i)^0x","");
        long offset;try{offset=Long.parseUnsignedLong(offsetText,16);}catch(NumberFormatException error){throw new IOException("Symbol offsets must be hexadecimal.");}
        long result=text.charAt(split)=='+'?symbolAddress+offset:symbolAddress-offset;
        if(text.charAt(split)=='+'&&Long.compareUnsigned(result,symbolAddress)<0||text.charAt(split)=='-'&&Long.compareUnsigned(result,symbolAddress)>0)
            throw new IOException("Symbol address overflow.");
        return result;
    }

    private static long findModuleHeader(String maps,String wanted)throws IOException{for(String line:maps.split("\\r?\\n")){String[] f=line.trim().split("\\s+",6);if(f.length<6||!f[5].equals(wanted)||!f[1].startsWith("r"))continue;try{if(Long.parseUnsignedLong(f[2],16)==0)return Long.parseUnsignedLong(f[0].split("-",2)[0],16);}catch(Exception ignored){}}throw new IOException("The symbol's module is no longer mapped: "+wanted);}

    private void save(LinkedHashMap<String,Entry> rows) {
        JSONArray array=new JSONArray();
        for(Entry entry:rows.values())try {
            JSONObject row=new JSONObject();row.put("name",entry.name);row.put("address",Long.toUnsignedString(entry.address,16).toUpperCase(Locale.ROOT));row.put("type",entry.type);row.put("size",entry.size);if(!entry.modulePath.isEmpty()){row.put("modulePath",entry.modulePath);row.put("moduleOffset",Long.toUnsignedString(entry.moduleOffset));row.put("moduleBiasDelta",Long.toString(entry.moduleBiasDelta));}array.put(row);
        } catch(Exception ignored) {}
        preferences.edit().putString(key,array.toString()).apply();
    }
    private static boolean validName(String name) { return name!=null&&NAME.matcher(name).matches(); }
}

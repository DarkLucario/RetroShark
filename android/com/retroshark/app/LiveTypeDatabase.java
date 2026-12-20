package com.retroshark.app;

import android.content.SharedPreferences;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;

/** Per-target user type schemas; bounded JSON import and read-only structure rendering. */
final class LiveTypeDatabase {
    static final class Field {final String name,type,display,childType;final int offset,width,childStart,bitStart,bitSize;Field(String n,String t,int o,int w,String d,String c,int s){this(n,t,o,w,d,c,s,0,0);}Field(String n,String t,int o,int w,String d,String c,int s,int bs,int bz){name=n;type=t;offset=o;width=w;display=d;childType=c==null?"":c;childStart=s;bitStart=bs;bitSize=bz;}}
    static final class Type {final String name;final int size;final ArrayList<Field> fields;Type(String n,int s,ArrayList<Field> f){name=n;size=s;fields=f;}}
    private final SharedPreferences prefs;private final String key;
    LiveTypeDatabase(SharedPreferences p,String pid,String token){prefs=p;key="types."+pid+"."+token;}
    private String stored(){
        try { return prefs.getString(key,"[]"); }
        catch(ClassCastException invalid){ return "[]"; }
    }

    LinkedHashMap<String,Type> types(){
        String[] data=NativeLogic.liveTypeDatabaseTypes(stored());
        LinkedHashMap<String,Type> types=new LinkedHashMap<>();
        for(int i=0;i<data.length;){
            String name=data[i++];
            int size=Integer.parseInt(data[i++]), count=Integer.parseInt(data[i++]);
            ArrayList<Field> fields=new ArrayList<>(count);
            for(int j=0;j<count;j++,i+=9)fields.add(new Field(data[i],data[i+1],
                    Integer.parseInt(data[i+2]),Integer.parseInt(data[i+3]),data[i+4],data[i+5],
                    Integer.parseInt(data[i+6]),Integer.parseInt(data[i+7]),Integer.parseInt(data[i+8])));
            types.put(name,new Type(name,size,fields));
        }
        return types;
    }
    int importJson(String text)throws IOException{
        if(text==null||text.length()>128*1024)throw new IOException("Type schema file exceeds 128 KiB.");
        try{
            JSONArray rows=new JSONObject(text).getJSONArray("types");
            // Keep Android's JSONObject coercions and exception text at the input boundary.
            if(rows.length()<=128)for(int i=0;i<rows.length();i++){
                JSONObject t=rows.getJSONObject(i);
                t.put("name",t.getString("name")).put("size",t.getInt("size"));
                JSONArray fields=t.getJSONArray("fields");
                if(fields.length()<=256)for(int j=0;j<fields.length();j++){
                    JSONObject f=fields.getJSONObject(j);
                    f.put("name",f.getString("name")).put("type",f.getString("type"));
                    f.put("offset",f.getInt("offset"));
                    if("binary".equalsIgnoreCase(f.getString("type").trim()))f.put("width",f.getInt("width"));
                }
            }
            return save(rows);
        }catch(IOException e){throw e;}
        catch(Exception e){throw new IOException("Invalid type schema JSON: "+e.getMessage(),e);}
    }
    int importCheatEngineStructures(String xml)throws IOException{
        try{
            JSONArray rows=new JSONArray();
            for(CheatTableXml.CtStructure source:CheatTableXml.parseStructures(xml)){
                JSONArray fields=new JSONArray();
                for(CheatTableXml.CtStructureField f:source.fields)
                    fields.put(new JSONObject().put("name",f.name).put("type",f.type).put("offset",f.offset)
                        .put("width",f.width).put("display",f.display).put("childType",f.childType)
                        .put("childStart",f.childStart).put("bitStart",f.bitStart).put("bitSize",f.bitSize));
                rows.put(new JSONObject().put("name",source.name).put("size",source.size).put("fields",fields));
            }
            return save(rows);
        }catch(IOException e){throw e;}
        catch(Exception e){throw new IOException("Invalid Cheat Engine Structures XML: "+e.getMessage(),e);}
    }
    Type get(String name){return types().get(name);}
    interface Reader {byte[] read(long address,int length)throws Exception;}
    private static final class GuardedReader {
        final Reader reader;
        private String error;
        GuardedReader(Reader reader){this.reader=reader;}
        byte[] read(long base,int size){
            error=null;
            try{return reader.read(base,size);}
            catch(Exception e){error=e.getMessage()==null?e.getClass().getSimpleName():e.getMessage();return null;}
        }
        String failure(){return error;}
    }
    String render(Type type,byte[] bytes,long base,int byteOrder,MemoryView.Map map){return render(type,bytes,base,byteOrder,map,null);}
    String render(Type type,byte[] bytes,long base,int byteOrder,MemoryView.Map map,Reader reader){
        if(type==null||bytes==null||bytes.length<type.size)return "Type bytes are unavailable.";
        int count=map==null?0:map.regions.length;
        long[] bounds=new long[count*2];
        String[] labels=new String[count];
        for(int i=0;i<count;i++){
            MemoryView.Region r=map.regions[i];
            bounds[2*i]=r.start; bounds[2*i+1]=r.end; labels[i]=r.label;
        }
        return NativeLogic.liveTypeDatabaseRender(stored(),type.name,bytes,base,byteOrder,bounds,labels,
                reader==null?null:new GuardedReader(reader));
    }
    private int save(JSONArray rows)throws Exception{
        String schema=new JSONObject().put("types",rows).toString();
        String merged=NativeLogic.liveTypeDatabaseImport(stored(),schema);
        prefs.edit().putString(key,merged).apply();
        return rows.length();
    }
}

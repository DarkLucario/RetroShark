package com.retroshark.app;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.StandardCopyOption;
import java.util.*;

/** Bounded, process-instance-scoped persistence reader for read-only analysis snapshots. */
final class AnalysisSnapshotStoreJava {
    private static final int V1_MAGIC=0x44534131, V2_MAGIC=0x44534132;
    private static final int MAX_FILES_TO_INSPECT=1024;
    static final class Entry {
        final String name,key; final long base,modified; final byte[] bytes;
        Entry(String n,String k,long b,long m,byte[] v){name=n;key=k;base=b;modified=m;bytes=v;}
    }
    private AnalysisSnapshotStoreJava(){}

    static String saveAtomic(File directory,String prefix,String name,long base,byte[] bytes,int maxRange,int maxName)throws IOException{
        if(directory==null||prefix==null||prefix.isEmpty()||prefix.contains("/")||prefix.contains("\\")||name==null||name.trim().isEmpty()||name.matches(".*[\\p{Cntrl}].*"))throw new IOException("Invalid snapshot directory, prefix, or name.");
        byte[] label=name.getBytes(StandardCharsets.UTF_8);
        if(label.length<1||label.length>maxName||bytes==null||bytes.length<1||bytes.length>maxRange)throw new IOException("Snapshot name or byte range exceeds its limit.");
        if(!directory.isDirectory())throw new IOException("Snapshot directory is unavailable.");
        String key=prefix+UUID.randomUUID()+".bin";File target=new File(directory,key),tmp=new File(directory,key+".tmp");
        if(!target.getCanonicalFile().getParentFile().equals(directory.getCanonicalFile())||!tmp.getCanonicalFile().getParentFile().equals(directory.getCanonicalFile()))throw new IOException("Snapshot path escaped its private directory.");
        try(FileOutputStream raw=new FileOutputStream(tmp);DataOutputStream out=new DataOutputStream(raw)){
            out.writeInt(V2_MAGIC);out.writeShort(label.length);out.write(label);out.writeLong(base);out.writeInt(bytes.length);out.write(bytes);out.flush();raw.getFD().sync();
        }catch(IOException error){tmp.delete();throw error;}
        try{Files.move(tmp.toPath(),target.toPath(),StandardCopyOption.ATOMIC_MOVE);}
        catch(IOException error){tmp.delete();throw error;}
        return key;
    }

    static List<Entry> load(File directory,String prefix,File legacy,int maxCount,int maxRange,int maxName) {
        LinkedHashMap<String,Entry> newest=new LinkedHashMap<>();
        File[] files=directory.listFiles((dir,name)->name.startsWith(prefix)&&name.endsWith(".bin"));
        if(files!=null){
            Arrays.sort(files,Comparator.comparingLong(File::lastModified).reversed().thenComparing(File::getName,Comparator.reverseOrder()));
            int inspected=0;
            for(File file:files){
                if(inspected++>=MAX_FILES_TO_INSPECT||newest.size()>=maxCount)break;
                try{Entry entry=readV2(file,directory,prefix,maxRange,maxName);if(entry!=null&&!newest.containsKey(entry.name))newest.put(entry.name,entry);}
                catch(IOException ignored){}
            }
        }
        if(legacy!=null&&!newest.containsKey("Baseline")&&newest.size()<maxCount){
            try{Entry entry=readV1(legacy,directory,maxRange);if(entry!=null)newest.put(entry.name,entry);}catch(IOException ignored){}
        }
        ArrayList<Entry> result=new ArrayList<>(newest.values());
        result.sort(Comparator.comparingLong((Entry e)->e.modified).thenComparing(e->e.name));
        return result;
    }

    private static Entry readV2(File file,File directory,String prefix,int maxRange,int maxName)throws IOException{
        if(!file.getName().startsWith(prefix)||!file.getName().endsWith(".bin")||!regularChild(file,directory)||file.length()<19)return null;
        try(DataInputStream in=new DataInputStream(new BufferedInputStream(new FileInputStream(file)))){
            if(in.readInt()!=V2_MAGIC)return null;int nameLength=in.readUnsignedShort();if(nameLength<1||nameLength>maxName)return null;
            byte[] label=new byte[nameLength];in.readFully(label);String name=decodeName(label);if(name==null)return null;
            long base=in.readLong();int length=in.readInt();if(length<1||length>maxRange||file.length()!=18L+nameLength+length)return null;
            byte[] bytes=new byte[length];in.readFully(bytes);if(in.read()!=-1)return null;
            return new Entry(name,file.getName(),base,file.lastModified(),bytes);
        }
    }
    private static Entry readV1(File file,File directory,int maxRange)throws IOException{
        if(!regularChild(file,directory)||file.length()<17||file.length()>maxRange+16L)return null;
        try(DataInputStream in=new DataInputStream(new BufferedInputStream(new FileInputStream(file)))){
            if(in.readInt()!=V1_MAGIC)return null;long base=in.readLong();int length=in.readInt();if(length<1||length>maxRange||file.length()!=16L+length)return null;
            byte[] bytes=new byte[length];in.readFully(bytes);if(in.read()!=-1)return null;return new Entry("Baseline","legacy",base,file.lastModified(),bytes);
        }
    }
    private static boolean regularChild(File file,File directory)throws IOException{
        if(!Files.isRegularFile(file.toPath(),LinkOption.NOFOLLOW_LINKS))return false;
        return file.getCanonicalFile().getParentFile().equals(directory.getCanonicalFile());
    }
    private static String decodeName(byte[] bytes)throws IOException{
        final String name;
        try{name=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();}
        catch(CharacterCodingException error){return null;}
        if(name.trim().isEmpty()||name.matches(".*[\\p{Cntrl}].*"))return null;return name;
    }
}

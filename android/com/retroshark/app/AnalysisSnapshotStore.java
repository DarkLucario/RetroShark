package com.retroshark.app;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.StandardCopyOption;
import java.util.*;

/** Bounded, process-instance-scoped persistence reader for read-only analysis snapshots. */
final class AnalysisSnapshotStore {
    static final class Entry {
        final String name,key; final long base,modified; final byte[] bytes;
        Entry(String n,String k,long b,long m,byte[] v){name=n;key=k;base=b;modified=m;bytes=v;}
    }
    private AnalysisSnapshotStore(){}

    static String saveAtomic(File directory,String prefix,String name,long base,byte[] bytes,int maxRange,int maxName)throws IOException{
        if(directory==null)throw new IOException("Invalid snapshot directory, prefix, or name.");
        byte[] encoded=NativeLogic.analysisSnapshotStoreEncode(prefix,name,base,bytes,maxRange,maxName);
        if(!directory.isDirectory())throw new IOException("Snapshot directory is unavailable.");
        String key=prefix+UUID.randomUUID()+".bin";File target=new File(directory,key),tmp=new File(directory,key+".tmp");
        if(!target.getCanonicalFile().getParentFile().equals(directory.getCanonicalFile())||!tmp.getCanonicalFile().getParentFile().equals(directory.getCanonicalFile()))throw new IOException("Snapshot path escaped its private directory.");
        try(FileOutputStream raw=new FileOutputStream(tmp)){
            raw.write(encoded);raw.flush();raw.getFD().sync();
        }catch(IOException error){tmp.delete();throw error;}
        try{Files.move(tmp.toPath(),target.toPath(),StandardCopyOption.ATOMIC_MOVE);}
        catch(IOException error){tmp.delete();throw error;}
        return key;
    }

    static List<Entry> load(File directory,String prefix,File legacy,int maxCount,int maxRange,int maxName) {
        File[] files=directory.listFiles((dir,name)->name.startsWith(prefix)&&name.endsWith(".bin"));
        if(files==null) files=new File[0];
        String[] names=new String[files.length];
        long[] dates=new long[files.length+(legacy==null?0:1)];
        for(int i=0;i<files.length;i++){
            names[i]=files[i].getName();
            dates[i]=files[i].lastModified();
        }
        if(legacy!=null) dates[files.length]=legacy.lastModified();
        Reader reader=new Reader(directory,files,legacy,maxRange,maxName);
        NativeLogic.analysisSnapshotStoreLoad(reader,prefix,names,dates,maxCount,maxRange,maxName);
        return reader.entries;
    }

    static final class Reader {
        final File directory,legacy;
        final File[] files;
        final int maxRange,maxName;
        final ArrayList<Entry> entries=new ArrayList<>();
        Reader(File dir,File[] files,File legacy,int range,int name){
            directory=dir; this.files=files; this.legacy=legacy; maxRange=range; maxName=name;
        }
        byte[] read(int i) {
            boolean old=i==files.length;
            File file=old?legacy:files[i];
            try {
                if(file==null||!regularChild(file,directory))return null;
                long size=file.length();
                long bound=old?16L+maxRange:18L+Math.min(maxName,65535)+maxRange;
                if(size<(old?17:19)||size>bound||size>Integer.MAX_VALUE)return null;
                try(DataInputStream in=new DataInputStream(new FileInputStream(file))){
                    byte[] data=new byte[(int)size];
                    in.readFully(data);
                    return in.read()==-1?data:null;
                }
            }catch(IOException ignored){return null;}
        }
        void append(String name,String key,long base,long modified,byte[] data){
            entries.add(new Entry(name,key,base,modified,data));
        }
    }
    private static boolean regularChild(File file,File directory)throws IOException{
        if(!Files.isRegularFile(file.toPath(),LinkOption.NOFOLLOW_LINKS))return false;
        return file.getCanonicalFile().getParentFile().equals(directory.getCanonicalFile());
    }
}

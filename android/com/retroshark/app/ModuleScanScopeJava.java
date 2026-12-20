package com.retroshark.app;

import java.io.File;

/** Keeps Cheat Engine module scope and editable start/stop range together. */
final class ModuleScanScopeJava {
    private ModuleScanScopeJava(){}

    static void selectModule(String[] module,long[] bounds,String path,long start,long end){
        if(module==null||module.length==0||bounds==null||bounds.length<2||path==null||path.isEmpty()||Long.compareUnsigned(start,end)>=0)
            throw new IllegalArgumentException("Invalid module scan scope.");
        module[0]=path;bounds[0]=start;bounds[1]=end;
    }

    /** Tracks the full file mapping extent while counting only readable scan segments/bytes. */
    static long[] observeMapping(long[] info,long start,long end,boolean readable){
        if(Long.compareUnsigned(start,end)>=0)throw new IllegalArgumentException("Invalid module mapping.");
        if(info==null)info=new long[]{start,end,0,0};
        else{
            if(Long.compareUnsigned(start,info[0])<0)info[0]=start;
            if(Long.compareUnsigned(end,info[1])>0)info[1]=end;
        }
        if(readable){info[2]++;long length=end-start;info[3]=Long.MAX_VALUE-info[3]<length?Long.MAX_VALUE:info[3]+length;}
        return info;
    }

    static boolean hasReadableMappings(long[] info){return info!=null&&info.length>3&&info[2]>0;}

    static String label(String module,long[] bounds,String fallback){
        if(module!=null&&!module.isEmpty())return "Module: "+new File(module).getName()+(bounds!=null&&bounds.length>1&&bounds[1]!=0?" · Address range":"");
        return bounds!=null&&bounds.length>1&&bounds[1]!=0?"Selected address range":fallback;
    }
}

package com.retroshark.app;

import java.util.List;

/** Generates an explicit Cheat Engine Lua enable/restore trainer. */
final class TrainerGenerator {
    private TrainerGenerator() {}

    static String generateLua(String title,List<LiveSavedList.Entry> entries){
        String[] rows=new String[entries.size()*6];
        int at=0;
        for(LiveSavedList.Entry e:entries){
            rows[at++]=e.name;
            rows[at++]=Long.toUnsignedString(e.address);
            rows[at++]=e.pointerBase;
            rows[at++]=Integer.toString(e.pointerWidth==4?4:8);
            StringBuilder offs=new StringBuilder();
            if(e.pointerOffsets!=null)for(int i=0;i<e.pointerOffsets.length;i++){if(i>0)offs.append(',');offs.append(Long.toString(e.pointerOffsets[i]));}
            rows[at++]=offs.toString();
            StringBuilder vals=new StringBuilder();
            for(int i=0;i<e.value.length;i++){if(i>0)vals.append(',');vals.append(e.value[i]&255);}
            rows[at++]=vals.toString();
        }
        return NativeLogic.trainerGeneratorLua(title,rows);
    }
}

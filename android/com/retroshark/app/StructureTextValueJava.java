package com.retroshark.app;

import java.nio.ByteOrder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

/** Bounded fixed-width UTF-16 structure field decoding using the target byte order. */
final class StructureTextValueJava {
    private StructureTextValueJava(){}

    static String decodeUtf16(byte[] bytes,int offset,int width,ByteOrder order){
        if(bytes==null||offset<0||width<0||(width&1)!=0||offset+width>bytes.length||order==null)
            throw new IllegalArgumentException("UTF-16 field is outside its backing bytes.");
        int end=offset;
        while(end+1<offset+width){
            int unit=order==ByteOrder.BIG_ENDIAN
                    ?((bytes[end]&255)<<8)|(bytes[end+1]&255)
                    :(bytes[end]&255)|((bytes[end+1]&255)<<8);
            if(unit==0)break;
            end+=2;
        }
        Charset charset=order==ByteOrder.BIG_ENDIAN?StandardCharsets.UTF_16BE:StandardCharsets.UTF_16LE;
        return new String(bytes,offset,end-offset,charset);
    }
}

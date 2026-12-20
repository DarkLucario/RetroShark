package com.retroshark.app;

import java.util.Arrays;

/** Explicit memory-to-results interpretations; the caller reads bytes without writing. */
final class MemorySearchValueJava {
    final long[] addresses;
    final byte[] kinds, values;
    MemorySearchValueJava(long address,int preferred,byte[] bytes){
        if(preferred<0||preferred>=LiveValue.WIDTHS.length||bytes.length<LiveValue.WIDTHS[preferred])
            throw new IllegalArgumentException("Selected type is not fully readable.");
        int[] choices=new int[5];int count=0;choices[count++]=preferred;
        for(int kind=0;kind<4;kind++)if(kind!=preferred&&LiveValue.WIDTHS[kind]<=bytes.length)choices[count++]=kind;
        addresses=new long[count];Arrays.fill(addresses,address);kinds=new byte[count];values=new byte[count*8];
        for(int i=0;i<count;i++){kinds[i]=(byte)choices[i];System.arraycopy(bytes,0,values,i*8,LiveValue.WIDTHS[choices[i]]);}
    }
}

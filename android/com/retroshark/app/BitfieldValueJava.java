package com.retroshark.app;

/** Read-only extraction of a CE Binary field from its backing bytes. */
final class BitfieldValueJava {
    private BitfieldValueJava(){}
    static long extract(byte[] bytes,int offset,int width,int bitStart,int bitSize,boolean bigEndian){
        if(bytes==null||width<1||width>8||offset<0||offset+width>bytes.length||bitStart<0||bitSize<1||bitSize>64||(long)bitStart+bitSize>(long)width*8)throw new IllegalArgumentException("Bitfield is outside its backing bytes.");
        long raw=0;
        if(bigEndian){for(int i=0;i<width;i++)raw=(raw<<8)|(bytes[offset+i]&255L);}
        else{for(int i=width-1;i>=0;i--)raw=(raw<<8)|(bytes[offset+i]&255L);}
        long shifted=raw>>>bitStart;long mask=bitSize==64?-1L:(1L<<bitSize)-1L;return shifted&mask;
    }
    static long signed(long value,int bitSize){
        if(bitSize<1||bitSize>64)throw new IllegalArgumentException("Bitfield width is outside 1..64 bits.");
        if(bitSize==64)return value;
        long sign=1L<<(bitSize-1);return (value^sign)-sign;
    }
    static String display(long value,int bitSize,String method){
        if("hexadecimal".equalsIgnoreCase(method))return "0x"+Long.toUnsignedString(value,16).toUpperCase(java.util.Locale.ROOT);
        if("signed integer".equalsIgnoreCase(method))return Long.toString(signed(value,bitSize));
        return Long.toUnsignedString(value);
    }
}

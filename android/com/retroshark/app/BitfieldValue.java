package com.retroshark.app;

/** Read-only extraction of a CE Binary field from its backing bytes. The logic is in Rust
 *  (native/logic-rs/src/bitfield_value.rs); BitfieldValueJava keeps the Java version. */
final class BitfieldValue {
    private BitfieldValue(){}
    static long extract(byte[] bytes,int offset,int width,int bitStart,int bitSize,boolean bigEndian){
        return NativeLogic.bitfieldExtract(bytes,offset,width,bitStart,bitSize,bigEndian);
    }
    static long signed(long value,int bitSize){return NativeLogic.bitfieldSigned(value,bitSize);}
    static String display(long value,int bitSize,String method){return NativeLogic.bitfieldDisplay(value,bitSize,method);}
}

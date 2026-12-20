package com.retroshark.app;

/** Typed value display and encoding, byte orders and XOR keys. The logic is in Rust
 *  (native/logic-rs/src/live_value.rs); this class keeps the old signatures for the screens.
 *  The old Java code is in LiveValueJava until the user agrees to remove it. */
final class LiveValue {
    static final String[] TYPES = {"Auto", "Byte", "Word", "Dword", "Qword", "Float", "Double", "Xor", "Bytes (AoB)", "Text (UTF-8)", "Text (UTF-16)", "Pointer (32-bit)", "Pointer (64-bit)"};
    static final int[] WIDTHS = {1, 2, 4, 8, 4, 8, 4};

    static byte[] xor(byte[] bytes,String key){return NativeLogic.liveValueXor(bytes,key);}
    /** Byte orders of values in host memory. HALF: a big-endian guest kept as host-native 16-bit words
     *  (Genesis Plus GX, PicoDrive, Saturn cores); 1- and 2-byte values read as little endian. */
    static final int LITTLE=0,BIG=1,HALF=2;
    static final String[] ORDER_NAMES={"Little endian","Big endian","16-bit swapped"};
    // order and hostIndex stay in Java for now: hex rows call them once per byte, and a native call per
    // byte would be slower. Their Rust twins (live_value::order, live_value::host_index) are verified.
    static int order(int value){return value==BIG||value==HALF?value:LITTLE;}
    /** Host position of logical little-endian byte i of a width-byte value. */
    static int hostIndex(int order,int width,int i){return order==HALF&&width>2?i^(width-1)^1:order==BIG?width-1-i:i;}
    /** Converts host bytes to logical little-endian bytes, or back: each mapping is its own inverse. */
    static byte[] toOrder(byte[] value,int order){return NativeLogic.liveValueToOrder(value,order);}
    static String display(byte[] bytes,int kind,long address,boolean signed,int byteOrder,String key){return NativeLogic.liveValueDisplay(bytes,kind,address,signed,byteOrder,key);}
    static byte[] encode(String text,int kind,long address,int byteOrder,String key){return NativeLogic.liveValueEncode(text,kind,address,byteOrder,key);}
    static byte[] reverse(byte[] value){return NativeLogic.liveValueToOrder(value,BIG);}
    static String display(byte[] bytes,int kind,long address,boolean signed,int byteOrder){return NativeLogic.liveValueDisplay(bytes,kind,address,signed,byteOrder,null);}
    static byte[] encode(String text,int kind,long address,int byteOrder){return NativeLogic.liveValueEncode(text,kind,address,byteOrder,null);}
    static String display(byte[] bytes,int kind,long address,boolean signed){return NativeLogic.liveValueDisplay(bytes,kind,address,signed,LITTLE,null);}
    static byte[] encode(String text,int kind,long address){return NativeLogic.liveValueEncode(text,kind,address,LITTLE,null);}
}

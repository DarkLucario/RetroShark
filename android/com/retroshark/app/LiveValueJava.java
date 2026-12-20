package com.retroshark.app;

import java.math.BigInteger;

/** The Java version of LiveValue, kept unused until the user agrees to remove it (logic-to-Rust plan, stage 1). */
final class LiveValueJava {
    static final String[] TYPES = {"Auto", "Byte", "Word", "Dword", "Qword", "Float", "Double", "Xor", "Bytes (AoB)", "Text (UTF-8)", "Text (UTF-16)", "Pointer (32-bit)", "Pointer (64-bit)"};
    static final int[] WIDTHS = {1, 2, 4, 8, 4, 8, 4};

    static byte[] xor(byte[] bytes,String key){
        if(key==null||key.isEmpty())return bytes.clone();
        BigInteger value=new BigInteger(key);if(value.signum()<0||value.bitLength()>64)throw new NumberFormatException("XOR key must fit an unsigned64-bit value.");
        long bits=value.longValue();byte[] out=bytes.clone();for(int i=0;i<out.length;i++)out[i]^=(byte)(bits>>>(8*i));return out;
    }
    /** Byte orders of values in host memory. HALF: a big-endian guest kept as host-native 16-bit words
     *  (Genesis Plus GX, PicoDrive, Saturn cores); 1- and 2-byte values read as little endian. */
    static final int LITTLE=0,BIG=1,HALF=2;
    static final String[] ORDER_NAMES={"Little endian","Big endian","16-bit swapped"};
    static int order(int value){return value==BIG||value==HALF?value:LITTLE;}
    /** Host position of logical little-endian byte i of a width-byte value. */
    static int hostIndex(int order,int width,int i){return order==HALF&&width>2?i^(width-1)^1:order==BIG?width-1-i:i;}
    /** Converts host bytes to logical little-endian bytes, or back: each mapping is its own inverse. */
    static byte[] toOrder(byte[] value,int order){
        if(order==BIG)return reverse(value);
        if(order==HALF&&value.length>2){byte[] copy=new byte[value.length];int mask=(value.length-1)^1;for(int i=0;i<value.length;i++)copy[i^mask]=value[i];return copy;}
        return value.clone();
    }
    static String display(byte[] bytes,int kind,long address,boolean signed,int byteOrder,String key){return display(xor(toOrder(bytes,byteOrder),key),kind,address,signed);}
    static byte[] encode(String text,int kind,long address,int byteOrder,String key){return toOrder(xor(encode(text,kind,address),key),byteOrder);}
    static byte[] reverse(byte[] value){byte[] copy=value.clone();for(int i=0,j=copy.length-1;i<j;i++,j--){byte b=copy[i];copy[i]=copy[j];copy[j]=b;}return copy;}
    static String display(byte[] bytes,int kind,long address,boolean signed,int byteOrder){return display(toOrder(bytes,byteOrder),kind,address,signed);}
    static byte[] encode(String text,int kind,long address,int byteOrder){return toOrder(encode(text,kind,address),byteOrder);}
    static String display(byte[] bytes, int kind, long address, boolean signed) {
        long bits = 0;
        for (int i = 0; i < bytes.length; i++) bits |= (long)(bytes[i] & 255) << (8 * i);
        if (kind == 4) return Float.toString(Float.intBitsToFloat((int)bits));
        if (kind == 5) return Double.toString(Double.longBitsToDouble(bits));
        if (kind == 6) bits = (bits ^ address) & 0xffffffffL;
        if (signed) {
            int shift = 64 - bytes.length * 8;
            return Long.toString((bits << shift) >> shift);
        }
        return Long.toUnsignedString(bits);
    }

    static byte[] encode(String text, int kind, long address) {
        int size = WIDTHS[kind];
        long bits;
        if (kind == 4) {
            float value = Float.parseFloat(text);
            if (!Float.isFinite(value)) throw new NumberFormatException();
            bits = Float.floatToRawIntBits(value) & 0xffffffffL;
        } else if (kind == 5) {
            double value = Double.parseDouble(text);
            if (!Double.isFinite(value)) throw new NumberFormatException();
            bits = Double.doubleToRawLongBits(value);
        } else {
            BigInteger value = new BigInteger(text);
            if (value.compareTo(BigInteger.ONE.shiftLeft(size * 8 - 1).negate()) < 0 ||
                    value.compareTo(BigInteger.ONE.shiftLeft(size * 8)) >= 0) throw new NumberFormatException();
            bits = value.longValue();
            if (kind == 6) bits ^= address;
        }
        byte[] bytes = new byte[size];
        for (int i = 0; i < size; i++) bytes[i] = (byte)(bits >>> (8 * i));
        return bytes;
    }
}

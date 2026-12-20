package com.retroshark.app;

import java.nio.ByteOrder;

/** Bounded fixed-width UTF-16 structure field decoding using the target byte order. The logic is
 *  in Rust (native/logic-rs/src/structure_text_value.rs); StructureTextValueJava keeps the Java
 *  version. */
final class StructureTextValue {
    private StructureTextValue(){}

    static String decodeUtf16(byte[] bytes,int offset,int width,ByteOrder order){
        int code=order==null?-1:order==ByteOrder.BIG_ENDIAN?1:0;
        return NativeLogic.structureDecodeUtf16(bytes,offset,width,code);
    }
}

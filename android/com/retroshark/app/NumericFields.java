package com.retroshark.app;
/** Numeric expressions typed into value fields, fitting kinds, type suffixes, edit ranges and the
 *  bytes an edit writes. The logic is in Rust (native/logic-rs/src/numeric_fields.rs);
 *  NumericFieldsJava keeps the Java version. */
final class NumericFields {
    static String evaluate(String text){return NativeLogic.numericEvaluate(text);}
    static int fittingKind(String text){return NativeLogic.numericFittingKind(text);}
    static int typeSuffix(String text){return NativeLogic.numericTypeSuffix(text);}
    static String editRange(int kind){return NativeLogic.numericEditRange(kind);}
    static byte[] edited(String input,boolean add,byte[] before,int kind,long address,boolean signed,int byteOrder,String key){
        return NativeLogic.numericEdited(input,add,before,kind,address,signed,byteOrder,key);
    }
}

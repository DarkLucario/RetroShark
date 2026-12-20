package com.retroshark.app;
/** :, ;, h and Q search patterns and replacement bytes. The logic is in Rust
 *  (native/logic-rs/src/text_query.rs); TextQueryJava keeps the Java version. */
final class TextQuery {
 static byte[] parse(String query,boolean replacement){return NativeLogic.textQueryParse(query,replacement);}
}

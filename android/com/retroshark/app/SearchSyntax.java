package com.retroshark.app;
/** Local query normalization; UTF-8 query bytes travel over stdin, never a shell. The logic is in
 *  Rust (native/logic-rs/src/search_syntax.rs); SearchSyntaxJava keeps the Java version. */
final class SearchSyntax {
 static boolean text(String value){return NativeLogic.searchSyntaxText(value);}
 static String normalize(String value,int type){return NativeLogic.searchSyntaxNormalize(value,type);}
}

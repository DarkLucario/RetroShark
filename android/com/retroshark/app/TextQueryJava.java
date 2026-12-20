package com.retroshark.app;
import java.io.*;
import java.nio.charset.StandardCharsets;
final class TextQueryJava {
 static byte[] parse(String query,boolean replacement){
  if(query.isEmpty())throw new IllegalArgumentException("Enter text or bytes.");char prefix=query.charAt(0);String content=query.substring(1);
  if(prefix==':')return checked(content.getBytes(StandardCharsets.UTF_8));if(prefix==';')return checked(content.getBytes(StandardCharsets.UTF_16LE));
  if(prefix!='h'&&prefix!='Q')throw new IllegalArgumentException("Use :, ;, h or Q prefix.");
  ByteArrayOutputStream bytes=new ByteArrayOutputStream();int half=-1;
  for(int i=0;i<content.length();i++){char c=content.charAt(i);if(Character.isWhitespace(c))continue;
   if(prefix=='Q'&&(c=='\''||c=='"')){if(half>=0)throw new IllegalArgumentException("Incomplete hex byte.");int end=content.indexOf(c,i+1);if(end<0)throw new IllegalArgumentException("Unclosed text literal.");byte[] part=content.substring(i+1,end).getBytes(c=='\''?StandardCharsets.UTF_8:StandardCharsets.UTF_16LE);bytes.write(part,0,part.length);i=end;continue;}
   int digit=Character.digit(c,16);if(c=='?'){if(replacement)throw new IllegalArgumentException("Replacement bytes cannot contain wildcards.");digit=0;}if(digit<0)throw new IllegalArgumentException("Invalid hex/text character.");if(half<0)half=digit;else{bytes.write((half<<4)|digit);half=-1;}}
  if(half>=0)throw new IllegalArgumentException("Hex needs complete byte pairs.");return checked(bytes.toByteArray());
 }
 private static byte[] checked(byte[] bytes){if(bytes.length==0||bytes.length>65536)throw new IllegalArgumentException("Text/pattern must contain 1–65536 bytes.");return bytes;}
}

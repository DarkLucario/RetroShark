package com.retroshark.app;
/** Local query normalization; UTF-8 query bytes travel over stdin, never a shell. */
final class SearchSyntaxJava {
 static boolean text(String value){return !value.isEmpty()&&":;hQ".indexOf(value.charAt(0))>=0;}
 static String normalize(String value,int type){
  if(text(value)){TextQuery.parse(value,false);return value;}
  if(type==9||type==10){String q=(type==9?":":";")+value;TextQuery.parse(q,false);return q;}
  if(type==8){String bytes=value.trim().equals("?")?"??":value.replace("0x","").replace("0X","");String q="h "+bytes;TextQuery.parse(q,false);return q;}
  String q=value.trim();if(q.contains(";")){int separator=q.indexOf("::");int length=2;if(separator<0){separator=q.indexOf(':');length=1;}String body=separator<0?q:q.substring(0,separator);String size=separator<0?null:q.substring(separator+length).trim();String[] values=body.split(";",-1);if(values.length<2||values.length>64)throw new IllegalArgumentException("Groups require 2–64 values.");StringBuilder result=new StringBuilder();for(String part:values){if(result.length()>0)result.append(';');result.append(number(part,true));}if(size!=null)result.append(length==2?"::":":").append(size.isEmpty()?"":NumericFields.evaluate(size));return result.toString();}
  return number(q,false);
 }
 private static String number(String raw,boolean part){String value=raw.trim();int suffix=NumericFields.typeSuffix(value);String ending="";if(suffix>=0){ending=value.substring(value.length()-1);value=value.substring(0,value.length()-1).trim();}
  int x=Math.max(value.lastIndexOf('X'),value.lastIndexOf('x'));if(x>0&&!value.matches("(?i)[+-]?0x[0-9a-f]+"))return number(value.substring(0,x),false)+"X"+NumericFields.evaluate(value.substring(x+1))+ending;
  String separator=value.contains("~~")?"~~":"~";int at=value.indexOf(separator);if(at>=0){String a=scalar(value.substring(0,at)),b=scalar(value.substring(at+separator.length()));return a+separator+b+ending;}
  return scalar(value)+ending;
 }
 private static String scalar(String value){String literal=value.trim();if(literal.matches("[-+]?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+)(?:[eE][-+]?[0-9]+)?"))return literal;return NumericFields.evaluate(literal);}
}

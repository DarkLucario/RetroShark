package com.retroshark.app;
import java.util.*;
/** Last successful explicit edit type, bounded per running-process identity. */
final class EditTypeHistoryJava {
 private static final int LIMIT=512;
 private final LinkedHashMap<Long,Integer> kinds=new LinkedHashMap<>();
 EditTypeHistoryJava(String encoded){if(encoded==null)return;for(String item:encoded.split(",")){try{String[] pair=item.split("=");if(pair.length!=2)continue;remember(Long.parseUnsignedLong(pair[0],16),Integer.parseInt(pair[1]));}catch(RuntimeException ignored){}}}
 void remember(long address,int kind){if(kind<0||kind>=7)return;kinds.remove(address);kinds.put(address,kind);while(kinds.size()>LIMIT)kinds.remove(kinds.keySet().iterator().next());}
 int choose(long address,int[] available,int fallback){Integer remembered=kinds.get(address);if(remembered!=null)for(int kind:available)if(kind==remembered)return kind;if(available.length==1)return available[0];for(int kind:available)if(kind==fallback)return fallback;return available.length==0?fallback:available[0];}
 String encode(){StringBuilder out=new StringBuilder();for(Map.Entry<Long,Integer> entry:kinds.entrySet()){if(out.length()>0)out.append(',');out.append(Long.toUnsignedString(entry.getKey(),16)).append('=').append(entry.getValue());}return out.toString();}
}

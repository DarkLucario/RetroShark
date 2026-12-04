package com.retroshark.app;
import java.util.*;
final class HotkeyChord {
 private final HashSet<Integer> down=new HashSet<>();private HashSet<Integer> required=new HashSet<>(Arrays.asList(109,103));private boolean latched;
 void set(Collection<Integer> keys){required=new HashSet<>(keys);clear();}
 boolean isDown(int key){return down.contains(key);}
 void clear(){down.clear();latched=false;}
 boolean feed(int key,boolean pressed){if(pressed)down.add(key);else down.remove(key);boolean held=!required.isEmpty()&&down.containsAll(required);if(!held){latched=false;return false;}if(latched)return false;latched=true;return true;}
 static int androidKey(int scan){switch(scan){case 304:return 96;case 305:return 97;case 307:return 99;case 308:return 100;case 310:return 102;case 311:return 103;case 312:return 104;case 313:return 105;case 314:return 109;case 315:return 108;case 316:return 110;case 317:return 106;case 318:return 107;case 103:return 19;case 108:return 20;case 105:return 21;case 106:return 22;default:return -1;}}
 static boolean supported(int code){return code>=96&&code<=110||code>=19&&code<=22;}
}

package com.retroshark.app;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.xml.parsers.DocumentBuilderFactory;

/** Cheat Engine .CT XML Cheat Table parser and exporter. */
final class CheatTableXmlJava {
    private CheatTableXmlJava() {}

    static final class CtEntry {
        String description = "";
        String variableType = "4 Bytes";
        String address = "0";
        long[] offsets;
        boolean showAsHex;
        String dropDownSpec = "";
        boolean dropDownReadOnly,dropDownDescriptionOnly,displayValueAsItem;
        int hotkeyKeyCode;
        int hotkeyAction;
        int hotkeyModifiers;
        String hotkeyValue = "";
        final ArrayList<LiveSavedList.Hotkey> hotkeys=new ArrayList<>();
        boolean hotkeyOverflow;
        String assemblerScript = "";
        String lastValue = "0";
        boolean active;
        boolean signed = true;
        String groupPath = "";
    }

    static final class CtImport { final ArrayList<CtEntry> entries; final int skipped; final String firstSkipped; CtImport(ArrayList<CtEntry> e,int s,String f){entries=e;skipped=s;firstSkipped=f;} }

    static final class CtStructureField {final String name,type,display,childType;final int offset,width,childStart,bitStart,bitSize;CtStructureField(String n,String t,String d,int o,int w,String c,int s){this(n,t,d,o,w,c,s,0,0);}CtStructureField(String n,String t,String d,int o,int w,String c,int s,int bs,int bz){name=n;type=t;display=d;offset=o;width=w;childType=c;childStart=s;bitStart=bs;bitSize=bz;}}
    static final class CtStructure {final String name;final int size;final ArrayList<CtStructureField> fields;CtStructure(String n,int s,ArrayList<CtStructureField> f){name=n;size=s;fields=f;}}

    /** Reads CE Structures XML from a table or an exported structure document, without loading table code. */
    static ArrayList<CtStructure> parseStructures(String xml)throws Exception{
        if(xml==null||xml.length()>4*1024*1024)throw new IllegalArgumentException("CE structure file exceeds 4 MiB.");
        DocumentBuilderFactory factory=DocumentBuilderFactory.newInstance();factory.setNamespaceAware(false);factory.setExpandEntityReferences(false);
        try{factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);}catch(Exception ignored){}
        try{factory.setFeature("http://xml.org/sax/features/external-general-entities",false);}catch(Exception ignored){}
        try{factory.setFeature("http://xml.org/sax/features/external-parameter-entities",false);}catch(Exception ignored){}
        Document doc=factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));Element root=doc.getDocumentElement();if(root==null)throw new IllegalArgumentException("Empty CE structure document.");
        Element container;if("CheatTable".equals(root.getTagName()))container=firstChild(root,"Structures");else if("Structures".equals(root.getTagName()))container=root;else if("Structure".equals(root.getTagName()))container=null;else throw new IllegalArgumentException("Expected CheatTable, Structures, or Structure XML.");
        int version=1;if(container!=null){String v=container.getAttribute("StructVersion").trim();if(!v.isEmpty())version=Integer.parseInt(v);}else if(!root.getAttribute("Name").isEmpty())version=2;
        if(version<1||version>2)throw new IllegalArgumentException("Unsupported CE structure version: "+version);
        ArrayList<Element> structures=new ArrayList<>();if(container==null)structures.add(root);else{NodeList nodes=container.getChildNodes();for(int i=0;i<nodes.getLength();i++)if(nodes.item(i)instanceof Element&&"Structure".equals(nodes.item(i).getNodeName()))structures.add((Element)nodes.item(i));}
        if(structures.isEmpty()||structures.size()>128)throw new IllegalArgumentException("CE structure file must contain 1â€“128 structures.");
        ArrayList<CtStructure> out=new ArrayList<>();java.util.HashSet<String> names=new java.util.HashSet<>();int[] totalFields={0};
        for(Element structure:structures)parseOneStructure(structure,version,out,names,totalFields);
        return out;
    }

    private static CtStructure parseOneStructure(Element structure,int version,ArrayList<CtStructure> all,java.util.Set<String> names,int[] totalFields){
        String name=version>=2?structure.getAttribute("Name").trim():childText(structure,"Name").trim();if(!validStructureName(name)||!names.add(name))throw new IllegalArgumentException("CE structure names must be unique printable names of at most 64 characters.");if(all.size()>=128)throw new IllegalArgumentException("CE structure file is limited to 128 definitions.");Element elements=firstChild(structure,"Elements");if(elements==null)throw new IllegalArgumentException("Structure "+name+" has no Elements section.");
        ArrayList<CtStructureField> fields=new ArrayList<>();int size=0;NodeList rows=elements.getChildNodes();
        for(int i=0;i<rows.getLength();i++){if(!(rows.item(i)instanceof Element)||!"Element".equals(rows.item(i).getNodeName()))continue;Element row=(Element)rows.item(i);String fieldName,ceType,display,childType="";int offset,width,repeats=1,childStart=0,bitStart=0,bitSize=0;
            if(version>=2){fieldName=row.getAttribute("Description").trim();ceType=row.getAttribute("Vartype").trim();display=row.getAttribute("DisplayMethod").trim();offset=parseNonnegative(row.getAttribute("Offset"),"field offset");width=parsePositive(row.getAttribute("Bytesize"),"field byte size");if(!row.getAttribute("RLECount").isEmpty())repeats=parsePositive(row.getAttribute("RLECount"),"repeat count");if(!row.getAttribute("Customtype").isEmpty())throw new IllegalArgumentException("CE custom value types are not supported: "+row.getAttribute("Customtype"));childType=row.getAttribute("ChildStruct").trim();Element nested=firstChild(row,"Structure");if(nested!=null){if(!childType.isEmpty())throw new IllegalArgumentException("A CE field cannot define and reference two child structures.");childType=parseOneStructure(nested,2,all,names,totalFields).name;}if(!childType.isEmpty()&&!ceType.equalsIgnoreCase("vtPointer"))throw new IllegalArgumentException("Only CE pointer fields can reference child structures.");if(!row.getAttribute("ChildStructStart").isEmpty())childStart=parseNonnegative(row.getAttribute("ChildStructStart"),"child structure offset");if(childType.isEmpty()&&childStart!=0)throw new IllegalArgumentException("A child structure offset requires a child layout.");if(childStart>1024*1024)throw new IllegalArgumentException("CE child structure offset exceeds 1 MiB.");if(ceType.equalsIgnoreCase("vtBinary")||ceType.equalsIgnoreCase("Binary")){String bs=row.getAttribute("BitStart"),bz=row.getAttribute("BitLength");if(bs.isEmpty())bs=childText(row,"BitStart");if(bz.isEmpty())bz=row.getAttribute("BitSize");if(bz.isEmpty())bz=childText(row,"BitLength");if(bz.isEmpty())bz=childText(row,"BitSize");bitStart=parseNonnegative(bs.isEmpty()?"0":bs,"bit start");bitSize=parsePositive(bz,"bit length");if(width>8||(long)bitStart+bitSize>(long)width*8)throw new IllegalArgumentException("CE binary field bits exceed its byte size.");}}
            else{fieldName=childText(row,"Description").trim();offset=parseNonnegative(childText(row,"Offset"),"field offset");int oldType=parseSigned(childText(row,"Structurenr"),"legacy CE field type");String[] legacy=legacyStructureType(oldType);ceType=legacy[0];display=legacy[1];width=childText(row,"Bytesize").isEmpty()?defaultWidth(ceType):parsePositive(childText(row,"Bytesize"),"field byte size");}
            if(fieldName.isEmpty())fieldName="field_"+Integer.toHexString(offset);if(!validStructureName(fieldName)||repeats>256||fields.size()+repeats>256)throw new IllegalArgumentException("Invalid field name or too many fields in "+name+".");
            String type=mapCeStructureType(ceType,width,display);for(int repeat=0;repeat<repeats;repeat++){long at=(long)offset+(long)width*repeat,end=at+width;if(end>1024*1024)throw new IllegalArgumentException("Structure "+name+" exceeds 1 MiB.");fields.add(new CtStructureField(repeats==1?fieldName:fieldName+"["+repeat+"]",type,display,(int)at,width,childType,childStart,bitStart,bitSize));size=Math.max(size,(int)end);}
        }
        if(fields.isEmpty()||totalFields[0]+fields.size()>4096)throw new IllegalArgumentException("CE structure file must contain fields and no more than 4,096 total fields.");totalFields[0]+=fields.size();CtStructure result=new CtStructure(name,size,fields);all.add(result);return result;
    }

    private static String mapCeStructureType(String ce,int size,String display){String t=ce.toLowerCase(Locale.ROOT);String base;int fixed=0;switch(t){case "vtbyte":base="uint8";fixed=1;break;case "vtword":base="uint16";fixed=2;break;case "vtdword":base="uint32";fixed=4;break;case "vtqword":base="uint64";fixed=8;break;case "vtsingle":base="float";fixed=4;break;case "vtdouble":base="double";fixed=8;break;case "vtbinary":case "binary":if(size<1||size>8)throw new IllegalArgumentException("CE binary field size must be 1â€“8 bytes.");base="binary";break;case "vtpointer":if(size!=4&&size!=8)throw new IllegalArgumentException("CE pointer size must be 4 or 8 bytes.");base="pointer"+size*8;break;case "vtstring":if(size>65535)throw new IllegalArgumentException("CE string field is too large.");base="utf8["+size+"]";break;case "vtunicodestring":if((size&1)!=0||size>65534)throw new IllegalArgumentException("CE Unicode string size must be even and at most 65,534 bytes.");base="utf16["+size+"]";break;case "vtbytearray":if(size>65535)throw new IllegalArgumentException("CE byte array field is too large.");base="bytes["+size+"]";break;default:throw new IllegalArgumentException("Unsupported CE structure field type: "+ce);}
        if(fixed>0&&size!=fixed)throw new IllegalArgumentException("CE field type "+ce+" requires "+fixed+" bytes.");if("signed integer".equalsIgnoreCase(display)){switch(base){case "uint8":return "int8";case "uint16":return "int16";case "uint32":return "int32";case "uint64":return "int64";}}if(!display.isEmpty()&&!display.equalsIgnoreCase("unsigned integer")&&!display.equalsIgnoreCase("signed integer")&&!display.equalsIgnoreCase("hexadecimal"))throw new IllegalArgumentException("Unsupported CE display method: "+display);return base;
    }
    private static String[] legacyStructureType(int code){switch(code){case -1:return new String[]{"vtByte","unsigned integer"};case -2:return new String[]{"vtByte","signed integer"};case -3:return new String[]{"vtByte","hexadecimal"};case -4:return new String[]{"vtWord","unsigned integer"};case -5:return new String[]{"vtWord","signed integer"};case -6:return new String[]{"vtWord","hexadecimal"};case -7:return new String[]{"vtDword","unsigned integer"};case -8:return new String[]{"vtDword","signed integer"};case -9:return new String[]{"vtDword","hexadecimal"};case -10:return new String[]{"vtQword","unsigned integer"};case -11:return new String[]{"vtQword","hexadecimal"};case -12:return new String[]{"vtSingle","unsigned integer"};case -13:return new String[]{"vtDouble","unsigned integer"};case -14:return new String[]{"vtString","unsigned integer"};case -15:return new String[]{"vtUnicodeString","unsigned integer"};default:throw new IllegalArgumentException("Unsupported legacy CE field code: "+code);}}
    private static int defaultWidth(String t){switch(t){case "vtByte":return 1;case "vtWord":return 2;case "vtDword":case "vtSingle":return 4;case "vtQword":case "vtDouble":return 8;default:throw new IllegalArgumentException("Legacy CE field is missing its byte size.");}}
    private static int parseNonnegative(String value,String label){try{int n=Integer.parseInt(value);if(n<0)throw new NumberFormatException();return n;}catch(Exception e){throw new IllegalArgumentException("Invalid "+label+".");}}
    private static int parsePositive(String value,String label){int n=parseNonnegative(value,label);if(n<1)throw new IllegalArgumentException("Invalid "+label+".");return n;}
    private static int parseSigned(String value,String label){try{return Integer.parseInt(value);}catch(Exception e){throw new IllegalArgumentException("Invalid "+label+".");}}
    private static boolean validStructureName(String n){return n!=null&&!n.trim().isEmpty()&&n.length()<=64&&!n.matches(".*[\\p{Cntrl}].*");}

    static ArrayList<CtEntry> parse(String xml) throws Exception {
        CtImport result=parseForImport(xml);
        if(result.skipped>0)throw new IllegalArgumentException("Unsupported CE entries: "+result.skipped+" (first: "+result.firstSkipped+").");
        return result.entries;
    }

    /** Imports supported table values while accounting for scripts and expressions it cannot safely represent. */
    static CtImport parseForImport(String xml) throws Exception {
        if (xml == null || xml.length() > 32 * 1024 * 1024) throw new IllegalArgumentException("CE table exceeds 32 MiB.");
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        try { factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); } catch (Exception ignored) {}
        try { factory.setFeature("http://xml.org/sax/features/external-general-entities", false); } catch (Exception ignored) {}
        try { factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false); } catch (Exception ignored) {}
        Document doc = factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
        ArrayList<CtEntry> out = new ArrayList<>(); int[] skipped={0}; String[] firstSkipped={""};
        Element root = doc.getDocumentElement();
        if (root == null || !"CheatTable".equals(root.getTagName())) {
            throw new IllegalArgumentException("Not a Cheat Engine .CT XML file.");
        }
        NodeList children = root.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node n = children.item(i);
            if (n instanceof Element && "CheatEntries".equals(n.getNodeName())) {
                collectEntries((Element) n, "", out, skipped, firstSkipped);
            }
        }
        return new CtImport(out,skipped[0],firstSkipped[0]);
    }

    private static void collectEntries(Element container, String prefix, ArrayList<CtEntry> out,int[] skipped,String[] firstSkipped) {
        NodeList nodes = container.getChildNodes();
        for (int i = 0; i < nodes.getLength(); i++) {
            Node n = nodes.item(i);
            if (!(n instanceof Element) || !"CheatEntry".equals(n.getNodeName())) continue;
            Element el = (Element) n;
            CtEntry entry = new CtEntry();
            String desc = stripQuotes(childText(el, "Description"));
            entry.groupPath = prefix;
            entry.description = desc;
            String vt = childText(el, "VariableType");
            if (!vt.isEmpty()) entry.variableType = vt;
            entry.address = childText(el, "Address");
            entry.showAsHex = "1".equals(childText(el, "ShowAsHex"));
            String signed=childText(el,"ShowAsSigned");if(!signed.isEmpty())entry.signed="1".equals(signed);
            entry.assemblerScript = childText(el, "AssemblerScript");
        Element state = firstChild(el, "LastState");
        if (state != null) { String last = state.getAttribute("Value"); if (!last.isEmpty()) entry.lastValue = last; entry.active = "1".equals(state.getAttribute("Activated")); }
            Element dropDown=firstChild(el,"DropDownList");
            if(dropDown!=null){entry.dropDownSpec=normalizeDropDown(dropDown.getTextContent());entry.dropDownReadOnly=flag(dropDown,"ReadOnly",false);entry.dropDownDescriptionOnly=flag(dropDown,"DescriptionOnly",false);entry.displayValueAsItem=flag(dropDown,"DisplayValueAsItem",false);}
            entry.offsets = parseOffsets(el);
            parseHotkeys(el, entry);
            String unsupported=!entry.assemblerScript.isEmpty()?"Auto Assembler entry: "+desc:entry.hotkeyOverflow?"Entry has more than 32 hotkeys: "+desc:"";
            if (!entry.address.isEmpty()) {
                boolean absolute=entry.address.matches("(?i)(?:0x)?[0-9a-f]{1,16}");
                boolean pointer=entry.offsets!=null&&entry.offsets.length>0&&entry.address.matches("(?i)[^+\\r\\n]+\\+(?:0x)?[0-9a-f]{1,16}");
                if(unsupported.isEmpty()&&!absolute&&!pointer)unsupported="Unsupported address expression: "+entry.address;
                if(unsupported.isEmpty()&&mapVariableType(entry.variableType)<0)unsupported="Unsupported CE type "+entry.variableType+": "+desc;
                if(unsupported.isEmpty())out.add(entry);
                else{skipped[0]++;if(firstSkipped[0].isEmpty())firstSkipped[0]=unsupported.length()>160?unsupported.substring(0,157)+"...":unsupported;}
            }else if(!unsupported.isEmpty()){skipped[0]++;if(firstSkipped[0].isEmpty())firstSkipped[0]=unsupported.length()>160?unsupported.substring(0,157)+"...":unsupported;}
            NodeList sub = el.getChildNodes();
            for (int j = 0; j < sub.getLength(); j++) {
                Node s = sub.item(j);
                if (s instanceof Element && "CheatEntries".equals(s.getNodeName())) {
                    collectEntries((Element) s, prefix.isEmpty()?desc:(prefix+" / "+desc), out, skipped, firstSkipped);
                }
            }
        }
    }

    private static boolean flag(Element e,String name,boolean fallback){String value=e.getAttribute(name).trim();if(value.isEmpty())return fallback;return value.equals("1")||value.equalsIgnoreCase("true");}

    private static long[] parseOffsets(Element el) {
        Element offsetsEl = firstChild(el, "Offsets");
        if (offsetsEl == null) return null;
        ArrayList<Long> list = new ArrayList<>();
        NodeList kids = offsetsEl.getChildNodes();
        for (int i = 0; i < kids.getLength(); i++) {
            Node n = kids.item(i);
            if (n instanceof Element && "Offset".equals(n.getNodeName())) {
                String txt = n.getTextContent().trim().replaceFirst("(?i)^0x", "");
                try { list.add(txt.startsWith("-") ? -Long.parseUnsignedLong(txt.substring(1),16) : Long.parseUnsignedLong(txt,16)); } catch (NumberFormatException ignored) {}
            }
        }
        if (list.isEmpty()) return null;
        long[] res = new long[list.size()];
        // CE stores offsets in bottom-up order inside <Offsets>; keep them in evaluation order (reverse).
        for (int i = 0; i < list.size(); i++) res[i] = list.get(list.size() - 1 - i);
        return res;
    }

    private static void parseHotkeys(Element el, CtEntry entry) {
        Element hotkeysEl = firstChild(el, "Hotkeys");
        if (hotkeysEl == null) return;
        NodeList entries=hotkeysEl.getElementsByTagName("Hotkey");
        if(entries.getLength()>32)entry.hotkeyOverflow=true;
        for(int index=0;index<entries.getLength()&&index<32;index++){
        Element hk=(Element)entries.item(index);
        String action = childText(hk, "Action").toLowerCase(Locale.ROOT);
        int hotkeyAction = action.equals("set value") ? 1 : action.equals("increase value") ? 2 : action.equals("decrease value") ? 3
                : action.equals("toggle activation allow increase") ? 4 : action.equals("toggle activation allow decrease") ? 5
                : action.equals("activate") ? 6 : action.equals("deactivate") ? 7 : 0;
        String hotkeyValue=childText(hk,"Value");int hotkeyModifiers=0,hotkeyKeyCode=0;
        Element keys = firstChild(hk, "Keys");
        if (keys != null) {
            NodeList list=keys.getElementsByTagName("Key");int primary=0;boolean valid=true;
            for(int i=0;i<list.getLength();i++)try{int vk=Integer.parseInt(list.item(i).getTextContent().trim());int modifier=modifier(vk);if(modifier!=0){hotkeyModifiers|=modifier;continue;}int code=androidKey(vk);if(code==0||primary!=0){valid=false;break;}primary=code;}catch(NumberFormatException ignored){valid=false;break;}
            hotkeyKeyCode=valid?primary:0;
        }
        if(hotkeyKeyCode>0)entry.hotkeys.add(new LiveSavedList.Hotkey(hotkeyKeyCode,hotkeyAction,hotkeyModifiers,hotkeyValue));
        }
        if(!entry.hotkeys.isEmpty()){LiveSavedList.Hotkey first=entry.hotkeys.get(0);entry.hotkeyKeyCode=first.keyCode;entry.hotkeyAction=first.action;entry.hotkeyModifiers=first.modifiers;entry.hotkeyValue=first.value;}
    }

    private static int modifier(int vk){switch(vk){case 16:case 160:case 161:return 1;case 17:case 162:case 163:return 2;case 18:case 164:case 165:return 4;default:return 0;}}

    static int androidKey(int vk){
        if(vk>=0x41&&vk<=0x5a)return android.view.KeyEvent.KEYCODE_A+(vk-0x41);
        if(vk>=0x30&&vk<=0x39)return android.view.KeyEvent.KEYCODE_0+(vk-0x30);
        if(vk>=0x70&&vk<=0x7b)return android.view.KeyEvent.KEYCODE_F1+(vk-0x70);
        if(vk>=0x7c&&vk<=0x87)return android.view.KeyEvent.KEYCODE_F13+(vk-0x7c);
        if(vk>=0x60&&vk<=0x69)return android.view.KeyEvent.KEYCODE_NUMPAD_0+(vk-0x60);
        switch(vk){case 8:return android.view.KeyEvent.KEYCODE_DEL;case 9:return android.view.KeyEvent.KEYCODE_TAB;case 12:return android.view.KeyEvent.KEYCODE_CLEAR;case 13:return android.view.KeyEvent.KEYCODE_ENTER;case 19:return android.view.KeyEvent.KEYCODE_BREAK;case 20:return android.view.KeyEvent.KEYCODE_CAPS_LOCK;case 27:return android.view.KeyEvent.KEYCODE_ESCAPE;case 32:return android.view.KeyEvent.KEYCODE_SPACE;case 33:return android.view.KeyEvent.KEYCODE_PAGE_UP;case 34:return android.view.KeyEvent.KEYCODE_PAGE_DOWN;case 35:return android.view.KeyEvent.KEYCODE_MOVE_END;case 36:return android.view.KeyEvent.KEYCODE_MOVE_HOME;case 37:return android.view.KeyEvent.KEYCODE_DPAD_LEFT;case 38:return android.view.KeyEvent.KEYCODE_DPAD_UP;case 39:return android.view.KeyEvent.KEYCODE_DPAD_RIGHT;case 40:return android.view.KeyEvent.KEYCODE_DPAD_DOWN;case 44:return android.view.KeyEvent.KEYCODE_SYSRQ;case 45:return android.view.KeyEvent.KEYCODE_INSERT;case 46:return android.view.KeyEvent.KEYCODE_FORWARD_DEL;case 91:return android.view.KeyEvent.KEYCODE_META_LEFT;case 92:return android.view.KeyEvent.KEYCODE_META_RIGHT;case 93:return android.view.KeyEvent.KEYCODE_MENU;case 106:return android.view.KeyEvent.KEYCODE_NUMPAD_MULTIPLY;case 107:return android.view.KeyEvent.KEYCODE_NUMPAD_ADD;case 109:return android.view.KeyEvent.KEYCODE_NUMPAD_SUBTRACT;case 110:return android.view.KeyEvent.KEYCODE_NUMPAD_DOT;case 111:return android.view.KeyEvent.KEYCODE_NUMPAD_DIVIDE;case 144:return android.view.KeyEvent.KEYCODE_NUM_LOCK;case 145:return android.view.KeyEvent.KEYCODE_SCROLL_LOCK;case 186:return android.view.KeyEvent.KEYCODE_SEMICOLON;case 187:return android.view.KeyEvent.KEYCODE_EQUALS;case 188:return android.view.KeyEvent.KEYCODE_COMMA;case 189:return android.view.KeyEvent.KEYCODE_MINUS;case 190:return android.view.KeyEvent.KEYCODE_PERIOD;case 191:return android.view.KeyEvent.KEYCODE_SLASH;case 192:return android.view.KeyEvent.KEYCODE_GRAVE;case 219:return android.view.KeyEvent.KEYCODE_LEFT_BRACKET;case 220:return android.view.KeyEvent.KEYCODE_BACKSLASH;case 221:return android.view.KeyEvent.KEYCODE_RIGHT_BRACKET;case 222:return android.view.KeyEvent.KEYCODE_APOSTROPHE;default:return 0;}
    }
    static int virtualKey(int key){
        if(key>=android.view.KeyEvent.KEYCODE_A&&key<=android.view.KeyEvent.KEYCODE_Z)return 0x41+(key-android.view.KeyEvent.KEYCODE_A);
        if(key>=android.view.KeyEvent.KEYCODE_0&&key<=android.view.KeyEvent.KEYCODE_9)return 0x30+(key-android.view.KeyEvent.KEYCODE_0);
        if(key>=android.view.KeyEvent.KEYCODE_F1&&key<=android.view.KeyEvent.KEYCODE_F12)return 0x70+(key-android.view.KeyEvent.KEYCODE_F1);
        if(key>=android.view.KeyEvent.KEYCODE_F13&&key<=android.view.KeyEvent.KEYCODE_F24)return 0x7c+(key-android.view.KeyEvent.KEYCODE_F13);
        if(key>=android.view.KeyEvent.KEYCODE_NUMPAD_0&&key<=android.view.KeyEvent.KEYCODE_NUMPAD_9)return 0x60+(key-android.view.KeyEvent.KEYCODE_NUMPAD_0);
        switch(key){case android.view.KeyEvent.KEYCODE_DEL:return 8;case android.view.KeyEvent.KEYCODE_TAB:return 9;case android.view.KeyEvent.KEYCODE_CLEAR:return 12;case android.view.KeyEvent.KEYCODE_ENTER:return 13;case android.view.KeyEvent.KEYCODE_BREAK:return 19;case android.view.KeyEvent.KEYCODE_CAPS_LOCK:return 20;case android.view.KeyEvent.KEYCODE_ESCAPE:return 27;case android.view.KeyEvent.KEYCODE_SPACE:return 32;case android.view.KeyEvent.KEYCODE_PAGE_UP:return 33;case android.view.KeyEvent.KEYCODE_PAGE_DOWN:return 34;case android.view.KeyEvent.KEYCODE_MOVE_END:return 35;case android.view.KeyEvent.KEYCODE_MOVE_HOME:return 36;case android.view.KeyEvent.KEYCODE_DPAD_LEFT:return 37;case android.view.KeyEvent.KEYCODE_DPAD_UP:return 38;case android.view.KeyEvent.KEYCODE_DPAD_RIGHT:return 39;case android.view.KeyEvent.KEYCODE_DPAD_DOWN:return 40;case android.view.KeyEvent.KEYCODE_SYSRQ:return 44;case android.view.KeyEvent.KEYCODE_INSERT:return 45;case android.view.KeyEvent.KEYCODE_FORWARD_DEL:return 46;case android.view.KeyEvent.KEYCODE_META_LEFT:return 91;case android.view.KeyEvent.KEYCODE_META_RIGHT:return 92;case android.view.KeyEvent.KEYCODE_MENU:return 93;case android.view.KeyEvent.KEYCODE_NUMPAD_MULTIPLY:return 106;case android.view.KeyEvent.KEYCODE_NUMPAD_ADD:return 107;case android.view.KeyEvent.KEYCODE_NUMPAD_SUBTRACT:return 109;case android.view.KeyEvent.KEYCODE_NUMPAD_DOT:return 110;case android.view.KeyEvent.KEYCODE_NUMPAD_DIVIDE:return 111;case android.view.KeyEvent.KEYCODE_NUM_LOCK:return 144;case android.view.KeyEvent.KEYCODE_SCROLL_LOCK:return 145;case android.view.KeyEvent.KEYCODE_SEMICOLON:return 186;case android.view.KeyEvent.KEYCODE_EQUALS:return 187;case android.view.KeyEvent.KEYCODE_COMMA:return 188;case android.view.KeyEvent.KEYCODE_MINUS:return 189;case android.view.KeyEvent.KEYCODE_PERIOD:return 190;case android.view.KeyEvent.KEYCODE_SLASH:return 191;case android.view.KeyEvent.KEYCODE_GRAVE:return 192;case android.view.KeyEvent.KEYCODE_LEFT_BRACKET:return 219;case android.view.KeyEvent.KEYCODE_BACKSLASH:return 220;case android.view.KeyEvent.KEYCODE_RIGHT_BRACKET:return 221;case android.view.KeyEvent.KEYCODE_APOSTROPHE:return 222;default:return 0;}
    }

    static LiveSavedList.Entry toSavedEntry(CtEntry ce) {
        int kind = mapVariableType(ce.variableType);
        long addr = 0;
        String cleanAddr = ce.address.trim().replaceFirst("(?i)^0x", "");
        if (!cleanAddr.contains("+") && !cleanAddr.isEmpty()) {
            try { addr = Long.parseUnsignedLong(cleanAddr, 16); } catch (NumberFormatException ignored) {}
        }
        byte[] val;
        try { val = LiveValue.encode(ce.lastValue, kind, addr); }
        catch (RuntimeException invalid) { val = new byte[LiveValue.WIDTHS[kind]]; }
        String name = ce.description.isEmpty() ? ("CT_" + Long.toHexString(addr).toUpperCase(Locale.ROOT)) : ce.description;
        if (name.length() > 64) name = name.substring(0, 64);
        LiveSavedList.Entry entry = new LiveSavedList.Entry(name, addr, kind, val);
        entry.signed=ce.signed;
        entry.tableGroupPath=ce.groupPath;
        entry.tableActivationHint=ce.active;
        if (ce.offsets != null && ce.offsets.length > 0) {
            entry.pointerBase = ce.address.trim();
            entry.pointerOffsets = ce.offsets;
        }
        entry.dropdownSpec = ce.dropDownSpec;
        entry.dropdownReadOnly=ce.dropDownReadOnly;entry.dropdownDescriptionOnly=ce.dropDownDescriptionOnly;entry.displayValueAsItem=ce.displayValueAsItem;
        entry.hotkeyKeyCode = ce.hotkeyKeyCode;
        entry.hotkeyAction = ce.hotkeyAction;
        entry.hotkeyValue = ce.hotkeyValue;
        entry.hotkeys.addAll(ce.hotkeys);
        return entry;
    }

    static String toXml(List<LiveSavedList.Entry> entries) {
        StringBuilder sb = new StringBuilder();
        sb.append("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<CheatTable CheatEngineTableVersion=\"45\">\n  <CheatEntries>\n");
        int id = 1,hotkeyId=0;
        for (LiveSavedList.Entry e : entries) {
            String[] groups=e.tableGroupPath.isEmpty()?new String[0]:e.tableGroupPath.split(" / ");
            int depth=2;
            for(String group:groups){
                String pad="    ";for(int j=0;j<depth;j++)pad+="  ";
                sb.append(pad).append("<CheatEntry>\n").append(pad).append("  <ID>").append(id++).append("</ID>\n").append(pad).append("  <Description>\"").append(escapeXml(group)).append("\"</Description>\n").append(pad).append("  <GroupHeader>1</GroupHeader>\n").append(pad).append("  <CheatEntries>\n");depth++;
            }
            String pad="    ";for(int j=0;j<depth;j++)pad+="  ";
            sb.append(pad).append("<CheatEntry>\n");
            sb.append(pad).append("  <ID>").append(id++).append("</ID>\n");
            sb.append(pad).append("  <Description>\"").append(escapeXml(e.name)).append("\"</Description>\n");
            sb.append(pad).append("  <VariableType>").append(ceVariableType(e.kind)).append("</VariableType>\n");
            String addr = (e.pointerOffsets != null && e.pointerOffsets.length > 0 && !e.pointerBase.isEmpty())
                    ? e.pointerBase
                    : Long.toHexString(e.address).toUpperCase(Locale.ROOT);
            sb.append(pad).append("  <Address>").append(escapeXml(addr)).append("</Address>\n");
            sb.append(pad).append("  <ShowAsSigned>").append(e.signed?"1":"0").append("</ShowAsSigned>\n");
            sb.append(pad).append("  <LastState RealAddress=\"").append(Long.toHexString(e.effectiveAddress()).toUpperCase(Locale.ROOT)).append("\" Value=\"").append(escapeXml(LiveValue.display(e.value,e.kind,e.address,e.signed,e.byteOrder,e.xorKey))).append("\" Activated=\"").append(e.held!=null||e.tableActivationHint?"1":"0").append("\"/>\n");
            if (e.pointerOffsets != null && e.pointerOffsets.length > 0) {
                sb.append(pad).append("  <Offsets>\n");
                for (int i = e.pointerOffsets.length - 1; i >= 0; i--) {
                    sb.append(pad).append("    <Offset>").append(Long.toHexString(e.pointerOffsets[i]).toUpperCase(Locale.ROOT)).append("</Offset>\n");
                }
                sb.append(pad).append("  </Offsets>\n");
            }
            if (!e.dropdownSpec.isEmpty()) {
                sb.append(pad).append("  <DropDownList ReadOnly=\"").append(e.dropdownReadOnly?"1":"0").append("\" DescriptionOnly=\"").append(e.dropdownDescriptionOnly?"1":"0").append("\" DisplayValueAsItem=\"").append(e.displayValueAsItem?"1":"0").append("\">")
                  .append(escapeXml(e.dropdownSpec.replace(';', '\n')))
                  .append("</DropDownList>\n");
            }
            ArrayList<LiveSavedList.Hotkey> hotkeys=new ArrayList<>(e.hotkeys);
            if(hotkeys.isEmpty()&&e.hotkeyKeyCode>0)hotkeys.add(new LiveSavedList.Hotkey(e.hotkeyKeyCode,e.hotkeyAction,e.hotkeyModifiers,e.hotkeyValue));
            boolean opened=false;for(LiveSavedList.Hotkey h:hotkeys){int vk=virtualKey(h.keyCode);if(vk==0)continue;if(!opened){sb.append(pad).append("  <Hotkeys>\n");opened=true;}
                sb.append(pad).append("    <Hotkey><Action>").append(hotkeyActionName(h.action)).append("</Action><Keys>");
                if((h.modifiers&2)!=0)sb.append("<Key>17</Key>");if((h.modifiers&1)!=0)sb.append("<Key>16</Key>");if((h.modifiers&4)!=0)sb.append("<Key>18</Key>");sb.append("<Key>").append(vk).append("</Key></Keys>");
                if(!h.value.isEmpty())sb.append("<Value>").append(escapeXml(h.value)).append("</Value>");sb.append("<ID>").append(hotkeyId++).append("</ID></Hotkey>\n");}
            if(opened)sb.append(pad).append("  </Hotkeys>\n");
            sb.append(pad).append("</CheatEntry>\n");
            for(int j=groups.length-1;j>=0;j--){String gp="    ";for(int k=0;k<depth-1;k++)gp+="  ";sb.append(gp).append("</CheatEntries>\n").append(gp).append("</CheatEntry>\n");depth--;}
        }
        sb.append("  </CheatEntries>\n</CheatTable>\n");
        return sb.toString();
    }

    private static String hotkeyActionName(int action){return action==1?"Set Value":action==2?"Increase Value":action==3?"Decrease Value":action==4?"Toggle Activation Allow Increase":action==5?"Toggle Activation Allow Decrease":action==6?"Activate":action==7?"Deactivate":"Toggle Activation";}

    static int mapVariableType(String vt) {
        String low = vt.trim().toLowerCase(Locale.ROOT);
        if (low.equals("byte") || low.equals("1 byte") || low.equals("unsigned byte") || low.equals("unsigned char") || low.equals("int8") || low.equals("int8_t") || low.equals("uint8") || low.equals("uint8_t") || low.equals("signed int8") || low.equals("unsigned int8") || low.equals("signed byte") || low.equals("signed char")) return 0;
        if (low.equals("2 bytes") || low.equals("2 byte") || low.equals("word") || low.equals("short") || low.equals("short int") || low.equals("unsigned short") || low.equals("signed short") || low.equals("int16") || low.equals("int16_t") || low.equals("uint16") || low.equals("uint16_t") || low.equals("signed int16") || low.equals("unsigned int16")) return 1;
        if (low.equals("4 bytes") || low.equals("4 byte") || low.equals("dword") || low.equals("long") || low.equals("signed long") || low.equals("unsigned long") || low.equals("int") || low.equals("signed int") || low.equals("unsigned int") || low.equals("integer") || low.equals("signed integer") || low.equals("int32") || low.equals("int32_t") || low.equals("uint32") || low.equals("uint32_t") || low.equals("signed int32") || low.equals("unsigned int32") || low.equals("unsigned integer")) return 2;
        if (low.equals("8 bytes") || low.equals("qword") || low.equals("long long") || low.equals("signed long long") || low.equals("unsigned long long") || low.equals("int64") || low.equals("int64_t") || low.equals("uint64") || low.equals("uint64_t") || low.equals("signed int64") || low.equals("unsigned int64")) return 3;
        if (low.equals("float")) return 4;
        if (low.equals("double")) return 5;
        return -1;
    }

    static String ceVariableType(int kind) {
        switch (kind) {
            case 0: return "Byte";
            case 1: return "2 Bytes";
            case 3: return "8 Bytes";
            case 4: return "Float";
            case 5: return "Double";
            default: return "4 Bytes";
        }
    }

    private static String normalizeDropDown(String raw) {
        if (raw == null || raw.trim().isEmpty()) return "";
        String[] lines = raw.trim().split("\\r?\\n");
        StringBuilder sb = new StringBuilder();
        for (String line : lines) {
            String t = line.trim();
            if (t.isEmpty()) continue;
            if (sb.length() > 0) sb.append(';');
            sb.append(t);
        }
        return sb.toString();
    }

    private static Element firstChild(Element parent, String tag) {
        NodeList list = parent.getChildNodes();
        for (int i = 0; i < list.getLength(); i++) {
            Node n = list.item(i);
            if (n instanceof Element && tag.equals(n.getNodeName())) return (Element) n;
        }
        return null;
    }

    private static String childText(Element parent, String tag) {
        Element el = firstChild(parent, tag);
        return el == null ? "" : el.getTextContent().trim();
    }

    private static String stripQuotes(String s) {
        if (s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) return s.substring(1, s.length() - 1);
        return s;
    }

    private static String escapeXml(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}

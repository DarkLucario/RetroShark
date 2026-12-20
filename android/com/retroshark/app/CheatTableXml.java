package com.retroshark.app;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.InputSource;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.List;
import javax.xml.parsers.DocumentBuilderFactory;

/** Cheat Engine .CT XML Cheat Table parser and exporter. */
final class CheatTableXml {
    private CheatTableXml() {}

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

    /** Cursor over a single batch of Rust output. */
    private static final class Fields {
        private final String[] data;
        private int cursor;
        Fields(Element root, boolean structures) {
            ArrayList<String> tokens=new ArrayList<>();
            append(tokens,root,0);
            data=NativeLogic.cheatTableXmlDecode(tokens.toArray(new String[0]),structures);
        }
        boolean more(){return cursor<data.length;}
        String text(){return data[cursor++];}
        int number(){return Integer.parseInt(text());}
        boolean flag(){return Boolean.parseBoolean(text());}
    }

    // Keep the Android DOM parser and its unmodified exception class, reader and location.
    private static void append(ArrayList<String> out, Element el, int depth) {
        if(depth>256)throw new IllegalArgumentException("XML nesting too deep");
        out.add("E");
        out.add(el.getTagName());
        org.w3c.dom.NamedNodeMap attrs=el.getAttributes();
        out.add(Integer.toString(attrs.getLength()));
        for(int i=0;i<attrs.getLength();i++){
            Node a=attrs.item(i);
            out.add(a.getNodeName());
            out.add(a.getNodeValue());
        }
        for(Node n=el.getFirstChild();n!=null;n=n.getNextSibling()){
            if(n instanceof Element)append(out,(Element)n,depth+1);
            else if(n.getNodeType()==Node.TEXT_NODE||n.getNodeType()==Node.CDATA_SECTION_NODE){
                out.add("T");
                out.add(n.getNodeValue());
            }
        }
        out.add("/");
    }

    static ArrayList<CtStructure> parseStructures(String xml)throws Exception{
        return parseStructures(xml,null);
    }
    static ArrayList<CtStructure> parseStructures(String xml,java.io.Reader source)throws Exception{
        if(xml==null||xml.length()>4*1024*1024)throw new IllegalArgumentException("CE structure file exceeds 4 MiB.");
        DocumentBuilderFactory factory=DocumentBuilderFactory.newInstance();factory.setNamespaceAware(false);factory.setExpandEntityReferences(false);
        try{factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);}catch(Exception ignored){}
        try{factory.setFeature("http://xml.org/sax/features/external-general-entities",false);}catch(Exception ignored){}
        try{factory.setFeature("http://xml.org/sax/features/external-parameter-entities",false);}catch(Exception ignored){}
        Document doc=factory.newDocumentBuilder().parse(new InputSource(source==null?new StringReader(xml):source));Element root=doc.getDocumentElement();if(root==null)throw new IllegalArgumentException("Empty CE structure document.");
        Fields in=new Fields(root,true);
        ArrayList<CtStructure> result=new ArrayList<>();
        while(in.more()){
            String name=in.text();
            int size=in.number(), count=in.number();
            ArrayList<CtStructureField> fields=new ArrayList<>(count);
            for(int i=0;i<count;i++){
                fields.add(new CtStructureField(in.text(),in.text(),in.text(),in.number(),in.number(),
                        in.text(),in.number(),in.number(),in.number()));
            }
            result.add(new CtStructure(name,size,fields));
        }
        return result;
    }



    static ArrayList<CtEntry> parse(String xml) throws Exception {
        return parse(xml,null);
    }
    static ArrayList<CtEntry> parse(String xml,java.io.Reader source) throws Exception {
        CtImport result=parseForImport(xml,source);
        if(result.skipped>0)throw new IllegalArgumentException("Unsupported CE entries: "+result.skipped+" (first: "+result.firstSkipped+").");
        return result.entries;
    }

    /** Imports supported table values while accounting for scripts and expressions it cannot safely represent. */
    static CtImport parseForImport(String xml) throws Exception {
        return parseForImport(xml,null);
    }
    static CtImport parseForImport(String xml,java.io.Reader source) throws Exception {
        if (xml == null || xml.length() > 32 * 1024 * 1024) throw new IllegalArgumentException("CE table exceeds 32 MiB.");
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        try { factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); } catch (Exception ignored) {}
        try { factory.setFeature("http://xml.org/sax/features/external-general-entities", false); } catch (Exception ignored) {}
        try { factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false); } catch (Exception ignored) {}
        Document doc = factory.newDocumentBuilder().parse(new InputSource(source==null?new StringReader(xml):source));
        Fields in=new Fields(doc.getDocumentElement(),false);
        int skipped=in.number();
        String first=in.text();
        ArrayList<CtEntry> entries=new ArrayList<>();
        while(in.more())entries.add(readEntry(in));
        return new CtImport(entries,skipped,first);
    }

    private static CtEntry readEntry(Fields in) {
        CtEntry e=new CtEntry();
        e.description=in.text(); e.variableType=in.text(); e.address=in.text(); e.showAsHex=in.flag();
        e.dropDownSpec=in.text(); e.dropDownReadOnly=in.flag(); e.dropDownDescriptionOnly=in.flag();
        e.displayValueAsItem=in.flag(); e.hotkeyKeyCode=in.number(); e.hotkeyAction=in.number();
        e.hotkeyModifiers=in.number(); e.hotkeyValue=in.text(); e.hotkeyOverflow=in.flag();
        e.assemblerScript=in.text(); e.lastValue=in.text(); e.active=in.flag(); e.signed=in.flag(); e.groupPath=in.text();
        int count=in.number();
        if(count>=0){
            e.offsets=new long[count];
            for(int i=0;i<count;i++)e.offsets[i]=Long.parseLong(in.text());
        }
        int keys=in.number();
        for(int i=0;i<keys;i++)e.hotkeys.add(new LiveSavedList.Hotkey(in.number(),in.number(),in.number(),in.text()));
        return e;
    }






    static int androidKey(int vk){ return NativeLogic.cheatTableAndroidKey(vk); }
    static int virtualKey(int key){ return NativeLogic.cheatTableVirtualKey(key); }

    static LiveSavedList.Entry toSavedEntry(CtEntry ce) {
        return toSavedEntries(java.util.Collections.singletonList(ce)).get(0);
    }

    static ArrayList<LiveSavedList.Entry> toSavedEntries(List<CtEntry> entries) {
        ArrayList<String> rows=new ArrayList<>();
        for(CtEntry e:entries){
            java.util.Collections.addAll(rows,e.description,e.variableType,e.address,e.lastValue,
                    Boolean.toString(e.signed),e.groupPath,Boolean.toString(e.active),e.dropDownSpec,
                    Boolean.toString(e.dropDownReadOnly),Boolean.toString(e.dropDownDescriptionOnly),
                    Boolean.toString(e.displayValueAsItem),Integer.toString(e.hotkeyKeyCode),
                    Integer.toString(e.hotkeyAction),e.hotkeyValue);
            rows.add(Integer.toString(e.offsets==null?0:e.offsets.length));
            if(e.offsets!=null)for(long offset:e.offsets)rows.add(Long.toString(offset));
            rows.add(Integer.toString(e.hotkeys.size()));
            for(LiveSavedList.Hotkey h:e.hotkeys){
                java.util.Collections.addAll(rows,Integer.toString(h.keyCode),Integer.toString(h.action),
                        Integer.toString(h.modifiers),h.value);
            }
        }
        try {
            return SavedListWire.unpack(NativeLogic.cheatTableXmlSaved(rows.toArray(new String[0])));
        } catch(java.io.IOException ex){throw new IllegalStateException(ex);}
    }

    static String toXml(List<LiveSavedList.Entry> entries) {
        long[] state=new long[entries.size()*2];
        int i=0;
        for(LiveSavedList.Entry e:entries){
            state[i++]=e.effectiveAddress();
            state[i++]=e.held==null?0:1;
        }
        try {
            return NativeLogic.cheatTableXmlExport(SavedListWire.pack(entries),state);
        } catch(java.io.IOException ex){throw new IllegalStateException(ex);}
    }


    static int mapVariableType(String vt) { return NativeLogic.cheatTableMapVariableType(vt); }
    static String ceVariableType(int kind) { return NativeLogic.cheatTableCeVariableType(kind); }



}

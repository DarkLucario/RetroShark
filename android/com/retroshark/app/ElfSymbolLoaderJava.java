package com.retroshark.app;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;

/** Bounded loader for defined dynamic symbols in an ELF module mapped in the attached process. */
final class ElfSymbolLoaderJava {
    interface Reader { byte[] read(long address,int length)throws Exception; }
    static final class Symbol { final String name;final long address,offset,biasDelta;final boolean relocatable;Symbol(String n,long a,long o,long d,boolean r){name=n;address=a;offset=o;biasDelta=d;relocatable=r;} }
    static final class Module { final String path;final long header;Module(String p,long h){path=p;header=h;} }
    private static final class MapRow {long start,offset;String path;}
    private ElfSymbolLoaderJava(){}

    static ArrayList<Module> modules(String maps){LinkedHashMap<String,Long> found=new LinkedHashMap<>();for(String line:maps.split("\\r?\\n")){String[] f=line.trim().split("\\s+",6);if(f.length<6||!f[1].startsWith("r")||!f[5].startsWith("/"))continue;try{long start=Long.parseUnsignedLong(f[0].split("-",2)[0],16),off=Long.parseUnsignedLong(f[2],16);if(off==0)found.putIfAbsent(f[5],start);}catch(Exception ignored){}}ArrayList<Module> out=new ArrayList<>();for(String path:found.keySet())out.add(new Module(path,found.get(path)));return out;}

    static ArrayList<Symbol> load(String maps,String path,Reader reader)throws Exception{
        ArrayList<MapRow> rows=new ArrayList<>();for(String line:maps.split("\\r?\\n")){String[] f=line.trim().split("\\s+",6);if(f.length<6||!f[5].equals(path))continue;try{MapRow r=new MapRow();r.start=Long.parseUnsignedLong(f[0].split("-",2)[0],16);r.offset=Long.parseUnsignedLong(f[2],16);r.path=f[5];rows.add(r);}catch(Exception ignored){}}
        MapRow head=null;for(MapRow r:rows)if(r.offset==0){head=r;break;}if(head==null)throw new IOException("Module has no readable ELF header mapping.");
        byte[] eh=reader.read(head.start,64);if(eh.length<52||eh[0]!=0x7f||eh[1]!='E'||eh[2]!='L'||eh[3]!='F')throw new IOException("Selected mapping is not a readable ELF image.");
        int cls=eh[4]&255,enc=eh[5]&255;if((cls!=1&&cls!=2)||(enc!=1&&enc!=2))throw new IOException("Unsupported ELF class or byte order.");boolean wide=cls==2;ByteOrder order=enc==1?ByteOrder.LITTLE_ENDIAN:ByteOrder.BIG_ENDIAN;ByteBuffer b=ByteBuffer.wrap(eh).order(order);
        int type=u16(b,16);long phoff=wide?b.getLong(32):u32(b,28);int phentsize=u16(b,wide?54:42),phnum=u16(b,wide?56:44);if(phnum<1||phnum>1024||phentsize<(wide?56:32)||phentsize>256)throw new IOException("Invalid ELF program-header table.");
        long phaddr=head.start+phoff;int phbytes=Math.multiplyExact(phentsize,phnum);if(Long.compareUnsigned(phaddr,head.start)<0)throw new IOException("ELF program-header address overflow.");byte[] ph=reader.read(phaddr,phbytes);if(ph.length!=phbytes)throw new IOException("Incomplete ELF program headers.");
        long bias=0,dynVaddr=0,dynSize=0;ArrayList<long[]> loads=new ArrayList<>();
        for(int i=0;i<phnum;i++){ByteBuffer p=ByteBuffer.wrap(ph,i*phentsize,phentsize).slice().order(order);int pt=p.getInt(0);long off=wide?p.getLong(8):u32(p,4),va=wide?p.getLong(16):u32(p,8),filesz=wide?p.getLong(32):u32(p,16),memsz=wide?p.getLong(40):u32(p,20),align=wide?p.getLong(48):u32(p,28);
            if(pt==1){if(align==0)align=4096;long page=Long.highestOneBit(align);if(page<4096)page=4096;loads.add(new long[]{off,va,filesz,memsz,page});}
            if(pt==2){dynVaddr=va;dynSize=memsz;}
        }
        if(type==3){boolean calculated=false;for(long[] l:loads){long page=l[4],segOff=l[0]-Math.floorMod(l[0],page);for(MapRow r:rows){if(r.offset==segOff){long vaPage=l[1]-Math.floorMod(l[1],page);bias=r.start-vaPage;calculated=true;break;}}if(calculated)break;}if(!calculated)throw new IOException("Cannot determine ELF module load bias from process maps.");}
        if(dynVaddr==0||dynSize<16||dynSize>1024*1024)throw new IOException("ELF module has no supported dynamic table.");
        long dynAddr=bias+dynVaddr;int ent=wide?16:8;byte[] dyn=reader.read(dynAddr,(int)(dynSize/ent)*ent);if(dyn.length<ent)throw new IOException("Cannot read ELF dynamic table.");
        long sym=0,str=0,strsz=0,syment=wide?24:16,hash=0,gnuHash=0;
        for(int i=0;i+ent<=dyn.length;i+=ent){ByteBuffer d=ByteBuffer.wrap(dyn,i,ent).slice().order(order);long tag=wide?d.getLong():d.getInt();long value=wide?d.getLong():u32(d,4);if(tag==0)break;switch((int)tag){case 4:hash=value;break;case 5:str=value;break;case 6:sym=value;break;case 10:strsz=value;break;case 11:syment=value;break;case 0x6ffffef5:gnuHash=value;break;}}
        if(sym==0||str==0||strsz<1||strsz>3*1024*1024||syment!=(wide?24:16))throw new IOException("ELF dynamic symbol metadata is incomplete or too large.");
        long count=hash!=0?sysvCount(reader,bias+hash,order):gnuHash!=0?gnuCount(reader,bias+gnuHash,wide,order):0;if(count<1||count>160000)throw new IOException("ELF symbol count is absent or exceeds 160,000.");
        int symbolBytes=Math.toIntExact(count*syment);byte[] symbols=reader.read(bias+sym,symbolBytes),strings=reader.read(bias+str,(int)strsz);if(symbols.length!=symbolBytes||strings.length!=strsz)throw new IOException("Incomplete ELF symbol or string table.");
        ArrayList<Symbol> result=new ArrayList<>();for(int i=0;i<(int)count;i++){ByteBuffer s=ByteBuffer.wrap(symbols,i*(int)syment,(int)syment).slice().order(order);long nameOffset=u32(s,0);int info=s.get(wide?4:12)&255;int shndx=u16(s,wide?6:14);long value=wide?s.getLong(8):u32(s,4);if(nameOffset<=0||nameOffset>=strings.length||shndx==0)continue;int bind=info>>>4;if(bind!=1&&bind!=2&&bind!=10)continue;int end=(int)nameOffset;while(end<strings.length&&strings[end]!=0)end++;if(end==(int)nameOffset)continue;String name=new String(strings,(int)nameOffset,end-(int)nameOffset,StandardCharsets.UTF_8);if(!validSymbol(name))continue;boolean absolute=shndx==0xfff1;result.add(new Symbol(name,absolute?value:bias+value,value,absolute?0:bias-head.start,type==3&&!absolute));if(result.size()>=20000)break;}
        if(result.isEmpty())throw new IOException("No defined global dynamic symbols were found.");return result;
    }
    private static long sysvCount(Reader r,long at,ByteOrder o)throws Exception{byte[] b=r.read(at,8);if(b.length<8)throw new IOException("Cannot read ELF hash header.");return u32(ByteBuffer.wrap(b).order(o),4);}
    private static long gnuCount(Reader r,long at,boolean wide,ByteOrder o)throws Exception{int word=wide?8:4;byte[] h=r.read(at,16);if(h.length<16)throw new IOException("Cannot read GNU hash header.");ByteBuffer b=ByteBuffer.wrap(h).order(o);long buckets=u32(b,0),first=u32(b,4),bloom=u32(b,8);if(buckets>100000||first>160000||bloom>100000)throw new IOException("Invalid GNU hash dimensions.");long bucketAt=at+16+bloom*word;byte[] bb=r.read(bucketAt,Math.toIntExact(buckets*4));if(bb.length!=buckets*4)throw new IOException("Incomplete GNU hash buckets.");long max=0;boolean any=false;for(int i=0;i<buckets;i++){long bucket=u32(ByteBuffer.wrap(bb,i*4,4).slice().order(o),0);if(bucket!=0){max=Math.max(max,bucket);any=true;}}if(!any)return first;if(max<first||max>=160000)throw new IOException("GNU hash symbol index is outside the supported bound.");long chainAt=bucketAt+buckets*4+(max-first)*4;int chainCap=Math.toIntExact((160000-(max-first))*4);byte[] chains=r.read(chainAt,chainCap);if(chains.length<4)throw new IOException("Incomplete GNU hash chain.");for(int i=0;i+4<=chains.length;i+=4)if((u32(ByteBuffer.wrap(chains,i,4).slice().order(o),0)&1)!=0)return max+i/4+1;throw new IOException("GNU hash chain is too long.");}
    private static boolean validSymbol(String s){return s.length()<=128&&s.matches("[A-Za-z_?$@][A-Za-z0-9_.$?@:#\\[\\]]{0,127}");}
    private static int u16(ByteBuffer b,int at){return b.getShort(at)&0xffff;}private static long u32(ByteBuffer b,int at){return b.getInt(at)&0xffffffffL;}
}

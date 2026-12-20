package com.retroshark.app;
import java.util.*;

/** Candidate discovery and checked translation. Size matches are never verification. */
final class EmulatorMemoryJava {
    /** HALF_SWAPPED: a big-endian guest stored as native 16-bit words (Genesis Plus GX, PicoDrive, Beetle Saturn). */
    static final int LITTLE=0,BIG=1,WORD_SWAPPED=2,HALF_SWAPPED=3;
    static final String[] ORDER_NAMES={"Little endian","Big endian","N64 word swapped","16-bit byte swapped (Genesis / Saturn)"};
    static final class Profile {
        final String id,title;final long[] sizes;final long guest;final int order;
        Profile(String id,String title,long guest,int order,long...sizes){this.id=id;this.title=title;this.guest=guest;this.order=order;this.sizes=sizes;}
    }
    static final Profile[] PROFILES={
        new Profile("ps1","PlayStation / DuckStation",0x80000000L,LITTLE,0x200000,0x800000),
        new Profile("psp","PSP / PPSSPP",0x08000000L,LITTLE,0x2000000,0x4000000),
        new Profile("ps2","PS2 EE / NetherSX2",0,LITTLE,0x2000000),
        new Profile("ds","DS / melonDS",0x02000000L,LITTLE,0x400000,0x1000000),
        new Profile("n64","N64 / M64Plus",0x80000000L,WORD_SWAPPED,0x400000,0x800000),
        new Profile("gc","GameCube / Wii MEM1",0x80000000L,BIG,0x1800000),
        new Profile("wii2","Wii MEM2",0x90000000L,BIG,0x4000000),
        new Profile("gba","GBA external RAM / RetroArch",0x02000000L,LITTLE,0x40000),
        new Profile("gba-iwram","GBA internal RAM / RetroArch",0x03000000L,LITTLE,0x8000),
        new Profile("nes","NES / RetroArch (2 KiB RAM)",0,LITTLE,0x800),
        new Profile("snes","SNES / RetroArch (128 KiB WRAM)",0x7E0000L,LITTLE,0x20000),
        new Profile("gb","Game Boy / Color WRAM / RetroArch",0xC000L,LITTLE,0x2000,0x8000),
        new Profile("genesis","Genesis / Mega Drive 68K RAM",0xFF0000L,HALF_SWAPPED,0x10000),
        new Profile("sms","Master System / Game Gear RAM",0xC000L,LITTLE,0x2000),
        new Profile("pce","PC Engine / TurboGrafx RAM",0x1F0000L,LITTLE,0x2000,0x8000),
        new Profile("saturn","Saturn work RAM high",0x06000000L,HALF_SWAPPED,0x100000),
        new Profile("dc","Dreamcast / Flycast main RAM",0x8C000000L,LITTLE,0x1000000),
        new Profile("3ds","3DS / Azahar: use signatures",0,LITTLE),
        new Profile("switch","Switch / Eden: use signatures",0,LITTLE)
    };
    /** Host byte order of a console profile for searching and editing raw emulator memory (LiveValue orders).
     *  N64 cores keep native 32-bit words, so their values read as little endian at swapped addresses. */
    static int searchOrder(String profileId){
        if(profileId==null||profileId.isEmpty())return LiveValue.LITTLE;
        for(Profile p:PROFILES)if(p.id.equals(profileId))return p.order==BIG?LiveValue.BIG:p.order==HALF_SWAPPED?LiveValue.HALF:LiveValue.LITTLE;
        return LiveValue.LITTLE;
    }
    /** Emulators whose 68000/SH-2 RAM is stored as host-native 16-bit words (no game title detection for these). */
    private static final String[] HALF_SWAPPED_CORES={"genesis_plus_gx","picodrive","mednafen_saturn","beetle_saturn","yabause","yabasanshiro","kronos_libretro","com.explusalpha.mdemu","org.uoyabause"};
    /** Byte order implied by the emulator core mapped into a process (from /proc/pid/maps), or -1 when unknown. */
    static int coreOrder(String maps){
        if(maps==null||maps.isEmpty())return -1;String low=maps.toLowerCase(Locale.ROOT);
        for(String core:HALF_SWAPPED_CORES)if(low.contains(core))return LiveValue.HALF;
        return -1;
    }
    static final class Bank {
        final long host,end,guest;final int order;final String profile,name;
        boolean verified;
        Bank(long host,long end,long guest,int order,String profile,String name){if(host<0||end<=host||guest<0)throw new IllegalArgumentException("Invalid bank.");this.host=host;this.end=end;this.guest=guest;this.order=order;this.profile=profile;this.name=name;}
        long translate(long address,int width){
            if(width!=1&&width!=2&&width!=4&&width!=8)throw new IllegalArgumentException("Unsupported value width.");
            long offset=address-guest;if(offset<0||offset>end-host-width)throw new IllegalArgumentException("Guest address is outside this bank.");
            if((address&(width-1))!=0)throw new IllegalArgumentException("Guest value is not aligned.");
            if(order==WORD_SWAPPED){if(width==1)offset^=3;else if(width==2)offset^=2;}
            else if(order==HALF_SWAPPED&&width==1)offset^=1;
            if(offset<0||offset>end-host-width)throw new IllegalArgumentException("Swapped address crosses bank boundary.");
            return host+offset;
        }
        long guestAddress(long hostAddress,int width){
            long offset=hostAddress-host;if(offset<0||offset>end-host-width)throw new IllegalArgumentException("Host address is outside the verified bank.");
            if(order==WORD_SWAPPED){if(width==1)offset^=3;else if(width==2)offset^=2;}
            else if(order==HALF_SWAPPED&&width==1)offset^=1;
            long result=guest+offset;if(result<guest)throw new IllegalArgumentException("Address overflow.");return result;
        }
        byte[] logicalLittle(byte[] raw){
            if(order==BIG)return LiveValue.reverse(raw);
            if(order==WORD_SWAPPED&&raw.length==8){byte[] copy=raw.clone();System.arraycopy(raw,4,copy,0,4);System.arraycopy(raw,0,copy,4,4);return copy;}
            if(order==HALF_SWAPPED&&raw.length>2){
                // Each 16-bit half is already host-native; the halves are in big-endian (most significant first) order.
                byte[] copy=new byte[raw.length];int halves=raw.length/2;
                for(int i=0;i<halves;i++){copy[2*i]=raw[2*(halves-1-i)];copy[2*i+1]=raw[2*(halves-1-i)+1];}
                return copy;
            }
            return raw.clone();
        }
    }
    /**
     * Exact-size RAM mappings. Adjacent pieces of one allocation (same name and permissions, contiguous addresses and
     * file offsets) are joined first: the kernel can list one emulator RAM view as several lines, as PPSSPP's
     * 32 MiB PSP RAM appears as 31 MiB + 1 MiB. Mirrors of the same shared memory (same inode and offset at another
     * address) are listed once, at the lowest address.
     */
    static ArrayList<Bank> candidates(String maps,Profile profile){
        ArrayList<long[]> spans=new ArrayList<>();ArrayList<String> names=new ArrayList<>(),perms=new ArrayList<>(),inodes=new ArrayList<>();
        for(String line:maps.split("\n")){
            String[] f=line.trim().split("\\s+",6);if(f.length<2||!f[1].startsWith("rw")||f[1].contains("x"))continue;
            try{
                String[] bounds=f[0].split("-");long a=Long.parseUnsignedLong(bounds[0],16),b=Long.parseUnsignedLong(bounds[1],16);
                String name=f.length==6?f[5]:"anonymous";
                String lower=name.toLowerCase(Locale.ROOT);if(lower.contains("dalvik")||lower.contains("jit-cache")||lower.contains("[stack")||lower.contains("zygote"))continue;
                if(!(name.equals("anonymous")||name.startsWith("[anon:")||name.contains("ashmem")||name.contains("memfd")))continue;
                long offset=f.length>2?Long.parseUnsignedLong(f[2],16):0;String inode=f.length>4?f[4]:"0";
                int last=spans.size()-1;
                if(last>=0&&spans.get(last)[1]==a&&names.get(last).equals(name)&&perms.get(last).equals(f[1])&&inodes.get(last).equals(inode)
                        &&("0".equals(inode)||spans.get(last)[2]+(spans.get(last)[1]-spans.get(last)[0])==offset)){spans.get(last)[1]=b;continue;}
                spans.add(new long[]{a,b,offset});names.add(name);perms.add(f[1]);inodes.add(inode);
            }catch(RuntimeException ignored){}
        }
        ArrayList<Bank> result=new ArrayList<>();HashSet<String> seen=new HashSet<>();
        for(int i=0;i<spans.size();i++){
            long[] s=spans.get(i);
            boolean sized=false;for(long size:profile.sizes)if(s[1]-s[0]==size){sized=true;break;}
            if(!sized)continue;
            if(!"0".equals(inodes.get(i))&&!seen.add(inodes.get(i)+":"+s[2]+":"+(s[1]-s[0])))continue;
            try{result.add(new Bank(s[0],s[1],profile.guest,profile.order,profile.id,names.get(i)));}catch(RuntimeException ignored){}
        }
        return result;
    }
    static String format(Bank bank,long at,byte[] raw){
        if(!bank.verified)throw new IllegalArgumentException("Validate this RAM candidate with a known guest value before generating codes.");
        int width=raw.length;long guest=bank.guestAddress(at,width);byte[] bytes=bank.logicalLittle(raw);long value=0;for(int i=0;i<width;i++)value|=(long)(bytes[i]&255)<<(8*i);
        if((guest&(width-1))!=0)throw new IllegalArgumentException("Guest value is not aligned to its width.");
        if(bank.profile.equals("ps2")){
            if(bank.order!=LITTLE||guest>0x1ffffffL)throw new IllegalArgumentException("PS2 EE export requires little-endian main RAM.");
            String type=width==1?"byte":width==2?"short":width==4?"word":"double";
            return String.format(Locale.ROOT,"patch=1,EE,%08X,%s,%0"+(width*2)+"X\n",guest,type,value);
        }
        if(bank.profile.equals("gba")||bank.profile.equals("gba-iwram")){
            if(bank.order!=LITTLE||guest<0x02000000L||guest+width>0x03008000L)throw new IllegalArgumentException("GBA CodeBreaker requires verified little-endian RAM.");
            StringBuilder out=new StringBuilder();int step=width==1?1:2;
            for(int i=0;i<width;i+=step){long part=bytes[i]&255;if(step==2)part|=(bytes[i+1]&255)<<8;out.append(String.format(Locale.ROOT,"%08X %04X\n",(step==1?0x30000000L:0x80000000L)|(guest+i),part));}return out.toString();
        }
        if(bank.profile.equals("ds")){
            if(bank.order!=LITTLE||guest+width>0x10000000L)throw new IllegalArgumentException("DS Action Replay requires a verified little-endian guest bank.");
            StringBuilder out=new StringBuilder();int step=Math.min(width,4);
            for(int i=0;i<width;i+=step){long part=0;for(int j=0;j<step;j++)part|=(long)(bytes[i+j]&255)<<(8*j);long op=step==1?0x20000000L:step==2?0x10000000L:0;out.append(String.format(Locale.ROOT,"%08X %08X\n",op|guest+i,part));}return out.toString();
        }
        if(bank.profile.equals("psp")){
            long offset=guest-0x08800000L;if(offset<0||offset>0x0fffffffL-width+1)throw new IllegalArgumentException("CWCheat target must be in PSP user memory at/above08800000.");
            if(width>4)throw new IllegalArgumentException("Generate two32-bit entries for a64-bit PSP value.");
            int opcode=width==1?0:width==2?1:2;
            return String.format(Locale.ROOT,"_C1 RetroShark %08X\n_L 0x%08X 0x%08X\n",guest,((long)opcode<<28)|offset,value);
        }
        if(bank.profile.equals("ps1")||bank.profile.equals("n64")){
            if(width>2)throw new IllegalArgumentException("This GameShark formatter supports8/16-bit writes.");
            long offset=guest-bank.guest;if(offset>0xffffffL)throw new IllegalArgumentException("GameShark offset exceeds24 bits.");
            long opcode=bank.profile.equals("ps1")?(width==1?0x30000000L:0x80000000L):(width==1?0x80000000L:0x81000000L);
            return String.format(Locale.ROOT,"%08X %04X\n",opcode|offset,value);
        }
        throw new IllegalArgumentException("Address translation is available; this console's code formatter has not been validated.");
    }
    /** The bank whose translation of {@code guest} is exactly {@code hostAddress}, for any byte order. */
    static Bank anchoredBank(long hostAddress,long guest,int width,Profile profile,long ramSize,int order){
        long offset=guest-profile.guest;
        if(offset<0||offset>ramSize-width)throw new IllegalArgumentException("That guest address is outside "+profile.title+".");
        if(order==WORD_SWAPPED){if(width==1)offset^=3;else if(width==2)offset^=2;}
        else if(order==HALF_SWAPPED&&width==1)offset^=1;
        long start=hostAddress-offset;if(Long.compareUnsigned(start,hostAddress)>0)throw new IllegalArgumentException("Host address is too low for this guest address.");
        Bank bank=new Bank(start,start+ramSize,profile.guest,order,profile.id,"anchored");
        if(bank.translate(guest,width)!=hostAddress)throw new IllegalArgumentException("Anchor translation check failed.");
        return bank;
    }
}

package com.retroshark.app;
import java.util.*;

/** Candidate discovery and checked translation. Size matches are never verification. */
final class EmulatorMemory {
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
    static int searchOrder(String profileId){ return NativeLogic.emulatorMemorySearchOrder(profileId); }
    /** Emulators whose 68000/SH-2 RAM is stored as host-native 16-bit words (no game title detection for these). */
    private static final String[] HALF_SWAPPED_CORES={"genesis_plus_gx","picodrive","mednafen_saturn","beetle_saturn","yabause","yabasanshiro","kronos_libretro","com.explusalpha.mdemu","org.uoyabause"};
    /** Byte order implied by the emulator core mapped into a process (from /proc/pid/maps), or -1 when unknown. */
    static int coreOrder(String maps){ return NativeLogic.emulatorMemoryCoreOrder(maps); }
    static final class Bank {
        final long host,end,guest;final int order;final String profile,name;
        boolean verified;
        Bank(long host,long end,long guest,int order,String profile,String name){if(host<0||end<=host||guest<0)throw new IllegalArgumentException("Invalid bank.");this.host=host;this.end=end;this.guest=guest;this.order=order;this.profile=profile;this.name=name;}
        long translate(long address,int width){ return NativeLogic.emulatorMemoryTranslate(host,end,guest,order,profile,name,address,width); }
        long guestAddress(long hostAddress,int width){ return NativeLogic.emulatorMemoryGuestAddress(host,end,guest,order,profile,name,hostAddress,width); }
        byte[] logicalLittle(byte[] raw){ return NativeLogic.emulatorMemoryLogicalLittle(host,end,guest,order,profile,name,raw); }
    }
    /**
     * Exact-size RAM mappings. Adjacent pieces of one allocation (same name and permissions, contiguous addresses and
     * file offsets) are joined first: the kernel can list one emulator RAM view as several lines, as PPSSPP's
     * 32 MiB PSP RAM appears as 31 MiB + 1 MiB. Mirrors of the same shared memory (same inode and offset at another
     * address) are listed once, at the lowest address.
     */
    static ArrayList<Bank> candidates(String maps,Profile profile){
        String[] fields=NativeLogic.emulatorMemoryCandidates(maps,profile.id,profile.guest,profile.order,profile.sizes);
        ArrayList<Bank> result=new ArrayList<>(fields.length/3);
        for(int i=0;i<fields.length;i+=3)
            result.add(new Bank(Long.parseLong(fields[i]),Long.parseLong(fields[i+1]),
                    profile.guest,profile.order,profile.id,fields[i+2]));
        return result;
    }
    static String format(Bank bank,long at,byte[] raw){ return NativeLogic.emulatorMemoryFormat(bank.host,bank.end,bank.guest,bank.order,bank.profile,bank.name,bank.verified,at,raw); }
    /** The bank whose translation of {@code guest} is exactly {@code hostAddress}, for any byte order. */
    static Bank anchoredBank(long hostAddress,long guest,int width,Profile profile,long ramSize,int order){
        long[] bounds=NativeLogic.emulatorMemoryAnchor(hostAddress,guest,width,profile.id,profile.title,
                profile.guest,ramSize,order);
        return new Bank(bounds[0],bounds[1],profile.guest,order,profile.id,"anchored");
    }
}

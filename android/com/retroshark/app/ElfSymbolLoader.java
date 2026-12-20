package com.retroshark.app;

import java.util.ArrayList;

/** Bounded loader for defined dynamic symbols in an ELF module mapped in the attached process. */
final class ElfSymbolLoader {
    interface Reader { byte[] read(long address,int length)throws Exception; }
    static final class Symbol { final String name;final long address,offset,biasDelta;final boolean relocatable;Symbol(String n,long a,long o,long d,boolean r){name=n;address=a;offset=o;biasDelta=d;relocatable=r;} }
    static final class Module { final String path;final long header;Module(String p,long h){path=p;header=h;} }
    private ElfSymbolLoader(){}

    static ArrayList<Module> modules(String maps) {
        String[] rows = NativeLogic.elfSymbolLoaderModules(maps);
        ArrayList<Module> modules = new ArrayList<>(rows.length / 2);
        for (int i = 0; i < rows.length; i += 2)
            modules.add(new Module(rows[i], Long.parseLong(rows[i+1])));
        return modules;
    }

    static ArrayList<Symbol> load(String maps, String path, Reader reader) throws Exception {
        String[] rows = NativeLogic.elfSymbolLoaderLoad(maps, path, reader);
        ArrayList<Symbol> symbols = new ArrayList<>(rows.length);
        for (String row : rows) {
            String[] v = row.split("\t", 5);
            symbols.add(new Symbol(v[0], Long.parseLong(v[1]), Long.parseLong(v[2]),
                Long.parseLong(v[3]), Boolean.parseBoolean(v[4])));
        }
        return symbols;
    }
}

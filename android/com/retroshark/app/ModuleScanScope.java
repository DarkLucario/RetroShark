package com.retroshark.app;

/** Keeps Cheat Engine module scope and editable start/stop range together. */
final class ModuleScanScope {
    private ModuleScanScope(){}

    static void selectModule(String[] module,long[] bounds,String path,long start,long end){
        NativeLogic.moduleScanScopeSelect(module,bounds,path,start,end);
    }

    /** Tracks the full file mapping extent while counting only readable scan segments/bytes. */
    static long[] observeMapping(long[] info,long start,long end,boolean readable){
        return NativeLogic.moduleScanScopeObserve(info,start,end,readable);
    }

    static boolean hasReadableMappings(long[] info){
        return NativeLogic.moduleScanScopeHasReadable(info);
    }

    static String label(String module,long[] bounds,String fallback){
        return NativeLogic.moduleScanScopeLabel(module,bounds,fallback);
    }
}

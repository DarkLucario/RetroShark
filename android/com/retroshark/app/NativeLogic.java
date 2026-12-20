package com.retroshark.app;

/** The one bridge from Java to the plain-Rust logic in native/logic-rs (see src/logic_jni.rs).
 *  Each method throws the same exception class and message as the Java code it replaced. */
final class NativeLogic {
    static { System.loadLibrary("retroshark"); }
    private NativeLogic() {}

    static native void moduleScanScopeSelect(String[] module, long[] bounds, String path, long start, long end);
    static native long[] moduleScanScopeObserve(long[] info, long start, long end, boolean readable);
    static native boolean moduleScanScopeHasReadable(long[] info);
    static native String moduleScanScopeLabel(String module, long[] bounds, String fallback);
    static native String[] moduleScanScopeReadableModules(String catalog);

    // Stage 3
    static native byte[] numericResultsArrays(long[] addresses,byte[] kinds,byte[] values,long read,long skipped) throws java.io.IOException;
    static native long[] numericResultsDecode(NumericResults.StreamIO io) throws java.io.IOException;
    static native long[] numericResultsValidateHeader(byte[] header, long dataLen, long idxLen, long firstGroup, long lastGroup);
    static native void numericResultsValidateLegacySend(long count);
    static native long[] numericResultsRecordOffsets(long index, long count);
    static native byte[] numericResultsEncodeHeader(long read, long skipped, long count, int types);
    static native byte[] numericResultsEncodeModernHeader(long count);
    static native long[] addressGroupsBuild(long[] addresses);
    static native int cheatTableAndroidKey(int vk);
    static native int cheatTableVirtualKey(int key);
    static native int cheatTableMapVariableType(String vt);
    static native String cheatTableCeVariableType(int kind);
    static native String cheatTableNormalizeDropDown(String raw);
    static native String cheatTableStripQuotes(String s);
    static native String cheatTableEscapeXml(String s);
    static native int savedInteropModeFromGg(int ggType);
    static native int savedInteropGgFromMode(int mode);
    static native int savedInteropKindFromFlags(int flags);
    static native String savedInteropLua(String text);
    static native String savedInteropLuaNumber(String decoded);
    static native String[] savedInteropParse(String text,int limit) throws java.io.IOException;
    static native String savedInteropExport(String app,String pid,long[] results,String[] saved,boolean asText);
    static native byte[] analysisSnapshotStoreEncode(String prefix, String name, long base, byte[] bytes, int maxRange, int maxName) throws java.io.IOException;
    static native int analysisSnapshotStoreLoad(AnalysisSnapshotStore.Reader reader, String prefix, String[] names, long[] dates, int maxCount, int maxRange, int maxName);
    static native String trainerGeneratorLua(String title, String[] rows);
    static native String[] diagnosticsFilter(String[] lines, int level, String query, int limit);
    static native String[] diagnosticsTopics(String text, String[] topics, String query);
    static native String diagnosticsRows(byte[] data, boolean search);
    static native int diagnosticsRank(int kind);
    static native String diagnosticsGgLine(long address, int kind, String value);
    static native String diagnosticsGrouped(String plain);
    static native String diagnosticsPlainDecimal(String javaText);
    static native int diagnosticsLevel(String line);
    static native int diagnosticsPid(String line);
    static native String diagnosticsLogcatCommand(int tail, int minLevel, String pid);
    static native String diagnosticsTypeBreakdown(long[] counts);
    static native double diagnosticsParseJump(String text);
    static native String savedProfilesSanitizeFilename(String name, long nowMs);
    static native String savedProfilesCapture(String[] metadata,long created,long[] bank,byte[] entries) throws Exception;
    static native byte[] savedProfilesDecode(String json,String[] metadata,long[] bank) throws Exception;
    static native String savedProfilesValidateCaptureHeader(String name, int entryCount);
    static native String[] liveSymbolsEntries(String json);
    static native String[] liveSymbolsUpdate(String json, int mode, String name, long address, String type, int size, String[] data) throws java.io.IOException;
    static native long liveSymbolsResolve(String json, String expression, String maps) throws java.io.IOException;
    static native boolean liveSymbolsValidName(String name);
    static native long liveSymbolsFindModuleHeader(String maps, String wanted);
    static native String[] liveTypeDatabaseTypes(String saved);
    static native String liveTypeDatabaseImport(String saved, String schema) throws java.io.IOException;
    static native String liveTypeDatabaseRender(String saved, String name, byte[] data, long base,
            int order, long[] bounds, String[] labels, Object reader);
    static native boolean liveTypeValidName(String name);
    static native boolean liveTypeValidDisplay(String display);
    static native boolean liveTypeValidBits(String fieldType, int width, int start, int size);
    static native int liveTypeFieldWidth(String fieldType);
    static native int liveSavedListValidateJson(String json);
    static native byte[] liveSavedListDecode(String json) throws Exception;
    static native String liveSavedListEncode(byte[] entries) throws Exception;

    // Stage 4
    static native String[] emulatorMemoryCandidates(String maps, String id, long guest, int order, long[] sizes);
    static native long[] emulatorMemoryAnchor(long host, long guest, int width, String id, String title, long base, long size, int order);
    static native int emulatorMemorySearchOrder(String profileId);
    static native int emulatorMemoryCoreOrder(String maps);
    static native long emulatorMemoryTranslate(long host, long end, long guest, int order, String profile, String name, long address, int width);
    static native long emulatorMemoryGuestAddress(long host, long end, long guest, int order, String profile, String name, long hostAddress, int width);
    static native byte[] emulatorMemoryLogicalLittle(long host, long end, long guest, int order, String profile, String name, byte[] raw);
    static native String emulatorMemoryFormat(long host, long end, long guest, int order, String profile, String name, boolean verified, long at, byte[] raw);
    static native String[] importedCheatsParse(String input,String source,int mode);
    static native String importedCheatsText(String text,String[] entry);
    static native String[] importedCheatsEdit(String[] entries,String[] changes,boolean tolerant);
    static native String[] importedCheatsPlan(String[] entries,long[] bank,String profile);
    static native boolean importedCheatsRomOnly(String token);
    static native byte[] cheatLibraryRead(Object reader,int limit) throws java.io.IOException;
    static native boolean cheatLibraryZip(byte[] data) throws java.io.IOException;
    static native int cheatLibraryLimit(int kind,long count) throws java.io.IOException;
    static native long[] cheatLibraryFiles(String[] names,String[] legacyText);
    static native String cheatLibraryExtension(int format);
    static native String cheatLibraryTemplate(int format);
    static native String cheatLibraryCleanArchiveName(String name);
    static native boolean cheatLibraryIsSupportedFilename(String name);
    static native void emulatorToolsValidateRootRequest(String operation, String pid, String token, String address, String size);
    static native String emulatorToolsGameIdSummary(String source, String system, String gameId, String region, String title, String path);
    static native String emulatorToolsGameIdDisplayTitle(String source, String system, String gameId, String region, String title, boolean showRegion);
    static native String[] emulatorVerified(String raw,String pid,String token);
    static native long[] emulatorCheck(String[] game,long start,String maps,long[] bank,Object reader);
    static native byte[] rootBridgeRead(Object stream,int max,String label) throws java.io.IOException,InterruptedException;
    static native int rootBridgeFrame(int header) throws java.io.IOException;
    static native byte[] liveReaderPage(Object reader,int count) throws java.io.IOException;
    static native String[] speedClientState(String line) throws java.io.IOException;
    static native String speedClientCommand(int kind,int mask,long value,long step,String first,String second);
    static native int speedClientRange(String pid,String token,int op,long address,long size) throws java.io.IOException;
    static native int speedClientRelease(String text) throws java.io.IOException;
    static native String[] sessionAttachmentFiles();
    static native byte[] sessionAttachmentMask(String[] names);
    static native String autoAssemblerCommitPersistOrUndo(AutoAssemblerCommit.Actions actions);
    static native String[] processCatalogRows(String text);
    static native byte[] processCatalogCategories(String[] rows);
    static native String[] processCatalogDescriptions(String[] rows);
    static native String liveWorkspaceFastScanLabel(int alignment, String digits);
    static native String liveWorkspaceProtectionLabel(String flags);
    static native String liveWorkspaceHexOption(String value);
    static native long[] editHistoryTransition(int limit, int undo, int redo, int op, long slot);
    static native String editTypeHistoryRememberAll(String encoded, long[] pairs);
    static native long[] editTypeHistoryChooseAll(String encoded, long[] rows);
    static native String[] cheatTableXmlDecode(String[] nodes, boolean structures);
    static native byte[] cheatTableXmlSaved(String[] rows);
    static native String cheatTableXmlExport(byte[] entries, long[] state);
    static native String[] emulatorToolsParseGameIdFull(String raw);

    // Stage 5
    static native void rootBridgeValidateHelper(String helper);
    static native String rootBridgeJoinQuoted(String[] args);
    static native byte[] rootBridgeEncodeRequest(String[] args);
    static native String rootBridgeKillGeteventCommand(int pid);
    static native byte[] liveReaderEncodeRequest(long[] addresses, byte[] kinds);
    static native void speedClientValidateIdentity(String pid, String token);
    static native void speedClientValidateSet(double speed, int mask);
    static native String speedClientFormatSet(double speed, int mask);
    static native String speedClientFormatJump(double seconds);
    static native String speedClientParseOwnerToken(String stat);
    static native void speedClientParseReady(String line);
    static native long speedClientParsePageResponse(String text);
    static native long[] speedClientParseRegionResponse(String text);
    static native boolean sessionAttachmentIsTransientResultStore(String name);
    static native String processCatalogPcGameExeName(String command);
    static native boolean processCatalogIsEmulator(String packageName, String name);
    static native boolean processCatalogTreatedAsSystem(String packageName, String name, String command);
    static native String processCatalogFormatInformation(String name, String architecture, String pid, long kib, String gameInfo);
    static native int processCatalogClassify(boolean installed, boolean isEmu, boolean isGame);

    // Stage 6
    static native String editTypeHistoryRemember(String encoded, long address, int kind);
    static native int editTypeHistoryChoose(String encoded, long address, int[] available, int fallback);
    /** Returns byte[] with: 4-byte LE count n, n*8 addr bytes, n kind bytes, n*8 value bytes, n*4 LE source bytes. */
    static native byte[] searchEditUpdatesApply(long[] addresses, byte[] kinds, byte[] values, long[] writeAddrs, long[] writeKinds, long[] writeLens, byte[] writeData);

    // Stage 1 remaining (LongBitSet, LiveBytes)
    static native void liveBytesOverlay(long address, byte[] bytes, int offset, int width, long editedAddress, byte[] edited);
    static native long[] longBitSetSetRange(long[] flat, long from, long to);
    static native long[] longBitSetClearRange(long[] flat, long from, long to);
    static native long[] longBitSetOr(long[] a, long[] b);
    static native long[] longBitSetAndNot(long[] a, long[] b);
    static native long longBitSetCardinality(long[] flat);
    static native long longBitSetNextSetBit(long[] flat, long from);

    static native String[] elfSymbolLoaderModules(String maps);
    static native String[] elfSymbolLoaderLoad(String maps, String path, ElfSymbolLoader.Reader reader) throws Exception;

    static native String[] pointerScannerParse(String[] lines);
    static native long[] pointerScannerMap(byte[] data);
    static native String[] pointerScannerImport(byte[] data, long target, int depth, long offset, int limit);
    static native String[] pointerScannerScan(String[] bases, byte[][] chunks, int width, int order,
        String[] regions, long target, int depth, long offset, int limit, String[] saved);

    static native String[] structureDissectorFields(byte[] bytes, String catalog, int order, int width,
        byte[] compare, long base, boolean reportOnly);
    static native String structureDissectorFormat(long base, String[] fields, boolean hasCompare);

    static native String memoryAnalysisSummary(byte[] bytes, long base);
    static native byte[] memoryAnalysisDiff(byte[] before, byte[] after, int maximum);
    static native String[] memoryAnalysisScan(String source, byte[] data, long size, long base);

    static native byte[] liveValueToOrder(byte[] value, int order);
    static native byte[] liveValueXor(byte[] bytes, String key);
    static native String liveValueDisplay(byte[] bytes, int kind, long address, boolean signed, int byteOrder, String key);
    static native byte[] liveValueEncode(String text, int kind, long address, int byteOrder, String key);

    static native String numericEvaluate(String text);
    static native int numericFittingKind(String text);
    static native int numericTypeSuffix(String text);
    static native String numericEditRange(int kind);
    static native byte[] numericEdited(String input, boolean add, byte[] before, int kind, long address, boolean signed, int byteOrder, String key);
    static native byte[] textQueryParse(String query, boolean replacement);
    static native boolean searchSyntaxText(String value);
    static native String searchSyntaxNormalize(String value, int type);
    static native String freezeFill(String input, String step, int index);
    /** Which array FreezeRules.desired returns: 0 current, 1 held, 2 low, 3 high. */
    static native int freezeDesired(int mode, byte[] current, byte[] held, byte[] low, byte[] high, int kind, long address, boolean signed, int byteOrder);
    /** {mask, target}. */
    static native long[] addressFilter(String pattern, String mask);
    /** The kinds, then eight value bytes per kind. */
    static native byte[] memorySearchValue(int preferred, byte[] bytes);
    static native long bitfieldExtract(byte[] bytes, int offset, int width, int bitStart, int bitSize, boolean bigEndian);
    static native long bitfieldSigned(long value, int bitSize);
    static native String bitfieldDisplay(long value, int bitSize, String method);
    /** order: 0 little-endian, 1 big-endian, -1 null. */
    static native String structureDecodeUtf16(byte[] bytes, int offset, int width, int order);
    /** Rows split by newlines, fields by tabs. */
    static native String integerLimitsRows();
    static native byte[] integerLimitsMemoryBytes(String[] row, boolean signed);
    static native int memoryRegionsIndex(String label);
    static native byte[] memoryRegionsSelections(int mask);
    static native String memoryRegionsLabels(int mask);
    static native long[] memoryRegionsSizes(String catalog);
    static native byte[] memoryViewPointers(String catalog, byte[] bytes, byte[] validity, long base, int order);
    /** One region as "label\tSTART\tEND\taccess[\tname]" with hex bounds; which: 0 at, 1 next readable, 2 previous readable; null when none. */
    static native String memoryViewRegion(String catalog, long address, int which);
    static native long[] memoryViewSpans(String catalog, long base, int length);
    static native int memoryViewPointerClass(String catalog, long value);
    static native String memoryViewCompact(double value);
    /** One disassembly row as "address\toffset\tlength\tbytes\ttext" (address decimal); null when the row is not an instruction. */
    static native String memoryViewLine(String text, long base);
    /** Row texts of [start, end) in one call; per-row pattern matches are written into outMatches. */
    static native String[] memoryViewBatch(byte[] bytes, byte[] validity, int start, int end, long base, int format, boolean decimal, boolean ascii, boolean signed, int order, String pattern, boolean[] outMatches);
}

package com.retroshark.app;

import android.content.Context;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

final class HelperInstaller {
    private static long installedVersion = -1;
    static synchronized File install(Context context) throws IOException {
        File helper = new File(context.getFilesDir(), "retroshark-memory");
        long version = apkTimestamp(context);
        if (version > 0 && installedVersion == version && helper.isFile() && helper.length() > 0 && helper.canExecute()) return helper;
        File temporary = new File(context.getFilesDir(), "retroshark-memory-new");
        try (InputStream input = context.getAssets().open("retroshark-memory")) {
            Files.copy(input, temporary.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
        if (!temporary.setExecutable(true, true)) throw new IOException("Could not prepare the memory helper.");
        Files.move(temporary.toPath(), helper.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        installedVersion = version;
        return helper;
    }
    static long apkTimestamp(Context context) {
        try { return context.getPackageManager().getPackageInfo(context.getPackageName(), 0).lastUpdateTime; }
        catch (Exception ignored) { return -1; }
    }
}

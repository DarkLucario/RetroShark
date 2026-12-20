package com.retroshark.app;
import java.io.File;
/** Clear only the transient process attachment, never saved lists/imports/settings. */
final class SessionAttachment {
 static void clear(File directory) {
    for (String name : NativeLogic.sessionAttachmentFiles()) {
        File file = new File(directory, name);
        if (file.exists() && !file.delete())
            android.util.Log.w("RetroShark", "Could not remove process attachment " + name);
    }
    File cache = new File(directory, "numeric-results");
    try {
        if (!cache.isDirectory() || !cache.getCanonicalFile().getParentFile().equals(directory.getCanonicalFile())) return;
        File[] files = cache.listFiles();
        if (files == null) return;
        String[] names = new String[files.length];
        for (int i = 0; i < files.length; i++) names[i] = files[i].getName();
        byte[] mask = NativeLogic.sessionAttachmentMask(names);
        for (int i = 0; i < files.length; i++) {
            File file = files[i];
            if (mask[i] != 0 && !file.isDirectory()
                    && file.getCanonicalFile().getParentFile().equals(cache.getCanonicalFile())
                    && !file.delete())
                android.util.Log.w("RetroShark", "Could not remove transient result store " + file.getName());
        }
    } catch (java.io.IOException e) {
        android.util.Log.w("RetroShark", "Could not clean transient result stores", e);
    }
 }
}

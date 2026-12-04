package com.retroshark.app;

import android.content.Context;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

final class HelperInstaller {
    static synchronized File install(Context context) throws IOException {
        File helper = new File(context.getFilesDir(), "retroshark-memory");
        File temporary = new File(context.getFilesDir(), "retroshark-memory-new");
        try (InputStream input = context.getAssets().open("retroshark-memory")) {
            Files.copy(input, temporary.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
        if (!temporary.setExecutable(true, true)) throw new IOException("Could not prepare the memory helper.");
        Files.move(temporary.toPath(), helper.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        return helper;
    }
}

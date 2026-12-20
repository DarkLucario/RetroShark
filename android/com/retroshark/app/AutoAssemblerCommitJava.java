package com.retroshark.app;

import java.io.IOException;

/** Keeps newly enabled patches and their allocation ownership metadata transactional. */
final class AutoAssemblerCommitJava {
    interface Action { void run() throws IOException; }

    private AutoAssemblerCommitJava() {}

    static void persistOrUndo(Action persist, Action rollback, Action cleanup, Action preserveForRecovery) throws IOException {
        try {
            persist.run();
        } catch (IOException persistenceError) {
            try {
                rollback.run();
            } catch (IOException rollbackError) {
                preserveForRecovery.run();
                throw new IOException("Allocation ownership could not be saved and patches could not be rolled back; allocations were retained for recovery.", rollbackError);
            }
            cleanup.run();
            throw persistenceError;
        }
    }
}

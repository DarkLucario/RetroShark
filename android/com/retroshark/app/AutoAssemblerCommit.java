package com.retroshark.app;

import java.io.IOException;

/** Keeps newly enabled patches and their allocation ownership metadata transactional. */
final class AutoAssemblerCommit {
    interface Action { void run() throws IOException; }

    private AutoAssemblerCommit() {}

    static final class Actions {
        private final Action[] actions;
        private IOException failure;
        Actions(Action... actions) { this.actions = actions; }

        boolean invoke(int index) {
            try {
                actions[index].run();
                return true;
            } catch (IOException error) {
                failure = error;
                return false;
            }
        }
    }

    static void persistOrUndo(Action persist, Action rollback, Action cleanup, Action preserveForRecovery) throws IOException {
        Actions actions = new Actions(persist, rollback, cleanup, preserveForRecovery);
        String message = NativeLogic.autoAssemblerCommitPersistOrUndo(actions);
        if (message != null) throw new IOException(message, actions.failure);
        if (actions.failure != null) throw actions.failure;
    }
}

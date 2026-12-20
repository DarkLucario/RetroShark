package com.retroshark.app;
/** Session-only history. Move stacks only after a verified write succeeds. */
final class EditHistory<T> {
 private final int limit;
 private Object[] slots = new Object[0];
 private int undoCount;
 EditHistory(int limit) {
     this.limit = limit;
     clear();
 }

 // The JVM owns generic references. Rust returns the new stack boundary and slot order.
 private void transition(int op, T edit, int index) {
     int slot = edit == null ? -1 : index;
     long[] plan = NativeLogic.editHistoryTransition(limit, undoCount, slots.length - undoCount, op, slot);
     Object[] next = new Object[plan.length - 1];
     for (int i = 0; i < next.length; i++) {
         int source = (int) plan[i + 1];
         next[i] = source == slots.length ? edit : slots[source];
     }
     slots = next;
     undoCount = (int) plan[0];
 }
 void record(T edit) { transition(1, edit, slots.length); }
 @SuppressWarnings("unchecked")
 T undo() { return undoCount == 0 ? null : (T) slots[undoCount - 1]; }
 @SuppressWarnings("unchecked")
 T redo() { return undoCount == slots.length ? null : (T) slots[slots.length - 1]; }
 void undone(T edit) { transition(2, edit, undo() == edit ? undoCount - 1 : -2); }
 void redone(T edit) { transition(3, edit, redo() == edit ? slots.length - 1 : -2); }
 void clear() { transition(0, null, -1); }
}

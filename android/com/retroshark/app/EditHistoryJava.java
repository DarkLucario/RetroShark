package com.retroshark.app;
import java.util.ArrayDeque;
/** Session-only history. Move stacks only after a verified write succeeds. */
final class EditHistoryJava<T> {
 private final int limit;private final ArrayDeque<T> undo=new ArrayDeque<>(),redo=new ArrayDeque<>();
 EditHistoryJava(int limit){if(limit<1)throw new IllegalArgumentException();this.limit=limit;}
 void record(T edit){undo.addLast(edit);while(undo.size()>limit)undo.removeFirst();redo.clear();}
 T undo(){return undo.peekLast();}T redo(){return redo.peekLast();}
 void undone(T edit){if(undo.peekLast()!=edit)throw new IllegalStateException();undo.removeLast();redo.addLast(edit);}
 void redone(T edit){if(redo.peekLast()!=edit)throw new IllegalStateException();redo.removeLast();undo.addLast(edit);}
 void clear(){undo.clear();redo.clear();}
}

use crate::java::JavaError;
use std::collections::VecDeque;

#[derive(Clone, Debug)]
pub struct EditHistory<T> {
    limit: usize,
    undo: VecDeque<T>,
    redo: VecDeque<T>,
}

impl<T: PartialEq> EditHistory<T> {
    pub fn new(limit: i32) -> Result<Self, JavaError> {
        if limit < 1 {
            return Err(JavaError::null_message("IllegalArgumentException"));
        }
        Ok(Self {
            limit: limit as usize,
            undo: VecDeque::new(),
            redo: VecDeque::new(),
        })
    }

    pub fn record(&mut self, edit: T) {
        self.undo.push_back(edit);
        while self.undo.len() > self.limit {
            self.undo.pop_front();
        }
        self.redo.clear();
    }

    pub fn undo(&self) -> Option<&T> {
        self.undo.back()
    }

    pub fn redo(&self) -> Option<&T> {
        self.redo.back()
    }

    pub fn undone(&mut self, edit: &T) -> Result<(), JavaError> {
        if self.undo.back() != Some(edit) {
            return Err(JavaError::null_message("IllegalStateException"));
        }
        if let Some(item) = self.undo.pop_back() {
            self.redo.push_back(item);
        }
        Ok(())
    }

    pub fn redone(&mut self, edit: &T) -> Result<(), JavaError> {
        if self.redo.back() != Some(edit) {
            return Err(JavaError::null_message("IllegalStateException"));
        }
        if let Some(item) = self.redo.pop_back() {
            self.undo.push_back(item);
        }
        Ok(())
    }

    pub fn clear(&mut self) {
        self.undo.clear();
        self.redo.clear();
    }
}

// helper: map Java object identities to stack slots. Keep the objects in the JVM.
// Returns the undo count followed by undo and redo slots, both oldest first.
pub fn transition(
    limit: i32,
    undo: usize,
    redo: usize,
    op: i32,
    slot: i64,
) -> Result<Vec<i64>, JavaError> {
    let mut h = EditHistory::new(limit)?;
    if undo.saturating_add(redo) > h.limit {
        return Err(JavaError::null_message("IllegalStateException"));
    }
    h.undo.extend(0..undo as i64);
    h.redo.extend(undo as i64..(undo + redo) as i64);
    match op {
        0 => h.clear(),
        1 if slot == -1 => return Err(JavaError::null_pointer()),
        1 => h.record(slot),
        2 if slot == -1 && h.undo().is_none() => {
            return Err(JavaError::null_message("NoSuchElementException"));
        }
        2 => h.undone(&slot)?,
        3 if slot == -1 && h.redo().is_none() => {
            return Err(JavaError::null_message("NoSuchElementException"));
        }
        3 => h.redone(&slot)?,
        _ => return Err(JavaError::null_message("IllegalArgumentException")),
    }
    Ok(std::iter::once(h.undo.len() as i64)
        .chain(h.undo)
        .chain(h.redo)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undo_redo_stack_with_limit() {
        let mut h = EditHistory::new(2).unwrap();
        h.record("a");
        h.record("b");
        h.record("c");
        assert_eq!(h.undo(), Some(&"c"));
        h.undone(&"c").unwrap();
        assert_eq!(h.undo(), Some(&"b"));
        assert_eq!(h.redo(), Some(&"c"));
        assert!(h.undone(&"wrong").is_err());
        h.redone(&"c").unwrap();
        assert_eq!(h.undo(), Some(&"c"));
        h.clear();
        assert_eq!(h.undo(), None);
    }
}

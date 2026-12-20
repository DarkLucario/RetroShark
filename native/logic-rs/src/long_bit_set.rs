//! Port of `LongBitSet.java`: sparse 64-bit selections stored as half-open intervals.

use crate::java::JavaError;
use std::collections::BTreeMap;

fn out_of_bounds() -> JavaError {
    JavaError::null_message("IndexOutOfBoundsException")
}

fn overflow() -> JavaError {
    JavaError::arithmetic("long overflow")
}

/// Intervals `[from, to)` keyed by `from`, as the Java `TreeMap<Long, Long>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LongBitSet {
    ranges: BTreeMap<i64, i64>,
}

impl LongBitSet {
    pub fn new() -> Self {
        Self::default()
    }

    fn floor(&self, key: i64) -> Option<(i64, i64)> {
        self.ranges.range(..=key).next_back().map(|(&a, &b)| (a, b))
    }

    fn ceiling(&self, key: i64) -> Option<(i64, i64)> {
        self.ranges.range(key..).next().map(|(&a, &b)| (a, b))
    }

    /// `set(i)` / `set(i, on)`.
    pub fn set_bit(&mut self, i: i64, on: bool) -> Result<(), JavaError> {
        if i < 0 {
            return Err(out_of_bounds());
        }
        if on {
            self.set_range(i, i.checked_add(1).ok_or_else(overflow)?)
        } else {
            self.clear_bit(i);
            Ok(())
        }
    }

    /// `set(from, to)`.
    pub fn set_range(&mut self, mut from: i64, mut to: i64) -> Result<(), JavaError> {
        if from < 0 || to < from {
            return Err(out_of_bounds());
        }
        if from == to {
            return Ok(());
        }
        if let Some((a, b)) = self.floor(from).filter(|&(_, b)| b >= from) {
            from = a;
            to = to.max(b);
            self.ranges.remove(&a);
        }
        while let Some((a, b)) = self.ceiling(from).filter(|&(a, _)| a <= to) {
            to = to.max(b);
            self.ranges.remove(&a);
        }
        self.ranges.insert(from, to);
        Ok(())
    }

    /// `get(i)`.
    pub fn get(&self, i: i64) -> bool {
        self.floor(i).is_some_and(|(_, b)| b > i)
    }

    /// `isEmpty()`.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// `intervals()`, in order.
    pub fn intervals(&self) -> Vec<(i64, i64)> {
        self.ranges.iter().map(|(&a, &b)| (a, b)).collect()
    }

    /// `clear(from, to)`.
    pub fn clear_range(&mut self, from: i64, to: i64) -> Result<(), JavaError> {
        if from < 0 || to < from {
            return Err(out_of_bounds());
        }
        if from == to {
            return Ok(());
        }
        let mut entry = match self.floor(from) {
            Some((a, b)) if b > from => Some((a, b)),
            _ => self.ceiling(from),
        };
        while let Some((a, b)) = entry.filter(|&(a, _)| a < to) {
            self.ranges.remove(&a);
            if a < from {
                self.ranges.insert(a, from);
            }
            if b > to {
                self.ranges.insert(to, b);
                break;
            }
            entry = self.ceiling(from);
        }
        Ok(())
    }

    /// `andNot(other)`; `None` is `other == this`.
    pub fn and_not(&mut self, other: Option<&LongBitSet>) -> Result<(), JavaError> {
        let Some(other) = other else {
            self.clear();
            return Ok(());
        };
        for (a, b) in other.intervals() {
            self.clear_range(a, b)?;
        }
        Ok(())
    }

    /// `clear()`.
    pub fn clear(&mut self) {
        self.ranges.clear();
    }

    /// `clear(i)`. `i + 1` wraps as in Java.
    pub fn clear_bit(&mut self, i: i64) {
        let Some((a, b)) = self.floor(i).filter(|&(_, b)| b > i) else {
            return;
        };
        self.ranges.remove(&a);
        if a < i {
            self.ranges.insert(a, i);
        }
        let next = i.wrapping_add(1);
        if next < b {
            self.ranges.insert(next, b);
        }
    }

    /// `cardinality()`.
    pub fn cardinality(&self) -> Result<i64, JavaError> {
        self.ranges.iter().try_fold(0i64, |n, (&a, &b)| {
            n.checked_add(b.wrapping_sub(a)).ok_or_else(overflow)
        })
    }

    /// `nextSetBit(from)`, or -1.
    pub fn next_set_bit(&self, from: i64) -> i64 {
        if self.floor(from).is_some_and(|(_, b)| b > from) {
            return from;
        }
        self.ceiling(from).map_or(-1, |(a, _)| a)
    }

    /// `or(other)`; `None` is `other == this`.
    pub fn or(&mut self, other: Option<&LongBitSet>) -> Result<(), JavaError> {
        let Some(other) = other else {
            return Ok(());
        };
        for (a, b) in other.intervals() {
            self.set_range(a, b)?;
        }
        Ok(())
    }
}

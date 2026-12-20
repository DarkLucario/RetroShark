//! Port of `LiveBytes.java`: applies a confirmed raw-byte edit to an overlapping snapshot.

use crate::java::JavaError;

/// `LiveBytes.overlay(...)`, changing `bytes` in place. As in Java, bytes written before an
/// out-of-range index stay written.
pub fn overlay(
    address: u64,
    bytes: &mut [u8],
    offset: i32,
    width: i32,
    edited_address: u64,
    edited: &[u8],
) -> Result<(), JavaError> {
    for i in 0..width.max(0) {
        let delta = address.wrapping_add(i as u64).wrapping_sub(edited_address);
        if delta < edited.len() as u64 {
            let index = offset.wrapping_add(i);
            let length = bytes.len();
            let slot = usize::try_from(index)
                .ok()
                .and_then(|at| bytes.get_mut(at))
                .ok_or_else(|| JavaError::index_out_of_bounds(i64::from(index), length))?;
            *slot = edited[delta as usize];
        }
    }
    Ok(())
}

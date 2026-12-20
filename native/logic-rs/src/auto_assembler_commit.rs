use crate::java::JavaError;

pub fn persist_or_undo(
    persist: impl FnOnce() -> Result<(), JavaError>,
    rollback: impl FnOnce() -> Result<(), JavaError>,
    cleanup: impl FnOnce() -> Result<(), JavaError>,
    preserve_for_recovery: impl FnOnce() -> Result<(), JavaError>,
) -> Result<(), JavaError> {
    if let Err(persistence_error) = persist() {
        if let Err(_rollback_error) = rollback() {
            preserve_for_recovery()?;
            return Err(JavaError::new(
                "IOException",
                "Allocation ownership could not be saved and patches could not be rolled back; allocations were retained for recovery.",
            ));
        }
        cleanup()?;
        return Err(persistence_error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transaction_commit_rollback_and_preserve() {
        assert!(persist_or_undo(|| Ok(()), || Ok(()), || Ok(()), || Ok(())).is_ok());

        let mut cleaned = false;
        let err = persist_or_undo(
            || Err(JavaError::new("IOException", "disk full")),
            || Ok(()),
            || {
                cleaned = true;
                Ok(())
            },
            || panic!("should not preserve"),
        )
        .unwrap_err();
        assert!(cleaned);
        assert_eq!(err.class, "IOException");

        let mut preserved = false;
        let err2 = persist_or_undo(
            || Err(JavaError::new("IOException", "disk full")),
            || Err(JavaError::new("IOException", "write fail")),
            || panic!("should not clean"),
            || {
                preserved = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(preserved);
        assert!(
            String::from_utf16_lossy(err2.message.as_deref().unwrap_or_default())
                .contains("retained for recovery")
        );
    }
}

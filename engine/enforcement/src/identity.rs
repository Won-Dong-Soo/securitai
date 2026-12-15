//! Local operating-system account lookup for release approval.
//!
//! The check answers one narrow question: do these two names belong to two
//! different accounts that exist on this host? It does not prove who typed the
//! names; a shared login can still run both commands. On platforms without a
//! POSIX account database the check is skipped, and only distinct non-empty
//! names are required.

/// Resolves a local account name to its numeric user id.
#[cfg(unix)]
pub fn uid_of(name: &str) -> Option<u32> {
    use std::ffi::CString;

    let name = CString::new(name).ok()?;
    let mut record: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let code = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut record,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if code != 0 || result.is_null() {
        None
    } else {
        Some(record.pw_uid as u32)
    }
}

#[cfg(not(unix))]
pub fn uid_of(_name: &str) -> Option<u32> {
    None
}

/// Checks that both names resolve to different local accounts.
///
/// Returns `(by_uid, second_uid)`. On a platform without a local account
/// database the names are accepted and `(0, 0)` is returned; the caller still
/// enforces that the strings differ.
pub fn verify_approvers(first: &str, second: &str) -> Result<(u32, u32), String> {
    #[cfg(unix)]
    {
        let first_uid = uid_of(first).ok_or_else(|| {
            format!("'{first}' is not a local account on this host; use the account name")
        })?;
        let second_uid = uid_of(second).ok_or_else(|| {
            format!("'{second}' is not a local account on this host; use the account name")
        })?;
        if first_uid == second_uid {
            return Err(format!(
                "--by and --second must be two different local accounts (both are uid {first_uid})"
            ));
        }
        Ok((first_uid, second_uid))
    }
    #[cfg(not(unix))]
    {
        let _ = (first, second);
        Ok((0, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn resolves_existing_accounts_and_rejects_unknown_names() {
        assert_eq!(uid_of("root"), Some(0));
        assert!(uid_of("securitai-no-such-account").is_none());
        assert!(verify_approvers("securitai-no-such-account", "root").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_same_account_cannot_approve_twice_with_different_names() {
        assert!(verify_approvers("root", "root")
            .unwrap_err()
            .contains("different local accounts"));
    }
}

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

/// Hashes an approval passphrase with Argon2id and a random 16-byte salt.
/// Format: `v1$<salt_hex>$<hash_hex>`. The passphrase itself is never stored.
pub fn hash_approval_passphrase(passphrase: &str) -> Result<String, String> {
    if passphrase.len() < 8 {
        return Err("approval passphrase must be at least 8 characters".to_string());
    }
    if passphrase.len() > 256 {
        return Err("approval passphrase must be at most 256 bytes".to_string());
    }
    let salt_bytes = *uuid::Uuid::new_v4().as_bytes();
    let params = argon2::Params::new(19_456, 2, 1, Some(32))
        .map_err(|error| format!("argon2 parameters: {error}"))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), &salt_bytes, &mut out)
        .map_err(|error| format!("argon2 hash failed: {error}"))?;
    Ok(format!(
        "v1${}${}",
        securitai_core::hash::to_hex(&salt_bytes),
        securitai_core::hash::to_hex(&out)
    ))
}

/// Verifies a passphrase against a stored `v1$salt$hash` value in constant time.
pub fn verify_approval_passphrase(stored: &str, passphrase: &str) -> bool {
    let mut parts = stored.split('$');
    if parts.next() != Some("v1") {
        return false;
    }
    let (Some(salt_hex), Some(hash_hex), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let (Ok(salt), Ok(expected)) = (
        decode_hex_fixed::<16>(salt_hex),
        decode_hex_fixed::<32>(hash_hex),
    ) else {
        return false;
    };
    let Ok(params) = argon2::Params::new(19_456, 2, 1, Some(32)) else {
        return false;
    };
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    if argon
        .hash_password_into(passphrase.as_bytes(), &salt, &mut out)
        .is_err()
    {
        return false;
    }
    out.iter()
        .zip(expected.iter())
        .fold(0u8, |acc, (left, right)| acc | (left ^ right))
        == 0
}

fn decode_hex_fixed<const N: usize>(value: &str) -> Result<[u8; N], ()> {
    if value.len() != N * 2 {
        return Err(());
    }
    let mut out = [0u8; N];
    let bytes = value.as_bytes();
    for (index, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[index * 2] as char).to_digit(16).ok_or(())?;
        let lo = (bytes[index * 2 + 1] as char).to_digit(16).ok_or(())?;
        *slot = ((hi << 4) | lo) as u8;
    }
    Ok(out)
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

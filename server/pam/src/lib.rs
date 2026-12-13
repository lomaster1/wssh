//! pam_wssh: the PAM module of the wssh server flow (SPEC 5).
//!
//! It shows a challenge from `wallet-verify challenge` in the PAM
//! conversation and passes the answer to `wallet-verify verify-challenge`.
//! It contains no cryptography. Stage 0: every entry point fails closed.
#![deny(unsafe_code)]

use pamsm::{pam_module, Pam, PamError, PamFlags, PamServiceModule};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Runs `f`, turning a panic into `PAM_AUTH_ERR`: a panic must never cross
/// the FFI boundary or allow a login.
fn guarded(f: impl FnOnce() -> PamError) -> PamError {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(PamError::AUTH_ERR)
}

struct PamWssh;

impl PamServiceModule for PamWssh {
    fn authenticate(_pamh: Pam, _flags: PamFlags, _args: Vec<String>) -> PamError {
        // Stage 1b.
        guarded(|| PamError::AUTH_ERR)
    }

    fn setcred(_pamh: Pam, _flags: PamFlags, _args: Vec<String>) -> PamError {
        // Stage 1b: PAM_SUCCESS (SPEC 5.2).
        guarded(|| PamError::AUTH_ERR)
    }

    fn acct_mgmt(_pamh: Pam, _flags: PamFlags, _args: Vec<String>) -> PamError {
        // Stage 1b: PAM_IGNORE.
        guarded(|| PamError::AUTH_ERR)
    }

    fn open_session(_pamh: Pam, _flags: PamFlags, _args: Vec<String>) -> PamError {
        guarded(|| PamError::AUTH_ERR)
    }

    fn close_session(_pamh: Pam, _flags: PamFlags, _args: Vec<String>) -> PamError {
        guarded(|| PamError::AUTH_ERR)
    }

    fn chauthtok(_pamh: Pam, _flags: PamFlags, _args: Vec<String>) -> PamError {
        guarded(|| PamError::AUTH_ERR)
    }
}

pam_module!(PamWssh);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_becomes_auth_err() {
        let r = guarded(|| panic!("boom"));
        assert!(matches!(r, PamError::AUTH_ERR));
    }

    #[test]
    fn value_passes_through() {
        assert!(matches!(guarded(|| PamError::SUCCESS), PamError::SUCCESS));
    }
}

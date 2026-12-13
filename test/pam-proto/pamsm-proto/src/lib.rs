//! Stage 0 prototype on pamsm: asks one question through the PAM
//! conversation and logs the answer to syslog.
#![deny(unsafe_code)]

use pamsm::{pam_module, Pam, PamError, PamFlags, PamLibExt, PamMsgStyle, PamServiceModule};
use std::panic::{catch_unwind, AssertUnwindSafe};

include!("../../common.rs");

struct Proto;

fn authenticate(pamh: &Pam, args: &[String]) -> PamError {
    let expected = match parse_args(args.iter().map(String::as_str)) {
        Ok(a) => a,
        Err(e) => {
            log_authpriv(&format!("config error: {e}"));
            return PamError::AUTH_ERR;
        }
    };
    let user = pamh
        .get_user(None)
        .ok()
        .flatten()
        .map(|u| u.to_string_lossy().into_owned())
        .unwrap_or_default();
    let rhost = pamh
        .get_rhost()
        .ok()
        .flatten()
        .map(|h| h.to_string_lossy().into_owned())
        .unwrap_or_default();
    let prompt = proto_prompt();
    let answer = match pamh.conv(Some(&prompt), PamMsgStyle::PROMPT_ECHO_OFF) {
        Ok(Some(a)) => a.to_string_lossy().into_owned(),
        Ok(None) => String::new(),
        Err(e) => {
            log_authpriv(&format!("lib=pamsm conv error {e:?}"));
            return PamError::AUTH_ERR;
        }
    };
    let ok = answer == expected;
    log_authpriv(&format!(
        "lib=pamsm user={user} rhost={rhost} prompt_len={} answer_len={} answer={answer:?} ok={ok}",
        prompt.len(),
        answer.len()
    ));
    if ok {
        PamError::SUCCESS
    } else {
        PamError::AUTH_ERR
    }
}

impl PamServiceModule for Proto {
    fn authenticate(pamh: Pam, _flags: PamFlags, args: Vec<String>) -> PamError {
        // pamsm's entry points do not catch panics; we must.
        catch_unwind(AssertUnwindSafe(|| authenticate(&pamh, &args))).unwrap_or(PamError::AUTH_ERR)
    }
    fn setcred(_: Pam, _: PamFlags, _: Vec<String>) -> PamError {
        PamError::SUCCESS
    }
}

pam_module!(Proto);

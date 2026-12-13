//! Stage 0 prototype on pam-bindings: asks one question through the PAM
//! conversation and logs the answer to syslog.
#![deny(unsafe_code)]

use pam::constants::{PAM_PROMPT_ECHO_OFF, PamFlag, PamResultCode};
use pam::conv::Conv;
use pam::items::RHost;
use pam::module::{PamHandle, PamHooks};
use pam::pam_hooks;
use std::ffi::CStr;

include!("../../common.rs");

struct Proto;
pam_hooks!(Proto);

impl PamHooks for Proto {
    // pam-bindings wraps every hook in catch_unwind itself.
    fn sm_authenticate(pamh: &mut PamHandle, args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        let args: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
        let expected = match parse_args(args.iter().map(String::as_str)) {
            Ok(a) => a,
            Err(e) => {
                log_authpriv(&format!("config error: {e}"));
                return PamResultCode::PAM_AUTH_ERR;
            }
        };
        let user = pamh.get_user(None).unwrap_or_default();
        let rhost = match pamh.get_item::<RHost>() {
            Ok(Some(h)) => h.0.to_string_lossy().into_owned(),
            _ => String::new(),
        };
        let prompt = proto_prompt();
        let answer = {
            let conv = match pamh.get_item::<Conv>() {
                Ok(Some(c)) => c,
                _ => return PamResultCode::PAM_AUTH_ERR,
            };
            match conv.send(PAM_PROMPT_ECHO_OFF, &prompt) {
                Ok(Some(a)) => String::from_utf8_lossy(a.as_bytes()).into_owned(),
                Ok(None) => String::new(),
                Err(e) => {
                    log_authpriv(&format!("lib=pam-bindings conv error {e:?}"));
                    return PamResultCode::PAM_AUTH_ERR;
                }
            }
        };
        let ok = answer == expected;
        log_authpriv(&format!(
            "lib=pam-bindings user={user} rhost={rhost} prompt_len={} answer_len={} answer={answer:?} ok={ok}",
            prompt.len(),
            answer.len()
        ));
        if ok {
            PamResultCode::PAM_SUCCESS
        } else {
            PamResultCode::PAM_AUTH_ERR
        }
    }

    fn sm_setcred(_: &mut PamHandle, _: Vec<&CStr>, _: PamFlag) -> PamResultCode {
        PamResultCode::PAM_SUCCESS
    }
}

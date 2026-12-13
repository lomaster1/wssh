// Shared by both prototypes (included with include!). No unsafe.

/// The longest prompt the real module will send (SPEC 3.3): marker, 480
/// base64url characters (a 360-byte message) and the suffix = 510 bytes.
fn proto_prompt() -> String {
    format!("wssh-challenge:v1:{} signature: ", "A".repeat(480))
}

/// authpriv.info to /dev/log, UTC time in the body (SPEC 3.1.1).
fn log_authpriv(msg: &str) {
    use std::os::unix::net::UnixDatagram;
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // authpriv (10) * 8 + info (6) = 86
    let line = format!("<86>pam_wssh_proto: unix_time={secs} {msg}");
    if let Ok(sock) = UnixDatagram::unbound() {
        let _ = sock.send_to(line.as_bytes(), "/dev/log");
    }
}

/// Only `answer=<expected>` is accepted; anything else is a config error.
fn parse_args<'a>(args: impl IntoIterator<Item = &'a str>) -> Result<String, String> {
    let mut answer = None;
    for a in args {
        match a.split_once('=') {
            Some(("answer", v)) if !v.is_empty() => answer = Some(v.to_string()),
            _ => return Err(format!("unknown argument {a:?}")),
        }
    }
    answer.ok_or_else(|| "missing answer=".to_string())
}

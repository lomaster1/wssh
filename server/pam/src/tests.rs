#![allow(clippy::unwrap_used)]

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{RwLock, RwLockReadGuard};

/// Serializes writing stub scripts against running them. Tests run in
/// parallel threads: a fork in one test while another still has its new
/// script open for writing gives the child a copy of that descriptor, and
/// exec of the script then fails with ETXTBSY ("Text file busy").
static SPAWN: RwLock<()> = RwLock::new(());

/// Held while a test runs verifiers.
fn spawning() -> RwLockReadGuard<'static, ()> {
    SPAWN.read().unwrap_or_else(|e| e.into_inner())
}

/// A fresh directory for one test's stub verifier.
fn tempdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pam_wssh_test_{}_{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Writes an executable /bin/sh script and returns its path.
fn stub(dir: &Path, body: &str) -> String {
    let p = dir.join("verifier");
    let _w = SPAWN.write().unwrap_or_else(|e| e.into_inner());
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p.to_str().unwrap().to_string()
}

fn args_for(verifier: &str) -> Args {
    Args {
        verifier: PathBuf::from(verifier),
        config: "/etc/wssh/wssh.conf".into(),
    }
}

/// A stub implementing both subcommands: `challenge` prints MSG,
/// `verify-challenge` accepts exactly base64url(MSG) and the answer "ok".
const GOOD: &str = r#"
case "$1" in
challenge) printf 'wssh login v1\nflow: server' ;;
verify-challenge)
  read -r c; read -r r
  [ "$c" = "d3NzaCBsb2dpbiB2MQpmbG93OiBzZXJ2ZXI" ] && [ "$r" = "ok" ] && [ "$2" = "--config=/etc/wssh/wssh.conf" ] ;;
*) exit 2 ;;
esac"#;

fn run_auth(args: &[&str], answer: Option<&[u8]>) -> (PamResultCode, Vec<String>, Vec<String>) {
    let mut prompts = Vec::new();
    let mut logs = Vec::new();
    let _r = spawning();
    let code = authenticate(
        args,
        "alice",
        "192.0.2.1",
        Duration::from_secs(2),
        &mut |p| {
            prompts.push(p.to_string());
            answer.map(<[u8]>::to_vec)
        },
        &mut |l| logs.push(l.to_string()),
    );
    (code, prompts, logs)
}

#[test]
fn args() {
    assert_eq!(parse_args([]).unwrap(), args_for(DEFAULT_VERIFIER));
    let a = parse_args(["verifier=/opt/v", "config=/opt/c"]).unwrap();
    assert_eq!(a.verifier, PathBuf::from("/opt/v"));
    assert_eq!(a.config, "/opt/c");
    for bad in [
        "debug",
        "verifier=relative",
        "config=",
        "answer=x",
        "verifier",
    ] {
        assert!(parse_args([bad]).is_err(), "{bad}");
    }
}

#[test]
fn base64url_matches_rfc4648() {
    for (i, o) in [
        ("", ""),
        ("f", "Zg"),
        ("fo", "Zm8"),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg"),
        ("fooba", "Zm9vYmE"),
    ] {
        assert_eq!(base64url(i.as_bytes()), o);
    }
    assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
}

#[test]
fn utc_format() {
    let s = utc_now();
    assert_eq!(s.len(), 20);
    assert!(s.starts_with("20") && s.ends_with('Z') && s.as_bytes()[10] == b'T');
}

#[test]
fn success_flow() {
    let d = tempdir("ok");
    let v = format!("verifier={}", stub(&d, GOOD));
    let (code, prompts, logs) = run_auth(&[&v], Some(b"ok"));
    assert_eq!(code, PamResultCode::PAM_SUCCESS, "{logs:?}");
    assert_eq!(
        prompts,
        ["wssh-challenge:v1:d3NzaCBsb2dpbiB2MQpmbG93OiBzZXJ2ZXI signature: "]
    );
    assert!(logs.is_empty());
}

#[test]
fn wrong_answer_is_denied_without_own_log() {
    let d = tempdir("wrong");
    let v = format!("verifier={}", stub(&d, GOOD));
    let (code, _, logs) = run_auth(&[&v], Some(b"nope"));
    assert_eq!(code, PamResultCode::PAM_AUTH_ERR);
    assert!(logs.is_empty(), "{logs:?}");
}

#[test]
fn malformed_answers_never_reach_the_verifier() {
    let d = tempdir("malformed");
    let marker = d.join("called");
    let body = format!(
        "[ \"$1\" = challenge ] && {{ printf x; exit 0; }}\ntouch {}\nexit 0",
        marker.display()
    );
    let v = format!("verifier={}", stub(&d, &body));
    let long = vec![b'a'; MAX_RESPONSE + 1];
    for answer in [&b""[..], b"ok\nv1:extra", b"ok\r", b"o\0k", &long] {
        let (code, _, logs) = run_auth(&[&v], Some(answer));
        assert_eq!(code, PamResultCode::PAM_AUTH_ERR);
        assert_eq!(logs, ["malformed answer"]);
    }
    let (code, _, logs) = run_auth(&[&v], None);
    assert_eq!(code, PamResultCode::PAM_AUTH_ERR);
    assert_eq!(logs, ["no answer to the challenge"]);
    assert!(!marker.exists(), "verify-challenge was called");
}

#[test]
fn unknown_argument_fails_closed() {
    let (code, prompts, logs) = run_auth(&["debug"], Some(b"ok"));
    assert_eq!(code, PamResultCode::PAM_AUTH_ERR);
    assert!(prompts.is_empty());
    assert!(logs[0].contains("configuration error"));
}

#[test]
fn hung_verifier_times_out() {
    let d = tempdir("hang");
    let v = format!("verifier={}", stub(&d, "sleep 30"));
    let start = Instant::now();
    let (code, prompts, logs) = run_auth(&[&v], Some(b"ok"));
    assert_eq!(code, PamResultCode::PAM_AUTH_ERR);
    assert!(prompts.is_empty());
    assert!(logs[0].contains("timed out"), "{logs:?}");
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn hung_verify_challenge_times_out() {
    let d = tempdir("hang2");
    let v = format!(
        "verifier={}",
        stub(
            &d,
            "[ \"$1\" = challenge ] && { printf x; exit 0; }\nsleep 30"
        )
    );
    let (code, _, logs) = run_auth(&[&v], Some(b"ok"));
    assert_eq!(code, PamResultCode::PAM_AUTH_ERR);
    assert!(
        logs[0].starts_with("verify-challenge: timed out"),
        "{logs:?}"
    );
}

#[test]
fn verifier_keeping_stdout_open_times_out() {
    // A grandchild holds stdout after the verifier exits.
    let d = tempdir("grandchild");
    let v = format!("verifier={}", stub(&d, "sleep 30 &\nprintf x\nexit 0"));
    let start = Instant::now();
    let (code, _, logs) = run_auth(&[&v], Some(b"ok"));
    assert_eq!(code, PamResultCode::PAM_AUTH_ERR);
    assert!(logs[0].contains("no output before the timeout"), "{logs:?}");
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn challenge_problems() {
    let d = tempdir("chal");
    let cases = [
        ("exit 1", "challenge: the verifier refused"),
        ("exit 0", "challenge: empty output"),
        (
            "head -c 401 /dev/zero | tr '\\0' a",
            "challenge: output longer than 400 bytes",
        ),
        // 360 bytes is fine, but 400 bytes encode to a prompt over 512.
        (
            "head -c 400 /dev/zero | tr '\\0' a",
            "challenge too long for a PAM prompt",
        ),
    ];
    for (body, want) in cases {
        let v = format!("verifier={}", stub(&d, body));
        let (code, prompts, logs) = run_auth(&[&v], Some(b"ok"));
        assert_eq!(code, PamResultCode::PAM_AUTH_ERR, "{body}");
        assert!(prompts.is_empty(), "{body}");
        assert!(logs[0].starts_with(want), "{body}: {logs:?}");
    }
    let (code, _, logs) = run_auth(&["verifier=/nonexistent/wallet-verify"], Some(b"ok"));
    assert_eq!(code, PamResultCode::PAM_AUTH_ERR);
    assert!(logs[0].contains("cannot run"));
}

#[test]
fn environment_is_cleared() {
    let d = tempdir("env");
    let out = d.join("env");
    let body = format!("env | sort > {}\nprintf x", out.display());
    let a = args_for(&stub(&d, &body));
    let _r = spawning();
    run_verifier(
        &a,
        "challenge",
        "alice",
        "192.0.2.1",
        b"",
        10,
        Duration::from_secs(2),
    )
    .unwrap();
    let env = std::fs::read_to_string(out).unwrap();
    let mut names: Vec<&str> = env.lines().filter_map(|l| l.split('=').next()).collect();
    names.retain(|n| *n != "PWD" && *n != "SHLVL" && *n != "_"); // set by sh itself
    assert_eq!(names, ["PAM_RHOST", "PAM_USER", "PATH"], "{env}");
    assert!(env.contains("PATH=/usr/sbin:/usr/bin\n"));
}

#[test]
fn sanitize_log_values() {
    assert_eq!(sanitize("alice"), "alice");
    assert_eq!(sanitize("a b\"c\nd"), "a?b?c?d");
    assert_eq!(sanitize(&"x".repeat(200)).len(), 128);
}

# Stage 0 research: PAM module in Rust (SPEC 5)

> **Decision (2026-12-13): `pam-bindings` 0.4.0 (MIT).** `server/pam` uses it; the `pamsm`
> prototype was removed after the comparison below. The project stays MIT.

Date: 2026-12-13. Prototype and harness: `test/pam-proto/` (`make pam-proto`, needs Docker).
The results table below covers both libraries; only the `pam-bindings` prototype is kept in the repository.

## Summary

| Question | Answer |
|---|---|
| Current `pamsm` version | **0.5.5** (2024-06-28). No release in about 2.5 years. Depends only on `bitflags 1`. |
| `pamsm` license | **GPL-3.0.** It is linked statically into `pam_wssh.so`, so the distributed `.so` falls under GPL-3.0. **Needs your decision** (see below). |
| `cdylib` for glibc 2.35 | Works. Built in an `ubuntu:22.04` container: the highest symbol version needed is `GLIBC_2.34`, for both x86_64 and aarch64. |
| aarch64 | Cross-build works in `ubuntu:22.04` with `gcc-aarch64-linux-gnu` and `libpam0g-dev:arm64` (`Dockerfile.build-arm64`). Building and symbol check are verified. **Loading under sshd on arm64 is not yet tested** (no qemu on the build host); plan for stage 1b: a CI job on a GitHub arm64 runner. |
| PAM conversation through sshd | Works on **Ubuntu 22.04** (OpenSSH 8.9) and **Debian 12** (OpenSSH 9.2), with the host's OpenSSH 9.6 client and `SSH_ASKPASS_REQUIRE=force`. |
| Max prompt (510 bytes, SPEC 3.3) | Arrives at askpass unchanged. |
| `unsafe` in our code | None. `#![deny(unsafe_code)]` compiles: the `unsafe extern "C"` entry points are produced by the library's macro, which the lint does not flag. |

## Prototype results

The modules ask one question with the longest possible prompt
(`wssh-challenge:v1:` + 480 base64url chars + ` signature: ` = 510 bytes) and log the
answer to `authpriv` through `/dev/log`, with no `unsafe` and no C. They accept only the
argument `answer=<expected>`. Each scenario ran against real sshd, configured like the
future `install.sh`: the module sits before `@include common-auth` with
`[success=done default=die]`, and `AuthenticationMethods keyboard-interactive`.

| Distro | Library | Right answer | Wrong answer | Unknown module argument |
|---|---|---|---|---|
| Ubuntu 22.04 | pamsm | login ✔ | denied ✔ | denied ✔ |
| Ubuntu 22.04 | pam-bindings | login ✔ | denied ✔ | denied ✔ |
| Debian 12 | pamsm | login ✔ | denied ✔ | denied ✔ |
| Debian 12 | pam-bindings | login ✔ | denied ✔ | denied ✔ |

A sample syslog line (Debian 12):

```
pam_wssh_proto: unix_time=1797152984 lib=pamsm user=deploy rhost=172.17.0.1 prompt_len=510 answer_len=4 answer="pong" ok=true
```

Findings that affect later stages:

1. **ssh prefixes keyboard-interactive prompts with `(user@host) `.** askpass received
   529 bytes: `(deploy@127.0.0.1) wssh-challenge:v1:…`. The client must look for the marker
   inside the prompt, not only at its start. `shared/proto.ExtractChallenge` already does
   this and is tested with the prefix. This matches SPEC 6.4 ("если в приглашении есть").
2. **`pamsm` does not catch panics** in its generated entry points. We wrap every callback
   in `catch_unwind`. `server/pam/src/lib.rs` does this and has a test for it.
   `pam-bindings` catches panics itself.
3. **Syslog without `unsafe`**: `pamsm` declares `pam_syslog` but does not expose a safe
   wrapper. Writing an RFC 3164 datagram (`<86>tag: msg`, authpriv.info) to `/dev/log` with
   `std::os::unix::net::UnixDatagram` needs no dependencies and no `unsafe`. The UTC time
   goes in the message body (SPEC 3.1.1).
4. Building needs `libpam0g-dev` (for `-lpam`) and a C linker (`gcc` as the linker driver
   only; no C code). CI installs `libpam0g-dev`.
5. `#[no_mangle]` inside the `pamsm` macro uses the old syntax. Our crate stays on
   edition 2021, where that is fine. `pam-bindings` already uses `#[unsafe(no_mangle)]`
   (edition 2024).

## The license question

SPEC 5.1 names `pamsm`. It is GPL-3.0, and the project is MIT. Linking it statically into
`pam_wssh.so` makes the distributed module a combined work under GPL-3.0. Our own source
files can stay MIT, because MIT is GPL-compatible, but anyone redistributing the `.so`
must follow GPL-3.0, which means providing the source. That is easy for an open-source
project, but it is a licensing change for that one artifact.

Alternative with the same properties:

| | `pamsm` 0.5.5 | `pam-bindings` 0.4.0 |
|---|---|---|
| License | GPL-3.0 | **MIT** |
| Last release | 2024-06 | 2026-10 (active) |
| Downloads | ~54k | ~207k |
| Panic safety at FFI | none (we add `catch_unwind`) | built in (`panic_guard`) |
| Conversation, `PAM_USER`, `PAM_RHOST` | yes | yes |
| Secret handling | plain `CStr` | answers come as `SecretBytes` (zeroized) |
| Dependencies | `bitflags` | `libc`, `zeroize` |
| `unsafe` in our code | none | none |
| Tested here with sshd | yes, all scenarios | yes, all scenarios |

Options:

- **A. Keep `pamsm` as in SPEC 5.1.** Ship `pam_wssh.so` under GPL-3.0 with a NOTICE, and
  set `license = "GPL-3.0-only"` for the crate.
- **B. Switch to `pam-bindings` (MIT).** It is maintained, catches panics and zeroizes
  answers. SPEC 5.1 would change from `pamsm` to `pam-bindings`. The rest of SPEC 5 is
  unaffected.

Option **B** was chosen; SPEC 5.1 and 5.3 now name `pam-bindings`.

## Reproduce

```
make pam-proto            # amd64 modules, sshd on ubuntu:22.04 and debian:12
cd test/pam-proto && docker build -f Dockerfile.build-arm64 .   # aarch64 cross-build
```

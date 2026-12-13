package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/ssh"

	"github.com/lomaster1/wssh/server/internal/allowlist"
	"github.com/lomaster1/wssh/server/internal/config"
	"github.com/lomaster1/wssh/server/internal/replay"
	"github.com/lomaster1/wssh/server/internal/syslog"
	"github.com/lomaster1/wssh/shared/chains/evm"
	"github.com/lomaster1/wssh/shared/chains/solana"
	"github.com/lomaster1/wssh/shared/proto"
)

// Public test keys (Hardhat accounts #0 and #1). Tests only.
const (
	allowedKeyHex = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
	strangerKey   = "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
)

type fixture struct {
	t        *testing.T
	cfgPath  string
	home     string
	hostFP   string
	now      time.Time
	logs     bytes.Buffer
	pamUser  string
	pamRHost string
}

func key(t *testing.T, h string) *secp256k1.PrivateKey {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	return secp256k1.PrivKeyFromBytes(b)
}

// solKey is a test ed25519 key; solKey(1) is in the allowlist.
func solKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32))
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	uid := uint32(os.Getuid())
	for _, p := range []*uint32{&config.RequiredOwner, &replay.RequiredOwner} {
		saved := *p
		*p = uid
		t.Cleanup(func() { *p = saved })
	}
	root := t.TempDir()
	must(t, os.Chmod(root, 0o755))
	etc := filepath.Join(root, "etc")
	must(t, os.Mkdir(etc, 0o755))

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	sk, err := ssh.NewPublicKey(pub)
	must(t, err)
	hk := filepath.Join(etc, "host.pub")
	must(t, os.WriteFile(hk, ssh.MarshalAuthorizedKey(sk), 0o644))

	cfg := filepath.Join(etc, "wssh.conf")
	must(t, os.WriteFile(cfg, []byte(strings.Join([]string{
		"server_names = prod-1, prod-1.example.com, 203.0.113.10",
		"hostkey = " + hk,
		"max_skew = 120",
		"replay_dir = " + filepath.Join(root, "seen"),
	}, "\n")+"\n"), 0o644))

	home := filepath.Join(root, "home")
	must(t, os.MkdirAll(filepath.Join(home, ".ssh"), 0o700))
	must(t, os.Chmod(home, 0o755))
	must(t, os.WriteFile(filepath.Join(home, ".ssh", "authorized_addresses"),
		[]byte("# test\ncosmos:cosmos1abc\neip155:"+evm.Address(key(t, allowedKeyHex))+" test\n"+
			"solana:"+solana.Address(solKey(1))+" phantom\n"+
			"near:wssh-test.near ed25519:"+solana.Address(solKey(7))+" meteor\n"), 0o600))
	savedLookup := allowlist.Lookup
	allowlist.Lookup = func(string) (uint32, string, error) { return uid, home, nil }
	t.Cleanup(func() { allowlist.Lookup = savedLookup })

	return &fixture{
		t: t, cfgPath: cfg, home: home, hostFP: ssh.FingerprintSHA256(sk),
		now: time.Unix(1797084300, 0), pamUser: "deploy", pamRHost: "198.51.100.7",
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) env() *env {
	return &env{
		now: func() time.Time { return f.now },
		getenv: func(k string) string {
			return map[string]string{"PAM_USER": f.pamUser, "PAM_RHOST": f.pamRHost}[k]
		},
		log: syslog.NewWriter(&f.logs, func() time.Time { return f.now }),
	}
}

// tokenFor signs a client-flow token. Fields of m override the defaults.
func (f *fixture) token(keyHex string, edit func(m *proto.Message)) string {
	f.t.Helper()
	m := proto.Message{Flow: proto.FlowClient, Server: "prod-1", Host: f.hostFP, User: "deploy",
		TS: f.now.Unix(), Nonce: strings.Repeat("ab", 32)}
	if edit != nil {
		edit(&m)
	}
	b, err := m.Marshal()
	must(f.t, err)
	k := key(f.t, keyHex)
	return proto.Token{Namespace: "eip155", Account: evm.Address(k), Server: m.Server, TS: m.TS,
		Nonce: m.Nonce, Signature: evm.SignPersonal(k, b)}.String()
}

func (f *fixture) verify(stdin string) (int, string) {
	var out, errb bytes.Buffer
	code := run(f.env(), []string{"--config=" + f.cfgPath, "verify"}, strings.NewReader(stdin), &out, &errb)
	return code, errb.String()
}

func TestVerifyAllows(t *testing.T) {
	f := newFixture(t)
	tok := f.token(allowedKeyHex, nil)
	// pam_exec passes the token with a trailing NUL.
	if code, stderr := f.verify(tok + "\x00"); code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	logs := f.logs.String()
	for _, want := range []string{"result=allow", "user=deploy", "flow=client", "rhost=198.51.100.7", "account=eip155:0xf39f", "ts=2026-12-12T14:05:00Z"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %q:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, tok[len(tok)-20:]) {
		t.Error("log contains the signature")
	}
	if !strings.Contains(logs, "unsupported namespace") {
		t.Error("no warning for the cosmos entry")
	}
}

func TestVerifyServerNameCaseAndAliases(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"PROD-1.example.com", "203.0.113.10"} {
		tok := f.token(allowedKeyHex, func(m *proto.Message) { m.Server = name })
		if code, stderr := f.verify(tok); code != exitOK {
			t.Fatalf("%s: exit %d: %s", name, code, stderr)
		}
	}
}

func TestVerifyClockSkewWindow(t *testing.T) {
	f := newFixture(t)
	for _, d := range []int64{-120, 120} {
		tok := f.token(allowedKeyHex, func(m *proto.Message) { m.TS += d; m.Nonce = strings.Repeat("0", 63) + string(rune('1'+d%7)) })
		if code, stderr := f.verify(tok); code != exitOK {
			t.Fatalf("skew %d: exit %d: %s", d, code, stderr)
		}
	}
}

func TestVerifyDenies(t *testing.T) {
	cases := []struct {
		name   string
		reason string
		input  func(f *fixture) string
		setup  func(f *fixture)
	}{
		{name: "not in allowlist", reason: "not in the allowlist",
			input: func(f *fixture) string { return f.token(strangerKey, nil) }},
		{name: "expired ts", reason: "max_skew",
			input: func(f *fixture) string { return f.token(allowedKeyHex, func(m *proto.Message) { m.TS -= 121 }) }},
		{name: "future ts", reason: "max_skew",
			input: func(f *fixture) string { return f.token(allowedKeyHex, func(m *proto.Message) { m.TS += 121 }) }},
		{name: "other host key", reason: "bad signature",
			input: func(f *fixture) string {
				return f.token(allowedKeyHex, func(m *proto.Message) { m.Host = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU" })
			}},
		{name: "server not in server_names", reason: "not in server_names",
			input: func(f *fixture) string { return f.token(allowedKeyHex, func(m *proto.Message) { m.Server = "prod-2" }) }},
		{name: "other user", reason: "bad signature",
			input: func(f *fixture) string { return f.token(allowedKeyHex, func(m *proto.Message) { m.User = "root" }) }},
		{name: "server flow message as token", reason: "bad signature",
			input: func(f *fixture) string {
				return f.token(allowedKeyHex, func(m *proto.Message) { m.Flow = proto.FlowServer })
			}},
		{name: "malformed", reason: "malformed token",
			input: func(*fixture) string { return "v1:eip155:nonsense" }},
		{name: "too long", reason: "malformed token",
			input: func(*fixture) string { return strings.Repeat("v1:", 1000) }},
		{name: "unsupported namespace", reason: "unsupported namespace",
			input: func(f *fixture) string {
				return strings.Replace(f.token(allowedKeyHex, nil), "v1:eip155:", "v1:cosmos:", 1)
			}},
		{name: "signature swapped to another account", reason: "bad signature",
			input: func(f *fixture) string {
				good := f.token(allowedKeyHex, nil)
				bad := f.token(strangerKey, nil)
				parts := strings.Split(good, ":")
				parts[6] = strings.Split(bad, ":")[6]
				return strings.Join(parts, ":")
			}},
		{name: "allowlist group-writable", reason: "allowlist",
			input: func(f *fixture) string { return f.token(allowedKeyHex, nil) },
			setup: func(f *fixture) {
				must(f.t, os.Chmod(filepath.Join(f.home, ".ssh", "authorized_addresses"), 0o660))
			}},
		{name: "config world-writable", reason: "config",
			input: func(f *fixture) string { return f.token(allowedKeyHex, nil) },
			setup: func(f *fixture) { must(f.t, os.Chmod(f.cfgPath, 0o666)) }},
		{name: "PAM_USER missing", reason: "PAM_USER",
			input: func(f *fixture) string { return f.token(allowedKeyHex, nil) },
			setup: func(f *fixture) { f.pamUser = "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			if c.setup != nil {
				c.setup(f)
			}
			code, stderr := f.verify(c.input(f))
			if code == exitOK {
				t.Fatal("allowed")
			}
			if !strings.Contains(f.logs.String(), "result=deny") || !strings.Contains(f.logs.String(), c.reason) {
				t.Fatalf("log does not explain %q:\n%s\nstderr: %s", c.reason, f.logs.String(), stderr)
			}
		})
	}
}

func TestVerifyReplay(t *testing.T) {
	f := newFixture(t)
	tok := f.token(allowedKeyHex, nil)
	if code, stderr := f.verify(tok); code != exitOK {
		t.Fatalf("first use: %s", stderr)
	}
	if code, _ := f.verify(tok); code == exitOK {
		t.Fatal("replay allowed")
	}
	if !strings.Contains(f.logs.String(), "replayed message") {
		t.Fatalf("log:\n%s", f.logs.String())
	}
}

// The high-s twin of a valid signature recovers the same address, but the
// replay cache is keyed by the message, and EIP-2 rejects it anyway.
func TestVerifyReplayWithMalleatedSignature(t *testing.T) {
	f := newFixture(t)
	tok := f.token(allowedKeyHex, nil)
	if code, _ := f.verify(tok); code != exitOK {
		t.Fatal("first use failed")
	}
	parts := strings.Split(tok, ":")
	sig, _ := evm.ParseSignature(parts[6])
	var s secp256k1.ModNScalar
	s.SetByteSlice(sig[32:64])
	s.Negate()
	b := s.Bytes()
	copy(sig[32:64], b[:])
	sig[64] = 55 - sig[64]
	parts[6] = "0x" + hex.EncodeToString(sig)
	if code, _ := f.verify(strings.Join(parts, ":")); code == exitOK {
		t.Fatal("malleated replay allowed")
	}
}

func TestVerifyTimezoneIndependent(t *testing.T) {
	saved := time.Local
	defer func() { time.Local = saved }()
	f := newFixture(t)
	for i, zone := range []string{"Asia/Tokyo", "America/Los_Angeles"} {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Skip(err)
		}
		time.Local = loc
		f.now = time.Unix(1797084300+int64(i), 0).In(loc)
		tok := f.token(allowedKeyHex, func(m *proto.Message) { m.Nonce = strings.Repeat("c", 63) + string(rune('0'+i)) })
		if code, stderr := f.verify(tok); code != exitOK {
			t.Fatalf("%s: %s", zone, stderr)
		}
	}
}

func TestCheckConfig(t *testing.T) {
	f := newFixture(t)
	var out, errb bytes.Buffer
	if code := run(f.env(), []string{"--config", f.cfgPath, "check-config"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), f.hostFP) {
		t.Fatalf("stdout = %s", out.String())
	}
	must(t, os.WriteFile(f.cfgPath, []byte("server_names = a\nbogus = 1\n"), 0o644))
	errb.Reset()
	if code := run(f.env(), []string{"--config", f.cfgPath, "check-config"}, nil, &out, &errb); code == exitOK {
		t.Fatal("bad config accepted")
	}
	if !strings.Contains(errb.String(), "unknown key") {
		t.Fatalf("stderr = %s", errb.String())
	}
}

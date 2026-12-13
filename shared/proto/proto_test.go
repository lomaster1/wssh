package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lomaster1/wssh/shared/chains/solana"
)

type vectorFile struct {
	Account string `json:"account"`
	Valid   []struct {
		Name          string `json:"name"`
		Flow          string `json:"flow"`
		Server        string `json:"server"`
		Host          string `json:"host"`
		User          string `json:"user"`
		TS            int64  `json:"ts"`
		TSString      string `json:"ts_string"`
		Nonce         string `json:"nonce"`
		Message       string `json:"message"`
		MessageB64URL string `json:"message_b64url"`
		Prompt        string `json:"prompt"`
		Signature     string `json:"signature"`
		Token         string `json:"token"`
		Response      string `json:"response"`
	} `json:"valid"`
	InvalidMessages  []invalid `json:"invalid_messages"`
	InvalidTimes     []invalid `json:"invalid_times"`
	InvalidTokens    []invalid `json:"invalid_tokens"`
	InvalidResponses []invalid `json:"invalid_responses"`
	InvalidPrompts   []invalid `json:"invalid_prompts"`
}

type invalid struct {
	Name  string `json:"name"`
	Input string `json:"input"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	if len(vf.Valid) == 0 {
		t.Fatal("no vectors")
	}
	return vf
}

func TestValidVectors(t *testing.T) {
	vf := loadVectors(t)
	acct := strings.TrimPrefix(vf.Account, "eip155:")
	for _, v := range vf.Valid {
		t.Run(v.Name, func(t *testing.T) {
			m := Message{Flow: Flow(v.Flow), Server: v.Server, Host: v.Host, User: v.User, TS: v.TS, Nonce: v.Nonce}
			b, err := m.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != v.Message {
				t.Fatalf("Marshal mismatch:\n%s\nwant:\n%s", b, v.Message)
			}
			parsed, err := ParseMessage([]byte(v.Message))
			if err != nil || parsed != m {
				t.Fatalf("ParseMessage = %+v, %v", parsed, err)
			}
			if FormatTime(v.TS) != v.TSString {
				t.Fatalf("FormatTime = %s, want %s", FormatTime(v.TS), v.TSString)
			}
			if ts, err := ParseTime(v.TSString); err != nil || ts != v.TS {
				t.Fatalf("ParseTime = %d, %v", ts, err)
			}
			if EncodeChallenge(b) != v.MessageB64URL {
				t.Fatal("base64url mismatch")
			}
			if dec, err := DecodeChallenge(v.MessageB64URL); err != nil || string(dec) != v.Message {
				t.Fatalf("DecodeChallenge: %v", err)
			}

			switch m.Flow {
			case FlowClient:
				tok, err := ParseToken(v.Token)
				if err != nil {
					t.Fatal(err)
				}
				want := Token{Namespace: "eip155", Account: acct, Server: v.Server, TS: v.TS, Nonce: v.Nonce, Signature: v.Signature}
				if tok != want || tok.String() != v.Token {
					t.Fatalf("token = %+v", tok)
				}
				if tok.Message(v.Host, v.User) != m {
					t.Fatal("Token.Message does not rebuild the signed message")
				}
			case FlowServer:
				p, err := ChallengePrompt(b)
				if err != nil || p != v.Prompt {
					t.Fatalf("ChallengePrompt = %q, %v", p, err)
				}
				if len(p) > MaxPromptLen {
					t.Fatalf("prompt is %d bytes", len(p))
				}
				for _, shown := range []string{p, "(deploy@prod-1) " + p, strings.TrimRight(p, " ")} {
					got, err := ExtractChallenge(shown)
					if err != nil || string(got) != v.Message {
						t.Fatalf("ExtractChallenge(%q): %v", shown, err)
					}
				}
				r, err := ParseResponse(v.Response)
				want := Response{Namespace: "eip155", Account: acct, Signature: v.Signature}
				if err != nil || r != want || r.String() != v.Response {
					t.Fatalf("response = %+v, %v", r, err)
				}
			}
		})
	}
}

func TestInvalidVectors(t *testing.T) {
	vf := loadVectors(t)
	for _, v := range vf.InvalidMessages {
		if _, err := ParseMessage([]byte(v.Input)); !errors.Is(err, ErrMessage) {
			t.Errorf("message %q: err = %v", v.Name, err)
		}
	}
	for _, v := range vf.InvalidTimes {
		if _, err := ParseTime(v.Input); !errors.Is(err, ErrTime) {
			t.Errorf("time %q: err = %v", v.Name, err)
		}
	}
	for _, v := range vf.InvalidTokens {
		if _, err := ParseToken(v.Input); !errors.Is(err, ErrToken) {
			t.Errorf("token %q: err = %v", v.Name, err)
		}
	}
	for _, v := range vf.InvalidResponses {
		if _, err := ParseResponse(v.Input); !errors.Is(err, ErrResponse) {
			t.Errorf("response %q: err = %v", v.Name, err)
		}
	}
	for _, v := range vf.InvalidPrompts {
		if _, err := ExtractChallenge(v.Input); err == nil {
			t.Errorf("prompt %q accepted", v.Name)
		}
	}
}

func TestUnsupportedNamespaceIsDistinct(t *testing.T) {
	vf := loadVectors(t)
	tok := strings.Replace(vf.Valid[1].Token, "v1:eip155:", "v1:cosmos:", 1)
	if _, err := ParseToken(tok); !errors.Is(err, ErrUnsupportedNamespace) {
		t.Fatalf("err = %v", err)
	}
}

func TestNoChallenge(t *testing.T) {
	if _, err := ExtractChallenge("Password: "); !errors.Is(err, ErrNoChallenge) {
		t.Fatalf("err = %v", err)
	}
}

// The time format must not depend on the process time zone.
func TestTimeIgnoresLocalZone(t *testing.T) {
	saved := time.Local
	defer func() { time.Local = saved }()
	for _, zone := range []string{"Asia/Tokyo", "America/Los_Angeles", "UTC"} {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Skipf("no tzdata: %v", err)
		}
		time.Local = loc
		if got := FormatTime(1797084300); got != "2026-12-12T14:05:00Z" {
			t.Fatalf("%s: FormatTime = %s", zone, got)
		}
		if ts, err := ParseTime("2026-12-12T14:05:00Z"); err != nil || ts != 1797084300 {
			t.Fatalf("%s: ParseTime = %d, %v", zone, ts, err)
		}
	}
}

func TestTimeRoundTrip(t *testing.T) {
	for _, ts := range []int64{0, 1, 59, 951782400, 1797084300, 4102444799, MaxUnix} {
		s := FormatTime(ts)
		if len(s) != 20 {
			t.Fatalf("FormatTime(%d) = %q", ts, s)
		}
		back, err := ParseTime(s)
		if err != nil || back != ts {
			t.Fatalf("round trip %d -> %s -> %d, %v", ts, s, back, err)
		}
	}
}

func TestMaxMessageFitsPrompt(t *testing.T) {
	// The longest possible message and its prompt must fit the PAM limits.
	m := Message{
		Flow: FlowServer, Server: strings.Repeat("a", 64),
		Host: "SHA256:2fl1x8+ACfUB2UA3eV5mXLJY5Wr04K93N7nH6iN4OoY",
		User: "_" + strings.Repeat("z", 31), TS: MaxUnix, Nonce: strings.Repeat("f", 64),
	}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	p, err := ChallengePrompt(b)
	if err != nil || len(p) > MaxPromptLen {
		t.Fatalf("prompt %d bytes, %v", len(p), err)
	}
}

func FuzzParseMessage(f *testing.F) {
	f.Add([]byte(Header + "\n" + Warning + "\nflow: server\nserver: a\nhost: SHA256:2fl1x8+ACfUB2UA3eV5mXLJY5Wr04K93N7nH6iN4OoY\nuser: a\nts: 2026-12-12T14:05:00Z\nnonce: " + strings.Repeat("0", 64)))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseMessage(b)
		if err != nil {
			return
		}
		again, err := m.Marshal()
		if err != nil || string(again) != string(b) {
			t.Fatalf("accepted non-canonical message")
		}
	})
}

func FuzzParseToken(f *testing.F) {
	f.Add("v1:eip155:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266:prod-1:1797084300:" + strings.Repeat("0", 64) + ":0x" + strings.Repeat("ab", 65))
	f.Fuzz(func(t *testing.T, s string) {
		tok, err := ParseToken(s)
		if err != nil {
			return
		}
		if tok.String() != s {
			t.Fatalf("accepted non-canonical token %q", s)
		}
	})
}

func FuzzParseResponse(f *testing.F) {
	f.Add("v1:eip155:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266:0x" + strings.Repeat("ab", 65))
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseResponse(s)
		if err != nil {
			return
		}
		if r.String() != s {
			t.Fatalf("accepted non-canonical response %q", s)
		}
	})
}

func FuzzExtractChallenge(f *testing.F) {
	f.Add(ChallengeMarker + "d3NzaA" + PromptSuffix)
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ExtractChallenge(s) // must not panic
	})
}

func TestNormalizeUser(t *testing.T) {
	for in, want := range map[string]string{"deploy": "deploy", "Deploy": "deploy", "_svc.x-1": "_svc.x-1"} {
		if got, ok := NormalizeUser(in); !ok || got != want {
			t.Errorf("NormalizeUser(%q) = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "1abc", "a b", "ä", strings.Repeat("a", 33)} {
		if _, ok := NormalizeUser(in); ok {
			t.Errorf("NormalizeUser(%q) accepted", in)
		}
	}
}

func TestSolanaCredentials(t *testing.T) {
	const acct = "7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv"
	sig := solana.EncodeBase58(bytes.Repeat([]byte{7}, 64))
	nonce := strings.Repeat("ab", 32)
	tok := "v1:solana:" + acct + ":prod-1:1797084300:" + nonce + ":" + sig
	got, err := ParseToken(tok)
	if err != nil || got.Account != acct || got.Signature != sig || got.String() != tok {
		t.Fatalf("%+v %v", got, err)
	}
	if r, err := ParseResponse("v1:solana:" + acct + ":" + sig); err != nil || r.Namespace != "solana" {
		t.Fatalf("%+v %v", r, err)
	}
	for _, bad := range []string{
		"v1:solana:" + acct + ":" + solana.EncodeBase58(make([]byte, 63)), // short signature
		"v1:solana:" + acct + ":0x" + strings.Repeat("ab", 64),            // hex signature
		"v1:solana:" + strings.Repeat("z", 44) + ":" + sig,                // more than 32 bytes
		"v1:solana:11111111111111111111111111111111:" + sig,               // small-order key
		"v1:solana:" + acct + ":" + sig + ":extra",                        // extra is for NEAR
	} {
		if _, err := ParseResponse(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestNEARCredentials(t *testing.T) {
	const key = "7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv"
	sig := solana.EncodeBase58(bytes.Repeat([]byte{7}, 64))
	tok := "v1:near:alice.near:prod-1:1797084300:" + strings.Repeat("ab", 32) + ":" + sig + ":" + key
	got, err := ParseToken(tok)
	if err != nil || got.Extra != key || got.Account != "alice.near" || got.String() != tok {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ParseResponse("v1:near:bob_smith.near:" + sig + ":" + key); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"v1:near:alice.near:" + sig,                                       // no key
		"v1:near:alice.near:" + sig + ":ed25519",                          // not a key
		"v1:near:Alice.near:" + sig + ":" + key,                           // not an account ID
		"v1:near:alice.near:" + sig + ":11111111111111111111111111111111", // small-order key
		"v1:solana:" + key + ":" + sig + ":" + key,                        // key only for NEAR
	} {
		if _, err := ParseResponse(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

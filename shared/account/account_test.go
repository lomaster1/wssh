package account

import (
	"errors"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	cases := []struct {
		in   string
		want string
		err  error
	}{
		{"eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83", "eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83", nil},
		{"eip155:0x9B2055D370F73EC7D8A03E965129118DC8F5BF83", "eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83", nil},
		{"eip155:0X9b2055d370f73ec7d8a03e965129118dc8f5bf83", "", ErrInvalidAccount},
		{"eip155:9b2055d370f73ec7d8a03e965129118dc8f5bf83", "", ErrInvalidAccount},
		{"eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf8", "", ErrInvalidAccount},
		{"eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf833", "", ErrInvalidAccount},
		{"eip155:0xzz2055d370f73ec7d8a03e965129118dc8f5bf83", "", ErrInvalidAccount},
		{"cosmos:cosmos1abc", "", ErrUnsupportedNamespace},
		{"near:alice.near", "near:alice.near", nil},
		{"near:bob_smith.near", "near:bob_smith.near", nil},
		{"near:Alice.near", "", ErrInvalidAccount},
		{"solana:7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv", "solana:7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv", nil},
		{"solana:" + strings.Repeat("z", 44), "", ErrInvalidAccount},                   // more than 32 bytes
		{"solana:7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAa", "", ErrInvalidAccount},   // too short
		{"solana:0S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv", "", ErrInvalidAccount}, // 0 is not base58
		{"solana:11111111111111111111111111111111", "", ErrInvalidAccount},             // small order
		{"EIP155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83", "", ErrSyntax},
		{"eip155", "", ErrSyntax},
		{"eip155:", "", ErrSyntax},
		{":0x9b2055d370f73ec7d8a03e965129118dc8f5bf83", "", ErrSyntax},
		{"eip155:0x9b20 55d370f73ec7d8a03e965129118dc8f5bf83", "", ErrSyntax},
		{"eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83;rm", "", ErrSyntax},
		{"eip155:1:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83", "", ErrSyntax},
	}
	for _, c := range cases {
		id, err := Parse(c.in)
		if c.err != nil {
			if !errors.Is(err, c.err) {
				t.Errorf("Parse(%q) err = %v, want %v", c.in, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("Parse(%q) unexpected error %v", c.in, err)
			continue
		}
		if id.String() != c.want {
			t.Errorf("Parse(%q) = %q, want %q", c.in, id, c.want)
		}
	}
}

func TestIsCanonical(t *testing.T) {
	if !IsCanonical("eip155", "0x9b2055d370f73ec7d8a03e965129118dc8f5bf83") {
		t.Error("lowercase address should be canonical")
	}
	if IsCanonical("eip155", "0x9B2055d370f73ec7d8a03e965129118dc8f5bf83") {
		t.Error("mixed-case address must not be canonical")
	}
}

func FuzzParse(f *testing.F) {
	f.Add("eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83")
	f.Add("solana:abc")
	f.Add("solana:7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv")
	f.Add("near:alice.near")
	f.Add("cosmos:cosmos1abc")
	f.Fuzz(func(t *testing.T, s string) {
		id, err := Parse(s)
		if err != nil {
			return
		}
		again, err := Parse(id.String())
		if err != nil || again != id {
			t.Fatalf("normalized form %q does not round-trip: %v", id, err)
		}
	})
}

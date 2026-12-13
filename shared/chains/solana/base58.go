package solana

import (
	"errors"
	"math/big"
)

const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var (
	radix  = big.NewInt(58)
	digits [256]int8
)

func init() {
	for i := range digits {
		digits[i] = -1
	}
	for i := 0; i < len(alphabet); i++ {
		digits[alphabet[i]] = int8(i)
	}
}

// ErrBase58 means a string is not base58 (Bitcoin alphabet).
var ErrBase58 = errors.New("solana: malformed base58")

// EncodeBase58 encodes b with the Bitcoin alphabet; each leading zero byte
// becomes a '1'.
func EncodeBase58(b []byte) string {
	n := new(big.Int).SetBytes(b)
	mod := new(big.Int)
	var out []byte
	for n.Sign() > 0 {
		n.DivMod(n, radix, mod)
		out = append(out, alphabet[mod.Int64()])
	}
	for _, c := range b {
		if c != 0 {
			break
		}
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// DecodeBase58 decodes s. Base58 with the leading-'1' rule is a bijection
// between strings and byte strings, so EncodeBase58(DecodeBase58(s)) == s.
// Inputs longer than maxLen characters are rejected before any arithmetic.
func DecodeBase58(s string, maxLen int) ([]byte, error) {
	if s == "" || len(s) > maxLen {
		return nil, ErrBase58
	}
	n := new(big.Int)
	zeros := 0
	leading := true
	for i := 0; i < len(s); i++ {
		d := digits[s[i]]
		if d < 0 {
			return nil, ErrBase58
		}
		if leading && d == 0 {
			zeros++
			continue
		}
		leading = false
		n.Mul(n, radix)
		n.Add(n, big.NewInt(int64(d)))
	}
	return append(make([]byte, zeros), n.Bytes()...), nil
}

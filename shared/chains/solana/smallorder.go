package solana

import "math/big"

// Small-order check for ed25519 public keys, in plain math/big (the server
// may depend only on the standard library, x/crypto and secp256k1, and
// neither exposes curve arithmetic).
//
// crypto/ed25519.Verify is cofactorless and accepts any public key that
// decodes to a curve point. For a key of small order (at most 8) a signature
// with S = 0 and a small-order R verifies for about one message in eight, so
// such a key in an allowlist would let anyone log in. Solana's
// verify_strict rejects these keys; so do we.

var (
	fieldP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	// d = -121665/121666 mod p
	curveD = func() *big.Int {
		n := new(big.Int).Neg(big.NewInt(121665))
		inv := new(big.Int).ModInverse(big.NewInt(121666), fieldP)
		return n.Mul(n, inv).Mod(n, fieldP)
	}()
	// sqrt(-1) = 2^((p-1)/4) mod p
	sqrtM1 = new(big.Int).Exp(big.NewInt(2), new(big.Int).Rsh(new(big.Int).Sub(fieldP, big.NewInt(1)), 2), fieldP)
)

type point struct{ x, y *big.Int }

func fmod(a *big.Int) *big.Int { return a.Mod(a, fieldP) }

func finv(a *big.Int) *big.Int { return new(big.Int).ModInverse(a, fieldP) }

// decodePoint decodes a 32-byte encoding (RFC 8032 5.1.3). ok is false for
// encodings that are not a point.
func decodePoint(b []byte) (point, bool) {
	if len(b) != 32 {
		return point{}, false
	}
	le := make([]byte, 32)
	for i := range le {
		le[i] = b[31-i]
	}
	sign := le[0] >> 7
	le[0] &= 0x7f
	y := new(big.Int).SetBytes(le)
	if y.Cmp(fieldP) >= 0 {
		return point{}, false
	}
	// x^2 = (y^2 - 1) / (d y^2 + 1)
	y2 := fmod(new(big.Int).Mul(y, y))
	u := fmod(new(big.Int).Sub(y2, big.NewInt(1)))
	v := fmod(new(big.Int).Add(new(big.Int).Mul(curveD, y2), big.NewInt(1)))
	inv := finv(v)
	if inv == nil {
		return point{}, false
	}
	x2 := fmod(new(big.Int).Mul(u, inv))
	// candidate x = x2^((p+3)/8)
	e := new(big.Int).Rsh(new(big.Int).Add(fieldP, big.NewInt(3)), 3)
	x := new(big.Int).Exp(x2, e, fieldP)
	if fmod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
		x = fmod(x.Mul(x, sqrtM1))
		if fmod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
			return point{}, false
		}
	}
	if x.Sign() == 0 && sign == 1 {
		return point{}, false
	}
	if uint8(x.Bit(0)) != sign {
		x = fmod(x.Neg(x))
	}
	return point{x, y}, true
}

// add is the complete twisted Edwards addition for a = -1.
func add(p, q point) point {
	x1y2 := new(big.Int).Mul(p.x, q.y)
	y1x2 := new(big.Int).Mul(p.y, q.x)
	y1y2 := new(big.Int).Mul(p.y, q.y)
	x1x2 := new(big.Int).Mul(p.x, q.x)
	dxy := fmod(new(big.Int).Mul(curveD, fmod(new(big.Int).Mul(x1x2, y1y2))))
	one := big.NewInt(1)
	x3 := fmod(new(big.Int).Mul(fmod(x1y2.Add(x1y2, y1x2)), finv(fmod(new(big.Int).Add(one, dxy)))))
	y3 := fmod(new(big.Int).Mul(fmod(y1y2.Add(y1y2, x1x2)), finv(fmod(new(big.Int).Sub(one, dxy)))))
	return point{x3, y3}
}

// smallOrder reports whether the encoded point has order dividing 8, or is
// not a point at all.
func smallOrder(b []byte) bool {
	p, ok := decodePoint(b)
	if !ok {
		return true
	}
	for range 3 {
		p = add(p, p)
	}
	return p.x.Sign() == 0 && p.y.Cmp(big.NewInt(1)) == 0
}

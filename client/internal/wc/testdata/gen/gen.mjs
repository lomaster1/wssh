// Generates ../vectors.json with the official WalletConnect JS packages, so
// the Go implementation in client/internal/wc is checked against the
// reference behaviour. Dev-time only; nothing here is shipped.
//
//   cd client/internal/wc/testdata/gen && npm ci --ignore-scripts && node gen.mjs
//
// Versions are pinned in package.json (@walletconnect/utils 2.21.0 is
// Apache-2.0, @walletconnect/relay-auth 1.1.0 is MIT).
import { writeFileSync } from "node:fs";
import { x25519 } from "@noble/curves/ed25519";
import { deriveSymKey, hashKey, encrypt, decrypt, formatUri } from "@walletconnect/utils";
import { generateKeyPair as edKeyPair, signJWT } from "@walletconnect/relay-auth";

const hex = (b) => Buffer.from(b).toString("hex");
const fixed = (byte) => hex(new Uint8Array(32).fill(byte));

// X25519 + HKDF session key and topic.
const privA = fixed(0x11);
const privB = fixed(0x22);
const pubA = hex(x25519.getPublicKey(Buffer.from(privA, "hex")));
const pubB = hex(x25519.getPublicKey(Buffer.from(privB, "hex")));
const symKey = deriveSymKey(privA, pubB);
if (symKey !== deriveSymKey(privB, pubA)) throw new Error("ECDH mismatch");

// Envelopes with fixed IVs.
const message = JSON.stringify({ id: 1700000000000000, jsonrpc: "2.0", method: "wc_sessionPing", params: {} });
const iv = "000102030405060708090a0b";
const type0 = encrypt({ message, symKey, iv });
const type1 = encrypt({ message, symKey, iv, type: 1, senderPublicKey: pubA });
if (decrypt({ symKey, encoded: type0 }) !== message) throw new Error("type 0 round trip");

// Pairing URI.
const pairingSymKey = fixed(0x33);
const uri = formatUri({
  protocol: "wc",
  version: 2,
  topic: hashKey(pairingSymKey),
  symKey: pairingSymKey,
  relay: { protocol: "irn" },
  expiryTimestamp: 1700000300,
});

// Relay auth JWT from a fixed ed25519 seed.
const seed = new Uint8Array(32).fill(0x44);
const kp = edKeyPair(seed);
const jwt = await signJWT(fixed(0x55), "wss://relay.walletconnect.org", 86400, kp, 1700000000);

const vectors = {
  generator: "client/internal/wc/testdata/gen/gen.mjs (@walletconnect/utils 2.21.0, @walletconnect/relay-auth 1.1.0)",
  x25519: { privA, pubA, privB, pubB, symKey, topic: hashKey(symKey) },
  envelope: { symKey, iv, message, senderPublicKey: pubA, type0, type1 },
  uri: { symKey: pairingSymKey, topic: hashKey(pairingSymKey), expiryTimestamp: 1700000300, uri },
  jwt: { seed: hex(seed), sub: fixed(0x55), aud: "wss://relay.walletconnect.org", ttl: 86400, iat: 1700000000, jwt },
};
writeFileSync(new URL("../vectors.json", import.meta.url), JSON.stringify(vectors, null, 2) + "\n");
console.log(JSON.stringify(vectors, null, 2));

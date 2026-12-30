// NUT-XX draft (cashubtc/nuts#493): request building and response checks for
// an external signer. No Vue, Quasar or store imports, so it runs under plain
// Node for tests.
import { schnorr } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";

export type SignItem = { amount: number; id: string; secret: string; C: string };

export function newRequestId(): string {
  const b = new Uint8Array(8);
  crypto.getRandomValues(b);
  return bytesToHex(b);
}

export function buildRequest(items: SignItem[], id: string) {
  return {
    v: 1,
    id,
    op: "swap",
    inputs: items.map((p) => ({
      amount: p.amount,
      id: p.id,
      secret: p.secret,
      C: p.C,
    })),
  };
}

const HEX64 = /^[0-9a-f]{64}$/i;
const HEX128 = /^[0-9a-f]{128}$/i;

// BIP-340 check of a signature over SHA256(secret), against an x-only key.
export function verifySignature(pubX: string, secret: string, sig: string): boolean {
  if (!HEX64.test(pubX) || !HEX128.test(sig)) return false;
  try {
    const digest = sha256(new TextEncoder().encode(secret));
    return schnorr.verify(hexToBytes(sig), digest, hexToBytes(pubX));
  } catch {
    return false;
  }
}

// Returns one verified signature per item, in item order, or throws.
// The echoed id only matches a response to its request. Every signature is
// verified against the secret the wallet itself holds.
export function checkResponse(
  body: any,
  id: string,
  items: SignItem[],
  expectedPub: string
): string[] {
  const fail = (m: string): never => {
    throw new Error("external signer: " + m);
  };
  if (!body || body.v !== 1) fail("unexpected response");
  if (body.id !== id && !(body.error && body.id === null)) {
    fail("response id does not match the request");
  }
  if (body.error) {
    const e = body.error;
    fail((e.code || "error") + (e.message ? ": " + e.message : ""));
  }
  const pub = String(body.pubkey || "").toLowerCase();
  if (pub !== expectedPub.toLowerCase()) fail("signed with a different key");
  const list = body.signatures;
  if (!Array.isArray(list) || list.length !== items.length) {
    fail("wrong number of signatures");
  }
  const out: string[] = items.map(() => "");
  for (const s of list) {
    const i = s && s.input;
    if (!Number.isInteger(i) || i < 0 || i >= items.length || out[i]) {
      fail("bad input index");
    }
    if (!verifySignature(pub, items[i].secret, String(s.sig))) {
      fail("signature does not verify for input " + i);
    }
    out[i] = String(s.sig).toLowerCase();
  }
  return out;
}

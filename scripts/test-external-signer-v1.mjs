// Run: node --experimental-strip-types scripts/test-external-signer-v1.mjs
import { buildRequest, checkResponse, verifySignature } from "../src/js/externalSignerV1.ts";

const pub = "ad30cd8d48e1c22486c5272a451b3ddf8d0f1d49b2ac030e7556b441e43fec47";
const secret = '["P2PK",{"nonce":"e18a30ce60e8961b1a9bfb8e54b1d7a81d574d7361b09bbe2d02afeec4c78f7e","data":"02ad30cd8d48e1c22486c5272a451b3ddf8d0f1d49b2ac030e7556b441e43fec47","tags":[]}]';
const sig = "6bfa8c005e955757bdd5af25ac2361bed8e20d201e3c9cdd5bbc39ae2ce12ec598d08652209ad83ad975db4cdf6e8924b80ea2067df98f126ee282590694e2cb";
const item = (s) => ({ amount: 8, id: "00", secret: s, C: "02" + "c".repeat(64) });
const resp = (o = {}) => ({ v: 1, id: "r1", pubkey: pub, signatures: [{ input: 0, sig }], ...o });
let pass = 0, fail = 0;
const ok = (name, c) => { c ? pass++ : fail++; console.log((c ? "PASS  " : "FAIL  ") + name); };
const throws = (name, re, f) => {
  let m = "";
  try { f(); } catch (e) { m = String(e.message); }
  ok(name, re.test(m));
};

ok("known vector verifies", verifySignature(pub, secret, sig));
ok("altered secret does not verify", !verifySignature(pub, secret.replace("e18a", "f18a"), sig));
const good = checkResponse(resp(), "r1", [item(secret)], pub);
ok("valid response accepted", good.length === 1 && good[0] === sig);
throws("id mismatch rejected (late response to a cancelled request)", /does not match/,
  () => checkResponse(resp({ id: "A" }), "B", [item(secret)], pub));
throws("other signing key rejected", /different key/,
  () => checkResponse(resp({ pubkey: "d".repeat(64) }), "r1", [item(secret)], pub));
throws("signature for another secret rejected", /does not verify/,
  () => checkResponse(resp(), "r1", [item(secret.replace("e18a", "f18a"))], pub));
throws("altered signature rejected", /does not verify/,
  () => checkResponse(resp({ signatures: [{ input: 0, sig: sig.slice(0, -1) + "0" }] }), "r1", [item(secret)], pub));
throws("missing signature rejected", /wrong number/,
  () => checkResponse(resp({ signatures: [] }), "r1", [item(secret)], pub));
throws("duplicate input index rejected", /bad input index/,
  () => checkResponse(resp({ signatures: [{ input: 0, sig }, { input: 0, sig }] }), "r1", [item(secret), item(secret)], pub));
throws("cancelled error reported", /cancelled/,
  () => checkResponse({ v: 1, id: "r1", error: { code: "cancelled", message: "m" } }, "r1", [item(secret)], pub));
throws("error with null id reported", /malformed/,
  () => checkResponse({ v: 1, id: null, error: { code: "malformed", message: "m" } }, "r1", [item(secret)], pub));
const rq = buildRequest([item(secret)], "r1");
ok("request shape", rq.v === 1 && rq.id === "r1" && rq.op === "swap" && rq.inputs.length === 1 && rq.inputs[0].secret === secret);
console.log("\nPASS " + pass + "  FAIL " + fail);
process.exit(fail ? 1 : 0);

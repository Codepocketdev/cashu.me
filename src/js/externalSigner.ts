import { getEncodedToken } from "@cashu/cashu-ts";
import token from "src/js/token";
import { useP2PKStore } from "stores/p2pk";
import {
  buildRequest,
  checkResponse,
  newRequestId,
  verifySignature,
} from "src/js/externalSignerV1";
import type { SignItem } from "src/js/externalSignerV1";

const xOnly = (k: unknown) =>
  typeof k === "string" && /^0[23][0-9a-f]{64}$/i.test(k)
    ? k.slice(2).toLowerCase()
    : "";

// Keys named by a P2PK secret (data + pubkeys tag) and how many must sign.
// Returns null for anything the external signer should not handle.
function lockInfo(secret: string) {
  try {
    const s = JSON.parse(secret);
    if (s[0] !== "P2PK" || !s[1] || typeof s[1].data !== "string") return null;
    const tags: string[][] = s[1].tags || [];
    const flag = tags.find((t) => t[0] === "sigflag");
    if (flag && flag[1] !== "SIG_INPUTS") return null;
    const pubkeys = tags.find((t) => t[0] === "pubkeys");
    const nSigs = tags.find((t) => t[0] === "n_sigs");
    return {
      keys: [s[1].data, ...(pubkeys ? pubkeys.slice(1) : [])],
      need: nSigs ? parseInt(nSigs[1], 10) || 1 : 1,
    };
  } catch {
    return null;
  }
}

// NUT-XX draft format: one request for all proofs. Returns null if the signer
// has no /v1/sign (an older signer), so the caller can fall back.
async function requestSignatures(
  url: string,
  items: SignItem[],
  expectedPub: string
): Promise<string[] | null> {
  const id = newRequestId();
  const res = await fetch(url + "/v1/sign", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(buildRequest(items, id)),
  });
  if (res.status === 404) return null;
  const body = await res.json().catch(() => null);
  return checkResponse(body, id, items, expectedPub);
}

// Older signers: one secret per request, no id. Still verified.
async function requestSignatureLegacy(
  url: string,
  secret: string,
  expectedPub: string
): Promise<string> {
  const res = await fetch(url + "/sign", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ secret }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.signature) {
    throw new Error("external signer: " + (body.error || res.status));
  }
  if (!verifySignature(expectedPub, secret, String(body.signature))) {
    throw new Error("external signer: signature does not verify");
  }
  return String(body.signature).toLowerCase();
}

function existingSignatures(witness: unknown): string[] {
  try {
    const w = typeof witness === "string" ? JSON.parse(witness) : witness;
    return Array.isArray((w as any)?.signatures) ? (w as any).signatures : [];
  } catch {
    return [];
  }
}

// For every proof whose lock names the external signer's key, ask the signer
// (the device shows each secret and waits for a button press), verify the
// signatures, and put them in the proofs' witnesses. Returns the re-encoded token.
export async function addExternalSignatures(encoded: string): Promise<string> {
  const p2pk = useP2PKStore();
  if (!p2pk.externalSignerPubkey) return encoded;
  const tokenJson: any = await token.decodeFull(encoded);
  if (!tokenJson) return encoded;
  const proofs: any[] = token.getProofs(tokenJson);
  const todo: { proof: any; item: SignItem }[] = [];
  for (const proof of proofs) {
    const info = lockInfo(proof.secret);
    if (!info || !info.keys.some((k) => p2pk.isExternalKey(k))) continue;
    const owned = info.keys.filter((k) =>
      p2pk.p2pkKeys.some((m) => xOnly(m.publicKey) === xOnly(k))
    ).length;
    if (owned >= info.need) continue; // software keys alone are enough
    todo.push({
      proof,
      item: {
        amount: proof.amount,
        id: proof.id,
        secret: proof.secret,
        C: proof.C || "",
      },
    });
  }
  if (!todo.length) return encoded;
  const pub = xOnly(p2pk.externalSignerPubkey);
  const items = todo.map((t) => t.item);
  let sigs = await requestSignatures(p2pk.externalSignerUrl, items, pub);
  if (!sigs) {
    sigs = [];
    for (const it of items) {
      sigs.push(await requestSignatureLegacy(p2pk.externalSignerUrl, it.secret, pub));
    }
  }
  todo.forEach((t, i) => {
    t.proof.witness = {
      signatures: [...existingSignatures(t.proof.witness), (sigs as string[])[i]],
    };
  });
  return getEncodedToken({ ...tokenJson, proofs });
}

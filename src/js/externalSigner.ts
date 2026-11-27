import { getEncodedToken } from "@cashu/cashu-ts";
import token from "src/js/token";
import { useP2PKStore } from "stores/p2pk";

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

async function requestSignature(url: string, secret: string): Promise<string> {
  const res = await fetch(url + "/sign", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ secret }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.signature) {
    throw new Error("external signer: " + (body.error || res.status));
  }
  return body.signature;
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
// (the device shows the secret and waits for a button press) and put the
// signature in the proof's witness. Returns the re-encoded token.
export async function addExternalSignatures(encoded: string): Promise<string> {
  const p2pk = useP2PKStore();
  if (!p2pk.externalSignerPubkey) return encoded;
  const tokenJson: any = await token.decodeFull(encoded);
  if (!tokenJson) return encoded;
  const proofs: any[] = token.getProofs(tokenJson);
  let changed = false;
  for (const proof of proofs) {
    const info = lockInfo(proof.secret);
    if (!info || !info.keys.some((k) => p2pk.isExternalKey(k))) continue;
    const owned = info.keys.filter((k) =>
      p2pk.p2pkKeys.some((m) => xOnly(m.publicKey) === xOnly(k))
    ).length;
    if (owned >= info.need) continue; // software keys alone are enough
    const signature = await requestSignature(
      p2pk.externalSignerUrl,
      proof.secret
    );
    proof.witness = {
      signatures: [...existingSignatures(proof.witness), signature],
    };
    changed = true;
  }
  if (!changed) return encoded;
  return getEncodedToken({ ...tokenJson, proofs });
}

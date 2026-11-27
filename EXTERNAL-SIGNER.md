# External signer hook (lab prototype)

Lets this wallet's P2PK receive path ask an external signer for signatures
instead of holding a private key. The signer used in testing is a patched
Trezor Model One behind a small local service.

**Lab experiment. Do not use with real funds.** Independent project, not
affiliated with cashu.me, SatoshiLabs or Trezor, and not proposed upstream.

## Tested (27 November 2026)
- Local Nutshell 0.18.2 test mint, fake funds, Chrome on a PC.
- One 2-of-3 lock: device key as `data`, the wallet's key plus a throwaway
  key in `pubkeys`, `n_sigs` 2. The device showed "Needs 2 of 3 keys" and
  signed after a button press. The wallet received 7 sat (fee 1).

## Not tested
Real mints, tokens with several proofs, a lock to the device key alone,
the device key in `pubkeys`, cancelling on the device, other browsers,
SIG_ALL.

## What changed
- `src/js/externalSigner.ts`: asks the signer for each proof whose lock
  names the signer's key and puts the signature in the proof's witness.
- `src/stores/p2pk.ts`: opt-in setting; the signer's key counts as ours.
- `src/stores/wallet.ts`, `src/stores/receiveTokensStore.ts`: call the above
  before `receive`.

Opt-in: set `localStorage "cashu.p2pk.externalSignerUrl"` to the service
URL (for example `http://127.0.0.1:8765`) and reload. The service is not in
this repository; it is part of the author's lab work and not yet published.

## Limits
- Only the secret is signed (SIG_INPUTS). The device cannot show an amount
  or recipient, so a hostile page or PC could redirect the money after the
  button press. Locks with another sigflag are skipped.
- The signer is an HTTP service on 127.0.0.1 that accepts only listed origins.
- If a lock names the device before the wallet's own key, the wallet's key
  may not be found.
- Not reviewed by anyone else.

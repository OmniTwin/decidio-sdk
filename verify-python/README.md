# decidio-verify

**Standalone verifier for Decidio Authority Receipts, in Python.** Check a sealed receipt's signature, content binding and
chain order **offline**: no Decidio account, no network, no DID resolver. A record you can only verify with the vendor's
software isn't really owned; this package is what makes "the customer owns the record" true. It is the Python twin of
[`@decidio/verify`](https://www.npmjs.com/package/@decidio/verify) on npm, and both give the same verdict on the same file.

```bash
pip install decidio-verify

# A receipt from Decidio's hosted service: no flag needed - the trust anchor is built in.
decidio-verify receipt.json
decidio-verify r1.json r2.json r3.json        # each + the chain order (one issuer end to end)

# Any other issuer (a self-hosted Decidio): pin its DID yourself - take it from that host's
# <api>/api/did, never from the receipt. An explicit --issuer always wins over the built-in anchor.
decidio-verify --issuer did:key:z6Mk… receipt.json

# A structural check only is a named choice, and its verdict carries the UNPINNED warning:
decidio-verify --allow-unpinned receipt.json
```

`python -m decidio_verify` is the same command. The Decidio SDK (`pip install decidio`) depends on this package and runs
the same code as `python -m decidio verify` and `python -m decidio.verify`.

**Every run prints its trust anchor first**: the issuer the verdict is pinned to, and where that came from (`--issuer`, or
`built in: Decidio production, decidio-prod-api.onrender.com`). The built-in list (`KNOWN_ISSUERS`) holds Decidio's own
deployments, each published at its host's `/api/did`: production,
`did:key:z6MkpBwpAT98VAqg2UpiSGJZieg7DGQpoNkdioDUEo4kQXnJ` (https://decidio-prod-api.onrender.com/api/did), and staging
(the lab), `did:key:z6MkmLGeR5NjJ87a1yU5ygqju49CtnUrt38esqM54Y9tXnKq` (https://decidio-api.onrender.com/api/did). The
receipt's own issuer field only picks between them; the signature must then match. A receipt naming any other issuer is
refused (exit 2) until you pin one: its `issuer` field is a claim, never a trust anchor.

```python
from decidio_verify import verify_receipt, verify_chain

r = verify_receipt(vc, "did:key:z6Mk…")   # {"valid", "issuer", "content_bound", "record_id", "reason"?, ...}
c = verify_chain([vc1, vc2, vc3], "did:key:z6Mk…")   # {"valid", "length", "anchor"?, "reason"?}
```

Pass the expected issuer: without it, `valid` only proves the file agrees with itself, and any keyholder could have
issued it.

## What it checks
1. **Issuer**: the DID is an Ed25519 `did:key` and, when pinned, the one you expected.
2. **Content binding**: re-derives `sha256((prevHash or "") + recordCanonical)` and requires it to equal the signed
   `contentHash`, so "the content was changed" is reported apart from "the signature is broken".
3. **Signature**: a W3C Data Integrity proof (`DataIntegrityProof`, cryptosuite `eddsa-jcs-2022`, Ed25519) over the
   whole receipt and its proof options, per [Data Integrity EdDSA Cryptosuites v1.0](https://www.w3.org/TR/vc-di-eddsa/).
   It needs only SHA-256, Ed25519, base58 and RFC 8785 (JCS, `decidio_verify.jcs`).
4. **Chain** (`verify_chain`): each receipt's `prevHash` links to the prior `contentHash`, and every receipt verifies.

**What VALID proves:** the claims in the record were sealed by that issuer and none has changed since. The signature
covers the record's canonical form, so reformatting the file still verifies. **What it does not prove:** that the
approved action ran (execution is confirmed after the seal), or that the record was not later superseded or revoked;
that status needs the issuer.

Exit codes: `0` all verified, `1` verification failed or a file was unreadable, `2` a usage error or no trust anchor.

Not in this package yet: the npm verifier's policy-check and bound-request proofs (`verifyCheckEntry`,
`verifyCheckComplete`, `verifyBoundRequest`). Use `@decidio/verify` for those.

## Licence
Apache-2.0 (see `LICENSE` and `NOTICE`). Anyone may check a receipt. "Decidio" is a trademark of OmniTwin
Technologies Inc.

The receipt format: https://decidioai.com/receipt-spec/

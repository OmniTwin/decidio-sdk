"""decidio-verify — the standalone, offline verifier for Decidio Authority Receipts.

    from decidio_verify import verify_receipt, verify_chain
    r = verify_receipt(vc, expected_issuer)   # {"valid", "issuer", "content_bound", "record_id", "reason"?, ...}

    $ decidio-verify receipt.json             # or: python -m decidio_verify receipt.json

The Python twin of @decidio/verify (npm). A receipt is a W3C Verifiable Credential secured with an
eddsa-jcs-2022 Data Integrity proof; checking it needs SHA-256, Ed25519, base58 and RFC 8785 (JCS), and
nothing from Decidio: no account, no network, no DID resolver. The Decidio SDK (`pip install decidio`)
depends on this package and runs the same code as `python -m decidio verify`.
"""
from .jcs import jcs_bytes, jcs_canonicalize
from .verify import (
    CRYPTOSUITE,
    KNOWN_ISSUERS,
    built_in_anchor,
    pin_required_message,
    read_record_kind,
    read_sealed_state,
    verify_chain,
    verify_receipt,
)

__all__ = [
    "verify_receipt", "verify_chain", "read_record_kind", "read_sealed_state", "CRYPTOSUITE",
    "KNOWN_ISSUERS", "built_in_anchor", "pin_required_message",
    "jcs_bytes", "jcs_canonicalize",
]
__version__ = "0.25.0"

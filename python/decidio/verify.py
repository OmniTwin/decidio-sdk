"""The open receipt verifier, from the Apache-2.0 package `decidio-verify` (import `decidio_verify`).

This module IS `decidio_verify.verify` - the same object, not a copy - so `from decidio import verify`,
`from decidio.verify import verify_receipt` and `python -m decidio.verify` run exactly the code that
package ships. The SDK pins it to its own version.

    python -m decidio.verify [--issuer <did:key>] receipt.json [more.json ...]
"""
import sys as _sys

from decidio_verify import verify as _impl
from decidio_verify.verify import (
    CRYPTOSUITE as CRYPTOSUITE,
    KNOWN_ISSUERS as KNOWN_ISSUERS,
    USAGE as USAGE,
    built_in_anchor as built_in_anchor,
    help_text as help_text,
    main as main,
    pin_required_message as pin_required_message,
    read_record_kind as read_record_kind,
    read_sealed_state as read_sealed_state,
    run as run,
    verify_chain as verify_chain,
    verify_receipt as verify_receipt,
)

if __name__ == "__main__":
    _impl.utf8_streams()
    raise SystemExit(_impl.main(None, "python -m decidio.verify"))
else:
    _sys.modules[__name__] = _impl

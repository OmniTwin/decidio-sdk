"""RFC 8785 (JCS), from the Apache-2.0 package `decidio-verify`: this module IS `decidio_verify.jcs`, the one
canonicaliser both the verifier and this SDK's signing path use."""
import sys as _sys

from decidio_verify import jcs as _impl
from decidio_verify.jcs import jcs_bytes as jcs_bytes, jcs_canonicalize as jcs_canonicalize

_sys.modules[__name__] = _impl

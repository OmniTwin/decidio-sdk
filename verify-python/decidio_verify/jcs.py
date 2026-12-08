"""JSON Canonicalization Scheme (RFC 8785), byte-identical to the canonical form Decidio signs.

A receipt's signature covers the RFC 8785 form of the receipt, so a verifier must reproduce exactly the bytes the issuer
hashed: one byte of difference and a genuine receipt fails. Standard library only.

RFC 8785, rule by rule:
 §3.2.1 whitespace   - none emitted anywhere.
 §3.2.2 literals     - null/true/false verbatim (not Python's None/True/False).
 §3.2.2.3 numbers    - ECMAScript Number::toString, which is what JSON.stringify emits for a finite number (shortest
                       round-tripping form: 1e+30, 1e-7, 0.000001). NaN and Infinity are not JSON and raise.
 §3.2.2.2 strings    - minimal escaping (only ", \\ and C0 controls), UTF-8 output with no \\u escaping of non-ASCII.
                       A lone surrogate raises.
 §3.2.3 object keys  - sorted by UTF-16 code unit of the raw key, not by code point and not by locale: an astral character
                       (a surrogate pair, e.g. U+1F600 = D83D DE00) sorts before U+FFFD.
 arrays              - element order preserved.

Where Python's defaults differ from RFC 8785, and what this module does instead:
 1. Key order: `sorted()` compares code points; keys are sorted on their big-endian UTF-16 bytes, which compare in
    code-unit order (`surrogatepass` keeps the sort total for keys holding unpaired surrogates).
 2. Numbers: repr(float) has the shortest digits but not ECMAScript's format (repr(1e-7) is "1e-07", repr(1.0) is "1.0",
    repr(-0.0) is "-0.0"), so the digits are taken from repr() and formatted by Number::toString.
 3. Escaping: json.dumps escapes all non-ASCII (ensure_ascii=True) or passes lone surrogates through (False); neither is
    the canonical form, so strings are escaped here.
 4. Literals: str(True) is "True"; true/false/null are emitted.
 5. Non-finite numbers raise.
 6. bool is an int in Python, so it is tested first (True must not canonicalize as 1).
 7. Surrogates: a high surrogate followed by a low one is the astral character it encodes and is emitted as UTF-8;
    any other code point in D800-DFFF is lone and raises.
 8. Integers: JSON numbers are IEEE-754 doubles, so an int is written as the double it would be (10**21 gives "1e+21")
    and raises if it cannot be represented exactly, rather than signing or checking a different number.

None is null and is always kept; any value that is not JSON raises."""
from __future__ import annotations

import math
from typing import Any


_SHORT_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _sort_key(key: str) -> bytes:
    """UTF-16 code-unit order, as RFC 8785 §3.2.3 requires.

    Big-endian UTF-16 bytes compare in code-unit order, and a prefix sorts first. `surrogatepass` lets a key holding a lone
    surrogate be sorted, so it fails later with the canonicalizer's lone-surrogate error rather than an encoding error here."""
    return key.encode("utf-16-be", "surrogatepass")


def _json_string(s: str) -> str:
    """RFC 8785 §3.2.2.2: minimal escaping; non-ASCII stays literal UTF-8 text; a lone surrogate raises."""
    out = ['"']
    i, n = 0, len(s)
    while i < n:
        ch = s[i]
        cp = ord(ch)
        short = _SHORT_ESCAPES.get(ch)
        if short is not None:
            out.append(short)
        elif cp < 0x20:


            out.append("\\u%04x" % cp)
        elif 0xD800 <= cp <= 0xDBFF and i + 1 < n and 0xDC00 <= ord(s[i + 1]) <= 0xDFFF:


            out.append(chr(0x10000 + ((cp - 0xD800) << 10) + (ord(s[i + 1]) - 0xDC00)))
            i += 2
            continue
        elif 0xD800 <= cp <= 0xDFFF:



            raise ValueError(f"JCS: unpaired {'high' if cp <= 0xDBFF else 'low'} surrogate U+{cp:04X}")
        else:
            out.append(ch)
        i += 1
    out.append('"')
    return "".join(out)


def _es_number(x: float) -> str:
    """RFC 8785 §3.2.2.3: ECMAScript Number::toString(x, 10), i.e. what JSON.stringify emits.

    ECMA-262 defines the output from the shortest decimal digit string `s` (k digits) and a decimal-point position `n` such
    that s x 10**(n-k) == x. repr() already gives the shortest round-tripping digits, so they are taken from it and written
    out by ECMAScript's four cases."""
    if math.isnan(x) or math.isinf(x):
        raise ValueError("JCS: non-finite numbers are not valid JSON")
    if x == 0:
        return "0"
    if x < 0:
        return "-" + _es_number(-x)

    r = repr(x)
    mantissa, _, exp_part = r.partition("e")
    exp10 = int(exp_part) if exp_part else 0
    int_part, _, frac_part = mantissa.partition(".")
    digits = int_part + frac_part

    n = len(int_part) + exp10
    stripped = digits.lstrip("0")
    n -= len(digits) - len(stripped)
    digits = stripped.rstrip("0")
    k = len(digits)



    if k <= n <= 21:
        return digits + "0" * (n - k)
    if 0 < n <= 21:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + "0" * -n + digits
    e = n - 1
    sign = "+" if e > 0 else "-"
    lead = digits if k == 1 else digits[0] + "." + digits[1:]
    return f"{lead}e{sign}{abs(e)}"


def _int_number(v: int) -> str:
    """Canonicalize a Python int as the IEEE-754 double RFC 8785 says numbers are; raises if it is not exactly representable."""
    try:
        as_double = float(v)
    except OverflowError:
        raise ValueError(f"JCS: integer {v} exceeds IEEE-754 double range") from None
    if int(as_double) != v:
        raise ValueError(
            f"JCS: integer {v} is not exactly representable as an IEEE-754 double "
            "(RFC 8785 numbers are doubles); canonicalizing it would silently sign a different value"
        )
    return _es_number(as_double)


def jcs_canonicalize(value: Any) -> str:
    """Canonicalize a JSON value to its RFC 8785 form. Raises on non-JSON input."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return _int_number(value)
    if isinstance(value, float):
        return _es_number(value)
    if isinstance(value, str):
        return _json_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs_canonicalize(x) for x in value) + "]"
    if isinstance(value, dict):
        for k in value:


            if not isinstance(k, str):
                raise TypeError(f"JCS: object keys must be strings, got {type(k).__name__}")
        keys = sorted(value, key=_sort_key)
        return "{" + ",".join(f"{_json_string(k)}:{jcs_canonicalize(value[k])}" for k in keys) + "}"
    raise TypeError(f"JCS: cannot canonicalize type {type(value).__name__}")


def jcs_bytes(value: Any) -> bytes:
    """The canonical form as UTF-8 bytes — what actually gets hashed."""
    return jcs_canonicalize(value).encode("utf-8")

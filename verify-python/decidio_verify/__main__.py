"""`decidio-verify` and `python -m decidio_verify`: verify Decidio Authority Receipts offline."""
import sys
from typing import List, Optional

from .verify import main as _main, utf8_streams


def main(argv: Optional[List[str]] = None) -> int:
    utf8_streams()
    return _main(argv, "python -m decidio_verify" if sys.argv[0].endswith("__main__.py") else "decidio-verify")


if __name__ == "__main__":
    raise SystemExit(main())

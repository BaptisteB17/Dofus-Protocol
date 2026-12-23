"""Allow running via ``python -m packet_reader``."""

from .reader import main

if __name__ == "__main__":
    raise SystemExit(main())

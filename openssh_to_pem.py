#!/usr/bin/env python3
"""Direct executable wrapper for openssh-to-pem."""

from openssh_to_pem.cli import main

if __name__ == "__main__":
    raise SystemExit(main())

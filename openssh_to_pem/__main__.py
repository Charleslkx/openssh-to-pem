"""Entrypoint for `python3 -m openssh_to_pem`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())

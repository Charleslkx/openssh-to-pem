"""Convert OpenSSH private keys to PEM (PKCS#8 or Traditional) format."""

from .converter import (
    ConversionOptions,
    ConversionResult,
    KeyInspection,
    PemFormat,
    convert_bytes,
    convert_file,
    inspect_bytes,
    inspect_file,
)
from .errors import (
    AlreadyPemError,
    BackendUnavailableError,
    OpenSSHToPemError,
    PassphraseError,
    PassphraseRequiredError,
    UnsupportedFormatError,
    UnsupportedKeyTypeError,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ConversionOptions",
    "ConversionResult",
    "KeyInspection",
    "PemFormat",
    "convert_bytes",
    "convert_file",
    "inspect_bytes",
    "inspect_file",
    "AlreadyPemError",
    "BackendUnavailableError",
    "OpenSSHToPemError",
    "PassphraseError",
    "PassphraseRequiredError",
    "UnsupportedFormatError",
    "UnsupportedKeyTypeError",
]

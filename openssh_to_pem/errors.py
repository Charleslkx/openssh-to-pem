"""Custom exception hierarchy for openssh-to-pem."""


class OpenSSHToPemError(Exception):
    """Base exception for all conversion errors."""


class AlreadyPemError(OpenSSHToPemError):
    """Raised when the input key is already in PEM format."""


class UnsupportedKeyTypeError(OpenSSHToPemError):
    """Raised when the key algorithm is unsupported (e.g. hardware security keys)."""


class UnsupportedFormatError(OpenSSHToPemError):
    """Raised when the requested PEM sub-format is incompatible with the key algorithm."""


class PassphraseRequiredError(OpenSSHToPemError):
    """Raised when an encrypted key is encountered without a passphrase."""


class PassphraseError(OpenSSHToPemError):
    """Raised when decryption fails due to an incorrect passphrase."""


class BackendUnavailableError(OpenSSHToPemError):
    """Raised when an operation requires cryptography or an external tool that is missing."""

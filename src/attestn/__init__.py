"""Public interface for the sec5-webauthn-attestation exercise."""

from .attest import (
    batch_attest,
    check_aaguid,
    parse_attestation_object,
    verify_fido_u2f,
    verify_none,
    verify_packed,
)

__all__ = [
    "parse_attestation_object",
    "verify_packed",
    "verify_fido_u2f",
    "verify_none",
    "check_aaguid",
    "batch_attest",
]
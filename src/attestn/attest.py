"""Authenticator attestation statement checking helpers.

An attestation object is represented the way a minimal CBOR decoder would hand
it over: a mapping with ``fmt``, ``attStmt`` and ``authData``.  Certificate
chains are represented as ordered mappings instead of DER blobs so that the
contract in the README can be exercised without any third-party dependency.
Signatures are simulated with HMAC-SHA256 over the byte string documented in
the README; the HMAC key is the attestation public key.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Dict, List, Mapping, Optional, Sequence

SUPPORTED_FORMATS = ("none", "packed", "fido-u2f", "tpm")
ALG_KEY_TYPES = {-7: "ec", -257: "rsa", -8: "ed"}
_FLAG_AT = 0x40
_MIN_CREDENTIAL_ID = 16
_MAX_CREDENTIAL_ID = 1023


def _require_mapping(value: Any, label: str) -> Dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{label} must be a mapping")
    return dict(value)


def _as_bytes(value: Any, label: str) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        if len(value) % 2:
            raise ValueError(f"{label} must have an even number of hex digits")
        try:
            return bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError(f"{label} must be hexadecimal") from exc
    raise ValueError(f"{label} must be bytes or a hex string")


def _hex_text(value: Any, label: str) -> str:
    if isinstance(value, str):
        text = value.lower()
        if len(text) % 2 or any(character not in "0123456789abcdef" for character in text):
            raise ValueError(f"{label} must be hexadecimal")
        return text
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    raise ValueError(f"{label} must be bytes or a hex string")


def _auth_prefix(auth_data: bytes) -> Dict[str, Any]:
    if len(auth_data) < 37:
        raise ValueError("authenticator data is shorter than the fixed prefix")
    return {
        "rp_id_hash": auth_data[:32],
        "flags": auth_data[32],
        "sign_count": int.from_bytes(auth_data[33:37], "big"),
    }


def _aaguid(auth_data: bytes) -> Optional[bytes]:
    if not auth_data[32] & _FLAG_AT:
        return None
    if len(auth_data) < 53:
        raise ValueError("attested credential data is truncated")
    return auth_data[37:53]


def _credential_id(auth_data: bytes) -> Optional[bytes]:
    if not auth_data[32] & _FLAG_AT:
        return None
    position = 37
    if len(auth_data) < position + 18:
        raise ValueError("attested credential data is truncated")
    position += 16
    length = int.from_bytes(auth_data[position:position + 2], "big")
    position += 2
    if not _MIN_CREDENTIAL_ID <= length <= _MAX_CREDENTIAL_ID:
        raise ValueError("credential id length is out of range")
    if len(auth_data) < position + length:
        raise ValueError("credential id is truncated")
    return auth_data[position:position + length]


def _check_rp_id(att_stmt: Mapping[str, Any], auth_data: bytes) -> None:
    rp_id = att_stmt.get("rp_id")
    if not isinstance(rp_id, str) or not rp_id:
        raise ValueError("attestation statement is missing the relying party id")
    # Domain comparison is case-insensitive.
    expected = hashlib.sha256(rp_id.lower().encode("utf-8")).digest()
    if not hmac.compare_digest(expected, auth_data[:32]):
        raise ValueError("relying party id does not match the authenticator data")


def _alg_supported(att_stmt: Mapping[str, Any]) -> int:
    alg = att_stmt.get("alg")
    # Only ES256 (-7), RS256 (-257) and EdDSA (-8) are accepted; the "none"
    # algorithm (0) and any unknown value must be rejected.
    if (
        not isinstance(alg, int)
        or isinstance(alg, bool)
        or alg not in ALG_KEY_TYPES
    ):
        raise ValueError("signature algorithm is not supported")
    return alg


def _alg_key(att_stmt: Mapping[str, Any]) -> str:
    alg = _alg_supported(att_stmt)
    key_type = att_stmt.get("key_type")
    if not isinstance(key_type, str) or key_type != ALG_KEY_TYPES[alg]:
        raise ValueError("key type does not match the signature algorithm")
    return key_type


def _cert_list(att_stmt: Mapping[str, Any]) -> List[Dict[str, Any]]:
    x5c = att_stmt.get("x5c")
    if not isinstance(x5c, (list, tuple)) or not x5c:
        raise ValueError("x5c must be a non-empty sequence")
    certs: List[Dict[str, Any]] = []
    for entry in x5c:
        cert = _require_mapping(entry, "certificate")
        if not isinstance(cert.get("subject"), str) or not cert["subject"]:
            raise ValueError("certificate is missing a subject")
        if not isinstance(cert.get("issuer"), str) or not cert["issuer"]:
            raise ValueError("certificate is missing an issuer")
        # A missing basic constraints flag makes the certificate illegal.
        if not isinstance(cert.get("ca"), bool):
            raise ValueError("certificate is missing a basic constraints flag")
        certs.append(cert)
    return certs


def _check_chain(certs: Sequence[Mapping[str, Any]]) -> None:
    if not certs:
        raise ValueError("certificate chain is empty")
    # The chain runs leaf -> root: the leaf must be a non-CA certificate and
    # every other certificate must be a CA.
    for index, cert in enumerate(certs):
        expected_ca = index != 0
        if cert["ca"] is not expected_ca:
            raise ValueError("certificate basic constraints do not match its chain position")
    # Each issuer must equal the next certificate's subject and the final
    # certificate has to be self-signed.
    for index, cert in enumerate(certs):
        if index == len(certs) - 1:
            if cert["issuer"] != cert["subject"]:
                raise ValueError("root certificate is not self-signed")
        elif cert["issuer"] != certs[index + 1]["subject"]:
            raise ValueError("certificate chain is out of order")


def _base(fmt: Any) -> Dict[str, Any]:
    return {
        "ok": False,
        "reason": "",
        "fmt": fmt if isinstance(fmt, str) else "unknown",
        "aaguid": None,
        "credential_id": None,
        "key_type": None,
    }


def _fail(result: Mapping[str, Any], reason: str) -> Dict[str, Any]:
    out = dict(result)
    out["ok"] = False
    out["reason"] = reason
    return out


def _ok(result: Mapping[str, Any], auth_data: bytes, att_stmt: Mapping[str, Any]) -> Dict[str, Any]:
    out = dict(result)
    out["ok"] = True
    out["reason"] = "ok"
    aaguid = _aaguid(auth_data)
    out["aaguid"] = aaguid.hex() if aaguid is not None else None
    credential_id = _credential_id(auth_data)
    out["credential_id"] = credential_id.hex() if credential_id is not None else None
    alg = att_stmt.get("alg")
    out["key_type"] = ALG_KEY_TYPES.get(alg) if isinstance(alg, int) and not isinstance(alg, bool) else None
    return out


def parse_attestation_object(cbor_like: Mapping[str, Any]) -> Dict[str, Any]:
    """Normalize a CBOR-like attestation object."""
    obj = _require_mapping(cbor_like, "attestation object")
    fmt = obj.get("fmt")
    if not isinstance(fmt, str) or fmt not in SUPPORTED_FORMATS:
        raise ValueError("attestation format is not supported")
    att_stmt = _require_mapping(obj.get("attStmt"), "attStmt")
    auth_data = _as_bytes(obj.get("authData"), "authData")
    _auth_prefix(auth_data)
    return {"fmt": fmt, "attStmt": att_stmt, "authData": auth_data}


def verify_none(
    att_stmt: Mapping[str, Any], auth_data: bytes, client_data_hash: Any
) -> Dict[str, Any]:
    """Validate a ``none`` attestation statement."""
    result = _base("none")
    try:
        stmt = _require_mapping(att_stmt, "attStmt")
        auth = _as_bytes(auth_data, "authData")
        _auth_prefix(auth)
        _as_bytes(client_data_hash, "clientDataHash")
    except (TypeError, ValueError):
        return _fail(result, "malformed_attestation")
    # The none statement has to be an empty mapping; any field is fatal.
    if stmt:
        return _fail(result, "att_stmt_not_empty")
    return _ok(result, auth, {})


def verify_packed(
    att_stmt: Mapping[str, Any], auth_data: bytes, client_data_hash: Any
) -> Dict[str, Any]:
    """Validate a ``packed`` attestation statement."""
    result = _base("packed")
    try:
        stmt = _require_mapping(att_stmt, "attStmt")
        auth = _as_bytes(auth_data, "authData")
        _auth_prefix(auth)
    except (TypeError, ValueError):
        return _fail(result, "malformed_attestation")
    # ECDAA is an unsupported attestation method regardless of other fields.
    if "ecdaaKeyId" in stmt:
        return _fail(result, "unsupported_attestation")
    try:
        alg = _alg_supported(stmt)
    except ValueError:
        return _fail(result, "unsupported_alg")
    try:
        _alg_key(stmt)
    except ValueError:
        return _fail(result, "alg_key_mismatch")
    try:
        _check_rp_id(stmt, auth)
    except ValueError:
        return _fail(result, "rp_id_mismatch")
    if "x5c" in stmt:
        try:
            certs = _cert_list(stmt)
            _check_chain(certs)
            key = _as_bytes(certs[0]["key"], "certificate key")
        except (KeyError, TypeError, ValueError):
            return _fail(result, "bad_x5c_chain")
    else:
        try:
            key = _as_bytes(stmt.get("key"), "attestation key")
        except (TypeError, ValueError):
            return _fail(result, "malformed_attestation")
    try:
        signature = _hex_text(stmt.get("sig"), "signature")
        client_hash = _as_bytes(client_data_hash, "clientDataHash")
    except (TypeError, ValueError):
        return _fail(result, "malformed_attestation")
    # Fixed concatenation: literal "packed" || clientDataHash || authData.
    message = b"packed" + client_hash + auth
    expected = hmac.new(key, message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return _fail(result, "bad_signature")
    return _ok(result, auth, stmt)


def verify_fido_u2f(
    att_stmt: Mapping[str, Any], auth_data: bytes, client_data_hash: Any
) -> Dict[str, Any]:
    """Validate a ``fido-u2f`` attestation statement."""
    result = _base("fido-u2f")
    try:
        stmt = _require_mapping(att_stmt, "attStmt")
        auth = _as_bytes(auth_data, "authData")
        _auth_prefix(auth)
        credential_id = _credential_id(auth)
    except (TypeError, ValueError):
        return _fail(result, "malformed_attestation")
    if credential_id is None:
        return _fail(result, "missing_credential_id")
    profile = dict(stmt)
    profile.setdefault("alg", -7)
    profile.setdefault("key_type", "ec")
    try:
        _alg_supported(profile)
    except ValueError:
        return _fail(result, "unsupported_alg")
    try:
        _alg_key(profile)
    except ValueError:
        return _fail(result, "alg_key_mismatch")
    try:
        _check_rp_id(stmt, auth)
    except ValueError:
        return _fail(result, "rp_id_mismatch")
    try:
        certs = _cert_list(stmt)
        _check_chain(certs)
        key = _as_bytes(certs[0]["key"], "certificate key")
    except (KeyError, TypeError, ValueError):
        return _fail(result, "bad_x5c_chain")
    try:
        signature = _hex_text(stmt.get("sig"), "signature")
        client_hash = _as_bytes(client_data_hash, "clientDataHash")
    except (TypeError, ValueError):
        return _fail(result, "malformed_attestation")
    # Fixed concatenation: 0x00 || rpIdHash || clientDataHash || credentialId.
    message = b"\x00" + auth[:32] + client_hash + credential_id
    expected = hmac.new(key, message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return _fail(result, "bad_signature")
    return _ok(result, auth, profile)


def _hex16(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        if len(value) != 16:
            raise ValueError("aaguid must be 16 bytes")
        return bytes(value).hex()
    if isinstance(value, str):
        text = value.replace("-", "").replace(":", "").lower()
        if len(text) != 32 or any(character not in "0123456789abcdef" for character in text):
            raise ValueError("aaguid must be 32 hex digits")
        return text
    raise ValueError("aaguid must be bytes or a hex string")


def check_aaguid(aaguid: Any, allowed: Optional[Sequence[Any]] = None) -> bool:
    """Return whether the aaguid is present in the allowed list."""
    try:
        candidate = _hex16(aaguid)
    except ValueError:
        return False
    if not allowed or not isinstance(allowed, (list, tuple)):
        return False
    entries = set()
    for entry in allowed:
        try:
            entries.add(_hex16(entry))
        except ValueError:
            continue
    # Whitelist matching is full-value equality only; an empty list never hits.
    return candidate in entries


def batch_attest(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Validate several attestation items independently."""
    if not isinstance(items, (list, tuple)):
        raise ValueError("items must be a sequence")
    results: List[Dict[str, Any]] = []
    for item in items:
        # Every item must carry its own complete format and statement; nothing
        # is inherited from a previous item.
        if not isinstance(item, Mapping) or "fmt" not in item or "attStmt" not in item:
            results.append(_fail(_base(None), "malformed_item"))
            continue
        fmt = item["fmt"]
        if not isinstance(fmt, str) or fmt not in SUPPORTED_FORMATS:
            results.append(_fail(_base(fmt), "malformed_item"))
            continue
        try:
            if fmt == "none":
                res = verify_none(item["attStmt"], item["authData"], item["clientDataHash"])
            elif fmt == "packed":
                res = verify_packed(item["attStmt"], item["authData"], item["clientDataHash"])
            elif fmt == "fido-u2f":
                res = verify_fido_u2f(item["attStmt"], item["authData"], item["clientDataHash"])
            else:
                res = _fail(_base(fmt), "unsupported_attestation")
        except (KeyError, TypeError, ValueError):
            res = _fail(_base(fmt), "malformed_item")
        allowed = item.get("allowed_aaguid")
        if res["ok"] and allowed is not None and not check_aaguid(res["aaguid"], allowed):
            res = _fail(res, "aaguid_not_allowed")
        results.append(res)
    return results

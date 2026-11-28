"""Public smoke tests for attestation statement verification."""

from __future__ import annotations

import hashlib
import hmac

from attestn import batch_attest, check_aaguid, verify_none, verify_packed

RP_ID = "example.com"
RP_HASH = hashlib.sha256(RP_ID.encode("utf-8")).digest()
CLIENT_HASH = b"\x11" * 32
KEY = b"attestation-key-01"
LEAF_KEY = b"leaf-key-000001"
INTER_KEY = b"inter-key-00001"
ROOT_KEY = b"root-key-000001"


def auth_data(credential_id: bytes = b"\x02" * 16) -> bytes:
    return (
        RP_HASH
        + bytes([0x41])
        + (0).to_bytes(4, "big")
        + b"\x01" * 16
        + len(credential_id).to_bytes(2, "big")
        + credential_id
        + (2).to_bytes(2, "big")
        + b"\xa0\x01"
    )


def packed_signature(key: bytes, auth: bytes) -> str:
    message = b"packed" + CLIENT_HASH + auth
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def certificate(subject: str, issuer: str, ca: bool, key: bytes) -> dict:
    return {"subject": subject, "issuer": issuer, "ca": ca, "key": key}


def chain() -> list:
    return [
        certificate("leaf", "inter", False, LEAF_KEY),
        certificate("inter", "root", True, INTER_KEY),
        certificate("root", "root", True, ROOT_KEY),
    ]


def test_none_must_have_empty_statement() -> None:
    result = verify_none({"sig": b"\x00"}, auth_data(), CLIENT_HASH)
    assert result["ok"] is False
    assert result["reason"] == "att_stmt_not_empty"


def test_packed_algorithm_must_match_key_type() -> None:
    auth = auth_data()
    stmt = {
        "alg": -257,
        "key_type": "ec",
        "key": KEY,
        "sig": packed_signature(KEY, auth),
        "rp_id": RP_ID,
    }
    result = verify_packed(stmt, auth, CLIENT_HASH)
    assert result["ok"] is False
    assert result["reason"] == "alg_key_mismatch"


def test_packed_certificate_chain_order_matters() -> None:
    auth = auth_data()
    stmt = {
        "alg": -7,
        "key_type": "ec",
        "x5c": list(reversed(chain())),
        "sig": packed_signature(LEAF_KEY, auth),
        "rp_id": RP_ID,
    }
    result = verify_packed(stmt, auth, CLIENT_HASH)
    assert result["ok"] is False
    assert result["reason"] == "bad_x5c_chain"


def test_aaguid_whitelist_is_not_a_prefix_match() -> None:
    aaguid = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    allowed = ["0102030405060708090a0b0c0d0e0f11"]
    assert check_aaguid(aaguid, allowed) is False


def test_batch_items_do_not_inherit_statements() -> None:
    auth = auth_data()
    first = {
        "fmt": "packed",
        "attStmt": {
            "alg": -7,
            "key_type": "ec",
            "key": KEY,
            "sig": packed_signature(KEY, auth),
            "rp_id": RP_ID,
        },
        "authData": auth,
        "clientDataHash": CLIENT_HASH,
    }
    second = {"fmt": "none", "authData": auth, "clientDataHash": CLIENT_HASH}
    results = batch_attest([first, second])
    assert [item["reason"] for item in results] == ["ok", "malformed_item"]
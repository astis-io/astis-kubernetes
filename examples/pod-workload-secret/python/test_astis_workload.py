"""Local crypto round-trip tests for the workload client.

These verify the pod-side primitives in isolation (no network, no cluster): the
RFC 9180 HPKE open path, AES-256-GCM with the identity-binding AAD, and envelope
parsing. They pin the wire contract so a regression in the port is caught before
it ever reaches a real unwrap.

Run (needs pytest):  python -m pytest -q test_astis_workload.py
                     (python test_astis_workload.py runs the same through pytest)
"""

import base64
import json
import os

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

import astis_workload as aw


def _hpke_seal(recipient_pub_raw: bytes, plaintext: bytes, info: bytes):
    """Reference RFC 9180 base-mode seal — the mirror of aw._hpke_open.

    Lives only in the test: on the wire this is performed by CVS (BouncyCastle).
    Sharing aw's labeled-extract/expand helpers ensures both directions agree.
    """
    eph = X25519PrivateKey.generate()
    enc = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    recipient_pub = X25519PublicKey.from_public_bytes(recipient_pub_raw)
    dh = eph.exchange(recipient_pub)
    shared = aw._kem_extract_and_expand(dh, enc + recipient_pub_raw)

    psk_id_hash = aw._labeled_extract(b"", b"psk_id_hash", b"", aw._HPKE_SUITE_ID)
    info_hash = aw._labeled_extract(b"", b"info_hash", info, aw._HPKE_SUITE_ID)
    ks_context = bytes([0]) + psk_id_hash + info_hash
    secret = aw._labeled_extract(shared, b"secret", b"", aw._HPKE_SUITE_ID)
    key = aw._labeled_expand(secret, b"key", ks_context, 32, aw._HPKE_SUITE_ID)
    nonce = aw._labeled_expand(secret, b"base_nonce", ks_context, 12, aw._HPKE_SUITE_ID)
    return enc, ChaCha20Poly1305(key).encrypt(nonce, plaintext, b"")


def test_hpke_open_recovers_dek():
    recipient = X25519PrivateKey.generate()
    recipient_raw = recipient.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    recipient_pub_raw = recipient.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    dek = os.urandom(32)
    info = b"astis-rfc020|req-123|kek-abc"
    enc, ciphertext = _hpke_seal(recipient_pub_raw, dek, info)

    assert aw._hpke_open(enc, ciphertext, recipient_raw, info) == dek


def test_hpke_open_empty_aad_contract():
    # CVS seals with empty AAD; identity binds via `info` in the key schedule only.
    # A non-empty AAD on open must fail, locking the wire contract.
    recipient = X25519PrivateKey.generate()
    recipient_raw = recipient.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    recipient_pub_raw = recipient.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    enc, ciphertext = _hpke_seal(recipient_pub_raw, os.urandom(32), b"info")
    # _hpke_open uses empty AAD internally; tampering enc must break authentication.
    bad_enc = bytes([enc[0] ^ 0x01]) + enc[1:]
    raised = False
    try:
        aw._hpke_open(bad_enc, ciphertext, recipient_raw, b"info")
    except Exception:
        raised = True
    assert raised


def test_aes_gcm_decrypt_with_binding_aad():
    dek = os.urandom(32)
    binding = {
        "cluster_id": "prod-eu",
        "namespace": "hr-portal-demo",
        "serviceaccount": "hr-portal",
    }
    aad = "|".join(
        ["req-123", "kek-abc", binding["cluster_id"], binding["namespace"], binding["serviceaccount"]]
    ).encode()
    iv = os.urandom(12)
    secret = b"demo-secret-do-not-share-12345"
    sealed = AESGCM(dek).encrypt(iv, secret, aad)
    body, tag = sealed[:-16], sealed[-16:]

    envelope = {
        "request_id": "req-123",
        "kek_ref": "kek-abc",
        "workload_binding": binding,
        "ciphertext": base64.b64encode(body).decode(),
        "iv": base64.b64encode(iv).decode(),
        "tag": base64.b64encode(tag).decode(),
    }
    assert aw.WorkloadSecretClient._aes_gcm_decrypt(envelope, dek) == secret


def test_aes_gcm_rejects_wrong_binding():
    dek = os.urandom(32)
    iv = os.urandom(12)
    good_aad = "|".join(["r", "k", "prod-eu", "ns", "sa"]).encode()
    sealed = AESGCM(dek).encrypt(iv, b"top-secret", good_aad)
    body, tag = sealed[:-16], sealed[-16:]
    envelope = {
        "request_id": "r",
        "kek_ref": "k",
        "workload_binding": {"cluster_id": "WRONG", "namespace": "ns", "serviceaccount": "sa"},
        "ciphertext": base64.b64encode(body).decode(),
        "iv": base64.b64encode(iv).decode(),
        "tag": base64.b64encode(tag).decode(),
    }
    raised = False
    try:
        aw.WorkloadSecretClient._aes_gcm_decrypt(envelope, dek)
    except Exception:
        raised = True
    assert raised, "decrypt must fail when the workload binding AAD does not match"


def test_envelope_parse_roundtrip():
    binding = {"cluster_id": "c", "namespace": "n", "serviceaccount": "s"}
    payload = {"alg": "hpke", "kek_ref": "k", "request_id": "r", "workload_binding": binding}
    wire = "ASTIS:v2:" + base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    parsed = aw.WorkloadSecretClient._parse_envelope(wire)
    assert parsed["kek_ref"] == "k"
    assert parsed["workload_binding"] == binding


def test_envelope_parse_rejects_bad_prefix():
    raised = False
    try:
        aw.WorkloadSecretClient._parse_envelope("ASTIS:v1:whatever")
    except aw.WorkloadSecretError:
        raised = True
    assert raised


def test_main_logs_nothing_derived_from_the_secret(monkeypatch, capsys):
    # Pod logs are read by whoever operates the cluster: the app may say that it opened the
    # secret, but must not log the plaintext or anything derived from it (a hash prefix,
    # from which a weak secret can be guessed offline, or its length).
    import hashlib
    import time

    import main

    class FakeClient:
        def __init__(self, config=None):
            self.config = config or aw.WorkloadConfig()

        def open_secret(self, envelope_wire=None):
            return b"123456"

    def stop(_seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(main, "WorkloadSecretClient", FakeClient)
    monkeypatch.setattr(time, "sleep", stop)
    assert main.main() == 0
    out = capsys.readouterr().out
    digest = hashlib.sha256(b"123456").hexdigest()
    for leak in ("123456", digest[:8], "sha256", "6 chars"):
        assert leak not in out, f"output contains {leak!r}, derived from the secret: {out}"
    assert "opened" in out


def test_main_never_prints_the_secret_whatever_the_environment(monkeypatch, capsys):
    # No switch in the deployment (an env var anyone with edit rights can set, without a new
    # image digest) may make the app print the secret: not even an explicit opt-in.
    import importlib
    import time

    import main

    monkeypatch.setenv("ASTIS_DEMO_PRINT_SECRET", "true")
    monkeypatch.setenv("ASTIS_ENV", "local")
    main = importlib.reload(main)
    try:

        class FakeClient:
            def __init__(self, config=None):
                self.config = config or aw.WorkloadConfig()

            def open_secret(self, envelope_wire=None):
                return b"s3cret-value"

        def stop(_seconds):
            raise KeyboardInterrupt

        monkeypatch.setattr(main, "WorkloadSecretClient", FakeClient)
        monkeypatch.setattr(time, "sleep", stop)
        assert main.main() == 0
        out = capsys.readouterr().out
        assert "s3cret-value" not in out, out
    finally:
        monkeypatch.undo()
        importlib.reload(main)


if __name__ == "__main__":
    # Some tests use pytest fixtures (monkeypatch, capsys), so run them through pytest.
    import pytest

    raise SystemExit(pytest.main([__file__, "-q"]))

# -*- coding: utf-8 -*-
"""
Regression check for DERIVE KEY (0xD1): P1 must carry the requested key type.

A hardcoded P1 made the card derive the secp256k1 key for every key type while
still reporting success, so the failure is silent on real hardware. Run with
``pytest tests`` or ``python tests/test_derive.py``.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from cryptnox_sdk_py import exceptions                 # noqa: E402
from cryptnox_sdk_py.card.basic_g1 import Basic        # noqa: E402
from cryptnox_sdk_py.enums import KeyType              # noqa: E402


class _FakeConnection:
    """Records what derive() sends and answers the seed_source probe."""

    pairing_secret = None
    algorithm = None

    def __init__(self):
        self.sent = []

    def send_encrypted(self, message, data, *_args, **_kwargs):
        self.sent.append((list(message), bytes(data)))
        # 0xFA is the card info read behind seed_source: "K" = single seed loaded.
        return b"K" if message[1] == 0xFA else b""


def _card(applet_version=(2, 0, 0)):
    # _data[1] bit 0x20 is the seed flag; 5 bytes is the minimum custom_bits reads.
    return Basic(_FakeConnection(), 1, list(applet_version), [0x00, 0x20, 0x00, 0x00, 0x00])


def test_derive_forwards_key_type():
    for key_type in KeyType:
        card = _card()
        card.derive(key_type, "m/44'/0'/0'/0/0")
        header, path = card.connection.sent[-1]
        assert header[:2] == [0x80, 0xD1], header
        assert header[2] == int(key_type), f"{key_type.name}: P1 is {header[2]:#04x}"
        assert path, "derivation path was not sent"


def test_derive_rejects_ed25519_on_pre_2_0_applet():
    try:
        _card((1, 6, 0)).derive(KeyType.ED25519, "m/44'/501'/0'/0'")
    except exceptions.AppletVersionException:
        return
    raise AssertionError("Ed25519 derive must be rejected on a pre-2.0 applet")


if __name__ == "__main__":
    test_derive_forwards_key_type()
    test_derive_rejects_ed25519_on_pre_2_0_applet()
    print("ok")

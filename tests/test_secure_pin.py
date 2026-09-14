# -*- coding: utf-8 -*-
"""
Tests for the PIN memory hardening. None of these need a card.

Plain asserts, no fixtures. Run with ``pytest tests`` or
``python tests/test_secure_pin.py``.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptnox_sdk_py import connection as connection_module  # noqa: E402
from cryptnox_sdk_py import exceptions, secure_pin  # noqa: E402
from cryptnox_sdk_py.binary_utils import pad_data  # noqa: E402
from cryptnox_sdk_py.card.base import Base  # noqa: E402


def _expect(exc, func, *args, **kwargs):
    """Return the raised exception, or fail if the call did not raise `exc`."""
    try:
        func(*args, **kwargs)
    except exc as error:
        return error
    raise AssertionError(f"expected {exc.__name__}, nothing raised")


# --- pin_field: the buffer never outlives the block -------------------------

def test_buffer_is_zeroed_after_the_block():
    with secure_pin.pin_field("1234") as buf:
        leaked = buf
        assert bytes(buf) == b"1234\0\0\0\0\0"
    assert bytes(leaked) == b"\0" * secure_pin.PIN_FIELD_LEN


def test_buffer_is_zeroed_when_the_body_raises():
    leaked = None
    try:
        with secure_pin.pin_field("987654") as buf:
            leaked = buf
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    assert leaked is not None
    assert bytes(leaked) == b"\0" * secure_pin.PIN_FIELD_LEN


def test_field_matches_valid_pin():
    """The hardened path must produce the exact bytes the old path sent."""
    for pin in ("1234", "12345", "123456789"):
        with secure_pin.pin_field(pin) as buf:
            assert bytes(buf) == Base.valid_pin(pin).encode("ascii"), pin


# --- validation -------------------------------------------------------------

def test_rejects_bad_pins():
    for pin in ("123", "1234567890", "12a4"):
        _expect(exceptions.DataValidationException, secure_pin.validate, pin)


def test_accepts_bytes():
    with secure_pin.pin_field(b"1234") as buf:
        assert bytes(buf) == b"1234\0\0\0\0\0"


def test_unicode_digits_are_rejected_not_crashed():
    """
    '١٢٣٤' passes str.isdigit() but ord() > 255, so the old check let it
    through and pin_field died with ValueError instead of a validation error.
    """
    _expect(exceptions.DataValidationException, secure_pin.validate, "١٢٣٤")
    _expect(exceptions.DataValidationException, secure_pin.pin_field("١٢٣٤").__enter__)


def test_valid_pin_delegates_to_secure_pin():
    """Base.valid_pin must not keep its own copy of the rule."""
    _expect(exceptions.DataValidationException, Base.valid_pin, "١٢٣٤")
    assert Base.valid_pin("1234") == "1234\0\0\0\0\0"


# --- page locking is best effort -------------------------------------------

def test_lock_failure_does_not_break_the_operation():
    original = secure_pin._lock
    secure_pin._lock = lambda addr, size: False
    try:
        with secure_pin.pin_field("1234") as buf:
            assert bytes(buf) == b"1234\0\0\0\0\0"
        assert bytes(buf) == b"\0" * secure_pin.PIN_FIELD_LEN
    finally:
        secure_pin._lock = original


# --- send_with_pin ----------------------------------------------------------

class _FakeConnection:
    """Captures the payload it is handed, optionally failing the send."""

    def __init__(self, fail=False):
        self.fail = fail
        self.payload = None

    def send_encrypted(self, apdu, data, **kwargs):
        self.payload = data  # keep the reference, not a copy
        if self.fail:
            raise exceptions.PinException("wrong pin")
        return b"ok"


def test_send_with_pin_wipes_the_payload():
    conn = _FakeConnection()
    secure_pin.send_with_pin(conn, [0x80, 0x20, 0, 0], b"\xaa", "1234")
    assert bytes(conn.payload) == b"\0" * 10


def test_send_with_pin_wipes_the_payload_on_error():
    conn = _FakeConnection(fail=True)
    _expect(exceptions.PinException,
            secure_pin.send_with_pin, conn, [0x80, 0x20, 0, 0], b"\xaa", "1234")
    assert bytes(conn.payload) == b"\0" * 10


# --- the transport layer must not re-create the cleartext -------------------

def test_pad_data_returns_a_wipeable_buffer():
    padded = pad_data(b"1234")
    assert isinstance(padded, bytearray), "an immutable bytes can never be wiped"
    secure_pin.wipe(padded)
    assert bytes(padded) == b"\0" * len(padded)


def test_encrypt_wipes_the_padded_cleartext():
    """The blocker: _encrypt held the last reachable copy of the PIN."""
    conn = object.__new__(connection_module.Connection)
    conn._reader = None  # __init__ skipped; __del__ still looks for it
    conn.debug = False
    conn._aes_key = bytes(32)
    conn._mac_key = bytes(32)
    conn._iv = bytes(16)
    conn._mac_iv = bytes(16)
    conn.send_apdu = lambda apdu: ([0] * 16, 0x90, 0x00)

    captured = []
    original = connection_module.pad_data
    connection_module.pad_data = lambda data: captured.append(original(data)) or captured[-1]
    try:
        conn._encrypt([0x80, 0x20, 0, 0], bytearray(b"1234\0\0\0\0\0"), False)
    finally:
        connection_module.pad_data = original

    assert captured, "pad_data was not called"
    assert bytes(captured[0]) == b"\0" * len(captured[0])


if __name__ == "__main__":
    for name, func in sorted(globals().items()):
        if name.startswith("test_"):
            func()
            print(f"ok  {name}")
    print("all passed")

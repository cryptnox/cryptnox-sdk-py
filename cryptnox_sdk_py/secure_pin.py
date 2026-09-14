# -*- coding: utf-8 -*-
"""
Shrink the in-RAM footprint and lifetime of the cleartext PIN.

Pure Python cannot guarantee a cleartext-free RAM: ``str``/``bytes`` are
immutable, the garbage collector never zeroes freed objects, and the
interpreter makes internal copies we cannot reach. What we *can* do:

* keep the PIN in a single mutable ``bytearray`` we own (no scattered
  ``valid_pin()`` padded-``str`` + ``.encode()`` copies),
* lock its memory page so it is never swapped to the pagefile,
* zero it the instant the operation finishes, even on error.

Callers use :func:`pin_field` / :func:`send_with_pin` in a ``with``/``finally``
so the wipe always runs. This reduces exposure; per the ticket's reality check
it does not eliminate it — a native locked buffer or a pinentry helper is the
only strong guarantee.
"""
import ctypes
import ctypes.util
import sys
from contextlib import contextmanager
from typing import Union

from . import exceptions

# Card SIGN / VERIFY PIN field: the PIN, right-padded with 0x00 to a fixed 9 bytes.
PIN_FIELD_LEN = 9

#: Anything accepted where a PIN is expected. ``str`` is the unavoidable
#: immutable form coming from an input prompt; ``bytes``/``bytearray`` let a
#: caller keep the cleartext out of the interpreter's string table.
Pin = Union[str, bytes, bytearray]


def wipe(buf) -> None:
    """Zero every byte of a mutable buffer in place. No-op on None/immutable."""
    if not isinstance(buf, bytearray):
        return
    for i, _ in enumerate(buf):
        buf[i] = 0  # overwrite each byte in place


# --- page locking (anti swap-to-disk) --------------------------------------
# Best effort: a missing syscall or a failure (e.g. RLIMIT_MEMLOCK too low)
# leaves the buffer unlocked rather than breaking the operation. Locking only
# narrows the window in which the PIN could reach the pagefile; correctness
# never depends on it.

if sys.platform == "win32":
    _kernel32 = ctypes.windll.kernel32

    def _lock(addr, size):
        return bool(_kernel32.VirtualLock(ctypes.c_void_p(addr), ctypes.c_size_t(size)))

    def _unlock(addr, size):
        _kernel32.VirtualUnlock(ctypes.c_void_p(addr), ctypes.c_size_t(size))
else:
    try:
        _libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        _mlock, _munlock = _libc.mlock, _libc.munlock  # resolve symbols / probe availability
    except (OSError, AttributeError):
        _mlock = _munlock = None

    def _lock(addr, size):
        if _mlock is None:
            return False
        return _mlock(ctypes.c_void_p(addr), ctypes.c_size_t(size)) == 0

    def _unlock(addr, size):
        if _munlock is not None:
            _munlock(ctypes.c_void_p(addr), ctypes.c_size_t(size))


def validate(pin: Pin, pin_name: str = "pin") -> None:
    """
    Raise unless ``pin`` is 4-9 ASCII digits. Accepts str/bytes/bytearray.

    The single source of truth for the PIN rule; ``Base.valid_pin`` delegates
    here. ``str.isdigit()`` is deliberately not used: it accepts Unicode digits
    such as ``'١٢٣٤'``, which would then fail with a bare ``ValueError`` when
    encoded into the card's ASCII PIN field instead of a DataValidationException.
    """
    if not 4 <= len(pin) <= PIN_FIELD_LEN:
        raise exceptions.DataValidationException(
            f"The {pin_name} must have between 4 and 9 numeric characters")
    if isinstance(pin, str):
        digits = all("0" <= c <= "9" for c in pin)
    else:
        digits = all(0x30 <= b <= 0x39 for b in pin)  # ASCII '0'..'9'
    if not digits:
        raise exceptions.DataValidationException(f"The {pin_name} must be numeric.")


@contextmanager
def pin_field(pin: Pin, pin_name: str = "pin"):
    """
    Yield the PIN as a locked, wiped-on-exit 9-byte ``bytearray`` (right-padded
    with 0x00), after validating it.

    This is the single place validation, padding and encoding happen, so the
    cleartext lives in exactly one mutable buffer that is zeroed and unlocked on
    exit even if the body raises.

    ``pin`` may be ``str``, ``bytes`` or ``bytearray``. A ``str`` is the
    unavoidable immutable copy from the input prompt: we read it character by
    character (no extra encoded copy) but cannot wipe the original.
    """
    validate(pin, pin_name)

    buf = bytearray(PIN_FIELD_LEN)  # already 0x00-padded
    if isinstance(pin, str):
        for i, ch in enumerate(pin):
            buf[i] = ord(ch)  # avoids a throwaway .encode() bytes copy
    else:
        buf[:len(pin)] = pin

    # VirtualLock/mlock operate on whole pages, not on these 9 bytes. Two nested
    # pin_field calls landing in the same pymalloc page would unlock it for each
    # other on the inner exit; no current code path nests them. Give each buffer
    # its own page if that ever changes.
    # ctypes view must outlive the lock; keep a reference.
    view = (ctypes.c_char * len(buf)).from_buffer(buf)
    addr = ctypes.addressof(view)
    locked = _lock(addr, len(buf))
    try:
        yield buf
    finally:
        wipe(buf)
        if locked:
            _unlock(addr, len(buf))
        del view  # release the buffer export so the bytearray can be freed


def send_with_pin(connection, apdu, prefix, pin, pin_name: str = "pin", **kwargs):
    """
    Send ``prefix + <9-byte PIN field>`` over the secure channel, then wipe the
    combined cleartext buffer. Consolidates the encode+pad+concat pattern so the
    PIN exists in one wipeable place per call.
    """
    with pin_field(pin, pin_name) as pin_buf:
        payload = bytearray(prefix)
        payload += pin_buf
        try:
            return connection.send_encrypted(apdu, payload, **kwargs)
        finally:
            wipe(payload)

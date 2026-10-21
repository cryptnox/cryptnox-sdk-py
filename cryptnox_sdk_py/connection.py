# -*- coding: utf-8 -*-
"""
Module for keeping the connection to the reader.

Sending and receiving information from the card through the reader.
"""

import hashlib
import json
import logging
import secrets
from contextlib import ContextDecorator
from time import time, sleep
from typing import (
    List,
    Optional,
    Tuple,
    Union
)

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import exceptions
from . import reader
from . import secure_pin
from .binary_utils import (
    binary_to_list,
    list_to_hexadecimal,
    pad_data,
    remove_padding
)
from .crypto_utils import aes_decrypt, aes_encrypt

logger = logging.getLogger(__name__)


class Connection(ContextDecorator):
    """
    Connection to the reader.

    Sends and receives messages from the card using the reader.

    :param int index: Index of the reader to initialize the connection with
    :param bool debug: Show debug information during requests
    :param List conn: List of sockets to use for remote connections
    :param bool remote: Use remote sockets for communications with the cards

    :var Card self.card: Information about the card.
    """

    # Protected commands sent so far; a single-use user-key grant (applet
    # 2.0.0+) lapses once this moves past the value it was granted at.
    protected_commands: int = 0
    # Read at SELECT; unknown until then, which keeps the legacy (1.6.x) channel.
    applet_version: Optional[List[int]] = None

    def __init__(self, index: int = 0, debug: bool = False, conn: List = None, remote: bool = False):
        self.conn = conn[index] if conn and (len(conn) > index) else None
        self.debug: bool = debug
        self.index: int = index
        self.remote: bool = remote

        self.session_public_key: str = ""
        self.algorithm = ec.SECP256R1
        self.pairing_secret: str = ""

        self._reader = None
        self._aes_key: bytes = b""
        self._iv: bytes = b""
        self._mac_iv: bytes = b""
        self._mac_key: bytes = b""
        # GAP-01 anti-replay: per-session monotonic command counter, folded into
        # every channel MAC (both directions) but never transmitted. A replayed
        # command carries a stale counter -> the MAC no longer matches -> the card
        # rejects it at the MAC (6982), before any decryption.
        #
        # Only 2.0.0+ applets fold the counter; 1.6.x applets do not. The applet
        # version (read at SELECT, stored below) gates it so one SDK talks to both
        # generations without breaking. See `_uses_mac_counter`.
        self._mac_counter: int = 0
        self.applet_version: Optional[List[int]] = None
        self._init_reader(index, remote)

    @property
    def _uses_mac_counter(self) -> bool:
        """True when the card's applet folds the GAP-01 anti-replay counter into
        the channel MAC. 2.0.0+ do, 1.6.x do not. Gated on the applet major
        version (read at SELECT). Unknown version -> assume legacy (no counter)."""
        version = self.applet_version or []
        return len(version) > 0 and version[0] >= 2

    def _init_reader(self, index: int, remote: bool) -> None:
        retry = 0
        if remote:
            if not self.conn:
                raise exceptions.ReaderException("Can't find any reader connected.")
            return

        try:
            self._reader = reader.get(index)
        except reader.ReaderException as error:
            raise exceptions.ReaderException("Can't find any reader connected.") from error

        max_retries = 3
        for retry in range(max_retries):
            try:
                self._reader.connect()
                break
            except reader.CardException as error:
                if retry == max_retries - 1:
                    raise exceptions.CardException("The reader has no card inserted") from error
                sleep(0.2)

    def __del__(self):
        self._clear_session_keys()
        if self._reader:
            del self._reader

    def disconnect(self) -> None:
        """
        Disconnect from the card reader and clean up the connection.

        This method properly closes the connection to the card reader without
        deleting the Connection object itself.
        """
        self._clear_session_keys()
        if self._reader:
            try:
                self._reader.disconnect()
            except (AttributeError, reader.ConnectionException):
                # Ignore disconnect errors: disconnect is best-effort and should not raise.
                logger.debug("Failed to disconnect from reader", exc_info=True)

    def _clear_session_keys(self) -> None:
        """Overwrite session keys with zeros to reduce exposure in memory."""
        key_len = len(self._aes_key) if self._aes_key else 32
        mac_len = len(self._mac_key) if self._mac_key else 32
        self._aes_key = b"\x00" * key_len
        self._mac_key = b"\x00" * mac_len
        self._iv = b"\x00" * 16
        self._mac_iv = b"\x00" * 16
        self._mac_counter = 0
        # Mark session as closed so _open_secure_channel will re-negotiate.
        self._aes_key = b""

    def send_apdu(self, apdu: List[int]) -> Tuple[List[int], int, int]:
        """
        Send data to the card in plain format

        :param int apdu: list of the APDU header
        :return bytes: Result of the query that was sent to the card
        :rtype: bytes

        :raises ConnectionException: Issue in the connection
        """
        t_env = 0
        if self.debug:
            payload_len = max(len(apdu) - 5, 0)
            header_hex = list_to_hexadecimal(apdu[:4]) if len(apdu) >= 4 else list_to_hexadecimal(apdu)
            # Only log the APDU header (CLA INS P1 P2); payload is encrypted or
            # may contain sensitive material in rare plaintext commands.
            logger.debug("--> sending : %d bytes data  header: %s  payload: [%d bytes]",
                         payload_len, header_hex, payload_len)
            t_env = time()

        if self.remote:
            data, status1, status2 = self.remote_read(apdu)
        else:
            try:
                data, status1, status2 = self._reader.send(apdu)
            except reader.ConnectionException as error:
                raise exceptions.ConnectionException("Connection issue") from error

        if self.debug:
            t_ans = int((time() - t_env) * 10000) / 10.0
            logger.debug("<-- received : %02x%02x : %d bytes data  --  time : %.1f ms",
                         status1, status2, len(data), t_ans)

        self._check_response_code(status1, status2)

        return data, status1, status2

    def send_encrypted(self, apdu: List[int], data: bytes, receive_long: bool = False) -> bytes:
        """
        Send data to the card in encrypted format

        :param int apdu: list of the APDU header
        :param data: bytes of the data payload (in clear, will be encrypted)
        :param bool receive_long:
        :return bytes: Result of the query that was sent to the card
        :rtype: bytes

        :raises CryptnoxException: General exceptions
        """

        self._open_secure_channel()

        # GAP-01 (2.0.0+ applets only): bump the per-session anti-replay counter
        # once per command. The SAME value authenticates this command and its
        # response (used by both _encrypt and _decode below). Placed after
        # _open_secure_channel so the nested mutual-auth send uses counter 1 and
        # this command follows on. 1.6.x applets have no counter -> legacy MAC.
        if self._uses_mac_counter:
            self._mac_counter += 1

        # Every command but MUTUALLY AUTHENTICATE and CHECK USER KEY consumes a
        # user-key grant on 2.0.0+ applets, even one the card then rejects.
        if apdu[1] not in (0x11, 0xD6):
            self.protected_commands += 1

        if self.debug:
            # Log APDU header and data length only — the cleartext payload can
            # contain PINs, PUKs, seeds or pairing keys and must not be printed.
            header_hex = list_to_hexadecimal(apdu[:4]) if len(apdu) >= 4 else list_to_hexadecimal(apdu)
            logger.debug("--> sending (SCP) : %d bytes data  header: %s  payload: [%d bytes]",
                         len(data), header_hex, len(data))

        rep_list, mac_value = self._encrypt(apdu, data, receive_long)

        rep = bytes(rep_list)

        data_decoded = self._decode(rep, mac_value)

        status = data_decoded[-2:]
        received = data_decoded[:-2]
        self._iv = rep[:16]
        if self.debug:
            logger.debug("<-- received (SCP) : %s : %d bytes data", status.hex(), len(received))

        self._check_response_code(status[0], status[1])
        if status[0] != 0x90 or status[1] != 0x00:
            raise exceptions.GenericException(status)

        return received

    @staticmethod
    def _check_response_code(code1: int, code2: int) -> None:
        if code1 == 0x69 and code2 == 0x82:
            raise exceptions.ConnectionException("Error in secure channel communication. "
                                                 "Check pairing_key.")

        if (code1 == 0x6A and code2 == 0x80) or (code1 == 0x67 and code2 == 0x00):
            raise exceptions.DataValidationException("Data is not valid. Also check the numbers "
                                                     "you entered.")

        if code1 == 0x6A and code2 == 0x82:
            raise exceptions.FirmwareException("Error firmware not found. Check if Cryptnox is "
                                               "connected")

        if code1 == 0x63 and code2 & 0xF0 == 0xC0:
            raise exceptions.PinException(number_of_retries=code2 - 0xC0)

        if code1 == 0x98 and code2 & 0xF0 == 0x40:
            raise exceptions.PukException(number_of_retries=code2 - 0x40)

        if code1 == 0x69 and code2 == 0x85:
            raise exceptions.PinAuthenticationException("PIN code wasn't authorized")

    def _decode(self, rep: bytes, mac_value: bytes) -> bytes:
        rep_data = rep[16:]
        rep_mac = rep[:16]
        data_rec_length = len(rep)
        # Check MAC
        if data_rec_length >= 256:
            data_mac_list = [0, data_rec_length >> 8, data_rec_length & 255] + \
                            [0] * 13
        else:
            data_mac_list = [data_rec_length & 0xFF] + [0] * 15
        # GAP-01 (2.0.0+): same counter value as the command this answers (bound
        # into the response MAC), so a replayed response also fails here. 1.6.x:
        # legacy MAC.
        if self._uses_mac_counter:
            ctrblk = self._mac_counter.to_bytes(16, "big")
            mac_datar = ctrblk + bytes(data_mac_list) + rep_data
        else:
            mac_datar = bytes(data_mac_list) + rep_data
        mac_valr = aes_encrypt(self._mac_key, self._mac_iv, mac_datar)[-16:]
        if mac_valr != rep_mac:
            raise exceptions.CryptnoxException("Error (SCP) : Bad MAC received")

        try:
            data_decoded = remove_padding(aes_decrypt(self._aes_key,
                                                      mac_value, rep_data))
        except (ValueError, KeyError) as error:
            raise exceptions.CryptnoxException("Error (SCP) : Error during decryption (bad padding,"
                                               " wrong key)") from error

        return data_decoded

    def _encrypt(self, apdu: List[int], data: bytes,
                 receive_long: bool) -> Tuple[List[int], Union[int, bytes]]:
        padded = pad_data(data)
        try:
            data_enc = aes_encrypt(self._aes_key, self._iv, padded)
            data_length = len(padded) + 16
        finally:
            # Last reachable copy of the cleartext payload — for PIN-bearing
            # commands the caller's wipe is pointless without this one.
            secure_pin.wipe(padded)

        if receive_long or data_length >= 256:
            cmdh = apdu + [0, data_length >> 8, data_length & 0xFF]
            data_mac_list = cmdh + [0] * 9
        else:
            cmdh = apdu + [data_length]
            data_mac_list = cmdh + [0] * 11
        # GAP-01 (2.0.0+): prepend the current command counter as a 16-byte
        # big-endian block so a replayed command (stale counter) fails the MAC.
        # Block-aligned. 1.6.x applets: legacy MAC (no counter block).
        if self._uses_mac_counter:
            ctrblk = self._mac_counter.to_bytes(16, "big")
            mac_data = ctrblk + bytes(data_mac_list) + data_enc
        else:
            mac_data = bytes(data_mac_list) + data_enc
        mac_value = aes_encrypt(self._mac_key, self._mac_iv, mac_data)[-16:]

        data_apdu = mac_value + data_enc
        rep_list = self.send_apdu(cmdh + binary_to_list(data_apdu))[0]

        return rep_list, mac_value

    def _open_secure_channel(self, pairing_secret: bytes = b"", pairing_key_index: int = 0) -> None:
        pairing_secret = pairing_secret or self.pairing_secret
        if self._aes_key:
            return

        session_private_key = ec.generate_private_key(self.algorithm())

        session_public_key = session_private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint)
        data = bytes.fromhex(f"{len(session_public_key):x}" +
                             session_public_key.hex())
        apdu_osc = [0x80, 0x10, pairing_key_index, 0x00] + binary_to_list(data)
        rep = self.send_apdu(apdu_osc)[0]

        if len(rep) != 32:
            raise exceptions.CryptnoxException("Bad data during secure channel opening")

        # Derive session keys — if anything fails, wipe partial state so the
        # next call to _open_secure_channel will start fresh.
        try:
            sess_salt = bytes(rep[:32])

            public_key = ec.EllipticCurvePublicKey.from_encoded_point(
                self.algorithm(), bytes.fromhex(self.session_public_key))
            dh_secret = session_private_key.exchange(ec.ECDH(), public_key)

            secret = dh_secret + pairing_secret + sess_salt
            session_secrets = hashlib.sha512(secret).digest()
            self._aes_key = session_secrets[:32]
            self._mac_key = session_secrets[32:]
            # Initial encryption IV = first 16 bytes of Kenc, matching the card
            # (which keeps secret[0..16] of the derived key as its initial IV).
            # Needed so the mutual-auth challenge decrypts correctly on-card and
            # the SHA256(Kenc || challenge) proof matches; the rolling IV (= last
            # MAC) takes over after the first command.
            self._iv = self._aes_key[:16]
            self._mac_iv = bytes([0] * 16)
            # GAP-01: fresh session -> anti-replay counter starts at 0; the first
            # wrapped command (mutual auth, below) bumps it to 1, in lockstep with
            # the card.
            self._mac_counter = 0

            data = secrets.token_bytes(nbytes=32)
            cmd = [0x80, 0x11, 0, 0]
            resp = self.send_encrypted(cmd, data)

            if len(resp) != 32:
                raise exceptions.CryptnoxException("Bad data during secure channel testing")
            # Mutual-auth proof (2.0.0+): the card returns SHA256(Kenc || challenge),
            # bound to the challenge we just sent, proving it holds the session
            # encryption key. 1.6.x returns raw random -> skip for those.
            ver = self.applet_version or []
            if len(ver) > 0 and ver[0] >= 2 \
                    and hashlib.sha256(self._aes_key + data).digest() != resp:
                raise exceptions.CryptnoxException(
                    "Mutual auth failed: bad SHA256(Kenc || challenge)")
        except Exception:
            # Key derivation or channel test failed — clear partial keys so
            # the session is not left in a half-open state.
            self._clear_session_keys()
            raise

    # Default timeout (seconds) for remote socket operations.
    _REMOTE_TIMEOUT = 30

    def remote_read(self, apdu: List[int]) -> Tuple[List[int], int, int]:
        if not self.conn:
            raise ConnectionError('Calling remote read without connection')

        # Apply a socket-level timeout so we never hang indefinitely.
        previous_timeout = self.conn.gettimeout()
        self.conn.settimeout(self._REMOTE_TIMEOUT)
        try:
            return self._remote_read_inner(apdu)
        finally:
            self.conn.settimeout(previous_timeout)

    def _remote_read_inner(self, apdu: List[int]) -> Tuple[List[int], int, int]:
        message = json.dumps(apdu).encode('utf-8')
        msg_length = len(message)
        send_length = str(msg_length).encode('utf-8')
        send_length += (" " * (64 - len(send_length))).encode('utf-8')
        self.conn.send(send_length + message)

        message = self.conn.recv(64)
        if not message:
            raise ConnectionError('Remote connection closed unexpectedly')

        try:
            message_length = int(message.decode('utf-8'))
        except ValueError as error:
            raise ConnectionError('Error in remote connection') from error

        received_message = self.conn.recv(message_length)
        if not received_message:
            raise ConnectionError('Remote connection closed unexpectedly')

        try:
            response = json.loads(received_message)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ConnectionError('Error in remote connection') from error

        data, status1, status2 = response
        return data, status1, status2

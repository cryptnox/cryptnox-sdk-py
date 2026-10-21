from cryptnox_sdk_py.card.basic_g1 import Basic
from cryptnox_sdk_py.enums import AuthType


class FakeConnection:
    protected_commands = 0


def make_card(version):
    card = Basic.__new__(Basic)  # skip SELECT/pairing
    card.connection = FakeConnection()
    card.applet_version = version
    card.auth_type = AuthType.NO_AUTH
    return card


def test_user_key_grant_lapses_after_one_command_on_v2():
    card = make_card([2, 0, 0])
    card.auth_type = AuthType.USER_KEY
    assert card.open
    card.connection.protected_commands += 1
    assert not card.open
    assert card.auth_type == AuthType.NO_AUTH


def test_user_key_grant_sticks_on_v1():
    card = make_card([1, 6, 0])
    card.auth_type = AuthType.USER_KEY
    card.connection.protected_commands += 3
    assert card.auth_type == AuthType.USER_KEY


def test_pin_auth_survives_commands_on_v2():
    card = make_card([2, 0, 0])
    card.auth_type = AuthType.PIN
    card.connection.protected_commands += 3
    assert card.auth_type == AuthType.PIN


def test_consumed_grant_not_promoted_to_pin():
    card = make_card([2, 0, 0])
    card.auth_type = AuthType.USER_KEY

    def change_secret(*_):
        card.connection.protected_commands += 1
    card._change_secret = change_secret
    card.change_pin("1234")
    assert card.auth_type == AuthType.NO_AUTH

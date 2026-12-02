"""Neither log output nor error text may carry a client key, a client name or a scope-holder identifier."""

import itertools
import logging

import pytest

from oidcauthlib.authorization import (
    ClientKeysFormatError,
    ClientSlugResolver,
    ReaderConfigurationError,
    parse_client_keys_lenient,
    parse_client_keys_strict,
    resolve_admin_access,
    validate_reader_configuration,
)

KEYS = ("synthetic-key-alpha", "synthetic-key-beta", "synthetic-key-dup-1", "synthetic-key-dup-2")
NAMES = ("SyntheticAlpha", "SyntheticBeta", "SyntheticDup", "syntheticdup")
HOLDERS = ("synthetic-subject-1", "synthetic.person@example.invalid")
SENSITIVE = (*KEYS, *NAMES, *HOLDERS)
RAW_MAPPING = ",".join(f"{name}={key}" for name, key in zip(NAMES, KEYS, strict=True))
POOL = [
    "user/chat.read",
    "user/*.*",
    "access/syntheticalpha.*",
    "access/*.*",
    "access/syntheticdup.*",
    "access/unknown.*",
    "patient/*.read",
    "admin/*.*",
    *HOLDERS,
]


# The ambiguity warning names the slug (the lowercased client name) by design, so the lowercase
# name is not sensitive in log output; every key, every other spelling of a name and every holder is.
LOG_SENSITIVE = tuple(value for value in SENSITIVE if value != "syntheticdup")


def _assert_clean(text: str, *, sensitive: tuple[str, ...] = SENSITIVE) -> None:
    assert [value for value in sensitive if value in text] == []


def _assert_log_clean(text: str) -> None:
    _assert_clean(text, sensitive=LOG_SENSITIVE)


def test_building_the_resolver_logs_no_key_or_name(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG):
        ClientSlugResolver.from_client_keys(clients=dict(zip(NAMES, KEYS, strict=True)))

    assert caplog.records
    _assert_log_clean(caplog.text)


@pytest.mark.parametrize("allow_all_tenants", [False, True], ids=["wildcard-off", "wildcard-on"])
def test_no_decision_logs_a_key_a_name_or_a_scope_holder(
    allow_all_tenants: bool, caplog: pytest.LogCaptureFixture
) -> None:
    clients = ClientSlugResolver.from_client_keys(clients=dict(zip(NAMES, KEYS, strict=True)))
    with caplog.at_level(logging.DEBUG):
        for size in range(4):
            for combo in itertools.combinations(POOL, size):
                resolve_admin_access(
                    scopes=[*combo, None],  # type: ignore[list-item]  # exercises the non-string warning too
                    admin_scopes=["admin/*.*"],
                    reader_scopes=["user/chat.read"],
                    clients=clients,
                    allow_all_tenants=allow_all_tenants,
                )

    _assert_log_clean(caplog.text)


@pytest.mark.parametrize(
    "raw", [RAW_MAPPING, "{broken " + RAW_MAPPING, '{"SyntheticAlpha": 1, "SyntheticAlpha": "synthetic-key-alpha"}']
)
def test_the_lenient_parser_logs_no_key_or_name(raw: str, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG):
        parse_client_keys_lenient(raw=raw)

    _assert_log_clean(caplog.text)


@pytest.mark.parametrize(
    "raw",
    [
        "SyntheticAlpha=synthetic-key-alpha,SyntheticAlpha=synthetic-key-beta",
        "SyntheticAlpha=synthetic-key-alpha,syntheticalpha=synthetic-key-beta",
        "SyntheticAlpha synthetic-key-alpha",
        "SyntheticAlpha=",
        '{"SyntheticAlpha": 12, "SyntheticBeta": "synthetic-key-beta"}',
        '{"SyntheticAlpha": "synthetic-key-alpha", "SyntheticAlpha": "synthetic-key-beta"}',
        '{"SyntheticAlpha": "synthetic-key-alpha"',
    ],
    ids=["repeat", "case-repeat", "no-equals", "blank-key", "non-string-value", "json-repeat", "bad-json"],
)
def test_the_strict_parser_error_never_contains_a_key_or_name(raw: str) -> None:
    with pytest.raises(ClientKeysFormatError) as raised:
        parse_client_keys_strict(raw=raw)

    _assert_clean(str(raised.value))


@pytest.mark.parametrize(
    ("reader_scopes", "admin_scopes", "raw"),
    [
        (["user/chat.read"], ["admin/*.*"], "SyntheticAlpha=synthetic-key-alpha,syntheticalpha=synthetic-key-beta"),
        (["user/chat.read"], ["admin/*.*"], "Synthetic*=synthetic-key-alpha"),
        (["user/chat.read"], ["admin/*.*"], ""),
        (["user/chat.read"], ["admin/*.*"], "SyntheticAlpha synthetic-key-alpha"),
        (["admin/*.*"], ["admin/*.*"], RAW_MAPPING),
        (["access/syntheticalpha.read"], ["admin/*.*"], RAW_MAPPING),
        (["user/*.*"], ["admin/*.*"], RAW_MAPPING),
        (["user/chat.read"], ["access/*.*"], RAW_MAPPING),
    ],
    ids=[
        "ambiguous",
        "wildcard-name",
        "empty-mapping",
        "no-equals",
        "overlap",
        "access-reader",
        "wildcard-reader",
        "access-admin",
    ],
)
def test_a_reader_configuration_error_never_contains_a_key_or_name(
    reader_scopes: list[str], admin_scopes: list[str], raw: str
) -> None:
    with pytest.raises(ReaderConfigurationError) as raised:
        validate_reader_configuration(reader_scopes=reader_scopes, admin_scopes=admin_scopes, client_keys_raw=raw)

    _assert_clean(str(raised.value))
    _assert_clean(repr(raised.value))

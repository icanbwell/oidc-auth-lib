"""Neither log output nor error text may carry a client key, a client name or a scope-holder identifier."""

import itertools
import logging

import pytest

from oidcauthlib.authorization.access import allowed_tenants, check_access
from oidcauthlib.authorization.client_keys import (
    ClientKeysFormatError,
    parse_client_keys_lenient,
    parse_client_keys_strict,
)
from oidcauthlib.authorization.client_slugs import ClientSlugResolver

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
    "system/*.*",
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


def test_no_decision_logs_a_key_a_name_or_a_scope_holder(caplog: pytest.LogCaptureFixture) -> None:
    clients = ClientSlugResolver.from_client_keys(clients=dict(zip(NAMES, KEYS, strict=True)))
    with caplog.at_level(logging.DEBUG):
        for size in range(4):
            for combo in itertools.combinations(POOL, size):
                scopes = [*combo, None]  # exercises the non-string warning too
                for key in KEYS:
                    decision = check_access(
                        scopes=scopes,  # type: ignore[arg-type]  # deliberately off-type input
                        tenant=key,
                        resource="chat",
                        action="read",
                        clients=clients,
                    )
                    _assert_clean(repr(decision))
                selection = allowed_tenants(
                    scopes=scopes,  # type: ignore[arg-type]  # deliberately off-type input
                    resource="chat",
                    action="read",
                    clients=clients,
                )
                _assert_clean(repr(selection))

    _assert_log_clean(caplog.text)


class _FailingResolver:
    """A resolver that raises with sensitive text in the message; neither the log nor a result may carry it."""

    @property
    def all_keys(self) -> frozenset[str]:
        raise RuntimeError(" ".join(SENSITIVE))


def test_a_resolver_failure_logs_and_returns_the_exception_type_only(caplog: pytest.LogCaptureFixture) -> None:
    scopes = ["user/*.*", "access/*.*", *HOLDERS]
    with caplog.at_level(logging.DEBUG):
        decision = check_access(
            scopes=scopes,
            tenant=KEYS[0],
            resource="chat",
            action="read",
            clients=_FailingResolver(),  # type: ignore[arg-type]  # deliberately off-type input
        )
        selection = allowed_tenants(
            scopes=scopes,
            resource="chat",
            action="read",
            clients=_FailingResolver(),  # type: ignore[arg-type]  # deliberately off-type input
        )

    assert decision.reason is not None and decision.reason.value == "resolver_error"
    assert selection.reason is not None and selection.reason.value == "resolver_error"
    _assert_clean(repr(decision))
    _assert_clean(repr(selection))
    assert [record.getMessage() for record in caplog.records] == [
        "Failed closed: the client resolver raised RuntimeError"
    ] * 2
    _assert_clean(caplog.text)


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

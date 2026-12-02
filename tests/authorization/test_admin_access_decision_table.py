"""The full decision table of ``resolve_admin_access``, checked against an independent reference."""

import itertools
import re

import pytest

from oidcauthlib.authorization import AdminAccess, AdminTier, ClientSlugResolver, DenialReason, resolve_admin_access
from tests.authorization.test_scopes import _oracle_covers

ADMIN_SCOPES = ["admin/*.*"]
READER_SCOPES = ["user/chat.read"]
CLIENTS = ClientSlugResolver.from_client_keys(
    clients={
        "Alpha": "synthetic-key-alpha",
        "Beta": "synthetic-key-beta",
        "Twin": "synthetic-key-1",
        "twin": "synthetic-key-2",
    }
)
# What the resolver should map, written out by hand rather than derived from the resolver.
REFERENCE_KEYS_BY_SLUG = {"alpha": "synthetic-key-alpha", "beta": "synthetic-key-beta"}  # "twin" is ambiguous
REFERENCE_ALL_KEYS = frozenset({"synthetic-key-alpha", "synthetic-key-beta", "synthetic-key-1", "synthetic-key-2"})
# A slug the FHIR server would treat as one code: printable ASCII, no space (the pool holds no other kind).
_ACCESS = re.compile(r"access/(?P<slug>[\x21-\x7e]+?)\.(?:\*|read)")

SCOPE_POOL = [
    "admin/*.*",
    "user/*.*",
    "system/chat.read",
    "access/alpha.*",
    "access/Beta.read",
    "access/*.*",
    "access/twin.*",
    "access/unknown.*",
    "access/alpha.write",
    "patient/*.read",
    # Hostile strings: one scope string that hides a patient scope, a tab-padded wildcard slug, and a space inside a slug.
    "openid,patient/x.read",
    "access/\t*.*",
    "access/al pha.*",
]
HIDDEN_PATIENT_SCOPES = ["patient/*.read", "openid,patient/x.read", "openid\tpatient/x.read", "a patient/x.read"]


def _is_patient_scope_string(scope: str) -> bool:
    """The reference deny: some word of the string (commas read as spaces) starts with ``patient/``."""
    return any(word.lower().startswith("patient/") for word in scope.replace(",", " ").split())


def _reference(*, held: frozenset[str], allow_all_tenants: bool) -> AdminAccess:
    if any(_is_patient_scope_string(scope) for scope in held):
        return AdminAccess.denied(reason=DenialReason.PATIENT_SCOPE)
    if set(ADMIN_SCOPES) <= held:
        return AdminAccess.admin()
    if not all(any(_oracle_covers(held=scope, required=need) for scope in held) for need in READER_SCOPES):
        return AdminAccess.denied(reason=DenialReason.NOT_A_READER)
    slugs = {match["slug"].lower() for scope in held if (match := _ACCESS.fullmatch(scope))}
    if not slugs:
        return AdminAccess.denied(reason=DenialReason.NO_ACCESS_SCOPE)
    if "*" in slugs and allow_all_tenants:
        return AdminAccess.reader(allowed_client_keys=REFERENCE_ALL_KEYS)
    keys = {REFERENCE_KEYS_BY_SLUG[slug] for slug in slugs if slug in REFERENCE_KEYS_BY_SLUG}
    if not keys:
        return AdminAccess.denied(reason=DenialReason.UNMAPPED_ACCESS_SCOPE)
    return AdminAccess.reader(allowed_client_keys=frozenset(keys))


def _resolve(*, scopes: list[str], allow_all_tenants: bool) -> AdminAccess:
    return resolve_admin_access(
        scopes=scopes,
        admin_scopes=ADMIN_SCOPES,
        reader_scopes=READER_SCOPES,
        clients=CLIENTS,
        allow_all_tenants=allow_all_tenants,
    )


def _every_subset() -> list[frozenset[str]]:
    return [
        frozenset(combo) for size in range(len(SCOPE_POOL) + 1) for combo in itertools.combinations(SCOPE_POOL, size)
    ]


@pytest.mark.parametrize("allow_all_tenants", [False, True], ids=["wildcard-off", "wildcard-on"])
def test_every_subset_of_a_realistic_scope_pool_matches_the_reference_decision(allow_all_tenants: bool) -> None:
    mismatches = [
        sorted(held)
        for held in _every_subset()
        if _resolve(scopes=sorted(held), allow_all_tenants=allow_all_tenants)
        != _reference(held=held, allow_all_tenants=allow_all_tenants)
    ]

    assert mismatches == []


@pytest.mark.parametrize("allow_all_tenants", [False, True], ids=["wildcard-off", "wildcard-on"])
def test_the_scope_pool_reaches_every_tier_and_every_denial_reason(allow_all_tenants: bool) -> None:
    outcomes = {
        (access.tier, access.denial_reason)
        for held in _every_subset()
        for access in [_resolve(scopes=sorted(held), allow_all_tenants=allow_all_tenants)]
    }

    expected = {(AdminTier.ADMIN, None), (AdminTier.READER, None)} | {(None, reason) for reason in DenialReason}
    assert outcomes == expected


@pytest.mark.parametrize("allow_all_tenants", [False, True], ids=["wildcard-off", "wildcard-on"])
def test_a_patient_scope_denies_first_whatever_other_scopes_are_held(allow_all_tenants: bool) -> None:
    others = [scope for scope in SCOPE_POOL if "patient/" not in scope]
    results = {
        _resolve(scopes=[patient_scope, *combo], allow_all_tenants=allow_all_tenants).denial_reason
        for patient_scope in HIDDEN_PATIENT_SCOPES
        for size in range(len(others) + 1)
        for combo in itertools.combinations(others, size)
    }

    assert results == {DenialReason.PATIENT_SCOPE}


@pytest.mark.parametrize("allow_all_tenants", [False, True], ids=["wildcard-off", "wildcard-on"])
def test_the_administrator_scopes_win_over_the_reader_tier_when_no_patient_scope_is_held(
    allow_all_tenants: bool,
) -> None:
    others = [scope for scope in SCOPE_POOL if scope != "admin/*.*" and "patient/" not in scope]
    results = {
        _resolve(scopes=["admin/*.*", *combo], allow_all_tenants=allow_all_tenants)
        for size in range(len(others) + 1)
        for combo in itertools.combinations(others, size)
    }

    assert results == {AdminAccess.admin()}


@pytest.mark.parametrize(
    ("scopes", "reason"),
    [
        ([], DenialReason.NOT_A_READER),
        (["user/chat.read"], DenialReason.NO_ACCESS_SCOPE),
        (["user/*.*"], DenialReason.NO_ACCESS_SCOPE),
        (["access/alpha.*"], DenialReason.NOT_A_READER),
        (["user/chat.read", "access/nobody.*"], DenialReason.UNMAPPED_ACCESS_SCOPE),
        (["user/chat.read", "access/twin.*"], DenialReason.UNMAPPED_ACCESS_SCOPE),
        (["user/chat.read", "patient/*.read"], DenialReason.PATIENT_SCOPE),
    ],
    ids=[
        "no-scopes",
        "reader-without-tenant",
        "wildcard-reader-without-tenant",
        "tenant-without-reader",
        "unmapped-tenant",
        "ambiguous-tenant",
        "patient",
    ],
)
def test_each_denial_reason_names_the_piece_that_is_missing(scopes: list[str], reason: DenialReason) -> None:
    access = _resolve(scopes=scopes, allow_all_tenants=False)

    assert access.tier is None
    assert access.denial_reason is reason
    assert access.allowed_client_keys == frozenset()


@pytest.mark.parametrize(
    "reader_scopes", [[], [""], [" "], ["user/chat.read", ""]], ids=["none", "empty", "blank", "one-blank"]
)
def test_with_no_usable_reader_scopes_configured_no_one_is_a_reader(reader_scopes: list[str]) -> None:
    access = resolve_admin_access(
        scopes=["user/chat.read", "user/*.*", "access/alpha.*", ""],
        admin_scopes=ADMIN_SCOPES,
        reader_scopes=reader_scopes,
        clients=CLIENTS,
        allow_all_tenants=True,
    )

    assert access.denial_reason is DenialReason.NOT_A_READER


def test_with_no_usable_reader_scopes_configured_an_administrator_is_still_an_administrator() -> None:
    access = resolve_admin_access(
        scopes=["admin/*.*"], admin_scopes=ADMIN_SCOPES, reader_scopes=[], clients=CLIENTS, allow_all_tenants=True
    )

    assert access.tier is AdminTier.ADMIN


@pytest.mark.parametrize("admin_scopes", [[], [""], ["admin/*.*", ""]], ids=["none", "blank", "one-blank"])
def test_with_no_usable_administrator_scopes_configured_no_one_is_an_administrator(admin_scopes: list[str]) -> None:
    access = resolve_admin_access(
        scopes=["admin/*.*", "user/chat.read", ""],
        admin_scopes=admin_scopes,
        reader_scopes=READER_SCOPES,
        clients=CLIENTS,
    )

    assert access.tier is not AdminTier.ADMIN

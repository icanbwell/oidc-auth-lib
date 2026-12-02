"""Security invariants of the tier decision, checked over every combination of a small scope universe.

Each test enumerates all subsets of a universe of hostile and ordinary scopes and compares
``resolve_admin_access`` with an independent oracle, so a regression in any combination (not only the
hand-picked ones) fails. Synthetic names and keys only.
"""

import itertools
from collections.abc import Iterator

import pytest

from oidcauthlib.authorization import (
    AdminTier,
    ClientSlugResolver,
    DenialReason,
    resolve_admin_access,
    scopes_satisfy,
)

ADMIN_SCOPES = ["admin"]
READER_SCOPES = ["user/chat.read"]
CLIENTS = {"Alpha": "key-alpha", "Beta": "key-beta", "Gamma": "key-gamma"}
ALL_KEYS = frozenset(CLIENTS.values())

UNIVERSE = [
    "user/chat.read",  # the exact reader scope
    "system/*.*",  # aliased wildcard
    "user/*.write",  # wrong action
    "*/*.*",  # wildcard context, never a context
    "User/*.*",  # wrong case, covers nothing
    "patient/x.read",  # always denies
    "admin",  # the administrator scope
    "access/*.*",  # all tenants
    "access/alpha.*",  # one tenant
    "access/beta.read",  # one tenant, read suffix
    "access/ghost.*",  # unmapped tenant
    "openid",  # generic
]
READER_COVERING = {"user/chat.read", "system/*.*"}


def _subsets() -> Iterator[frozenset[str]]:
    for size in range(len(UNIVERSE) + 1):
        for combo in itertools.combinations(UNIVERSE, size):
            yield frozenset(combo)


def _resolver() -> ClientSlugResolver:
    return ClientSlugResolver.from_client_keys(clients=CLIENTS)


def _oracle(*, held: frozenset[str], allow_all_tenants: bool) -> tuple[AdminTier | None, frozenset[str] | None]:
    """The expected tier and keys, written without calling the code under test."""
    if any(scope.startswith("patient/") for scope in held):
        return None, frozenset()
    if "admin" in held:
        return AdminTier.ADMIN, None
    if not held & READER_COVERING:
        return None, frozenset()
    keys: set[str] = set()
    if "access/*.*" in held and allow_all_tenants:
        keys |= ALL_KEYS
    if "access/alpha.*" in held:
        keys.add("key-alpha")
    if "access/beta.read" in held:
        keys.add("key-beta")
    return (AdminTier.READER, frozenset(keys)) if keys else (None, frozenset())


@pytest.mark.parametrize("allow_all_tenants", [True, False])
def test_every_scope_combination_matches_the_independent_oracle(allow_all_tenants: bool) -> None:
    clients = _resolver()

    for held in _subsets():
        access = resolve_admin_access(
            scopes=held,
            admin_scopes=ADMIN_SCOPES,
            reader_scopes=READER_SCOPES,
            clients=clients,
            allow_all_tenants=allow_all_tenants,
        )

        expected_tier, expected_keys = _oracle(held=held, allow_all_tenants=allow_all_tenants)
        assert (access.tier, access.allowed_client_keys) == (expected_tier, expected_keys), sorted(held)


@pytest.mark.parametrize("allow_all_tenants", [True, False])
def test_a_patient_scope_denies_in_every_combination(allow_all_tenants: bool) -> None:
    clients = _resolver()

    for held in _subsets():
        if "patient/x.read" not in held:
            continue
        access = resolve_admin_access(
            scopes=held,
            admin_scopes=ADMIN_SCOPES,
            reader_scopes=READER_SCOPES,
            clients=clients,
            allow_all_tenants=allow_all_tenants,
        )

        assert access.denial_reason is DenialReason.PATIENT_SCOPE, sorted(held)


def test_a_reader_never_reads_a_tenant_it_holds_no_access_scope_for() -> None:
    clients = _resolver()

    for held in _subsets():
        access = resolve_admin_access(
            scopes=held,
            admin_scopes=ADMIN_SCOPES,
            reader_scopes=READER_SCOPES,
            clients=clients,
            allow_all_tenants=False,
        )

        if access.tier is AdminTier.READER:
            assert access.allowed_client_keys is not None
            assert "key-gamma" not in access.allowed_client_keys, sorted(held)
            assert access.allowed_client_keys <= {"key-alpha", "key-beta"}, sorted(held)


def test_removing_a_scope_never_widens_a_decision_unless_it_was_the_patient_scope() -> None:
    clients = _resolver()
    rank = {None: 0, AdminTier.READER: 1, AdminTier.ADMIN: 2}

    def decide(held: frozenset[str]) -> tuple[int, frozenset[str]]:
        access = resolve_admin_access(
            scopes=held,
            admin_scopes=ADMIN_SCOPES,
            reader_scopes=READER_SCOPES,
            clients=clients,
            allow_all_tenants=True,
        )
        return rank[access.tier], access.allowed_client_keys or frozenset()

    for held in _subsets():
        if "patient/x.read" in held:
            continue
        for removed in held:
            smaller_rank, smaller_keys = decide(held - {removed})
            larger_rank, larger_keys = decide(held)
            assert smaller_rank <= larger_rank, (sorted(held), removed)
            if larger_rank == 1 and smaller_rank == 1:
                assert smaller_keys <= larger_keys, (sorted(held), removed)


@pytest.mark.parametrize("held", ["user/chat.read access/*.*", b"user/chat.read", "patient/x.read"])
def test_a_bare_string_or_bytes_of_scopes_is_never_read_as_a_grant(held: str | bytes) -> None:
    access = resolve_admin_access(
        scopes=held,  # type: ignore[arg-type]
        admin_scopes=ADMIN_SCOPES,
        reader_scopes=READER_SCOPES,
        clients=_resolver(),
    )

    assert access.tier is None
    assert access.allowed_client_keys == frozenset()


def test_scopes_satisfy_agrees_with_the_decision_on_the_reader_requirement() -> None:
    for held in _subsets():
        satisfied = scopes_satisfy(held_scopes=held, required_scopes=READER_SCOPES, deny_scope_prefixes=["patient/"])

        assert satisfied == (bool(held & READER_COVERING) and "patient/x.read" not in held), sorted(held)


@pytest.mark.parametrize("slug", ["alpha", "ALPHA", "beta", "ghost", "*", "", "a", "alpha.read"])
def test_a_slug_never_selects_a_key_outside_the_resolver(slug: str) -> None:
    clients = _resolver()

    assert clients.keys_for(slug=slug) <= clients.all_keys

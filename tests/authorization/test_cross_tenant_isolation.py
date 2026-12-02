"""Cross-tenant isolation of ``resolve_admin_access``: a reader of one tenant never receives another's keys."""

import pytest

from oidcauthlib.authorization import AdminAccess, AdminTier, ClientSlugResolver, DenialReason, resolve_admin_access

READER_SCOPE = "user/chat.read"
KEY_ALPHA = "synthetic-key-alpha"
KEY_BETA = "synthetic-key-beta"
KEY_GAMMA = "synthetic-key-gamma"
CLIENTS = ClientSlugResolver.from_client_keys(
    clients={
        "Alpha": KEY_ALPHA,
        "Beta": KEY_BETA,
        "Gamma": KEY_GAMMA,
        "Twin": "synthetic-key-twin-1",
        "twin": "synthetic-key-twin-2",
    }
)
NAMED_KEYS = {"alpha": KEY_ALPHA, "beta": KEY_BETA, "gamma": KEY_GAMMA}


def _resolve(*, scopes: list[str], allow_all_tenants: bool = False) -> AdminAccess:
    return resolve_admin_access(
        scopes=scopes,
        admin_scopes=["admin/*.*"],
        reader_scopes=[READER_SCOPE],
        clients=CLIENTS,
        allow_all_tenants=allow_all_tenants,
    )


@pytest.mark.parametrize("allow_all_tenants", [False, True], ids=["wildcard-off", "wildcard-on"])
@pytest.mark.parametrize("slug", sorted(NAMED_KEYS))
def test_a_reader_of_one_tenant_receives_only_that_tenants_key(slug: str, allow_all_tenants: bool) -> None:
    access = _resolve(scopes=[READER_SCOPE, f"access/{slug}.*"], allow_all_tenants=allow_all_tenants)

    assert access.tier is AdminTier.READER
    assert access.allowed_client_keys == frozenset({NAMED_KEYS[slug]})


@pytest.mark.parametrize("suffix", [".*", ".read"])
def test_the_read_and_wildcard_suffixes_select_the_same_single_tenant(suffix: str) -> None:
    access = _resolve(scopes=[READER_SCOPE, f"access/beta{suffix}"])

    assert access.allowed_client_keys == frozenset({KEY_BETA})


@pytest.mark.parametrize(
    ("slugs", "expected"),
    [
        (["alpha", "beta"], {KEY_ALPHA, KEY_BETA}),
        (["beta", "gamma"], {KEY_BETA, KEY_GAMMA}),
        (["alpha", "beta", "gamma"], {KEY_ALPHA, KEY_BETA, KEY_GAMMA}),
        (["alpha", "alpha"], {KEY_ALPHA}),
    ],
    ids=["two", "other-two", "three", "repeated"],
)
def test_several_access_scopes_give_the_union_of_exactly_those_tenants(slugs: list[str], expected: set[str]) -> None:
    access = _resolve(scopes=[READER_SCOPE, *(f"access/{slug}.*" for slug in slugs)])

    assert access.allowed_client_keys == frozenset(expected)


@pytest.mark.parametrize(
    "extra_scope",
    ["access/unknown.*", "access/twin.*", "access/.*", "access/alpha.write", "Access/gamma.*"],
    ids=["unmapped", "ambiguous", "empty-slug", "write-suffix", "wrong-case-prefix"],
)
def test_an_access_scope_that_selects_nothing_never_widens_a_named_tenant(extra_scope: str) -> None:
    access = _resolve(scopes=[READER_SCOPE, "access/alpha.*", extra_scope])

    assert access.allowed_client_keys == frozenset({KEY_ALPHA})


def test_an_ambiguous_slug_selects_neither_of_its_clients() -> None:
    access = _resolve(scopes=[READER_SCOPE, "access/twin.*"])

    assert access.tier is None
    assert access.denial_reason is DenialReason.UNMAPPED_ACCESS_SCOPE
    assert access.allowed_client_keys == frozenset()


def test_an_unmapped_slug_is_denied_with_the_unmapped_reason() -> None:
    access = _resolve(scopes=[READER_SCOPE, "access/delta.*"])

    assert access.denial_reason is DenialReason.UNMAPPED_ACCESS_SCOPE
    assert access.allowed_client_keys == frozenset()


@pytest.mark.parametrize(
    "scopes",
    [
        ["access/alpha.*"],
        ["access/*.*"],
        ["access/alpha.*", "access/beta.*"],
    ],
    ids=["tenant-only", "wildcard-only", "two-tenants"],
)
@pytest.mark.parametrize("allow_all_tenants", [False, True], ids=["wildcard-off", "wildcard-on"])
def test_access_scopes_without_the_reader_scope_grant_nothing(scopes: list[str], allow_all_tenants: bool) -> None:
    access = _resolve(scopes=scopes, allow_all_tenants=allow_all_tenants)

    assert access.denial_reason is DenialReason.NOT_A_READER
    assert access.allowed_client_keys == frozenset()


def test_the_wildcard_slug_selects_every_client_when_allowed() -> None:
    access = _resolve(scopes=[READER_SCOPE, "access/*.*"], allow_all_tenants=True)

    assert access.tier is AdminTier.READER
    assert access.allowed_client_keys == CLIENTS.all_keys


def test_the_wildcard_slug_is_ignored_when_not_allowed_and_a_named_tenant_still_applies() -> None:
    access = _resolve(scopes=[READER_SCOPE, "access/*.*", "access/beta.*"], allow_all_tenants=False)

    assert access.allowed_client_keys == frozenset({KEY_BETA})


def test_the_wildcard_slug_alone_is_denied_when_not_allowed() -> None:
    access = _resolve(scopes=[READER_SCOPE, "access/*.read"], allow_all_tenants=False)

    assert access.denial_reason is DenialReason.UNMAPPED_ACCESS_SCOPE
    assert access.allowed_client_keys == frozenset()


@pytest.mark.parametrize("suffix", [".write", ".rs", ".cruds", ".r", ".READ", ""], ids=repr)
def test_an_access_scope_that_is_not_a_read_scope_selects_nothing(suffix: str) -> None:
    access = _resolve(scopes=[READER_SCOPE, f"access/alpha{suffix}"])

    assert access.denial_reason is DenialReason.NO_ACCESS_SCOPE
    assert access.allowed_client_keys == frozenset()


@pytest.mark.parametrize(
    "scope",
    ["Access/alpha.*", "ACCESS/alpha.*", " access/alpha.*", "access/alpha.* ", "access/alpha.*\n", "\taccess/alpha.*"],
    ids=repr,
)
def test_a_mixed_case_or_padded_access_scope_selects_nothing(scope: str) -> None:
    access = _resolve(scopes=[READER_SCOPE, scope])

    assert access.denial_reason is DenialReason.NO_ACCESS_SCOPE
    assert access.allowed_client_keys == frozenset()


@pytest.mark.parametrize("scope", ["access/ALPHA.*", "access/Alpha.read"], ids=repr)
def test_the_slug_inside_an_access_scope_is_matched_without_regard_to_ascii_case(scope: str) -> None:
    access = _resolve(scopes=[READER_SCOPE, scope])

    assert access.allowed_client_keys == frozenset({KEY_ALPHA})


@pytest.mark.parametrize("slug", ["alpha​", "аlpha", "alphа"], ids=["zero-width", "cyrillic-a", "cyrillic-end"])
def test_a_look_alike_slug_never_selects_a_tenant(slug: str) -> None:
    access = _resolve(scopes=[READER_SCOPE, f"access/{slug}.*"])

    assert access.allowed_client_keys == frozenset()
    assert access.tier is None


def test_each_tenant_scope_is_decided_independently_of_the_order_it_is_held_in() -> None:
    forward = _resolve(scopes=[READER_SCOPE, "access/alpha.*", "access/beta.*"])
    backward = _resolve(scopes=["access/beta.*", "access/alpha.*", READER_SCOPE])

    assert forward == backward


@pytest.mark.parametrize("slug", sorted(NAMED_KEYS))
def test_a_tenant_reader_never_receives_the_key_of_any_other_tenant(slug: str) -> None:
    others = {key for name, key in NAMED_KEYS.items() if name != slug}

    access = _resolve(scopes=[READER_SCOPE, f"access/{slug}.*"], allow_all_tenants=True)

    assert access.allowed_client_keys is not None
    assert access.allowed_client_keys.isdisjoint(others)

"""The configured exact admin scope set: precedence, exact matching, machine tokens, selection shape.

Synthetic scopes and client keys only. The oracle is written without calling the code under test.
"""

import itertools
import logging
from typing import Any

import pytest

import oidcauthlib.authorization.access as access_module
from oidcauthlib.authorization.access import (
    AccessDecision,
    AccessDenialReason,
    TenantSelection,
    allowed_tenants,
    check_access,
)
from oidcauthlib.authorization.actions import AccessAction
from oidcauthlib.authorization.client_slugs import ClientSlugResolver

CLIENTS = {"Alpha": "key-alpha", "Beta": "key-beta", "Gamma": "key-gamma"}
ALL_KEYS = frozenset(CLIENTS.values())
TENANTS = [*sorted(ALL_KEYS), "key-ghost"]
ADMIN = ("admin/*.*",)


def _resolver() -> ClientSlugResolver:
    return ClientSlugResolver.from_client_keys(clients=CLIENTS)


def _decide(
    scopes: list[str],
    *,
    tenant: str = "key-alpha",
    resource: str = "chat",
    action: str = "read",
    admin_scopes: Any = ADMIN,
    allow_all: bool = False,
) -> AccessDecision:
    return check_access(
        scopes=scopes,
        tenant=tenant,
        resource=resource,
        action=action,
        clients=_resolver(),
        allow_all_tenants=allow_all,
        admin_scopes=admin_scopes,
    )


def _select(
    scopes: list[str], *, admin_scopes: Any = ADMIN, allow_all: bool = False, action: str = "read"
) -> TenantSelection:
    return allowed_tenants(
        scopes=scopes,
        resource="chat",
        action=action,
        clients=_resolver(),
        allow_all_tenants=allow_all,
        admin_scopes=admin_scopes,
    )


ALLOWED = AccessDecision(allowed=True, reason=None)
P, M, U, N = (
    AccessDenialReason.PATIENT_SCOPE,
    AccessDenialReason.MISSING_SCOPE,
    AccessDenialReason.UNKNOWN_TENANT,
    AccessDenialReason.TENANT_NOT_SELECTED,
)


@pytest.mark.parametrize(
    ("scopes", "admin_scopes", "allow_all", "tenant", "resource", "action", "reason"),
    [
        # administrator: exact all-of match, any resource, action and tenant
        (["admin/*.*"], ADMIN, False, "key-alpha", "chat", "read", None),
        (["admin/*.*"], ADMIN, False, "key-beta", "other", "write", None),
        (["admin/*.*"], ADMIN, False, "key-alpha", "*", "read", None),
        # a tenant outside the resolver is allowed for an administrator, by design (3.5.0 admin was unrestricted)
        (["admin/*.*"], ADMIN, False, "key-ghost", "chat", "read", None),
        (["admin/*.*"], ADMIN, False, "KEY-ALPHA", "chat", "read", None),
        (["admin/*.*"], ADMIN, False, "", "chat", "read", U),
        (["admin/*.*"], ADMIN, False, "   ", "chat", "read", U),
        # admin scopes alone satisfy no user/ resource scope, yet the administrator is allowed
        (["admin/*.*", "openid"], ADMIN, True, "key-alpha", "chat", "read", None),
        # patient/ denies first, even for an administrator
        (["admin/*.*", "patient/x.read"], ADMIN, False, "key-alpha", "chat", "read", P),
        (["admin/*.*", "openid\tpatient/x.read"], ADMIN, True, "key-alpha", "chat", "read", P),
        # partial, blank, padded, wrong-case or wildcard-covered admin entries admit nobody as admin
        (["admin/a"], ("admin/a", "admin/b"), False, "key-alpha", "chat", "read", M),
        (["admin/a", "admin/b"], ("admin/a", "admin/b"), False, "key-alpha", "chat", "read", None),
        (["admin/a", "admin/b"], ("admin/a", ""), False, "key-alpha", "chat", "read", M),
        (["admin/a", "admin/b"], ("admin/a", "  "), False, "key-alpha", "chat", "read", M),
        (["admin/a", " admin/b"], ("admin/a", " admin/b"), False, "key-alpha", "chat", "read", M),
        (["admin/a"], (), False, "key-alpha", "chat", "read", M),
        (["Admin/*.*"], ADMIN, False, "key-alpha", "chat", "read", M),
        # exact match: a different or wider held admin scope does not satisfy the configured one
        (["admin/*.read"], ADMIN, False, "key-alpha", "chat", "read", M),
        (["admin/chat.read"], ADMIN, False, "key-alpha", "chat", "read", M),
        (["user/*.*"], ADMIN, False, "key-alpha", "chat", "read", N),
        (["system/*.*"], ("user/*.*",), False, "key-alpha", "chat", "read", N),
        # wildcard callers are unaffected by admin_scopes and gated by allow_all_tenants
        (["user/*.*", "access/*.*"], ADMIN, False, "key-alpha", "chat", "read", N),
        (["user/*.*", "access/*.*"], ADMIN, True, "key-alpha", "chat", "read", None),
        (["user/*.*", "access/*.*"], ADMIN, True, "key-ghost", "chat", "read", U),
        (["user/*.*", "access/alpha.*"], ADMIN, False, "key-alpha", "chat", "read", None),
        # admin scopes together with wildcard scopes: the administrator wins, tenant or not
        (["admin/*.*", "user/*.*", "access/alpha.*"], ADMIN, False, "key-beta", "chat", "write", None),
    ],
    ids=lambda value: repr(value)[:24],
)
def test_admin_precedence_table(
    scopes: list[str],
    admin_scopes: tuple[str, ...],
    allow_all: bool,
    tenant: str,
    resource: str,
    action: str,
    reason: AccessDenialReason | None,
) -> None:
    decision = _decide(
        scopes, tenant=tenant, resource=resource, action=action, admin_scopes=admin_scopes, allow_all=allow_all
    )

    assert decision == AccessDecision(allowed=reason is None, reason=reason)


@pytest.mark.parametrize("allow_all", [False, True], ids=["wildcard-off", "wildcard-on"])
def test_admin_scopes_default_to_none_so_the_admin_scope_alone_grants_nothing(allow_all: bool) -> None:
    decision = check_access(
        scopes=["admin/*.*"],
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
        allow_all_tenants=allow_all,
    )

    assert decision == AccessDecision(allowed=False, reason=M)


@pytest.mark.parametrize("admin_scopes", ["admin/*.*", b"admin/*.*", 5, None, [None], [5], object()], ids=repr)
def test_junk_admin_scopes_admit_nobody_as_admin_and_never_raise(admin_scopes: object) -> None:
    decision = _decide(["admin/*.*", "openid"], admin_scopes=admin_scopes)
    selection = _select(["admin/*.*", "openid"], admin_scopes=admin_scopes)

    assert decision == AccessDecision(allowed=False, reason=M)
    assert selection == TenantSelection(all_tenants=False, keys=frozenset())


def test_a_non_iterable_admin_scope_list_is_logged_by_type_name_only(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG):
        _decide(["admin/*.*"], admin_scopes=5)

    assert [record.getMessage() for record in caplog.records] == ["Failed closed: the admin scopes raised TypeError"]


@pytest.mark.parametrize(
    ("admin_scopes", "expected_fragment"),
    [
        ("admin/*.*", "single string"),
        ([""], "blank"),
        ([" admin/*.* "], "surrounding whitespace"),
        (["access/*.*"], "starts with 'access/'"),
        (["openid", "profile"], "generic scope"),
    ],
    ids=["bare-string", "blank", "padded", "access-entry", "generic-only"],
)
def test_an_unusable_admin_scope_set_is_logged_once_per_process_without_scope_values(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, admin_scopes: object, expected_fragment: str
) -> None:
    monkeypatch.setattr(access_module, "_logged_admin_scope_problems", set())

    with caplog.at_level(logging.DEBUG):
        first = _decide(["admin/*.*"], admin_scopes=admin_scopes)
        second = _decide(["admin/*.*"], admin_scopes=admin_scopes)
        _select(["admin/*.*"], admin_scopes=admin_scopes)

    messages = [record.getMessage() for record in caplog.records]
    assert first == second == AccessDecision(allowed=False, reason=M)
    assert len(messages) == 1
    assert expected_fragment in messages[0]
    assert "admin/*.*" not in messages[0]


@pytest.mark.parametrize("admin_scopes", [(), ["admin/*.*"]], ids=["empty", "valid"])
def test_a_usable_or_empty_admin_scope_set_logs_nothing(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, admin_scopes: object
) -> None:
    monkeypatch.setattr(access_module, "_logged_admin_scope_problems", set())

    with caplog.at_level(logging.DEBUG):
        _decide(["admin/*.*"], admin_scopes=admin_scopes)

    assert caplog.records == []


def test_a_machine_token_with_wildcards_is_not_an_administrator_and_is_denied_for_every_tenant() -> None:
    scopes = ["access/*.*", "user/*.*", "user/*.write"]
    for tenant, action in itertools.product(TENANTS, ["read", "write"]):
        decision = _decide(scopes, tenant=tenant, action=action, allow_all=False)
        assert decision.allowed is False, (tenant, action)
    assert _select(scopes, allow_all=False) == TenantSelection(all_tenants=False, keys=frozenset())


def test_the_administrator_selection_is_unrestricted_and_carries_every_client_key() -> None:
    selection = _select(["admin/*.*"])

    assert selection == TenantSelection(all_tenants=True, keys=ALL_KEYS, unrestricted=True)
    assert selection.keys == ALL_KEYS


@pytest.mark.parametrize("action", ["read", "write"])
def test_the_wildcard_selection_is_all_tenants_with_every_key_but_not_unrestricted(action: str) -> None:
    selection = _select(["user/*.*", "access/*.*"], allow_all=True, action=action)

    assert selection == TenantSelection(all_tenants=True, keys=ALL_KEYS, unrestricted=False)


def test_named_and_denied_selections_never_read_as_all_tenants() -> None:
    named = _select(["user/*.*", "access/alpha.*"])
    denied = _select(["user/*.*", "access/*.*", "patient/x.read"], allow_all=True)
    admin_with_patient = _select(["admin/*.*", "patient/x.read"])

    assert named == TenantSelection(all_tenants=False, keys=frozenset({"key-alpha"}))
    assert denied == TenantSelection(all_tenants=False, keys=frozenset())
    assert admin_with_patient == TenantSelection(all_tenants=False, keys=frozenset())
    assert named.unrestricted is False and denied.unrestricted is False


def test_the_tenant_selection_invariants_are_enforced() -> None:
    with pytest.raises(ValueError):
        TenantSelection(all_tenants=False, keys=frozenset({"key-alpha"}), unrestricted=True)
    with pytest.raises(TypeError):
        TenantSelection(all_tenants=False, keys="key-alpha")  # type: ignore[arg-type]  # off-type input
    assert TenantSelection(all_tenants=True, keys=ALL_KEYS, unrestricted=True).unrestricted is True
    assert isinstance(TenantSelection(all_tenants=False, keys={"key-alpha"}).keys, frozenset)  # type: ignore[arg-type]


@pytest.mark.parametrize("admin_scopes", [ADMIN, ()], ids=["admin-configured", "no-admin"])
@pytest.mark.parametrize("allow_all", [False, True], ids=["wildcard-off", "wildcard-on"])
def test_check_access_agrees_with_allowed_tenants_for_every_known_tenant(
    admin_scopes: tuple[str, ...], allow_all: bool
) -> None:
    universe = [
        "admin/*.*",
        "patient/x.read",
        "user/*.*",
        "user/chat.read",
        "access/alpha.*",
        "access/*.*",
        "system/*.write",
    ]
    for size in range(len(universe) + 1):
        for held in itertools.combinations(universe, size):
            for action in ["read", "write"]:
                selection = _select(list(held), admin_scopes=admin_scopes, allow_all=allow_all, action=action)
                for tenant in sorted(ALL_KEYS):
                    allowed = _decide(
                        list(held), tenant=tenant, action=action, admin_scopes=admin_scopes, allow_all=allow_all
                    ).allowed
                    assert allowed == (tenant in selection.keys), (held, tenant, action)
                    assert selection.keys <= ALL_KEYS


ADMIN_UNIVERSE = [
    "admin/a",
    "admin/b",
    "patient/x.read",
    "user/*.*",
    "user/chat.read",
    "access/alpha.*",
    "access/*.*",
    "system/*.write",
]
ADMIN_CONFIGS: list[Any] = [(), ("admin/a",), ("admin/a", "admin/b"), ("",), ("admin/a", " admin/b")]


def _oracle(
    *, held: frozenset[str], admin_scopes: tuple[str, ...], tenant: str, action: str, allow_all: bool
) -> AccessDecision:
    if any(scope.startswith("patient/") for scope in held):
        return AccessDecision(allowed=False, reason=P)
    configured = bool(admin_scopes) and all(scope.strip() == scope and scope for scope in admin_scopes)
    if configured and set(admin_scopes) <= held:
        return ALLOWED if tenant.strip() else AccessDecision(allowed=False, reason=U)
    covered = (
        ("user/*.*" in held)
        or ("user/chat.read" in held and action == "read")
        or ("system/*.write" in held and action == "write")
    )
    if not covered:
        return AccessDecision(allowed=False, reason=M)
    if tenant not in ALL_KEYS:
        return AccessDecision(allowed=False, reason=U)
    selected = "access/alpha.*" in held and tenant == "key-alpha" or ("access/*.*" in held and allow_all)
    return ALLOWED if selected else AccessDecision(allowed=False, reason=N)


@pytest.mark.parametrize("admin_scopes", ADMIN_CONFIGS, ids=repr)
@pytest.mark.parametrize("allow_all", [False, True], ids=["wildcard-off", "wildcard-on"])
def test_every_scope_combination_matches_the_independent_oracle_with_an_admin_dimension(
    admin_scopes: tuple[str, ...], allow_all: bool
) -> None:
    for size in range(len(ADMIN_UNIVERSE) + 1):
        for combo in itertools.combinations(ADMIN_UNIVERSE, size):
            held = frozenset(combo)
            for tenant, action in itertools.product([*TENANTS, ""], ["read", "write"]):
                decision = _decide(
                    list(held), tenant=tenant, action=action, admin_scopes=admin_scopes, allow_all=allow_all
                )

                expected = _oracle(
                    held=held, admin_scopes=admin_scopes, tenant=tenant, action=action, allow_all=allow_all
                )
                assert decision == expected, (sorted(held), admin_scopes, tenant, action)


BAD_ACTIONS: list[object] = [
    "delete",
    "*",
    "Read",
    "READ",
    "",
    " read",
    "read ",
    "re*",
    "read\x00",
    "a.b",
    None,
    5,
    b"read",
    ["read"],
]


@pytest.mark.parametrize("action", BAD_ACTIONS, ids=repr)
@pytest.mark.parametrize(
    ("scopes", "admin_scopes", "allow_all"),
    [
        (["admin/*.*"], ADMIN, False),
        (["admin/*.*", "user/*.*", "access/*.*"], ADMIN, True),
        (["user/*.*", "access/*.*"], (), True),
        (["system/*.*", "access/alpha.*"], (), False),
    ],
    ids=["administrator", "administrator-and-wildcards", "wildcard-holder", "named-tenant"],
)
def test_an_action_outside_the_closed_set_denies_for_administrators_and_wildcard_holders(
    action: object, scopes: list[str], admin_scopes: tuple[str, ...], allow_all: bool
) -> None:
    for tenant in TENANTS:
        decision = check_access(
            scopes=scopes,
            tenant=tenant,
            resource="chat",
            action=action,  # type: ignore[arg-type]  # deliberately off-type input
            clients=_resolver(),
            allow_all_tenants=allow_all,
            admin_scopes=admin_scopes,
        )
        assert decision == AccessDecision(allowed=False, reason=M), tenant
    selection = allowed_tenants(
        scopes=scopes,
        resource="chat",
        action=action,  # type: ignore[arg-type]  # deliberately off-type input
        clients=_resolver(),
        allow_all_tenants=allow_all,
        admin_scopes=admin_scopes,
    )
    assert selection == TenantSelection(all_tenants=False, keys=frozenset())


@pytest.mark.parametrize("action", [AccessAction.READ, AccessAction.WRITE, "read", "write"], ids=repr)
def test_the_closed_set_accepts_the_enum_and_the_exact_strings(action: AccessAction | str) -> None:
    assert _decide(["admin/*.*"], action=action) == ALLOWED
    assert _decide(["user/*.*", "access/alpha.*"], action=action) == ALLOWED


def test_patient_scope_denies_before_the_closed_action_check() -> None:
    decision = _decide(["admin/*.*", "patient/x.read"], action="delete")

    assert decision == AccessDecision(allowed=False, reason=P)


def test_the_closed_action_set_is_exactly_read_and_write() -> None:
    assert {action.value for action in AccessAction} == {"read", "write"}

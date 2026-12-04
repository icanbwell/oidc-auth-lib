"""``check_access`` and ``allowed_tenants``: the decision table, tenant isolation, agreement, fail-closed input.

Synthetic scopes and client keys only. The oracle is written without calling the code under test.
"""

import itertools
import logging
from collections.abc import Iterator
from types import MappingProxyType
from typing import Any

import pytest

from oidcauthlib.authorization.access import (
    AccessDecision,
    AccessDenialReason,
    TenantSelection,
    allowed_tenants,
    check_access,
)
from oidcauthlib.authorization.actions import AccessAction
from oidcauthlib.authorization.client_slugs import ClientSlugResolver

CLIENTS = {"alpha": "key-alpha", "beta": "key-beta", "gamma": "key-gamma", "delta": "key-delta"}
KEY_OF = {"alpha": "key-alpha", "beta": "key-beta", "gamma": "key-gamma"}
ALL_KEYS = frozenset(CLIENTS.values())
TENANTS = [*sorted(ALL_KEYS), "key-ghost"]
RESOURCES = ["chat", "other"]
ACTIONS = ["read", "write", "delete"]

# Each entry: (scope, covering rule) or (scope, selector rule); see the oracle below.
UNIVERSE = [
    "user/*.*",
    "user/chat.read",
    "system/chat.*",
    "user/other.read",
    "user/*.write",
    "patient/x.read",
    "access/alpha.*",
    "access/beta.read",
    "access/gamma.write",
    "access/*.read",
    "access/*.*",
    "access/*.write",
    "system/*.write",
]


def _resolver() -> ClientSlugResolver:
    return ClientSlugResolver.from_client_keys(clients=CLIENTS)


@pytest.mark.parametrize(
    ("selector", "action", "allowed"),
    [
        ("access/alpha.*", "read", True),
        ("access/alpha.*", "write", True),
        ("access/alpha.read", "read", True),
        ("access/alpha.read", "write", False),
        ("access/alpha.write", "write", True),
        ("access/alpha.write", "read", False),
        ("access/ALPHA.write", "write", False),
    ],
)
def test_tenant_selector_suffix_gates_the_action(selector: str, action: str, allowed: bool) -> None:
    decision = check_access(
        scopes=["user/*.*", selector],
        tenant="key-alpha",
        resource="chat",
        action=action,
        clients=_resolver(),
    )

    assert decision.allowed is allowed
    assert decision.reason is (None if allowed else AccessDenialReason.TENANT_NOT_SELECTED)


@pytest.mark.parametrize("tenant", ["KEY-ALPHA", "Key-Alpha", " key-alpha", "key-alpha ", "key-ghost", ""])
def test_the_tenant_is_the_exact_client_key_even_under_a_wildcard_grant(tenant: str) -> None:
    decision = check_access(
        scopes=["user/*.*", "access/*.*"],
        tenant=tenant,
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.UNKNOWN_TENANT)


@pytest.mark.parametrize("context", ["user", "system"])
def test_user_and_system_are_interchangeable_for_covering(context: str) -> None:
    decision = check_access(
        scopes=[f"{context}/chat.read", "access/alpha.*"],
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert decision.allowed is True


@pytest.mark.parametrize("scope", ["User/*.*", " user/*.*", "admin/*.*", "*/*.*", "access/*.*", "user/chat.*x"])
def test_a_scope_that_does_not_cover_denies_with_missing_scope(scope: str) -> None:
    decision = check_access(
        scopes=[scope, "access/alpha.*"],
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.MISSING_SCOPE)


@pytest.mark.parametrize("wildcard_scope", ["user/*.*", "system/*.*", "access/*.*"])
@pytest.mark.parametrize(
    "patient_scope", ["patient/x.read", "Patient/*.read", "openid patient/x.read", "a,patient/x.read"]
)
def test_a_patient_scope_denies_first_even_with_wildcard_and_admin_scopes(
    wildcard_scope: str, patient_scope: str
) -> None:
    decision = check_access(
        scopes=["user/*.*", "system/*.*", "access/*.*", wildcard_scope, patient_scope],
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.PATIENT_SCOPE)
    assert allowed_tenants(
        scopes=["user/*.*", "access/*.*", patient_scope],
        resource="chat",
        action="read",
        clients=_resolver(),
    ) == TenantSelection(all_tenants=False, keys=frozenset())


@pytest.mark.parametrize(
    ("tenant", "reason"),
    [
        ("key-ghost", AccessDenialReason.UNKNOWN_TENANT),
        ("", AccessDenialReason.UNKNOWN_TENANT),
        ("KEY-ALPHA", AccessDenialReason.UNKNOWN_TENANT),
        (" key-alpha", AccessDenialReason.UNKNOWN_TENANT),
        ("key-beta", AccessDenialReason.TENANT_NOT_SELECTED),
    ],
)
def test_unknown_and_unselected_tenants_are_told_apart(tenant: str, reason: AccessDenialReason) -> None:
    decision = check_access(
        scopes=["user/*.*", "access/alpha.*"],
        tenant=tenant,
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert decision == AccessDecision(allowed=False, reason=reason)


def test_an_ambiguous_slug_selects_neither_client() -> None:
    clients = ClientSlugResolver.from_client_keys(clients={"dup": "key-1", "dup ": "key-2", "Solo": "key-3"})

    results = [
        check_access(
            scopes=["user/*.*", "access/dup.*"],
            tenant=key,
            resource="chat",
            action="read",
            clients=clients,
        )
        for key in ("key-1", "key-2", "key-3")
    ]

    assert [result.allowed for result in results] == [False, False, False]


@pytest.mark.parametrize("action", ["read", "write"])
def test_a_wildcard_grant_still_selects_the_clients_whose_slug_is_ambiguous(action: str) -> None:
    clients = ClientSlugResolver.from_client_keys(clients={"dup": "key-1", "dup ": "key-2", "Solo": "key-3"})

    results = {
        key: check_access(
            scopes=["user/*.*", "access/*.*"], tenant=key, resource="chat", action=action, clients=clients
        )
        for key in ("key-1", "key-2", "key-3", "key-ghost")
    }
    selection = allowed_tenants(scopes=["user/*.*", "access/*.*"], resource="chat", action=action, clients=clients)

    assert {key: result.allowed for key, result in results.items()} == {
        "key-1": True,
        "key-2": True,
        "key-3": True,
        "key-ghost": False,
    }
    assert selection.all_tenants is True
    assert selection.keys == frozenset({"key-1", "key-2", "key-3"})


@pytest.mark.parametrize("slug", ["alpha​", "аlpha", "alphа", "al pha", " alpha", "alpha "], ids=repr)
def test_a_look_alike_slug_never_selects_a_tenant(slug: str) -> None:
    decision = check_access(
        scopes=["user/*.*", f"access/{slug}.*"],
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert decision.allowed is False


@pytest.mark.parametrize(
    "scope", ["Access/alpha.*", "ACCESS/alpha.*", "access/alpha.Read", "access/alpha.rs", "access/alpha"]
)
def test_a_malformed_access_scope_selects_nothing(scope: str) -> None:
    decision = check_access(
        scopes=["user/*.*", scope],
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert decision.reason is AccessDenialReason.TENANT_NOT_SELECTED


def test_the_decision_does_not_depend_on_scope_order() -> None:
    scopes = ["user/*.*", "access/alpha.read", "access/beta.write", "openid"]
    outcomes = {
        tuple(
            check_access(scopes=order, tenant=key, resource="chat", action="read", clients=_resolver()).allowed
            for key in ("key-alpha", "key-beta")
        )
        for order in itertools.permutations(scopes)
    }

    assert outcomes == {(True, False)}


@pytest.mark.parametrize(
    "scopes",
    [None, 5, object(), [None, 1, b"x", "user/*.*"]],
    ids=repr,
)
def test_junk_scopes_fail_closed_without_raising(scopes: object) -> None:
    decision = check_access(
        scopes=scopes,  # type: ignore[arg-type]  # deliberately off-type input
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
    )
    selection = allowed_tenants(
        scopes=scopes,  # type: ignore[arg-type]  # deliberately off-type input
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert decision.allowed is False
    assert selection == TenantSelection(all_tenants=False, keys=frozenset())


@pytest.mark.parametrize("scopes", ["user/*.* access/*.*", "patient/x.read", b"user/*.*"], ids=repr)
def test_a_bare_string_or_bytes_as_scopes_raises_type_error(scopes: str | bytes) -> None:
    with pytest.raises(TypeError):
        check_access(
            scopes=scopes,  # type: ignore[arg-type]  # deliberately wrong call shape
            tenant="key-alpha",
            resource="chat",
            action="read",
            clients=_resolver(),
        )
    with pytest.raises(TypeError):
        allowed_tenants(
            scopes=scopes,  # type: ignore[arg-type]  # deliberately wrong call shape
            resource="chat",
            action="read",
            clients=_resolver(),
        )


def test_non_string_entries_are_ignored_and_counted_in_one_warning_without_values(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.DEBUG):
        decision = check_access(
            scopes=["user/*.*", "access/alpha.*", None, 7],  # type: ignore[list-item]  # off-type entries
            tenant="key-alpha",
            resource="chat",
            action="read",
            clients=_resolver(),
        )

    assert decision.allowed is True
    assert [record.getMessage() for record in caplog.records] == ["Ignored 2 held scope entries that are not strings"]


def test_a_failing_scope_iterator_denies_instead_of_keeping_the_scopes_read_so_far(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken() -> Iterator[str]:
        yield "user/*.*"
        yield "access/alpha.*"
        raise RuntimeError("boom synthetic-secret")

    with caplog.at_level(logging.DEBUG):
        decision = check_access(
            scopes=broken(),
            tenant="key-alpha",
            resource="chat",
            action="read",
            clients=_resolver(),
        )
        selection = allowed_tenants(scopes=broken(), resource="chat", action="read", clients=_resolver())

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.MISSING_SCOPE)
    assert selection == TenantSelection(all_tenants=False, keys=frozenset())
    assert [record.getMessage() for record in caplog.records] == [
        "Failed closed: the scope list raised RuntimeError"
    ] * 2


def test_a_one_shot_scope_iterator_is_read_once() -> None:
    decision = check_access(
        scopes=iter(["user/*.*", "access/alpha.*"]),
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert decision.allowed is True


@pytest.mark.parametrize(
    "value",
    [None, 5, "", " ", "*", "chat*", "ch at", " chat", "chat ", "a/b", "chat\x00", "chat​", b"chat"],
    ids=repr,
)
def test_a_bad_resource_denies_with_missing_scope(value: object) -> None:
    held = f"user/{value}.read" if isinstance(value, str) else "user/*.*"
    decision = check_access(
        scopes=["user/*.*", held, "access/*.*"],
        tenant="key-alpha",
        resource=value,  # type: ignore[arg-type]  # deliberately off-type input
        action="read",
        clients=_resolver(),
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.MISSING_SCOPE)


@pytest.mark.parametrize(
    "value",
    [None, 5, "", " ", "*", "re*", "re ad", " read", "read ", "a.b", "a/b", "read\x00", "read​", b"read"],
    ids=repr,
)
def test_a_bad_action_denies_with_missing_scope_even_when_the_exact_string_is_held(value: object) -> None:
    held = f"user/chat.{value}" if isinstance(value, str) else "user/chat.read"
    decision = check_access(
        scopes=["user/*.*", held, "access/*.*"],
        tenant="key-alpha",
        resource="chat",
        action=value,  # type: ignore[arg-type]  # deliberately off-type input
        clients=_resolver(),
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.MISSING_SCOPE)


@pytest.mark.parametrize(("resource", "action"), [("*", "*"), ("*", "read"), ("chat", "*")])
def test_a_wildcard_request_is_not_satisfied_by_the_equal_wildcard_scope(resource: str, action: str) -> None:
    #  and a known tenant, so only the resource guard can produce MISSING_SCOPE.
    decision = check_access(
        scopes=["user/*.*", f"user/{resource}.{action}", "access/*.*"],
        tenant="key-alpha",
        resource=resource,
        action=action,
        clients=_resolver(),
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.MISSING_SCOPE)


@pytest.mark.parametrize("tenant", [None, 5, b"key-alpha", ["key-alpha"]], ids=repr)
def test_a_non_string_tenant_is_unknown(tenant: object) -> None:
    decision = check_access(
        scopes=["user/*.*", "access/*.*"],
        tenant=tenant,  # type: ignore[arg-type]  # deliberately off-type input
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.UNKNOWN_TENANT)


def test_a_broken_resolver_denies_instead_of_raising() -> None:
    decision = check_access(
        scopes=["user/*.*", "access/*.*"],
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=None,  # type: ignore[arg-type]  # deliberately off-type input
    )
    selection = allowed_tenants(
        scopes=["user/*.*", "access/alpha.*"],
        resource="chat",
        action="read",
        clients=None,  # type: ignore[arg-type]  # deliberately off-type input
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.RESOLVER_ERROR)
    assert selection == TenantSelection(all_tenants=False, keys=frozenset(), reason=AccessDenialReason.RESOLVER_ERROR)


def test_allowed_tenants_returns_all_for_a_wildcard_and_the_named_set_otherwise() -> None:
    clients = _resolver()

    everyone = allowed_tenants(scopes=["user/*.*", "access/*.*"], resource="chat", action="read", clients=clients)
    named = allowed_tenants(
        scopes=["user/*.*", "access/alpha.*", "access/beta.read", "access/gamma.write"],
        resource="chat",
        action="read",
        clients=clients,
    )
    wildcard_and_named = allowed_tenants(
        scopes=["user/*.*", "access/*.*", "access/alpha.*"],
        resource="chat",
        action="read",
        clients=clients,
    )
    nothing_to_select = allowed_tenants(
        scopes=["user/*.*", "access/*.*"],
        resource="chat",
        action="read",
        clients=ClientSlugResolver(),
    )

    assert everyone == TenantSelection(all_tenants=True, keys=ALL_KEYS)
    assert named == TenantSelection(all_tenants=False, keys=frozenset({"key-alpha", "key-beta"}))
    assert wildcard_and_named == TenantSelection(all_tenants=True, keys=ALL_KEYS)
    assert nothing_to_select == TenantSelection(all_tenants=False, keys=frozenset())  # no clients: nothing to select


def test_allowed_tenants_without_the_resource_scope_selects_nothing() -> None:
    selection = allowed_tenants(
        scopes=["user/other.read", "access/*.*"],
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert selection == TenantSelection(all_tenants=False, keys=frozenset())


def test_a_read_grant_never_allows_write() -> None:
    for tenant in TENANTS:
        decision = check_access(
            scopes=["user/*.read", "access/*.*"],
            tenant=tenant,
            resource="chat",
            action="write",
            clients=_resolver(),
        )

        assert decision.allowed is False


class _RaisingResolver:
    """A duck-typed resolver whose lookups raise, to exercise the fail-closed paths."""

    @property
    def all_keys(self) -> frozenset[str]:
        raise RuntimeError("boom synthetic-secret key-alpha")


def test_a_raising_resolver_denies_logs_the_exception_type_only_and_leaks_no_key(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.DEBUG):
        decision = check_access(
            scopes=["user/*.*", "access/alpha.*"],
            tenant="key-alpha",
            resource="chat",
            action="read",
            clients=_RaisingResolver(),  # type: ignore[arg-type]  # deliberately off-type input
        )
        selection = allowed_tenants(
            scopes=["user/*.*", "access/*.*"],
            resource="chat",
            action="read",
            clients=_RaisingResolver(),  # type: ignore[arg-type]  # deliberately off-type input
        )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.RESOLVER_ERROR)
    assert selection == TenantSelection(all_tenants=False, keys=frozenset(), reason=AccessDenialReason.RESOLVER_ERROR)
    assert [record.getMessage() for record in caplog.records] == [
        "Failed closed: the client resolver raised RuntimeError"
    ] * 2
    assert "key-alpha" not in caplog.text and "synthetic-secret" not in caplog.text


def test_a_hand_built_resolver_never_lists_a_key_that_check_access_denies() -> None:
    clients = ClientSlugResolver(keys_by_slug=MappingProxyType({"a": "K"}))  # "K" is not in all_keys
    scopes = ["user/*.*", "access/a.*"]

    selection = allowed_tenants(scopes=scopes, resource="chat", action="read", clients=clients)
    decision = check_access(scopes=scopes, tenant="K", resource="chat", action="read", clients=clients)

    assert selection == TenantSelection(all_tenants=False, keys=frozenset())
    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.UNKNOWN_TENANT)


HAND_BUILT_RESOLVERS = [
    ClientSlugResolver(),
    ClientSlugResolver(keys_by_slug=MappingProxyType({"alpha": "key-alpha"})),
    ClientSlugResolver(
        keys_by_slug=MappingProxyType({"alpha": "key-alpha", "beta": "key-beta"}),
        all_keys=frozenset({"key-alpha", "key-delta"}),
    ),
    ClientSlugResolver.from_client_keys(clients=CLIENTS, is_eligible=lambda name, key: name != "delta"),
    ClientSlugResolver.from_client_keys(clients={"alpha": "key-alpha", "alpha ": "key-beta", "gamma": "key-gamma"}),
]


@pytest.mark.parametrize("resolver_index", range(len(HAND_BUILT_RESOLVERS)))
def test_agreement_with_allowed_tenants_holds_for_hand_built_and_ineligible_resolvers(
    resolver_index: int,
) -> None:
    clients = HAND_BUILT_RESOLVERS[resolver_index]
    for size in range(4):
        for held in itertools.combinations(UNIVERSE, size):
            for action in ACTIONS:
                selection = allowed_tenants(
                    scopes=held,
                    resource="chat",
                    action=action,
                    clients=clients,
                )
                for tenant in TENANTS:
                    allowed = check_access(
                        scopes=held,
                        tenant=tenant,
                        resource="chat",
                        action=action,
                        clients=clients,
                    ).allowed

                    member = tenant in clients.all_keys if selection.all_tenants else tenant in selection.keys
                    assert allowed == member, (resolver_index, held, tenant, action)
                    assert selection.keys <= clients.all_keys


INERT_SCOPES = [
    " access/alpha.*",
    "access/alpha.* ",
    "Access/alpha.*",
    "ACCESS/ALPHA.*",
    "access/alpha.READ",
    "access/alpha.Write",
    "access/ alpha.*",
    "access/al\tpha.write",
    "access/alpha\u200b.*",
    "access/alpha.rs",
    "access/alpha.cruds",
    "access/.write",
    "access/*",
    "User/*.*",
    " user/*.*",
    "user/*",
    "user/chat",
    "user/chat.rs",
    "user/*.cruds",
    "system/chat.rs",
    "admin/*.*",
    "*/*.*",
    "openid",
    "",
    "   ",
]
BASE_SETS = [
    ["user/*.*", "access/alpha.*"],
    ["user/chat.read", "access/beta.read"],
    ["system/*.*", "access/*.*"],
    ["user/chat.write", "access/gamma.write"],
]


@pytest.mark.parametrize("inert", INERT_SCOPES, ids=repr)
def test_a_malformed_or_hostile_scope_never_changes_a_decision(inert: str) -> None:
    clients = _resolver()
    for base in BASE_SETS:
        for action, tenant in itertools.product(ACTIONS, TENANTS):
            kwargs: dict[str, Any] = {
                "tenant": tenant,
                "resource": "chat",
                "action": action,
                "clients": clients,
            }
            assert check_access(scopes=[*base, inert], **kwargs) == check_access(scopes=base, **kwargs), (base, inert)


@pytest.mark.parametrize(
    "scope", ["user/chat.rs", "user/*.cruds", "user/chat.r", "system/chat.cruds", "user/chat.Read"]
)
def test_smart_v2_letter_scopes_on_the_resource_scope_never_cover_read(scope: str) -> None:
    decision = check_access(
        scopes=[scope, "access/alpha.*"],
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.MISSING_SCOPE)


P = AccessDenialReason.PATIENT_SCOPE
M = AccessDenialReason.MISSING_SCOPE
U = AccessDenialReason.UNKNOWN_TENANT
N = AccessDenialReason.TENANT_NOT_SELECTED
# (scopes, tenant, resource, action, expected reason; None means allowed). Written by hand.
LITERAL_TABLE: list[tuple[list[str], str, str, str, AccessDenialReason | None]] = [
    (["user/chat.read", "access/alpha.*"], "key-alpha", "chat", "read", None),
    (["user/chat.read", "access/alpha.*"], "key-alpha", "chat", "write", M),
    (["user/chat.read", "access/alpha.*"], "key-alpha", "other", "read", M),
    (["user/chat.read", "access/alpha.*"], "key-beta", "chat", "read", N),
    (["user/chat.read", "access/alpha.*"], "key-ghost", "chat", "read", U),
    (["user/chat.read", "access/alpha.*"], "KEY-ALPHA", "chat", "read", U),
    (["user/*.*", "access/alpha.read"], "key-alpha", "chat", "write", N),
    (["user/*.*", "access/alpha.write"], "key-alpha", "chat", "write", None),
    (["user/*.*", "access/alpha.write"], "key-alpha", "chat", "read", N),
    (["user/*.*", "access/alpha.write"], "key-alpha", "chat", "delete", M),
    (["user/*.*", "access/alpha.*"], "key-alpha", "chat", "delete", M),
    (["user/*.*", "access/*.*"], "key-alpha", "chat", "delete", M),
    (["user/*.*", "access/*.*"], "key-alpha", "chat", "Read", M),
    (["user/*.*", "access/*.*"], "key-alpha", "chat", "", M),
    (["user/*.*", "access/*.*"], "key-delta", "chat", "read", None),
    (["user/*.*", "access/*.write"], "key-delta", "chat", "write", None),
    (["user/*.*", "access/*.write"], "key-delta", "chat", "read", N),
    (["user/*.*", "access/*.read"], "key-delta", "chat", "read", None),
    (["system/*.*", "access/*.*"], "key-ghost", "chat", "read", U),
    (["system/chat.read", "access/alpha.*"], "key-alpha", "chat", "read", None),
    (["system/*.write", "access/alpha.*"], "key-alpha", "chat", "read", M),
    (["system/*.write", "access/alpha.*"], "key-alpha", "chat", "write", None),
    (["user/*.*", "access/*.*", "patient/x.read"], "key-alpha", "chat", "read", P),
    (["user/*.*", "access/alpha.*", "openid\tpatient/x.read"], "key-alpha", "chat", "read", P),
    (["user/a.b.read", "access/alpha.*"], "key-alpha", "a.b", "read", M),
    (["user/a.*", "access/alpha.*"], "key-alpha", "a.b", "read", M),
    (["user/*.*", "access/alpha.*"], "key-alpha", "*", "read", M),
    (["user/*.*", "access/alpha.*"], "key-alpha", "chat", "*", M),
    (["user/*.*", "access/Alpha.*"], "key-alpha", "chat", "read", N),
    (["user/*.*", "Access/alpha.*"], "key-alpha", "chat", "read", N),
    (["user/chat.read"], "key-alpha", "chat", "read", N),
    ([], "key-alpha", "chat", "read", M),
    (["admin/*.*"], "key-alpha", "chat", "read", M),
    (["admin/*.*", "user/*.*"], "key-alpha", "chat", "read", N),
    (["admin/*.*", "user/*.*", "access/alpha.*"], "key-ghost", "chat", "read", U),
    (["admin/*.*", "user/*.*", "access/alpha.*"], "", "chat", "read", U),
]


@pytest.mark.parametrize(("scopes", "tenant", "resource", "action", "reason"), LITERAL_TABLE)
def test_literal_table_of_expected_outcomes(
    scopes: list[str], tenant: str, resource: str, action: str, reason: AccessDenialReason | None
) -> None:
    decision = check_access(
        scopes=scopes,
        tenant=tenant,
        resource=resource,
        action=action,
        clients=_resolver(),
    )

    assert decision == AccessDecision(allowed=reason is None, reason=reason)


@pytest.mark.parametrize("action", [AccessAction.READ, AccessAction.WRITE])
def test_an_access_action_member_is_accepted_like_its_string(action: AccessAction) -> None:
    held = ["user/*.*", "access/alpha.*"]

    as_member = check_access(scopes=held, tenant="key-alpha", resource="chat", action=action, clients=_resolver())
    as_string = check_access(scopes=held, tenant="key-alpha", resource="chat", action=action.value, clients=_resolver())

    assert as_member == as_string == AccessDecision.allow()


class _KeysForRaisingResolver:
    """A resolver whose key list works but whose slug lookup raises, so only the selection step fails."""

    all_keys = frozenset({"synthetic-key-alpha"})

    def keys_for(self, *, slug: str) -> frozenset[str]:
        raise RuntimeError("synthetic-secret")


@pytest.mark.parametrize(
    ("tenant", "decision_reason"),
    [
        ("synthetic-key-alpha", AccessDenialReason.RESOLVER_ERROR),
        # an unknown tenant is denied before any slug lookup, so check_access never reaches the failing step
        ("synthetic-key-unknown", AccessDenialReason.UNKNOWN_TENANT),
    ],
)
def test_a_failure_in_the_slug_lookup_alone_denies_and_never_allows(
    tenant: str, decision_reason: AccessDenialReason
) -> None:
    scopes = ["user/*.*", "access/synthetic-slug.*"]

    decision = check_access(
        scopes=scopes,
        tenant=tenant,
        resource="chat",
        action="read",
        clients=_KeysForRaisingResolver(),  # type: ignore[arg-type]  # deliberately off-type input
    )
    selection = allowed_tenants(
        scopes=scopes,
        resource="chat",
        action="read",
        clients=_KeysForRaisingResolver(),  # type: ignore[arg-type]  # deliberately off-type input
    )

    assert decision == AccessDecision(allowed=False, reason=decision_reason)
    assert selection == TenantSelection(all_tenants=False, keys=frozenset(), reason=AccessDenialReason.RESOLVER_ERROR)


def test_a_client_rejected_by_is_eligible_is_absent_from_all_keys_and_not_selected_by_the_wildcard() -> None:
    clients = ClientSlugResolver.from_client_keys(clients=CLIENTS, is_eligible=lambda name, key: name != "delta")
    scopes = ["user/*.*", "access/*.*"]

    selection = allowed_tenants(scopes=scopes, resource="chat", action="read", clients=clients)
    decision = check_access(scopes=scopes, tenant="key-delta", resource="chat", action="read", clients=clients)
    allowed = check_access(scopes=scopes, tenant="key-alpha", resource="chat", action="read", clients=clients)

    assert "key-delta" not in clients.all_keys
    assert selection.all_tenants is True and selection.keys == clients.all_keys
    assert "key-delta" not in selection.keys
    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.UNKNOWN_TENANT)
    assert allowed.allowed is True


@pytest.mark.parametrize("scope", ["access/al*.read", "access/*lpha.read", "access/a*.*", "access/**.read"])
def test_a_slug_containing_a_star_is_not_a_wildcard_and_selects_nothing(scope: str) -> None:
    scopes = ["user/*.*", scope]

    selection = allowed_tenants(scopes=scopes, resource="chat", action="read", clients=_resolver())
    decisions = [
        check_access(scopes=scopes, tenant=tenant, resource="chat", action="read", clients=_resolver())
        for tenant in sorted(ALL_KEYS)
    ]

    assert selection.all_tenants is False and selection.keys == frozenset()
    assert all(
        decision == AccessDecision(allowed=False, reason=AccessDenialReason.TENANT_NOT_SELECTED)
        for decision in decisions
    )


@pytest.mark.parametrize(
    "scopes",
    [
        [b"user/*.*", b"access/*.*"],
        ["user/*.*", b"access/*.*"],
        [b"user/*.*", "access/*.*"],
        [None, 1, object()],
    ],
)
def test_non_string_scope_entries_are_ignored_and_never_raise(scopes: list[Any]) -> None:
    decision = check_access(scopes=scopes, tenant="key-alpha", resource="chat", action="read", clients=_resolver())
    selection = allowed_tenants(scopes=scopes, resource="chat", action="read", clients=_resolver())

    assert decision.allowed is False
    assert selection.all_tenants is False and selection.keys == frozenset()


@pytest.mark.parametrize(
    ("action", "expected_keys"),
    [("read", {"key-alpha"}), ("write", {"key-beta"})],
)
def test_a_union_of_per_action_selectors_selects_each_tenant_only_for_its_own_action(
    action: str, expected_keys: set[str]
) -> None:
    scopes = ["user/*.*", "access/alpha.read", "access/beta.write"]

    selection = allowed_tenants(scopes=scopes, resource="chat", action=action, clients=_resolver())

    assert selection.keys == frozenset(expected_keys)
    for tenant in sorted(ALL_KEYS):
        decision = check_access(scopes=scopes, tenant=tenant, resource="chat", action=action, clients=_resolver())
        assert decision.allowed is (tenant in expected_keys)


@pytest.mark.parametrize(
    ("scope", "allowed"),
    [("access/bwell.read", True), ("access/BWELL.read", False), ("access/Bwell.read", False)],
)
def test_the_slug_matches_the_client_name_exactly_with_no_case_folding(scope: str, allowed: bool) -> None:
    clients = ClientSlugResolver.from_client_keys(clients={"bwell": "key-bwell"})

    decision = check_access(
        scopes=["user/*.*", scope], tenant="key-bwell", resource="chat", action="read", clients=clients
    )
    selection = allowed_tenants(scopes=["user/*.*", scope], resource="chat", action="read", clients=clients)

    assert decision.allowed is allowed
    assert selection.keys == (frozenset({"key-bwell"}) if allowed else frozenset())


@pytest.mark.parametrize("scope", ["access/foo.bar.read", "access/foo.bar.*", "access/foo.read"])
def test_a_client_whose_name_contains_a_dot_cannot_be_selected_by_slug_only_by_the_wildcard(scope: str) -> None:
    clients = ClientSlugResolver.from_client_keys(clients={"foo.bar": "key-dot"})

    by_slug = check_access(
        scopes=["user/*.*", scope], tenant="key-dot", resource="chat", action="read", clients=clients
    )
    by_wildcard = check_access(
        scopes=["user/*.*", "access/*.*"], tenant="key-dot", resource="chat", action="read", clients=clients
    )

    assert by_slug == AccessDecision(allowed=False, reason=AccessDenialReason.TENANT_NOT_SELECTED)
    assert by_wildcard.allowed is True


@pytest.mark.parametrize("resource", ["a.b", "a.", ".b", "chat.read"])
def test_a_resource_name_containing_a_dot_denies_even_when_a_scope_names_it(resource: str) -> None:
    scopes = ["user/*.*", f"user/{resource}.read", "access/*.*"]

    decision = check_access(scopes=scopes, tenant="key-alpha", resource=resource, action="read", clients=_resolver())
    selection = allowed_tenants(scopes=scopes, resource=resource, action="read", clients=_resolver())

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.MISSING_SCOPE)
    assert selection.all_tenants is False and selection.keys == frozenset()

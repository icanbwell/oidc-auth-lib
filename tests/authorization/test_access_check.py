"""``check_access`` and ``allowed_tenants``: the decision table, tenant isolation, agreement, fail-closed input.

Synthetic scopes and client keys only. The oracle is written without calling the code under test.
"""

import itertools
import logging
from collections.abc import Callable, Iterator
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
from oidcauthlib.authorization.client_slugs import ClientSlugResolver

CLIENTS = {"Alpha": "key-alpha", "Beta": "key-beta", "Gamma": "key-gamma", "Delta": "key-delta"}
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


def _subsets() -> Iterator[frozenset[str]]:
    for size in range(len(UNIVERSE) + 1):
        for combo in itertools.combinations(UNIVERSE, size):
            yield frozenset(combo)


def _covers(*, held: frozenset[str], resource: str, action: str) -> bool:
    for scope in held:
        context, _, rest = scope.partition("/")
        if context not in ("user", "system") or "." not in rest:
            continue
        held_resource, _, held_action = rest.rpartition(".")
        if held_resource in ("*", resource) and held_action in ("*", action):
            return True
    return False


def _selected(*, held: frozenset[str], action: str, allow_all_tenants: bool) -> frozenset[str]:
    keys: set[str] = set()
    for scope in held:
        if not scope.startswith("access/"):
            continue
        slug, _, suffix = scope[len("access/") :].rpartition(".")
        if suffix not in ("*", action):
            continue
        if slug == "*":
            if allow_all_tenants:
                keys |= ALL_KEYS
        else:
            keys.add(KEY_OF[slug])
    return frozenset(keys)


def _oracle(*, held: frozenset[str], tenant: str, resource: str, action: str, allow_all: bool) -> AccessDecision:
    if any(scope.startswith("patient/") for scope in held):
        return AccessDecision(allowed=False, reason=AccessDenialReason.PATIENT_SCOPE)
    if action not in ("read", "write") or not _covers(held=held, resource=resource, action=action):
        return AccessDecision(allowed=False, reason=AccessDenialReason.MISSING_SCOPE)
    if tenant not in ALL_KEYS:
        return AccessDecision(allowed=False, reason=AccessDenialReason.UNKNOWN_TENANT)
    if tenant not in _selected(held=held, action=action, allow_all_tenants=allow_all):
        return AccessDecision(allowed=False, reason=AccessDenialReason.TENANT_NOT_SELECTED)
    return AccessDecision(allowed=True, reason=None)


@pytest.mark.parametrize("allow_all_tenants", [True, False], ids=["wildcard-on", "wildcard-off"])
@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("action", ACTIONS)
def test_every_scope_combination_matches_the_independent_oracle(
    allow_all_tenants: bool, resource: str, action: str
) -> None:
    clients = _resolver()

    for held in _subsets():
        for tenant in TENANTS:
            decision = check_access(
                scopes=held,
                tenant=tenant,
                resource=resource,
                action=action,
                clients=clients,
                allow_all_tenants=allow_all_tenants,
            )

            expected = _oracle(held=held, tenant=tenant, resource=resource, action=action, allow_all=allow_all_tenants)
            assert decision == expected, (sorted(held), tenant)


@pytest.mark.parametrize("allow_all_tenants", [True, False], ids=["wildcard-on", "wildcard-off"])
@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("action", ACTIONS)
def test_check_access_allowed_equals_membership_in_allowed_tenants_for_every_tenant(
    allow_all_tenants: bool, resource: str, action: str
) -> None:
    clients = _resolver()

    for held in _subsets():
        selection = allowed_tenants(
            scopes=held, resource=resource, action=action, clients=clients, allow_all_tenants=allow_all_tenants
        )
        for tenant in TENANTS:
            allowed = check_access(
                scopes=held,
                tenant=tenant,
                resource=resource,
                action=action,
                clients=clients,
                allow_all_tenants=allow_all_tenants,
            ).allowed

            member = tenant in clients.all_keys if selection.all_tenants else tenant in selection.keys
            assert allowed == member, (sorted(held), tenant)


@pytest.mark.parametrize("allow_all_tenants", [True, False], ids=["wildcard-on", "wildcard-off"])
def test_a_scope_set_that_selects_only_one_tenant_never_allows_another(allow_all_tenants: bool) -> None:
    clients = _resolver()
    for selector, own_key in [("access/alpha.*", "key-alpha"), ("access/beta.read", "key-beta")]:
        for resource, action in itertools.product(RESOURCES, ACTIONS):
            for tenant in TENANTS:
                decision = check_access(
                    scopes=["user/*.*", selector],
                    tenant=tenant,
                    resource=resource,
                    action=action,
                    clients=clients,
                    allow_all_tenants=allow_all_tenants,
                )

                if tenant != own_key:
                    assert decision.allowed is False, (selector, tenant, resource, action)


@pytest.mark.parametrize("allow_all_tenants", [True, False], ids=["wildcard-on", "wildcard-off"])
def test_no_tenant_scope_means_no_allow_even_with_wildcard_resource_scopes(allow_all_tenants: bool) -> None:
    for tenant in TENANTS:
        decision = check_access(
            scopes=["user/*.*", "system/*.*"],
            tenant=tenant,
            resource="chat",
            action="read",
            clients=_resolver(),
            allow_all_tenants=allow_all_tenants,
        )

        assert decision.allowed is False


@pytest.mark.parametrize(
    ("selector", "action", "allowed"),
    [
        ("access/alpha.*", "read", True),
        ("access/alpha.*", "write", True),
        ("access/alpha.read", "read", True),
        ("access/alpha.read", "write", False),
        ("access/alpha.write", "write", True),
        ("access/alpha.write", "read", False),
        ("access/ALPHA.write", "write", True),
    ],
)
def test_tenant_selector_suffix_gates_the_action(selector: str, action: str, allowed: bool) -> None:
    decision = check_access(
        scopes=["user/*.*", selector],
        tenant="key-alpha",
        resource="chat",
        action=action,
        clients=_resolver(),
        allow_all_tenants=False,
    )

    assert decision.allowed is allowed
    assert decision.reason is (None if allowed else AccessDenialReason.TENANT_NOT_SELECTED)


@pytest.mark.parametrize(
    ("selector", "action", "allow_all", "allowed"),
    [
        ("access/*.*", "read", True, True),
        ("access/*.*", "write", True, True),
        ("access/*.*", "read", False, False),
        ("access/*.read", "read", True, True),
        ("access/*.read", "write", True, False),
        ("access/*.write", "write", True, True),
        ("access/*.write", "read", True, False),
        ("access/*.write", "write", False, False),
    ],
)
def test_wildcard_tenant_selectors_are_gated_by_allow_all_tenants_and_action(
    selector: str, action: str, allow_all: bool, allowed: bool
) -> None:
    decision = check_access(
        scopes=["user/*.*", selector],
        tenant="key-delta",
        resource="chat",
        action=action,
        clients=_resolver(),
        allow_all_tenants=allow_all,
    )

    assert decision.allowed is allowed


@pytest.mark.parametrize("function", [check_access, allowed_tenants])
def test_allow_all_tenants_is_required(function: Callable[..., Any]) -> None:
    kwargs: dict[str, Any] = {
        "scopes": ["user/*.*", "access/*.*"],
        "resource": "chat",
        "action": "read",
        "clients": _resolver(),
    }
    if function is check_access:
        kwargs["tenant"] = "key-beta"

    with pytest.raises(TypeError):
        function(**kwargs)


@pytest.mark.parametrize("resource_scope", ["user/*.*", "system/*.*", "user/chat.read", "system/chat.*"])
def test_a_machine_token_with_the_wildcard_tenant_scope_is_denied_everywhere_when_wildcards_are_off(
    resource_scope: str,
) -> None:
    scopes = [resource_scope, "access/*.*"]

    for tenant in TENANTS:
        decision = check_access(
            scopes=scopes, tenant=tenant, resource="chat", action="read", clients=_resolver(), allow_all_tenants=False
        )
        assert decision.allowed is False, tenant
    assert allowed_tenants(
        scopes=scopes, resource="chat", action="read", clients=_resolver(), allow_all_tenants=False
    ) == TenantSelection(all_tenants=False, keys=frozenset())


@pytest.mark.parametrize("tenant", ["KEY-ALPHA", "Key-Alpha", " key-alpha", "key-alpha ", "key-ghost", ""])
def test_the_tenant_is_the_exact_client_key_even_under_a_wildcard_grant(tenant: str) -> None:
    decision = check_access(
        scopes=["user/*.*", "access/*.*"],
        tenant=tenant,
        resource="chat",
        action="read",
        clients=_resolver(),
        allow_all_tenants=True,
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
        allow_all_tenants=False,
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
        allow_all_tenants=False,
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.MISSING_SCOPE)


@pytest.mark.parametrize("wildcard_scope", ["user/*.*", "system/*.*", "access/*.*"])
@pytest.mark.parametrize(
    "patient_scope", ["patient/x.read", "Patient/*.read", "openid patient/x.read", "a,patient/x.read"]
)
def test_a_patient_scope_denies_first_even_with_wildcard_admin_scopes(wildcard_scope: str, patient_scope: str) -> None:
    decision = check_access(
        scopes=["user/*.*", "system/*.*", "access/*.*", wildcard_scope, patient_scope],
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
        allow_all_tenants=False,
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.PATIENT_SCOPE)
    assert allowed_tenants(
        scopes=["user/*.*", "access/*.*", patient_scope],
        resource="chat",
        action="read",
        clients=_resolver(),
        allow_all_tenants=False,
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
        allow_all_tenants=False,
    )

    assert decision == AccessDecision(allowed=False, reason=reason)


def test_an_ambiguous_slug_selects_neither_client() -> None:
    clients = ClientSlugResolver.from_client_keys(clients={"Dup": "key-1", "dup": "key-2", "Solo": "key-3"})

    results = [
        check_access(
            scopes=["user/*.*", "access/dup.*"],
            tenant=key,
            resource="chat",
            action="read",
            clients=clients,
            allow_all_tenants=False,
        )
        for key in ("key-1", "key-2", "key-3")
    ]

    assert [result.allowed for result in results] == [False, False, False]


@pytest.mark.parametrize("slug", ["alpha​", "аlpha", "alphа", "al pha", " alpha", "alpha "], ids=repr)
def test_a_look_alike_slug_never_selects_a_tenant(slug: str) -> None:
    decision = check_access(
        scopes=["user/*.*", f"access/{slug}.*"],
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
        allow_all_tenants=False,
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
        allow_all_tenants=False,
    )

    assert decision.reason is AccessDenialReason.TENANT_NOT_SELECTED


def test_the_decision_does_not_depend_on_scope_order() -> None:
    scopes = ["user/*.*", "access/alpha.read", "access/beta.write", "openid"]
    outcomes = {
        tuple(
            check_access(
                scopes=order, tenant=key, resource="chat", action="read", clients=_resolver(), allow_all_tenants=False
            ).allowed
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
        allow_all_tenants=False,
    )
    selection = allowed_tenants(
        scopes=scopes,  # type: ignore[arg-type]  # deliberately off-type input
        resource="chat",
        action="read",
        clients=_resolver(),
        allow_all_tenants=False,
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
            allow_all_tenants=True,
        )
    with pytest.raises(TypeError):
        allowed_tenants(
            scopes=scopes,  # type: ignore[arg-type]  # deliberately wrong call shape
            resource="chat",
            action="read",
            clients=_resolver(),
            allow_all_tenants=True,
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
            allow_all_tenants=False,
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
            allow_all_tenants=False,
        )
        selection = allowed_tenants(
            scopes=broken(), resource="chat", action="read", clients=_resolver(), allow_all_tenants=False
        )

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
        allow_all_tenants=False,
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
        allow_all_tenants=False,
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
        allow_all_tenants=False,
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.MISSING_SCOPE)


@pytest.mark.parametrize(("resource", "action"), [("*", "*"), ("*", "read"), ("chat", "*")])
def test_a_wildcard_request_is_not_satisfied_by_the_equal_wildcard_scope(resource: str, action: str) -> None:
    # allow_all_tenants=True and a known tenant, so only the resource guard can produce MISSING_SCOPE.
    decision = check_access(
        scopes=["user/*.*", f"user/{resource}.{action}", "access/*.*"],
        tenant="key-alpha",
        resource=resource,
        action=action,
        clients=_resolver(),
        allow_all_tenants=True,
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
        allow_all_tenants=False,
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.UNKNOWN_TENANT)


@pytest.mark.parametrize("flag", [None, 1, "yes", 0, ""], ids=repr)
def test_only_a_real_true_enables_the_all_tenants_wildcard(flag: object) -> None:
    decision = check_access(
        scopes=["user/*.*", "access/*.*"],
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
        allow_all_tenants=flag,  # type: ignore[arg-type]  # deliberately off-type input
    )

    assert decision.allowed is False


def test_a_broken_resolver_denies_instead_of_raising() -> None:
    decision = check_access(
        scopes=["user/*.*", "access/*.*"],
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=None,  # type: ignore[arg-type]  # deliberately off-type input
        allow_all_tenants=False,
    )
    selection = allowed_tenants(
        scopes=["user/*.*", "access/alpha.*"],
        resource="chat",
        action="read",
        clients=None,  # type: ignore[arg-type]  # deliberately off-type input
        allow_all_tenants=False,
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.UNKNOWN_TENANT)
    assert selection == TenantSelection(all_tenants=False, keys=frozenset())


def test_allowed_tenants_returns_all_for_a_wildcard_and_the_named_set_otherwise() -> None:
    clients = _resolver()

    everyone = allowed_tenants(
        scopes=["user/*.*", "access/*.*"], resource="chat", action="read", clients=clients, allow_all_tenants=True
    )
    named = allowed_tenants(
        scopes=["user/*.*", "access/alpha.*", "access/BETA.read", "access/gamma.write"],
        resource="chat",
        action="read",
        clients=clients,
        allow_all_tenants=False,
    )
    wildcard_off = allowed_tenants(
        scopes=["user/*.*", "access/*.*", "access/alpha.*"],
        resource="chat",
        action="read",
        clients=clients,
        allow_all_tenants=False,
    )
    nothing_to_select = allowed_tenants(
        scopes=["user/*.*", "access/*.*"],
        resource="chat",
        action="read",
        clients=ClientSlugResolver(),
        allow_all_tenants=False,
    )

    assert everyone == TenantSelection(all_tenants=True, keys=ALL_KEYS)
    assert named == TenantSelection(all_tenants=False, keys=frozenset({"key-alpha", "key-beta"}))
    assert wildcard_off == TenantSelection(all_tenants=False, keys=frozenset({"key-alpha"}))
    assert nothing_to_select == TenantSelection(all_tenants=False, keys=frozenset())


def test_allowed_tenants_without_the_resource_scope_selects_nothing() -> None:
    selection = allowed_tenants(
        scopes=["user/other.read", "access/*.*"],
        resource="chat",
        action="read",
        clients=_resolver(),
        allow_all_tenants=False,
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
            allow_all_tenants=False,
        )

        assert decision.allowed is False


def test_an_administrator_is_whoever_holds_the_wildcard_scopes() -> None:
    decisions = [
        check_access(
            scopes=["user/*.*", "access/*.*"],
            tenant=key,
            resource=resource,
            action=action,
            clients=_resolver(),
            allow_all_tenants=True,
        )
        for key in sorted(ALL_KEYS)
        for resource, action in itertools.product(RESOURCES, ACTIONS[:2])
    ]

    assert all(decision.allowed for decision in decisions)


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
            allow_all_tenants=True,
        )
        selection = allowed_tenants(
            scopes=["user/*.*", "access/*.*"],
            resource="chat",
            action="read",
            clients=_RaisingResolver(),  # type: ignore[arg-type]  # deliberately off-type input
            allow_all_tenants=True,
        )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.UNKNOWN_TENANT)
    assert selection == TenantSelection(all_tenants=False, keys=frozenset())
    assert [record.getMessage() for record in caplog.records] == [
        "Failed closed: the client resolver raised RuntimeError"
    ] * 2
    assert "key-alpha" not in caplog.text and "synthetic-secret" not in caplog.text


def test_a_hand_built_resolver_never_lists_a_key_that_check_access_denies() -> None:
    clients = ClientSlugResolver(keys_by_slug=MappingProxyType({"a": "K"}))  # "K" is not in all_keys
    scopes = ["user/*.*", "access/a.*"]

    selection = allowed_tenants(scopes=scopes, resource="chat", action="read", clients=clients, allow_all_tenants=False)
    decision = check_access(
        scopes=scopes, tenant="K", resource="chat", action="read", clients=clients, allow_all_tenants=False
    )

    assert selection == TenantSelection(all_tenants=False, keys=frozenset())
    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.UNKNOWN_TENANT)


HAND_BUILT_RESOLVERS = [
    ClientSlugResolver(),
    ClientSlugResolver(keys_by_slug=MappingProxyType({"alpha": "key-alpha"})),
    ClientSlugResolver(
        keys_by_slug=MappingProxyType({"alpha": "key-alpha", "beta": "key-beta"}),
        all_keys=frozenset({"key-alpha", "key-delta"}),
    ),
    ClientSlugResolver.from_client_keys(clients=CLIENTS, is_eligible=lambda name, key: name != "Delta"),
    ClientSlugResolver.from_client_keys(clients={"Alpha": "key-alpha", "alpha": "key-beta", "Gamma": "key-gamma"}),
]


@pytest.mark.parametrize("resolver_index", range(len(HAND_BUILT_RESOLVERS)))
@pytest.mark.parametrize("allow_all_tenants", [True, False], ids=["wildcard-on", "wildcard-off"])
def test_agreement_with_allowed_tenants_holds_for_hand_built_and_ineligible_resolvers(
    resolver_index: int, allow_all_tenants: bool
) -> None:
    clients = HAND_BUILT_RESOLVERS[resolver_index]
    for size in range(4):
        for held in itertools.combinations(UNIVERSE, size):
            for action in ACTIONS:
                selection = allowed_tenants(
                    scopes=held, resource="chat", action=action, clients=clients, allow_all_tenants=allow_all_tenants
                )
                for tenant in TENANTS:
                    allowed = check_access(
                        scopes=held,
                        tenant=tenant,
                        resource="chat",
                        action=action,
                        clients=clients,
                        allow_all_tenants=allow_all_tenants,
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
@pytest.mark.parametrize("allow_all_tenants", [True, False], ids=["wildcard-on", "wildcard-off"])
def test_a_malformed_or_hostile_scope_never_changes_a_decision(inert: str, allow_all_tenants: bool) -> None:
    clients = _resolver()
    for base in BASE_SETS:
        for action, tenant in itertools.product(ACTIONS, TENANTS):
            kwargs: dict[str, Any] = {
                "tenant": tenant,
                "resource": "chat",
                "action": action,
                "clients": clients,
                "allow_all_tenants": allow_all_tenants,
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
        allow_all_tenants=False,
    )

    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.MISSING_SCOPE)


P = AccessDenialReason.PATIENT_SCOPE
M = AccessDenialReason.MISSING_SCOPE
U = AccessDenialReason.UNKNOWN_TENANT
N = AccessDenialReason.TENANT_NOT_SELECTED
# (scopes, tenant, resource, action, allow_all_tenants, expected reason; None means allowed). Written by hand.
LITERAL_TABLE: list[tuple[list[str], str, str, str, bool, AccessDenialReason | None]] = [
    (["user/chat.read", "access/alpha.*"], "key-alpha", "chat", "read", False, None),
    (["user/chat.read", "access/alpha.*"], "key-alpha", "chat", "write", False, M),
    (["user/chat.read", "access/alpha.*"], "key-alpha", "other", "read", False, M),
    (["user/chat.read", "access/alpha.*"], "key-beta", "chat", "read", False, N),
    (["user/chat.read", "access/alpha.*"], "key-ghost", "chat", "read", False, U),
    (["user/chat.read", "access/alpha.*"], "KEY-ALPHA", "chat", "read", False, U),
    (["user/*.*", "access/alpha.read"], "key-alpha", "chat", "write", False, N),
    (["user/*.*", "access/alpha.write"], "key-alpha", "chat", "write", False, None),
    (["user/*.*", "access/alpha.write"], "key-alpha", "chat", "read", False, N),
    (["user/*.*", "access/alpha.write"], "key-alpha", "chat", "delete", False, M),
    (["user/*.*", "access/alpha.*"], "key-alpha", "chat", "delete", False, M),
    (["user/*.*", "access/*.*"], "key-alpha", "chat", "delete", True, M),
    (["user/*.*", "access/*.*"], "key-alpha", "chat", "Read", True, M),
    (["user/*.*", "access/*.*"], "key-alpha", "chat", "", True, M),
    (["user/*.*", "access/*.*"], "key-delta", "chat", "read", True, None),
    (["user/*.*", "access/*.*"], "key-delta", "chat", "read", False, N),
    (["user/*.*", "access/*.write"], "key-delta", "chat", "write", True, None),
    (["user/*.*", "access/*.write"], "key-delta", "chat", "read", True, N),
    (["user/*.*", "access/*.read"], "key-delta", "chat", "read", True, None),
    (["system/*.*", "access/*.*"], "key-ghost", "chat", "read", True, U),
    (["system/chat.read", "access/alpha.*"], "key-alpha", "chat", "read", False, None),
    (["system/*.write", "access/alpha.*"], "key-alpha", "chat", "read", False, M),
    (["system/*.write", "access/alpha.*"], "key-alpha", "chat", "write", False, None),
    (["user/*.*", "access/*.*", "patient/x.read"], "key-alpha", "chat", "read", True, P),
    (["user/*.*", "access/alpha.*", "openid\tpatient/x.read"], "key-alpha", "chat", "read", False, P),
    (["user/a.b.read", "access/alpha.*"], "key-alpha", "a.b", "read", False, None),
    (["user/a.*", "access/alpha.*"], "key-alpha", "a.b", "read", False, M),
    (["user/*.*", "access/alpha.*"], "key-alpha", "*", "read", False, M),
    (["user/*.*", "access/alpha.*"], "key-alpha", "chat", "*", False, M),
    (["user/*.*", "access/Alpha.*"], "key-alpha", "chat", "read", False, None),
    (["user/*.*", "Access/alpha.*"], "key-alpha", "chat", "read", False, N),
    (["user/chat.read"], "key-alpha", "chat", "read", True, N),
    ([], "key-alpha", "chat", "read", True, M),
]


@pytest.mark.parametrize(("scopes", "tenant", "resource", "action", "allow_all", "reason"), LITERAL_TABLE)
def test_literal_table_of_expected_outcomes(
    scopes: list[str], tenant: str, resource: str, action: str, allow_all: bool, reason: AccessDenialReason | None
) -> None:
    decision = check_access(
        scopes=scopes,
        tenant=tenant,
        resource=resource,
        action=action,
        clients=_resolver(),
        allow_all_tenants=allow_all,
    )

    assert decision == AccessDecision(allowed=reason is None, reason=reason)

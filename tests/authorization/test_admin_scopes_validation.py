"""The admin ROUTE gate: ``has_admin_scopes`` and ``validate_admin_scopes``, and that ``admin/`` scopes grant no data.

As in fhir-server, ``admin/`` scopes gate admin routes only. The 3.x ``validate_reader_configuration`` refused, at
startup, an admin set made only of generic OIDC scopes or containing any ``access/`` scope: every machine token
carries ``access/*.*`` and every token carries ``openid``, so such a set would let ordinary tokens through the admin
route gate. ``validate_admin_scopes`` keeps that refusal. The cases come from ``decision_matrix`` (the same table the
document is generated from).
"""

from typing import Any

import pytest

from oidcauthlib.authorization.access import (
    AdminScopesConfigurationError,
    allowed_tenants,
    check_access,
    validate_admin_scopes,
)
from oidcauthlib.authorization.client_slugs import ClientSlugResolver
from oidcauthlib.authorization.scopes import has_admin_scopes
from tests.authorization.decision_matrix import ADMIN_GATE_CASES, ADMIN_VALIDATION_CASES, CLIENTS


@pytest.mark.parametrize(
    ("label", "held", "required", "expected"), ADMIN_GATE_CASES, ids=[c[0] for c in ADMIN_GATE_CASES]
)
def test_has_admin_scopes_is_an_exact_all_of_route_gate(
    label: str, held: list[str], required: list[str], expected: bool
) -> None:
    assert has_admin_scopes(scopes=held, required_scopes=required) is expected


@pytest.mark.parametrize(
    ("label", "admin_scopes", "valid"), ADMIN_VALIDATION_CASES, ids=[c[0] for c in ADMIN_VALIDATION_CASES]
)
def test_validate_admin_scopes_accepts_or_refuses_a_route_gate_scope_set(
    label: str, admin_scopes: Any, valid: bool
) -> None:
    if valid:
        validate_admin_scopes(admin_scopes=admin_scopes)
    else:
        with pytest.raises(AdminScopesConfigurationError):
            validate_admin_scopes(admin_scopes=admin_scopes)


def test_the_validation_message_names_the_problem_but_never_the_scope_values() -> None:
    with pytest.raises(AdminScopesConfigurationError) as raised:
        validate_admin_scopes(admin_scopes=("access/very-secret-tenant.*",))

    assert "very-secret-tenant" not in str(raised.value)
    assert "access/" in str(raised.value)


@pytest.mark.parametrize("admin_scope", ["admin/*.*", "admin/read", "admin/chat.write"])
@pytest.mark.parametrize("tenant", ["key-alpha", "key-ghost", ""])
def test_an_admin_scope_alone_grants_no_tenant_resource_or_data_access(admin_scope: str, tenant: str) -> None:
    clients = ClientSlugResolver.from_client_keys(clients=CLIENTS)

    decision = check_access(scopes=[admin_scope], tenant=tenant, resource="chat", action="read", clients=clients)
    selection = allowed_tenants(scopes=[admin_scope], resource="chat", action="read", clients=clients)

    assert decision.allowed is False
    assert selection.all_tenants is False
    assert selection.keys == frozenset()

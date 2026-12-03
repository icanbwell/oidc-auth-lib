"""An admin scope set that ordinary callers hold must never define an administrator.

The 3.x ``validate_reader_configuration`` refused, at startup, an admin set made only of generic OIDC
scopes or containing any ``access/`` scope: every machine token carries ``access/*.*`` and every token
carries ``openid``, so such a set would make ordinary callers unrestricted administrators.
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

CLIENTS = ClientSlugResolver.from_client_keys(clients={"Alpha": "key-alpha", "Beta": "key-beta"})

UNSAFE: list[tuple[str, ...]] = [
    ("access/*.*",),
    ("access/alpha.*",),
    ("access/alpha.read",),
    ("ACCESS/*.*",),
    ("user/*.*", "access/*.*"),
    ("admin/*.*", "access/*.*"),
    ("openid",),
    ("OpenID",),
    ("openid", "profile"),
    ("openid", "email", "offline_access", "groups"),
]
SAFE: list[tuple[str, ...]] = [("admin/*.*",), ("admin/a", "admin/b"), ("openid", "admin/*.*"), ("user/*.*",)]


def _decide(held: list[str], admin_scopes: Any, tenant: str = "key-ghost", allow_all: bool = False) -> Any:
    return check_access(
        scopes=held,
        tenant=tenant,
        resource="chat",
        action="write",
        clients=CLIENTS,
        allow_all_tenants=allow_all,
        admin_scopes=admin_scopes,
    )


@pytest.mark.parametrize("admin_scopes", UNSAFE, ids=repr)
def test_a_caller_holding_an_unsafe_admin_set_is_not_an_administrator(admin_scopes: tuple[str, ...]) -> None:
    held = [*admin_scopes, "user/*.*", "access/*.*"]

    decision = _decide(held, admin_scopes)
    selection = allowed_tenants(
        scopes=held,
        resource="chat",
        action="write",
        clients=CLIENTS,
        allow_all_tenants=False,
        admin_scopes=admin_scopes,
    )

    assert decision.allowed is False
    assert selection.unrestricted is False
    assert selection.all_tenants is False


@pytest.mark.parametrize("admin_scopes", SAFE, ids=repr)
def test_a_configured_admin_set_that_ordinary_callers_do_not_hold_still_works(admin_scopes: tuple[str, ...]) -> None:
    assert _decide([*admin_scopes], admin_scopes).allowed is True


@pytest.mark.parametrize("admin_scopes", UNSAFE, ids=repr)
def test_validate_admin_scopes_refuses_an_unsafe_set(admin_scopes: tuple[str, ...]) -> None:
    with pytest.raises(AdminScopesConfigurationError):
        validate_admin_scopes(admin_scopes=admin_scopes)


@pytest.mark.parametrize("admin_scopes", [*SAFE, ()], ids=repr)
def test_validate_admin_scopes_accepts_a_safe_or_empty_set(admin_scopes: tuple[str, ...]) -> None:
    validate_admin_scopes(admin_scopes=admin_scopes)


@pytest.mark.parametrize(
    "admin_scopes",
    [("",), (" admin/a",), ("admin/a ",), ("admin/a", None), ("admin/​",), "admin/*.*", b"admin/*.*", 5],
    ids=repr,
)
def test_validate_admin_scopes_refuses_a_malformed_set(admin_scopes: Any) -> None:
    with pytest.raises(AdminScopesConfigurationError):
        validate_admin_scopes(admin_scopes=admin_scopes)


def test_the_validation_message_names_the_problem_but_never_the_scope_values() -> None:
    with pytest.raises(AdminScopesConfigurationError) as raised:
        validate_admin_scopes(admin_scopes=("access/very-secret-tenant.*",))

    assert "very-secret-tenant" not in str(raised.value)
    assert "access/" in str(raised.value)

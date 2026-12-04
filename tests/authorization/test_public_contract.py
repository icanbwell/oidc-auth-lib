"""The public surface other services depend on: exported names, signatures, keyword-only parameters, defaults."""

import dataclasses
import inspect
from collections.abc import Callable
from typing import Any

import pytest

from oidcauthlib.authorization.access import (
    AccessDecision,
    AccessDenialReason,
    TenantSelection,
    allowed_tenants,
    check_access,
    validate_admin_scopes,
)
from oidcauthlib.authorization.actions import AccessAction
from oidcauthlib.authorization.claims import scopes_from_claims
from oidcauthlib.authorization.client_keys import parse_client_keys_lenient, parse_client_keys_strict
from oidcauthlib.authorization.client_slugs import (
    ClientSlugResolver,
    slug_from_access_scope,
    tenant_selector_from_access_scope,
)
from oidcauthlib.authorization.scopes import has_admin_scopes, has_patient_scope, scopes_satisfy
from oidcauthlib.authorization.client_slugs import ACCESS_SCOPE_SUFFIXES


@pytest.mark.parametrize(
    ("function", "parameters"),
    [
        (check_access, ["scopes", "tenant", "resource", "action", "clients"]),
        (allowed_tenants, ["scopes", "resource", "action", "clients"]),
        (has_admin_scopes, ["scopes", "required_scopes"]),
        (scopes_from_claims, ["claims"]),
        (scopes_satisfy, ["held_scopes", "required_scopes", "deny_scope_prefixes"]),
        (has_patient_scope, ["scopes"]),
        (slug_from_access_scope, ["scope"]),
        (tenant_selector_from_access_scope, ["scope"]),
        (validate_admin_scopes, ["admin_scopes"]),
        (parse_client_keys_lenient, ["raw"]),
        (parse_client_keys_strict, ["raw"]),
    ],
    ids=lambda value: getattr(value, "__name__", ""),
)
def test_every_public_function_takes_its_documented_parameters_by_keyword_only(
    function: Callable[..., Any], parameters: list[str]
) -> None:
    signature = inspect.signature(function)

    assert list(signature.parameters) == parameters
    assert all(parameter.kind is inspect.Parameter.KEYWORD_ONLY for parameter in signature.parameters.values())


@pytest.mark.parametrize("function", [check_access, allowed_tenants])
@pytest.mark.parametrize("removed", ["allow_all_tenants", "admin_scopes"])
def test_the_parameters_removed_in_4_0_2_are_gone(function: Callable[..., Any], removed: str) -> None:
    assert removed not in inspect.signature(function).parameters
    with pytest.raises(TypeError):
        function(scopes=[], tenant="t", resource="chat", action="read", clients=ClientSlugResolver(), **{removed: True})


def test_access_scope_suffixes_are_pinned() -> None:
    assert ACCESS_SCOPE_SUFFIXES == (".*", ".read")


def test_scopes_satisfy_has_no_deny_prefix_by_default_and_requires_held_and_required_scopes() -> None:
    parameters = inspect.signature(scopes_satisfy).parameters

    assert parameters["held_scopes"].default is inspect.Parameter.empty
    assert parameters["required_scopes"].default is inspect.Parameter.empty
    assert tuple(parameters["deny_scope_prefixes"].default) == ()


@pytest.mark.parametrize("function", [scopes_satisfy, check_access, allowed_tenants, scopes_from_claims])
def test_functions_cannot_be_called_positionally(function: Callable[..., Any]) -> None:
    with pytest.raises(TypeError):
        function(["user/*.*"], ["user/chat.read"])


@pytest.mark.parametrize(
    ("member", "value"),
    [
        (AccessDenialReason.PATIENT_SCOPE, "patient_scope"),
        (AccessDenialReason.UNKNOWN_TENANT, "unknown_tenant"),
        (AccessDenialReason.TENANT_NOT_SELECTED, "tenant_not_selected"),
        (AccessDenialReason.MISSING_SCOPE, "missing_scope"),
        (AccessDenialReason.RESOLVER_ERROR, "resolver_error"),
    ],
)
def test_enum_values_are_stable_strings_services_may_store_or_use_as_labels(member: str, value: str) -> None:
    assert member == value


def test_denial_reasons_are_the_four_of_4_0_0_plus_the_additive_resolver_error() -> None:
    assert {reason.value for reason in AccessDenialReason} == {
        "patient_scope",
        "unknown_tenant",
        "tenant_not_selected",
        "missing_scope",
        "resolver_error",
    }


@pytest.mark.parametrize(
    ("cls", "fields"),
    [(AccessDecision, ["allowed", "reason"]), (TenantSelection, ["all_tenants", "keys", "reason"])],
)
def test_the_result_types_are_frozen_dataclasses_with_the_documented_fields(cls: type, fields: list[str]) -> None:
    assert [field.name for field in dataclasses.fields(cls)] == fields
    assert cls.__dataclass_params__.frozen  # type: ignore[attr-defined]


def test_the_keys_of_a_tenant_selection_stay_out_of_repr() -> None:
    selection = TenantSelection(all_tenants=False, keys=frozenset({"synthetic-key-alpha"}))

    assert "synthetic-key-alpha" not in repr(selection)


def test_an_allowed_decision_has_no_reason_and_a_denied_one_has_one() -> None:
    with pytest.raises(ValueError):
        AccessDecision(allowed=True, reason=AccessDenialReason.MISSING_SCOPE)
    with pytest.raises(ValueError):
        AccessDecision(allowed=False, reason=None)


def test_a_tenant_selection_keeps_its_keys_immutable() -> None:
    with pytest.raises(TypeError):
        TenantSelection(all_tenants=False, keys="synthetic-key-alpha")  # type: ignore[arg-type]  # off-type input
    selection = TenantSelection(all_tenants=False, keys={"synthetic-key-alpha"})  # type: ignore[arg-type]  # a set
    assert isinstance(selection.keys, frozenset)
    assert not hasattr(selection, "unrestricted")


def test_check_access_never_raises_on_hostile_input() -> None:
    decision = check_access(
        scopes=[None, 1, "", "\x00", "access/\x00.*"],  # type: ignore[list-item]  # deliberately off-type input
        tenant="\x00",
        resource="\x00",
        action="\x00",
        clients=ClientSlugResolver(),
    )

    assert decision.allowed is False


def test_access_action_is_a_closed_string_enum_of_read_and_write() -> None:
    assert [(member.name, member.value) for member in AccessAction] == [("READ", "read"), ("WRITE", "write")]
    assert str(AccessAction.READ) == "read"


@pytest.mark.parametrize(("all_tenants", "keys"), [(True, frozenset()), (False, frozenset({"synthetic-key-alpha"}))])
def test_a_tenant_selection_with_a_reason_must_be_an_empty_denial(all_tenants: bool, keys: frozenset[str]) -> None:
    with pytest.raises(ValueError):
        TenantSelection(all_tenants=all_tenants, keys=keys, reason=AccessDenialReason.RESOLVER_ERROR)


@pytest.mark.parametrize("reason", ["resolver_error", 1, object()])
def test_a_tenant_selection_reason_must_be_a_denial_reason_or_none(reason: object) -> None:
    with pytest.raises(TypeError):
        TenantSelection(all_tenants=False, reason=reason)  # type: ignore[arg-type]  # deliberately off-type input


@pytest.mark.parametrize(
    ("selection", "truthy"),
    [
        (TenantSelection(all_tenants=True, keys=frozenset({"synthetic-key-alpha"})), True),
        (TenantSelection(all_tenants=False, keys=frozenset({"synthetic-key-alpha"})), True),
        (TenantSelection(all_tenants=False, keys=frozenset()), False),
        (TenantSelection(all_tenants=False, keys=frozenset(), reason=AccessDenialReason.RESOLVER_ERROR), False),
    ],
)
def test_a_tenant_selection_is_truthy_only_when_it_holds_a_tenant(selection: TenantSelection, truthy: bool) -> None:
    assert bool(selection) is truthy

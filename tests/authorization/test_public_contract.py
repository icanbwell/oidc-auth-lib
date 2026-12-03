"""The public surface other services depend on: exported names, signatures, keyword-only parameters, defaults."""

import dataclasses
import inspect
from collections.abc import Callable
from typing import Any

import pytest

import oidcauthlib.authorization as authorization
from oidcauthlib.authorization import (
    AccessDecision,
    AccessDenialReason,
    ClientSlugResolver,
    TenantSelection,
    allowed_tenants,
    check_access,
    has_admin_scopes,
    has_patient_scope,
    parse_client_keys_lenient,
    parse_client_keys_strict,
    scopes_from_claims,
    scopes_satisfy,
    slug_from_access_scope,
)
from oidcauthlib.authorization.client_slugs import ACCESS_SCOPE_SUFFIXES

EXPECTED_ALL = {
    "AccessDecision",
    "AccessDenialReason",
    "ClientKeysFormatError",
    "ClientSlugResolver",
    "TenantSelection",
    "allowed_tenants",
    "check_access",
    "has_admin_scopes",
    "has_patient_scope",
    "parse_client_keys_lenient",
    "parse_client_keys_strict",
    "scopes_from_claims",
    "scopes_satisfy",
    "slug_from_access_scope",
}


def test_the_package_exports_exactly_the_documented_names() -> None:
    assert set(authorization.__all__) == EXPECTED_ALL


@pytest.mark.parametrize(
    ("function", "parameters"),
    [
        (check_access, ["scopes", "tenant", "resource", "action", "clients", "allow_all_tenants", "admin_scopes"]),
        (allowed_tenants, ["scopes", "resource", "action", "clients", "allow_all_tenants", "admin_scopes"]),
        (has_admin_scopes, ["scopes", "required_scopes"]),
        (scopes_from_claims, ["claims"]),
        (scopes_satisfy, ["held_scopes", "required_scopes", "deny_scope_prefixes"]),
        (has_patient_scope, ["scopes"]),
        (slug_from_access_scope, ["scope"]),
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
def test_allow_all_tenants_is_required_with_no_default(function: Callable[..., Any]) -> None:
    assert inspect.signature(function).parameters["allow_all_tenants"].default is inspect.Parameter.empty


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
    ],
)
def test_enum_values_are_stable_strings_services_may_store_or_use_as_labels(member: str, value: str) -> None:
    assert member == value


def test_denial_reasons_are_exactly_the_documented_four() -> None:
    assert {reason.value for reason in AccessDenialReason} == {
        "patient_scope",
        "unknown_tenant",
        "tenant_not_selected",
        "missing_scope",
    }


@pytest.mark.parametrize(
    ("cls", "fields"),
    [(AccessDecision, ["allowed", "reason"]), (TenantSelection, ["all_tenants", "keys", "unrestricted"])],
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


@pytest.mark.parametrize("function", [check_access, allowed_tenants])
def test_admin_scopes_default_to_no_administrator(function: Callable[..., Any]) -> None:
    assert tuple(inspect.signature(function).parameters["admin_scopes"].default) == ()


def test_a_tenant_selection_keeps_its_keys_immutable_and_unrestricted_implies_all_tenants() -> None:
    with pytest.raises(ValueError):
        TenantSelection(all_tenants=False, keys=frozenset(), unrestricted=True)
    with pytest.raises(TypeError):
        TenantSelection(all_tenants=False, keys="synthetic-key-alpha")  # type: ignore[arg-type]  # off-type input
    selection = TenantSelection(all_tenants=False, keys={"synthetic-key-alpha"})  # type: ignore[arg-type]  # a set
    assert isinstance(selection.keys, frozenset)
    assert selection.unrestricted is False


def test_check_access_never_raises_on_hostile_input() -> None:
    decision = check_access(
        scopes=[None, 1, "", "\x00", "access/\x00.*"],  # type: ignore[list-item]  # deliberately off-type input
        tenant="\x00",
        resource="\x00",
        action="\x00",
        clients=ClientSlugResolver(),
        allow_all_tenants=False,
    )

    assert decision.allowed is False

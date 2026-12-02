"""The public surface other services depend on: exported names, signatures, keyword-only parameters, defaults."""

import inspect
from collections.abc import Callable
from typing import Any

import pytest

import oidcauthlib.authorization as authorization
from oidcauthlib.authorization import (
    AdminAccess,
    AdminTier,
    ClientSlugResolver,
    DenialReason,
    has_admin_scopes,
    has_patient_scope,
    parse_client_keys_lenient,
    parse_client_keys_strict,
    resolve_admin_access,
    scopes_satisfy,
    slug_from_access_scope,
    validate_reader_configuration,
)
from oidcauthlib.authorization.client_slugs import ACCESS_SCOPE_SUFFIXES

EXPECTED_ALL = {
    "AdminAccess",
    "AdminTier",
    "ClientKeysFormatError",
    "ClientSlugResolver",
    "DenialReason",
    "ReaderConfigurationError",
    "has_admin_scopes",
    "has_patient_scope",
    "parse_client_keys_lenient",
    "parse_client_keys_strict",
    "resolve_admin_access",
    "scopes_satisfy",
    "slug_from_access_scope",
    "validate_reader_configuration",
}


def test_the_package_exports_exactly_the_documented_names() -> None:
    assert set(authorization.__all__) == EXPECTED_ALL


@pytest.mark.parametrize(
    ("function", "parameters"),
    [
        (resolve_admin_access, ["scopes", "admin_scopes", "reader_scopes", "clients", "allow_all_tenants"]),
        (scopes_satisfy, ["held_scopes", "required_scopes", "deny_scope_prefixes"]),
        (has_admin_scopes, ["scopes", "required_scopes"]),
        (has_patient_scope, ["scopes"]),
        (slug_from_access_scope, ["scope"]),
        (parse_client_keys_lenient, ["raw"]),
        (parse_client_keys_strict, ["raw"]),
        (validate_reader_configuration, ["reader_scopes", "admin_scopes", "client_keys_raw"]),
    ],
    ids=lambda value: getattr(value, "__name__", ""),
)
def test_every_public_function_takes_its_documented_parameters_by_keyword_only(
    function: Callable[..., Any], parameters: list[str]
) -> None:
    signature = inspect.signature(function)

    assert list(signature.parameters) == parameters
    assert all(parameter.kind is inspect.Parameter.KEYWORD_ONLY for parameter in signature.parameters.values())


def test_access_scope_suffixes_are_pinned() -> None:
    assert ACCESS_SCOPE_SUFFIXES == (".*", ".read")


def test_allow_all_tenants_defaults_to_true() -> None:
    assert inspect.signature(resolve_admin_access).parameters["allow_all_tenants"].default is True


def test_omitting_allow_all_tenants_lets_the_wildcard_scope_select_every_client() -> None:
    clients = ClientSlugResolver.from_client_keys(
        clients={"Alpha": "synthetic-key-alpha", "Beta": "synthetic-key-beta"}
    )

    access = resolve_admin_access(
        scopes=["user/chat.read", "access/*.*"],
        admin_scopes=["admin/*.*"],
        reader_scopes=["user/chat.read"],
        clients=clients,
    )

    assert access.tier is AdminTier.READER
    assert access.allowed_client_keys == clients.all_keys


def test_scopes_satisfy_has_no_deny_prefix_by_default_and_requires_held_and_required_scopes() -> None:
    parameters = inspect.signature(scopes_satisfy).parameters

    assert parameters["held_scopes"].default is inspect.Parameter.empty
    assert parameters["required_scopes"].default is inspect.Parameter.empty
    assert tuple(parameters["deny_scope_prefixes"].default) == ()


def test_scopes_satisfy_cannot_be_called_positionally() -> None:
    with pytest.raises(TypeError):
        scopes_satisfy(["user/*.*"], ["user/chat.read"])  # type: ignore[call-arg]  # deliberately wrong call shape


@pytest.mark.parametrize(
    ("member", "value"),
    [
        (DenialReason.PATIENT_SCOPE, "patient_scope"),
        (DenialReason.NOT_A_READER, "not_a_reader"),
        (DenialReason.NO_ACCESS_SCOPE, "no_access_scope"),
        (DenialReason.UNMAPPED_ACCESS_SCOPE, "unmapped_access_scope"),
        (AdminTier.ADMIN, "admin"),
        (AdminTier.READER, "reader"),
    ],
)
def test_enum_values_are_stable_strings_services_may_store_or_use_as_labels(member: str, value: str) -> None:
    assert member == value


def test_denial_reasons_are_exactly_the_documented_four() -> None:
    assert {reason.value for reason in DenialReason} == {
        "patient_scope",
        "not_a_reader",
        "no_access_scope",
        "unmapped_access_scope",
    }


def test_admin_access_exposes_its_three_fields_and_three_constructors() -> None:
    fields = list(inspect.signature(AdminAccess).parameters)

    assert fields == ["tier", "allowed_client_keys", "denial_reason"]
    assert all(callable(getattr(AdminAccess, name)) for name in ("admin", "reader", "denied"))


def test_resolve_admin_access_never_raises_on_hostile_input() -> None:
    access = resolve_admin_access(
        scopes=[None, 1, "", "\x00", "access/\x00.*"],  # type: ignore[list-item]  # deliberately off-type input
        admin_scopes=["admin/*.*"],
        reader_scopes=["user/chat.read"],
        clients=ClientSlugResolver(),
    )

    assert access.tier is None

import importlib

import pytest

EXPORTED_NAMES = [
    "AccessDecision",
    "AccessDenialReason",
    "ClientKeysFormatError",
    "ClientSlugResolver",
    "TenantSelection",
    "allowed_tenants",
    "check_access",
    "has_patient_scope",
    "parse_client_keys_lenient",
    "parse_client_keys_strict",
    "scopes_from_claims",
    "scopes_satisfy",
    "slug_from_access_scope",
]

REMOVED_NAMES = [
    "AdminAccess",
    "AdminTier",
    "DenialReason",
    "ReaderConfigurationError",
    "has_admin_scopes",
    "has_reader_scopes",
    "resolve_admin_access",
    "validate_reader_configuration",
]


@pytest.mark.parametrize("name", EXPORTED_NAMES)
def test_public_exports(name: str) -> None:
    module = importlib.import_module("oidcauthlib.authorization")
    assert hasattr(module, name)
    assert name in module.__all__


@pytest.mark.parametrize("name", REMOVED_NAMES)
def test_the_removed_admin_tier_api_is_gone(name: str) -> None:
    module = importlib.import_module("oidcauthlib.authorization")
    assert not hasattr(module, name)
    assert name not in module.__all__


@pytest.mark.parametrize("name", ["admin_access", "reader_configuration"])
def test_the_removed_modules_are_gone(name: str) -> None:
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module(f"oidcauthlib.authorization.{name}")

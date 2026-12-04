"""Where each public name lives. The package ``__init__`` is empty by project convention: import from the submodule."""

import importlib
from pathlib import Path

import pytest

import oidcauthlib.authorization as authorization_package

PUBLIC_NAMES = {
    "oidcauthlib.authorization.access": [
        "AccessDecision",
        "AccessDenialReason",
        "AdminScopesConfigurationError",
        "TenantSelection",
        "allowed_tenants",
        "check_access",
        "validate_admin_scopes",
    ],
    "oidcauthlib.authorization.actions": ["AccessAction", "ANY_ACTION"],
    "oidcauthlib.authorization.claims": ["scopes_from_claims"],
    "oidcauthlib.authorization.client_keys": [
        "ClientKeysFormatError",
        "parse_client_keys_lenient",
        "parse_client_keys_strict",
    ],
    "oidcauthlib.authorization.client_slugs": [
        "ClientSlugResolver",
        "slug_from_access_scope",
        "tenant_selector_from_access_scope",
    ],
    "oidcauthlib.authorization.scopes": [
        "has_admin_scopes",
        "has_patient_scope",
        "scope_covers",
        "scopes_satisfy",
    ],
}
REMOVED_NAMES = [
    "AdminAccess",
    "AdminTier",
    "DenialReason",
    "ReaderConfigurationError",
    "has_reader_scopes",
    "resolve_admin_access",
    "validate_reader_configuration",
]
AUTHORIZATION_MODULES = [
    "oidcauthlib.authorization.access",
    "oidcauthlib.authorization.actions",
    "oidcauthlib.authorization.claims",
    "oidcauthlib.authorization.client_keys",
    "oidcauthlib.authorization.client_slugs",
    "oidcauthlib.authorization.scopes",
]


@pytest.mark.parametrize(
    ("module_name", "name"), [(module, name) for module, names in PUBLIC_NAMES.items() for name in names]
)
def test_each_public_name_is_importable_from_its_defining_module(module_name: str, name: str) -> None:
    module = importlib.import_module(module_name)

    assert hasattr(module, name)


@pytest.mark.parametrize("module_name", AUTHORIZATION_MODULES)
@pytest.mark.parametrize("name", REMOVED_NAMES)
def test_the_removed_admin_tier_names_exist_in_no_authorization_module(module_name: str, name: str) -> None:
    assert not hasattr(importlib.import_module(module_name), name)


def test_the_package_has_no_package_level_names() -> None:
    public = [name for name in vars(authorization_package) if not name.startswith("_")]

    assert [name for name in public if name not in {module.rsplit(".", 1)[1] for module in AUTHORIZATION_MODULES}] == []


@pytest.mark.parametrize("name", ["admin_access", "reader_configuration"])
def test_the_removed_modules_are_gone(name: str) -> None:
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module(f"oidcauthlib.authorization.{name}")


def test_authorization_init_is_empty() -> None:
    assert Path(authorization_package.__file__ or "").stat().st_size == 0

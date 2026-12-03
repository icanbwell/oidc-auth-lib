"""Pure authorization helpers: per-tenant access decisions from OAuth scopes.

``check_access`` answers "may this caller do this action on this resource for this tenant?" and
``allowed_tenants`` answers "which tenants?" for building query filters. ``scopes_from_claims`` is the one
parser from token claims to scopes. The model is the fhir-server one: ``user/<resource>.<action>`` scopes say what,
``access/<slug>.<suffix>`` scopes say which tenants. An administrator is either a caller holding the configured
exact ``admin_scopes`` set (``has_admin_scopes`` semantics, the form fhir-server understands) or a caller holding
wildcard scopes (``user/*.*`` plus ``access/*.*``) with ``allow_all_tenants=True``. The earlier tier objects
(``resolve_admin_access``, ``AdminAccess``, ``AdminTier``) were removed in 4.0.0 (see ADR 0002).

Every decision is a pure function of the values passed in. The package reads no
environment variable, performs no file or network I/O and imports nothing else from
``oidcauthlib``, so callers keep control of token verification, user lookup and
configuration. Its only side effect is a standard-library ``logging`` warning that
carries a count or a slug, never a client key.
"""

from oidcauthlib.authorization.access import (
    AccessDecision,
    AccessDenialReason,
    TenantSelection,
    allowed_tenants,
    check_access,
)
from oidcauthlib.authorization.claims import scopes_from_claims
from oidcauthlib.authorization.client_keys import (
    ClientKeysFormatError,
    parse_client_keys_lenient,
    parse_client_keys_strict,
)
from oidcauthlib.authorization.client_slugs import (
    ClientSlugResolver,
    slug_from_access_scope,
)
from oidcauthlib.authorization.scopes import (
    has_admin_scopes,
    has_patient_scope,
    scopes_satisfy,
)

__all__ = [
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
]

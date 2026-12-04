"""Per-tenant access decisions from OAuth scopes: one tenant, one resource, one action.

``check_access`` answers "may this caller do this action on this resource for this tenant?" and
``allowed_tenants`` answers "which tenants?" for building query filters. ``scopes_from_claims`` (in ``claims``) is
the one parser from token claims to scopes. The model is the fhir-server one: ``user/<resource>.<action>`` scopes
say what, ``access/<slug>.<suffix>`` scopes say which tenants (see ADR 0002 for the deliberate differences). The
package ``__init__`` is intentionally empty (project convention): import every name from its submodule, for example
``from oidcauthlib.authorization.access import check_access``.

Every decision is a pure function of the values passed in. The package reads no environment variable, performs no
file or network I/O and imports nothing else from ``oidcauthlib``, so callers keep control of token verification,
user lookup and configuration. Its only side effect is a standard-library ``logging`` warning that carries a count,
a slug or an exception type name, never a client key.

A caller holds two kinds of scope:

* a resource scope ``user/<resource>.<action>`` (``system/`` is interchangeable with ``user/``;
  wildcards such as ``user/*.*`` cover, see ``scope_covers``) that says which resource and action it may use;
* a tenant scope ``access/<slug>.<suffix>`` that says which clients (tenants) it may use them on.

Order of the rules in ``check_access`` (the full decision table is in ``docs/authorization-decision-table.md``):

1. any ``patient/`` scope denies ``PATIENT_SCOPE``, even with wildcard scopes;
2. an ``action`` that is not exactly ``read`` or ``write`` denies ``MISSING_SCOPE``, even for a wildcard
   holder: the action set is closed (owner decision 2026-12-02; additions would be additive);
3. no held scope covers ``user/<resource>.<action>``: ``MISSING_SCOPE``;
4. the tenant is not a client in the resolver: ``UNKNOWN_TENANT`` (``RESOLVER_ERROR`` if the resolver raises);
5. no tenant scope selects the tenant for this action: ``TENANT_NOT_SELECTED``;
6. otherwise allowed.

Tenant selection (``tenant_selector_from_access_scope``), per action as in fhir-server's
``getAccessCodesFromScopes``: ``access/<slug>.*`` selects its client for both actions, ``access/<slug>.read`` only
for the action ``read`` and ``access/<slug>.write`` only for the action ``write``. ``access/*.*``,
``access/*.read`` and ``access/*.write`` select every client in the resolver (``clients.all_keys``) for the
suffix's action or actions. There is no switch: as in fhir-server, the wildcard always selects every client. The
tenant must still be a known client key (rule 4, fail closed).

Administrators: there is none in ``check_access``. As in fhir-server, ``admin/`` scopes gate admin ROUTES only
(``has_admin_scopes``, an exact all-of match, no wildcard, no ``system/`` alias) and grant no tenant, resource or
data bypass: an ``admin/`` scope has no effect on ``check_access`` or ``allowed_tenants``. A service validates
its admin route-gate scope set at startup with ``validate_admin_scopes``. Versions 4.0.0 and 4.0.1 had an
``admin_scopes`` parameter and an ``allow_all_tenants`` switch; 4.0.2 removed both (ADR 0002, decisions 12 and 13).

Both functions fail closed. A bare ``str`` or ``bytes`` passed as ``scopes`` raises ``TypeError`` (the
``scopes_satisfy`` convention: it is a caller bug, never one-character scopes); every other bad input denies and
never raises. Consumers that branch on ``AccessDenialReason`` need a default branch (members may be added), and
``UNKNOWN_TENANT`` and ``TENANT_NOT_SELECTED`` must never appear in a response body (they confirm a tenant
exists): use them as metric labels only. ``RESOLVER_ERROR`` marks a failing resolver (an infrastructure fault): alert on it.
"""

import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from oidcauthlib.authorization.actions import ANY_ACTION, AccessAction
from oidcauthlib.authorization.client_slugs import (
    WILDCARD_SLUG,
    ClientSlugResolver,
    tenant_selector_from_access_scope,
)
from oidcauthlib.authorization.scopes import (
    USER_CONTEXT,
    WILDCARD,
    has_blank_scope,
    has_patient_scope,
    normalize_scope,
    scope_covers,
)

logger = logging.getLogger(__name__)


class AccessDenialReason(StrEnum):
    """Why a caller was denied; safe to use as a metric label, never as response text.

    ``UNKNOWN_TENANT`` and ``TENANT_NOT_SELECTED`` tell a caller whether a tenant exists, so they must not be
    returned to clients. Branch on this enum with a default case: new members are additive.
    """

    PATIENT_SCOPE = "patient_scope"
    UNKNOWN_TENANT = "unknown_tenant"
    TENANT_NOT_SELECTED = "tenant_not_selected"
    # No held scope covers ``user|system/<resource>.<action>``, or the resource or action is not usable.
    MISSING_SCOPE = "missing_scope"
    # The client resolver raised, so the tenant could not be checked: an infrastructure fault, not a verdict on the
    # caller or the tenant. Still a denial (fail closed). It reveals nothing about any tenant, but alert on it.
    RESOLVER_ERROR = "resolver_error"


@dataclass(frozen=True)
class AccessDecision:
    """The outcome of ``check_access``. ``reason`` is ``None`` if and only if ``allowed`` (enforced on construction)."""

    allowed: bool
    reason: AccessDenialReason | None

    def __post_init__(self) -> None:
        if self.allowed != (self.reason is None):
            raise ValueError("an allowed decision carries no reason and a denied one carries exactly one")

    @classmethod
    def allow(cls) -> "AccessDecision":
        """An allowed decision."""
        return cls(allowed=True, reason=None)

    @classmethod
    def deny(cls, *, reason: AccessDenialReason) -> "AccessDecision":
        """A denied decision with its ``reason``."""
        return cls(allowed=False, reason=reason)


@dataclass(frozen=True)
class TenantSelection:
    """The tenants a caller may use for one resource and action.

    * ``all_tenants``: every client in the resolver that was passed to ``allowed_tenants`` (the wildcard grant). ``keys`` then holds ``clients.all_keys``; it is never an empty set standing for "all".
    * otherwise ``keys`` is the exact set of client keys, and an empty set means no tenant (a denial).

    ``reason`` is ``AccessDenialReason.RESOLVER_ERROR`` when the resolver raised (so an alert can tell a broken
    resolver from a caller with no tenants), and ``None`` in every other case, including the other denials.

    So a denial (``all_tenants=False`` and no keys) can never be read as all tenants, and it is falsy. ``keys`` holds client keys,
    which identify tenants, so it stays out of ``repr``.
    """

    all_tenants: bool
    keys: frozenset[str] = field(default=frozenset(), repr=False)
    reason: AccessDenialReason | None = None

    def __post_init__(self) -> None:
        if self.reason is not None and not isinstance(self.reason, AccessDenialReason):
            # A bare string would pass a truthiness check yet never equal the enum member a consumer compares with.
            raise TypeError("reason must be an AccessDenialReason or None")
        if self.reason is not None and (self.all_tenants or self.keys):
            raise ValueError("a selection with a reason is a denial and holds no tenant")
        if isinstance(self.keys, str | bytes):
            # A bare string would silently become a set of its characters.
            raise TypeError("keys must be a collection of client keys, not a string")
        if not isinstance(self.keys, frozenset):
            # A mutable set would let a caller widen the selection after it was made.
            object.__setattr__(self, "keys", frozenset(self.keys))

    def __bool__(self) -> bool:
        """True when the selection holds any tenant, so ``if selection:`` is false for every denial."""
        return self.all_tenants or bool(self.keys)


_NO_TENANTS = TenantSelection(all_tenants=False, keys=frozenset())
_RESOLVER_ERROR = TenantSelection(all_tenants=False, keys=frozenset(), reason=AccessDenialReason.RESOLVER_ERROR)


def _log_failed_closed(*, what: str, error: Exception) -> None:
    """Warn that an input could not be used and the decision failed closed.

    Only the exception type name is logged: never a scope, key, slug or exception message.
    """
    logger.warning("Failed closed: the %s raised %s", what, type(error).__name__)


def _held_scopes(*, scopes: Iterable[object]) -> tuple[str, ...]:
    """The string entries of ``scopes``; anything that is not an iterable of scopes gives none.

    A bare ``str`` or ``bytes`` raises ``TypeError`` (as in ``scopes_satisfy``): it would otherwise be read as
    one-character scopes. Anything else that cannot be iterated holds no scopes. Non-string entries are ignored
    and counted in one warning, which carries the count only.
    """
    if isinstance(scopes, str | bytes):
        raise TypeError(f"scopes must be an iterable of scopes, not a {type(scopes).__name__}")
    try:
        entries = tuple(scopes)
    except Exception as error:  # noqa: BLE001 - never raise on caller input; an unreadable scope list holds nothing
        _log_failed_closed(what="scope list", error=error)
        return ()
    held = tuple(entry for entry in entries if isinstance(entry, str))
    if ignored := len(entries) - len(held):
        logger.warning("Ignored %d held scope entries that are not strings", ignored)
    return held


# Scopes every OIDC token carries, so an admin set made only of them would let every token through the admin gate.
GENERIC_SCOPES = frozenset({"openid", "profile", "email", "address", "phone", "offline_access", "groups"})
_ACCESS_SCOPE_PREFIX = "access/"


class AdminScopesConfigurationError(ValueError):
    """An admin route-gate scope set is unusable. The message names the problem, never a scope value."""


def _admin_scopes_problem(*, admin_scopes: Iterable[object]) -> str | None:
    """Why ``admin_scopes`` cannot be an admin route-gate scope set, or ``None`` when it is empty or usable.

    An empty set means no admin route gate and is not a problem. These are problems: not an iterable of scope
    strings (a bare ``str`` or ``bytes`` would be read as one-character scopes); a blank, non-printing, padded or
    non-string entry; any entry starting with ``access/`` (every service and client-credentials token carries
    ``access/*.*``, so such a set would let ordinary machine tokens through the admin route gate); and a set made only of
    generic OIDC scopes such as ``openid``. These are the refusals ``validate_reader_configuration`` made in 3.x.
    """
    if isinstance(admin_scopes, str | bytes):
        return "admin scopes must be a sequence of scope strings, not a single string"
    required: tuple[object, ...] = tuple(admin_scopes)
    if not required:
        return None
    names = tuple(scope for scope in required if isinstance(scope, str))
    if len(names) != len(required) or has_blank_scope(scopes=names):
        return "an admin scope is blank, not a string or not printable"
    if any(scope != scope.strip() for scope in names):
        return "an admin scope has surrounding whitespace"
    normalized = tuple(normalize_scope(scope=scope) for scope in names)
    if any(scope.startswith(_ACCESS_SCOPE_PREFIX) for scope in normalized):
        return "an admin scope starts with 'access/': every service token carries the wildcard access scope"
    if all(scope in GENERIC_SCOPES for scope in normalized):
        return "every admin scope is a generic scope that every token carries"
    return None


def validate_admin_scopes(*, admin_scopes: Iterable[str]) -> None:
    """Fail fast at startup when a service's admin route-gate scope set is misconfigured.

    The set is what a service passes as ``required_scopes`` to ``has_admin_scopes`` to gate its admin routes. A
    set with an ``access/`` entry, or made only of generic scopes such as ``openid``, would let ordinary machine
    tokens through the gate, so it is refused. Call this once when the service starts. An empty set is valid
    (``has_admin_scopes`` then admits nobody).

    Raises:
        AdminScopesConfigurationError: when the set is not an iterable of scope strings, has a blank, padded or
            non-string entry, has an entry starting with ``access/``, or is made only of generic scopes.
    """
    try:
        problem = _admin_scopes_problem(admin_scopes=admin_scopes)
    except TypeError as error:
        raise AdminScopesConfigurationError("admin scopes must be an iterable of scope strings") from error
    if problem is not None:
        raise AdminScopesConfigurationError(problem)


def _is_clean_name(*, value: object) -> bool:
    """True for a non-blank, printable, unpadded string without whitespace, ``*``, ``/`` or ``.``."""
    return (
        isinstance(value, str)
        and bool(value)
        and value == value.strip()
        and value.isprintable()
        and not any(char.isspace() for char in value)
        and WILDCARD not in value
        and "/" not in value
        and "." not in value
    )


def _closed_action(*, action: object) -> AccessAction | None:
    """The ``AccessAction`` for ``action``, or ``None``.

    A string is accepted only when it equals ``read`` or ``write`` exactly: case-sensitive, no trimming, no
    wildcard. Anything else, including a non-string, is ``None``.
    """
    if isinstance(action, AccessAction):
        return action
    if isinstance(action, str):
        try:
            return AccessAction(action)
        except ValueError:
            return None
    return None


def _required_scope(*, resource: object, action: AccessAction) -> str | None:
    """``user/<resource>.<action>``, or ``None`` when the resource is not one concrete resource name.

    A wildcard, blank, padded or non-printing name gives ``None``: ``scope_covers`` accepts an equal string, so
    without this a caller passing ``*`` would be allowed by a held ``user/*.*``.
    """
    if not _is_clean_name(value=resource):
        return None
    return f"{USER_CONTEXT}/{resource}.{action.value}"


def _resource_denial(*, held: tuple[str, ...], resource: object, action: AccessAction) -> AccessDenialReason | None:
    """``MISSING_SCOPE`` unless some held scope covers the resource and action (the patient deny is applied before)."""
    required = _required_scope(resource=resource, action=action)
    if required is None or not any(scope_covers(held=scope, required=required) for scope in held):
        return AccessDenialReason.MISSING_SCOPE
    return None


def _selection(*, held: tuple[str, ...], action: AccessAction, clients: ClientSlugResolver) -> TenantSelection:
    """The tenants the held tenant scopes select for ``action``."""
    slugs = {
        selector[0]
        for scope in held
        if (selector := tenant_selector_from_access_scope(scope=scope)) is not None
        and selector[1] in (ANY_ACTION, action)
    }
    if WILDCARD_SLUG in slugs and clients.all_keys:
        return TenantSelection(all_tenants=True, keys=clients.all_keys)
    return TenantSelection(
        all_tenants=False,
        # Only keys the resolver also lists as clients, so a hand-built resolver cannot make this list a key that
        # ``check_access`` denies as unknown.
        keys=frozenset(key for slug in slugs - {WILDCARD_SLUG} for key in clients.keys_for(slug=slug))
        & clients.all_keys,
    )


def check_access(
    *,
    scopes: Iterable[str],
    tenant: str,
    resource: str,
    action: AccessAction | str,
    clients: ClientSlugResolver,
) -> AccessDecision:
    """Whether the caller holding ``scopes`` may do ``action`` on ``resource`` for the client key ``tenant``.

    Args:
        scopes: the merged token and userinfo scopes (see ``scopes_from_claims``).
        tenant: the exact client key of the tenant being accessed (case-sensitive, never trimmed), as in
            ``clients.all_keys``. Under a wildcard grant the tenant must still be in ``clients.all_keys``.
        resource: one concrete resource name, for example ``chat``; a wildcard is never allowed.
        action: an ``AccessAction`` or the string ``read`` or ``write``, exactly (case-sensitive, no trimming). Any
            other value, including ``*`` and ``delete``, denies ``MISSING_SCOPE``, even for an administrator.
        clients: resolves ``access/<slug>`` scopes to client keys. A wildcard holder (``access/*.*`` plus a covering
            ``user/`` scope) is allowed for every key in ``clients.all_keys``, so the only way to limit it to a
            service's own clients is to build ``clients`` with ``ClientSlugResolver.from_client_keys(...,
            is_eligible=...)``: a client that strategy rejects is not in ``all_keys`` and is denied
            ``UNKNOWN_TENANT``. Do this before adopting this function.

    Raises ``TypeError`` only for a bare ``str`` or ``bytes`` as ``scopes``. Any other input that is not usable
    denies: ``MISSING_SCOPE`` for a bad resource, action or scope list, ``UNKNOWN_TENANT`` for a bad tenant,
    ``RESOLVER_ERROR`` for a resolver that raises or is not a resolver. A failing resolver or scope iterator is
    logged by exception type name only. The rules are in the module docstring.
    """
    held = _held_scopes(scopes=scopes)
    if has_patient_scope(scopes=held):
        return AccessDecision.deny(reason=AccessDenialReason.PATIENT_SCOPE)
    if (closed_action := _closed_action(action=action)) is None:
        return AccessDecision.deny(reason=AccessDenialReason.MISSING_SCOPE)
    if (reason := _resource_denial(held=held, resource=resource, action=closed_action)) is not None:
        return AccessDecision.deny(reason=reason)
    try:
        if not isinstance(tenant, str) or tenant not in clients.all_keys:
            return AccessDecision.deny(reason=AccessDenialReason.UNKNOWN_TENANT)
        selection = _selection(held=held, action=closed_action, clients=clients)
    # Never raise on caller input: a resolver that raises is reported as RESOLVER_ERROR.
    except Exception as error:  # noqa: BLE001
        _log_failed_closed(what="client resolver", error=error)
        return AccessDecision.deny(reason=AccessDenialReason.RESOLVER_ERROR)
    if selection.all_tenants or tenant in selection.keys:
        return AccessDecision.allow()
    return AccessDecision.deny(reason=AccessDenialReason.TENANT_NOT_SELECTED)


def allowed_tenants(
    *,
    scopes: Iterable[str],
    resource: str,
    action: AccessAction | str,
    clients: ClientSlugResolver,
) -> TenantSelection:
    """The tenants the caller holding ``scopes`` may use for ``action`` on ``resource``.

    The result is one of three shapes (see ``TenantSelection``): the wildcard grant gives ``all_tenants=True`` and
    ``keys=clients.all_keys``; named tenants give ``all_tenants=False`` and exactly those keys; a denial gives
    ``all_tenants=False`` and no keys. ``keys`` never stands empty for "all". There is no administrator shape:
    ``admin/`` scopes have no effect here.

    ``check_access(...).allowed`` is true exactly when the tenant is in ``keys``, for every tenant (a tenant
    outside ``clients.all_keys`` is denied by ``check_access`` and is in no selection). Use this to build a query
    filter instead of calling ``check_access`` per tenant. A consumer that filters must still scope to its own
    clients.

    A wildcard holder (``access/*.*``, ``.read`` or ``.write`` plus a covering ``user/`` scope) gets
    ``keys=clients.all_keys``. The only way to restrict that to a service's own clients is to build ``clients`` with
    ``ClientSlugResolver.from_client_keys(..., is_eligible=...)``, which keeps a rejected client out of ``all_keys``;
    do this before adopting this function.

    Raises ``TypeError`` only for a bare ``str`` or ``bytes`` as ``scopes``; a denied caller or other bad input gives an
    empty selection, and a resolver that raises gives an empty selection whose ``reason`` is ``RESOLVER_ERROR``.
    """
    held = _held_scopes(scopes=scopes)
    if has_patient_scope(scopes=held) or (closed_action := _closed_action(action=action)) is None:
        return _NO_TENANTS
    if _resource_denial(held=held, resource=resource, action=closed_action) is not None:
        return _NO_TENANTS
    try:
        return _selection(held=held, action=closed_action, clients=clients)
    # Never raise on caller input: a resolver that raises selects nothing and is flagged RESOLVER_ERROR.
    except Exception as error:  # noqa: BLE001
        _log_failed_closed(what="client resolver", error=error)
        return _RESOLVER_ERROR

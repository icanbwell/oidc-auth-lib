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

Order of the rules in ``check_access``:

1. any ``patient/`` scope denies ``PATIENT_SCOPE``, even with admin or wildcard scopes;
2. an ``action`` that is not exactly ``read`` or ``write`` denies ``MISSING_SCOPE``, even for an administrator or a
   wildcard holder: the action set is closed (owner decision 2026-12-02; additions would be additive);
3. every ``admin_scopes`` entry held exactly (and the list usable and non-empty): allowed for any resource and
   non-blank tenant, not checked against the resolver;
4. no held scope covers ``user/<resource>.<action>``: ``MISSING_SCOPE``;
5. the tenant is not a client in the resolver: ``UNKNOWN_TENANT``;
6. no tenant scope selects the tenant for this action: ``TENANT_NOT_SELECTED``;
7. otherwise allowed.

Tenant selection (``tenant_selector_from_access_scope``; ``.write`` is unreviewed new grant semantics, see ADR 0002):
``access/<slug>.*`` selects its client for both actions (as in fhir-server), ``access/<slug>.read`` only for the action ``read`` and
``access/<slug>.write`` only for the action ``write``. ``access/*.*``, ``access/*.read`` and
``access/*.write`` select every client in the resolver on the same terms, unless the caller passes
``allow_all_tenants=False``.

Administrator: either the configured ``admin_scopes`` set (an exact all-of match, no wildcard, no ``system/``
alias; the form fhir-server and fhir-server-ui understand, with ``admin/`` scopes), checked right after the
``patient/`` deny and allowed for any resource and tenant (the action must still be ``read`` or ``write``); or wildcard scopes (``user/*.*`` plus
``access/*.*``) with ``allow_all_tenants=True``. A service whose machine tokens carry ``access/*.*`` should
configure ``admin_scopes`` and pass ``allow_all_tenants=False``: machine tokens stay single-tenant and admins keep
working with no change in the identity provider.

``allow_all_tenants`` is a required keyword with no default: a service must decide whether ``access/*.*`` selects
every client (machine tokens commonly carry it). Every current consumer passes ``False``.

Both functions fail closed. A bare ``str`` or ``bytes`` passed as ``scopes`` raises ``TypeError`` (the
``scopes_satisfy`` convention: it is a caller bug, never one-character scopes); every other bad input denies and
never raises. Consumers that branch on ``AccessDenialReason`` need a default branch (members may be added), and
``UNKNOWN_TENANT`` and ``TENANT_NOT_SELECTED`` must never appear in a response body (they confirm a tenant
exists): use them as metric labels only.
"""

import logging
from collections.abc import Iterable, Sequence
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
    has_admin_scopes,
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

    * ``unrestricted``: an administrator (see ``admin_scopes``). Apply no tenant filter at all, which also
      includes records that carry no tenant tag, as the 3.5.0 administrator tier did. Implies ``all_tenants``.
      Use it for read filters only. It must not drive a write filter or a write target: an administrator is
      allowed for a tenant key that is not in the client list, so a write route must validate the tenant
      itself (owner decision, 2026-12-02).
    * ``all_tenants``: every client in the resolver that was passed to ``allowed_tenants`` (the wildcard grant, or
      an administrator). ``keys`` then holds ``clients.all_keys``; it is never an empty set standing for "all".
    * otherwise ``keys`` is the exact set of client keys, and an empty set means no tenant (a denial).

    So a denial (``all_tenants=False`` and no keys) can never be read as all tenants. ``keys`` holds client keys,
    which identify tenants, so it stays out of ``repr``.
    """

    all_tenants: bool
    keys: frozenset[str] = field(default=frozenset(), repr=False)
    unrestricted: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.keys, str | bytes):
            # A bare string would silently become a set of its characters.
            raise TypeError("keys must be a collection of client keys, not a string")
        if not isinstance(self.keys, frozenset):
            # A mutable set would let a caller widen the selection after it was made.
            object.__setattr__(self, "keys", frozenset(self.keys))
        if self.unrestricted and not self.all_tenants:
            raise ValueError("an unrestricted selection selects all tenants")


_NO_TENANTS = TenantSelection(all_tenants=False, keys=frozenset())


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


# Scopes every OIDC token carries, so an admin set made only of them would make every caller an administrator.
GENERIC_SCOPES = frozenset({"openid", "profile", "email", "address", "phone", "offline_access", "groups"})
_ACCESS_SCOPE_PREFIX = "access/"


class AdminScopesConfigurationError(ValueError):
    """``admin_scopes`` cannot define an administrator. The message names the problem, never a scope value."""


def _admin_scopes_problem(*, admin_scopes: Iterable[object]) -> str | None:
    """Why ``admin_scopes`` cannot define an administrator, or ``None`` when it is empty or usable.

    An empty set means no administrator and is not a problem. These are problems: not an iterable of scope
    strings (a bare ``str`` or ``bytes`` would be read as one-character scopes); a blank, non-printing, padded or
    non-string entry; any entry starting with ``access/`` (every service and client-credentials token carries
    ``access/*.*``, so such a set would make ordinary callers unrestricted administrators); and a set made only of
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
    """Fail fast at startup when ``admin_scopes`` is misconfigured (it would otherwise silently admit nobody).

    ``check_access`` and ``allowed_tenants`` apply the same rules on every call and never raise: an unusable set
    admits nobody as administrator. Call this once when the service starts so a bad setting is found immediately.
    An empty set is valid (no administrator).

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


_logged_admin_scope_problems: set[str] = set()


def _log_unusable_admin_scopes_once(*, problem: str) -> None:
    """Warn once per process per problem that the admin scopes are unusable and nobody is an administrator.

    ``problem`` comes from a fixed set of messages that never contain a scope value, so it is safe to log and the
    set stays small. Without this a consumer that skips ``validate_admin_scopes`` gets no administrators silently.
    """
    if problem not in _logged_admin_scope_problems:
        _logged_admin_scope_problems.add(problem)
        logger.warning("Failed closed: admin scopes are unusable, so no caller is an administrator: %s", problem)


def _is_administrator(*, held: tuple[str, ...], admin_scopes: Iterable[object]) -> bool:
    """True when ``admin_scopes`` is a usable, non-empty list and every entry is held exactly (``has_admin_scopes``).

    An empty list, or one that ``validate_admin_scopes`` would refuse (a blank, padded or non-string entry, an
    ``access/`` entry, or only generic scopes), admits nobody; so does a bare ``str`` or ``bytes`` (it would be read
    as one-character scopes) or anything that is not an iterable of scopes.
    """
    try:
        required = admin_scopes if isinstance(admin_scopes, str | bytes) else tuple(admin_scopes)
        if problem := _admin_scopes_problem(admin_scopes=required):
            _log_unusable_admin_scopes_once(problem=problem)
            return False
        if not required:
            return False
        names = tuple(entry for entry in required if isinstance(entry, str))
        return has_admin_scopes(scopes=held, required_scopes=names)
    except Exception as error:  # noqa: BLE001 - never raise on caller input; unusable admin scopes admit nobody
        _log_failed_closed(what="admin scopes", error=error)
        return False


def _is_clean_name(*, value: object) -> bool:
    """True for a non-blank, printable, unpadded string without whitespace, ``*`` or ``/``."""
    return (
        isinstance(value, str)
        and bool(value)
        and value == value.strip()
        and value.isprintable()
        and not any(char.isspace() for char in value)
        and WILDCARD not in value
        and "/" not in value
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


def _selection(
    *, held: tuple[str, ...], action: AccessAction, clients: ClientSlugResolver, allow_all_tenants: object
) -> TenantSelection:
    """The tenants the held tenant scopes select for ``action``."""
    slugs = {
        selector[0]
        for scope in held
        if (selector := tenant_selector_from_access_scope(scope=scope)) is not None
        and selector[1] in (ANY_ACTION, action)
    }
    if WILDCARD_SLUG in slugs and allow_all_tenants is True and clients.all_keys:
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
    allow_all_tenants: bool,
    admin_scopes: Sequence[str] = (),
) -> AccessDecision:
    """Whether the caller holding ``scopes`` may do ``action`` on ``resource`` for the client key ``tenant``.

    Args:
        scopes: the merged token and userinfo scopes (see ``scopes_from_claims``).
        tenant: the exact client key of the tenant being accessed (case-sensitive, never trimmed), as in
            ``clients.all_keys``. Under a wildcard grant the tenant must still be in ``clients.all_keys``.
        resource: one concrete resource name, for example ``chat``; a wildcard is never allowed.
        action: an ``AccessAction`` or the string ``read`` or ``write``, exactly (case-sensitive, no trimming). Any
            other value, including ``*`` and ``delete``, denies ``MISSING_SCOPE``, even for an administrator.
        clients: resolves ``access/<slug>`` scopes to client keys.
        allow_all_tenants: required, no default. Whether ``access/*.*`` (and its ``.read`` and ``.write`` forms)
            selects every client. Only the value ``True`` enables it; pass ``False`` to ignore the wildcard.
        admin_scopes: the dedicated administrator scope set, default empty (no administrator). When it is
            non-empty, has no blank, padded or non-string entry, and every entry is held exactly (no wildcard
            and no ``system/`` alias, see ``has_admin_scopes``), the caller is an administrator and is allowed
            for any resource, action and non-blank tenant. An administrator is NOT checked against
            ``clients.all_keys``, as the 3.5.0 administrator tier was unrestricted: a mistyped tenant key is
            allowed for an administrator, for writes as well as reads. A consumer with a write route must
            validate the tenant itself (for example against ``clients.all_keys``); the library does not. An empty or unusable list admits nobody as administrator and the
            ordinary rules continue.

    Raises ``TypeError`` only for a bare ``str`` or ``bytes`` as ``scopes``. Any other input that is not usable
    denies: ``MISSING_SCOPE`` for a bad resource, action or scope list, ``UNKNOWN_TENANT`` for a bad tenant or
    resolver. A failing resolver, scope iterator or admin list is logged by exception type name only. The rules
    are in the module docstring.
    """
    held = _held_scopes(scopes=scopes)
    if has_patient_scope(scopes=held):
        return AccessDecision.deny(reason=AccessDenialReason.PATIENT_SCOPE)
    if (closed_action := _closed_action(action=action)) is None:
        return AccessDecision.deny(reason=AccessDenialReason.MISSING_SCOPE)
    if _is_administrator(held=held, admin_scopes=admin_scopes):
        if isinstance(tenant, str) and tenant.strip():
            return AccessDecision.allow()
        return AccessDecision.deny(reason=AccessDenialReason.UNKNOWN_TENANT)
    if (reason := _resource_denial(held=held, resource=resource, action=closed_action)) is not None:
        return AccessDecision.deny(reason=reason)
    try:
        if not isinstance(tenant, str) or tenant not in clients.all_keys:
            return AccessDecision.deny(reason=AccessDenialReason.UNKNOWN_TENANT)
        selection = _selection(held=held, action=closed_action, clients=clients, allow_all_tenants=allow_all_tenants)
    except Exception as error:  # noqa: BLE001 - never raise on caller input; an unusable resolver knows no tenant
        _log_failed_closed(what="client resolver", error=error)
        return AccessDecision.deny(reason=AccessDenialReason.UNKNOWN_TENANT)
    if selection.all_tenants or tenant in selection.keys:
        return AccessDecision.allow()
    return AccessDecision.deny(reason=AccessDenialReason.TENANT_NOT_SELECTED)


def allowed_tenants(
    *,
    scopes: Iterable[str],
    resource: str,
    action: AccessAction | str,
    clients: ClientSlugResolver,
    allow_all_tenants: bool,
    admin_scopes: Sequence[str] = (),
) -> TenantSelection:
    """The tenants the caller holding ``scopes`` may use for ``action`` on ``resource``.

    The result is one of four shapes (see ``TenantSelection``): an administrator (``admin_scopes`` all held
    exactly) gives ``unrestricted=True`` with ``all_tenants=True`` and ``keys=clients.all_keys``; the wildcard
    grant gives ``all_tenants=True`` and ``keys=clients.all_keys``; named tenants give ``all_tenants=False`` and
    exactly those keys; a denial gives ``all_tenants=False`` and no keys. ``keys`` never stands empty for "all".

    ``check_access(...).allowed`` is true exactly when the tenant is in ``keys``, for every tenant in
    ``clients.all_keys``. An administrator is also allowed by ``check_access`` for a tenant outside
    ``clients.all_keys`` (by design, see ``check_access``), and ``unrestricted`` means to apply no filter at all,
    including to records that carry no tenant tag. Use this to build a query filter instead of calling
    ``check_access`` per tenant. A consumer that filters must still scope to its own clients.

    Raises ``TypeError`` only for a bare ``str`` or ``bytes`` as ``scopes``; a denied caller, other bad input or an
    unusable resolver gives an empty selection. ``allow_all_tenants`` is required, with no default.
    """
    held = _held_scopes(scopes=scopes)
    if has_patient_scope(scopes=held) or (closed_action := _closed_action(action=action)) is None:
        return _NO_TENANTS
    is_administrator = _is_administrator(held=held, admin_scopes=admin_scopes)
    if not is_administrator and _resource_denial(held=held, resource=resource, action=closed_action) is not None:
        return _NO_TENANTS
    try:
        if is_administrator:
            return TenantSelection(all_tenants=True, keys=clients.all_keys, unrestricted=True)
        return _selection(held=held, action=closed_action, clients=clients, allow_all_tenants=allow_all_tenants)
    except Exception as error:  # noqa: BLE001 - never raise on caller input; an unusable resolver selects nothing
        _log_failed_closed(what="client resolver", error=error)
        return _NO_TENANTS

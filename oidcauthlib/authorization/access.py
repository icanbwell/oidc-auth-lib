"""Per-tenant access decisions from OAuth scopes: one tenant, one resource, one action.

Pure: scopes in, a decision out. No web framework, environment or network.

A caller holds two kinds of scope:

* a resource scope ``user/<resource>.<action>`` (``system/`` is interchangeable with ``user/``;
  wildcards such as ``user/*.*`` cover, see ``scope_covers``) that says which resource and action it may use;
* a tenant scope ``access/<slug>.<suffix>`` that says which clients (tenants) it may use them on.

Order of the rules in ``check_access``:

1. any ``patient/`` scope denies, even with wildcard scopes;
2. no held scope covers ``user/<resource>.<action>``: ``MISSING_SCOPE``;
3. the tenant is not a client in the resolver: ``UNKNOWN_TENANT``;
4. no tenant scope selects the tenant for this action: ``TENANT_NOT_SELECTED``;
5. otherwise allowed.

Tenant selection (``tenant_selector_from_access_scope``; ``.write`` is unreviewed new grant semantics, see ADR 0002): ``access/<slug>.*``
selects its client for any action, ``access/<slug>.read`` only for the action ``read`` and
``access/<slug>.write`` only for the action ``write``. ``access/*.*``, ``access/*.read`` and
``access/*.write`` select every client in the resolver on the same terms, unless the caller passes
``allow_all_tenants=False``. An action other than ``read`` and ``write`` is selected by ``.*`` scopes only.

There is no administrator tier: an administrator is whoever holds scopes that cover the resource and action
(typically ``user/*.*``) plus ``access/*.*``.

``allow_all_tenants`` is a required keyword with no default: a service must decide whether ``access/*.*`` selects
every client (machine tokens commonly carry it). Every current consumer passes ``False``.

Both functions fail closed. A bare ``str`` or ``bytes`` passed as ``scopes`` raises ``TypeError`` (the
``scopes_satisfy`` convention: it is a caller bug, never one-character scopes); every other bad input denies and
never raises. Consumers that branch on ``AccessDenialReason`` need a default branch (members may be added), and
``UNKNOWN_TENANT`` and ``TENANT_NOT_SELECTED`` must never appear in a response body (they confirm a tenant
exists): use them as metric labels only.
"""

import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from oidcauthlib.authorization.actions import ANY_ACTION
from oidcauthlib.authorization.client_slugs import (
    WILDCARD_SLUG,
    ClientSlugResolver,
    tenant_selector_from_access_scope,
)
from oidcauthlib.authorization.scopes import USER_CONTEXT, WILDCARD, has_patient_scope, scope_covers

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

    ``all_tenants`` means every client in the resolver that was passed to ``allowed_tenants`` (``keys`` is then
    empty); otherwise ``keys`` is the exact set, and an empty set means no tenant. ``keys`` holds client keys,
    which identify tenants, so it stays out of ``repr``.
    """

    all_tenants: bool
    keys: frozenset[str] = field(default=frozenset(), repr=False)

    def __post_init__(self) -> None:
        if isinstance(self.keys, str | bytes):
            # A bare string would silently become a set of its characters.
            raise TypeError("keys must be a collection of client keys, not a string")
        if not isinstance(self.keys, frozenset):
            # A mutable set would let a caller widen the selection after it was made.
            object.__setattr__(self, "keys", frozenset(self.keys))
        if self.all_tenants and self.keys:
            raise ValueError("a selection of all tenants carries no keys")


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


def _is_clean_name(*, value: object, allow_dot: bool) -> bool:
    """True for a non-blank, printable, unpadded string without whitespace, ``*`` or ``/`` (and ``.`` unless allowed)."""
    return (
        isinstance(value, str)
        and bool(value)
        and value == value.strip()
        and value.isprintable()
        and not any(char.isspace() for char in value)
        and WILDCARD not in value
        and "/" not in value
        and (allow_dot or "." not in value)
    )


def _required_scope(*, resource: object, action: object) -> str | None:
    """``user/<resource>.<action>``, or ``None`` when the resource or action is not one concrete permission name.

    A wildcard, blank, padded or non-printing name gives ``None``: ``scope_covers`` accepts an equal string, so
    without this a caller passing ``*`` would be allowed by a held ``user/*.*``.
    """
    if not _is_clean_name(value=resource, allow_dot=True) or not _is_clean_name(value=action, allow_dot=False):
        return None
    return f"{USER_CONTEXT}/{resource}.{action}"


def _resource_denial(*, held: tuple[str, ...], resource: object, action: object) -> AccessDenialReason | None:
    """The denial that applies before any tenant is looked at, or ``None`` when the resource scope is held."""
    if has_patient_scope(scopes=held):
        return AccessDenialReason.PATIENT_SCOPE
    required = _required_scope(resource=resource, action=action)
    if required is None or not any(scope_covers(held=scope, required=required) for scope in held):
        return AccessDenialReason.MISSING_SCOPE
    return None


def _selection(
    *, held: tuple[str, ...], action: str, clients: ClientSlugResolver, allow_all_tenants: object
) -> TenantSelection:
    """The tenants the held tenant scopes select for ``action``."""
    slugs = {
        selector[0]
        for scope in held
        if (selector := tenant_selector_from_access_scope(scope=scope)) is not None
        and selector[1] in (ANY_ACTION, action)
    }
    if WILDCARD_SLUG in slugs and allow_all_tenants is True and clients.all_keys:
        return TenantSelection(all_tenants=True, keys=frozenset())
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
    action: str,
    clients: ClientSlugResolver,
    allow_all_tenants: bool,
) -> AccessDecision:
    """Whether the caller holding ``scopes`` may do ``action`` on ``resource`` for the client key ``tenant``.

    Args:
        scopes: the merged token and userinfo scopes (see ``scopes_from_claims``).
        tenant: the exact client key of the tenant being accessed (case-sensitive, never trimmed), as in
            ``clients.all_keys``. Under a wildcard grant the tenant must still be in ``clients.all_keys``.
        resource: one concrete resource name, for example ``chat``; a wildcard is never allowed.
        action: one concrete action, for example ``read`` or ``write``; a wildcard is never allowed.
        clients: resolves ``access/<slug>`` scopes to client keys.
        allow_all_tenants: required, no default. Whether ``access/*.*`` (and its ``.read`` and ``.write`` forms)
            selects every client. Only the value ``True`` enables it; pass ``False`` to ignore the wildcard.

    Raises ``TypeError`` only for a bare ``str`` or ``bytes`` as ``scopes``. Any other input that is not usable
    denies: ``MISSING_SCOPE`` for a bad resource, action or scope list, ``UNKNOWN_TENANT`` for a bad tenant or
    resolver. A failing resolver or scope iterator is logged by exception type name only. The rules are in the
    module docstring.
    """
    held = _held_scopes(scopes=scopes)
    if (reason := _resource_denial(held=held, resource=resource, action=action)) is not None:
        return AccessDecision.deny(reason=reason)
    try:
        if not isinstance(tenant, str) or tenant not in clients.all_keys:
            return AccessDecision.deny(reason=AccessDenialReason.UNKNOWN_TENANT)
        selection = _selection(held=held, action=action, clients=clients, allow_all_tenants=allow_all_tenants)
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
    action: str,
    clients: ClientSlugResolver,
    allow_all_tenants: bool,
) -> TenantSelection:
    """The tenants the caller holding ``scopes`` may use for ``action`` on ``resource``.

    The answer agrees with ``check_access`` for every tenant: ``check_access(...).allowed`` is true exactly when
    the tenant is in ``keys``, or ``all_tenants`` is set and the tenant is in ``clients.all_keys``. Use it to
    build a query filter instead of calling ``check_access`` per tenant. ``all_tenants`` means "every client in
    ``clients``": a consumer that filters must still scope to its own clients.

    Raises ``TypeError`` only for a bare ``str`` or ``bytes`` as ``scopes``; a denied caller, other bad input or an
    unusable resolver gives an empty selection. ``allow_all_tenants`` is required, with no default.
    """
    held = _held_scopes(scopes=scopes)
    if _resource_denial(held=held, resource=resource, action=action) is not None:
        return _NO_TENANTS
    try:
        return _selection(held=held, action=action, clients=clients, allow_all_tenants=allow_all_tenants)
    except Exception as error:  # noqa: BLE001 - never raise on caller input; an unusable resolver selects nothing
        _log_failed_closed(what="client resolver", error=error)
        return _NO_TENANTS

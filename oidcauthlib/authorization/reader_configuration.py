"""Startup validation of the reader-tier configuration.

When reader scopes are configured, the configuration must be one the resolver can
apply safely. Every refusal names the rule that failed, never a client name or key.
"""

from collections.abc import Sequence

from oidcauthlib.authorization.client_keys import (
    ClientKeysFormatError,
    parse_client_keys_strict,
)
from oidcauthlib.authorization.client_slugs import ACCESS_SCOPE_PREFIX, WILDCARD_SLUG
from oidcauthlib.authorization.scopes import (
    PATIENT_SCOPE_PREFIX,
    _canonical_context,
    _split_scope,
    has_blank_scope,
    normalize_scope,
)

# Scopes every token carries; as a reader requirement they would admit everyone.
GENERIC_SCOPES = frozenset({"openid", "profile", "email", "address", "phone", "offline_access", "groups"})
# A reader scope with this suffix would read like the all-tenants access scope.
WILDCARD_CHARACTER = "*"


def _is_ordinary_caller_scope(scope: str) -> bool:
    """True for a generic scope or an ``access/`` scope: both are carried by ordinary tenant callers."""
    normalized = normalize_scope(scope=scope)
    return normalized in GENERIC_SCOPES or normalized.startswith(ACCESS_SCOPE_PREFIX)


def _aliased(*, scope: str) -> str:
    """The scope with its context read as ``scope_covers`` reads it: an exact, lowercase ``system`` is ``user``.

    Only a ``context/resource.action`` scope is aliased, and nothing is trimmed or case-folded, so a dotless
    ``system/admin`` or a ``System/chat.read`` is returned unchanged. That keeps the overlap check from refusing
    a configuration whose scopes can never cover each other at runtime.
    """
    parts = _split_scope(scope=scope)
    if parts is None:
        return scope
    context, resource, action = parts
    return f"{_canonical_context(context=context)}/{resource}.{action}"


class ReaderConfigurationError(ValueError):
    """The reader-tier configuration is unsafe to apply."""


def validate_reader_configuration(
    *,
    reader_scopes: Sequence[str],
    admin_scopes: Sequence[str],
    client_keys_raw: str,
) -> None:
    """Refuse an unsafe reader-tier configuration.

    A blank, non-printing or padded entry in either scope list is always refused, because
    scopes match exactly and a blank requirement is satisfiable by a blank held scope. An
    administrator requirement made only of generic or ``access/`` scopes is always refused too. The
    remaining checks are skipped when no reader scopes are set. A ``system/`` reader scope is
    accepted only in its exact form (``system/chat.read``), which ``user/`` and ``system/``
    holders both satisfy; ``system/*.*`` and any other wildcard are refused.

    Args:
        reader_scopes: the scopes that together grant the reader tier.
        admin_scopes: the scopes that together grant the administrator tier.
        client_keys_raw: the raw client-key mapping setting.

    Raises:
        ReaderConfigurationError: when either scope list has a blank or non-printing
            entry or an entry with surrounding whitespace; when every administrator
            scope is generic or an ``access/`` scope; when reader scopes are set and the client-key
            mapping fails the strict parser, is empty, or has a name containing
            ``*``; a reader scope overlaps an administrator scope, starts with
            ``access/`` or ``patient/``, is generic (``openid``, ``profile``,
            ``email``, ``address``, ``phone``, ``offline_access``, ``groups``) or
            contains ``*``; or any administrator scope starts with ``access/`` (a
            reader holding ``access/*.*`` would then be an administrator).
    """
    # Materialize: the lists are read several times, and a generator is used up by the first pass.
    readers = tuple(reader_scopes)
    admins = tuple(admin_scopes)
    for scopes in (readers, admins):
        if has_blank_scope(scopes=scopes) or any(scope != scope.strip() for scope in scopes):
            raise ReaderConfigurationError(
                "a scope is blank, has characters that do not print, or has surrounding whitespace"
            )
    if admins and all(_is_ordinary_caller_scope(scope) for scope in admins):
        # Checked before the no-reader-scopes return: a requirement made only of scopes that
        # ordinary callers carry makes them administrators, unrestricted across every tenant.
        raise ReaderConfigurationError(
            "an administrator requirement made only of generic or access scopes admits ordinary callers"
        )
    if not readers:
        return
    try:
        clients = parse_client_keys_strict(raw=client_keys_raw)
    except ClientKeysFormatError as exc:
        raise ReaderConfigurationError(f"the client-key mapping is invalid: {exc}") from exc
    if not clients:
        raise ReaderConfigurationError("the client-key mapping is empty")
    if any(WILDCARD_SLUG in name for name in clients):
        raise ReaderConfigurationError(
            f"a client name contains '{WILDCARD_SLUG}', which collides with the wildcard slug"
        )
    # ``system/`` and ``user/`` are interchangeable when covering a reader scope, so an overlap is
    # judged on the aliased form. An exact ``system/<resource>.<action>`` reader scope is accepted:
    # it names one permission, held by user/ and system/ callers alike. A wildcard one is refused below.
    admin_normalized = {normalize_scope(scope=scope) for scope in admins}
    admin_aliased = {normalize_scope(scope=_aliased(scope=scope)) for scope in admins}
    for scope in readers:
        normalized = normalize_scope(scope=scope)
        if normalized in admin_normalized or normalize_scope(scope=_aliased(scope=scope)) in admin_aliased:
            raise ReaderConfigurationError("a reader scope overlaps an administrator scope")
        if normalized.startswith(ACCESS_SCOPE_PREFIX) or normalized.startswith(PATIENT_SCOPE_PREFIX):
            raise ReaderConfigurationError(
                f"a reader scope starts with '{ACCESS_SCOPE_PREFIX}' or '{PATIENT_SCOPE_PREFIX}'"
            )
        if normalized in GENERIC_SCOPES:
            raise ReaderConfigurationError("a reader scope is a generic scope every token carries")
        if WILDCARD_CHARACTER in normalized:
            raise ReaderConfigurationError(f"a reader scope contains '{WILDCARD_CHARACTER}'")
    if any(normalize_scope(scope=scope).startswith(ACCESS_SCOPE_PREFIX) for scope in admins):
        raise ReaderConfigurationError(
            f"an administrator scope starts with '{ACCESS_SCOPE_PREFIX}': "
            "a reader holding the wildcard access scope would be an administrator"
        )

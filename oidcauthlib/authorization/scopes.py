"""Scope predicates: the patient deny, the all-of match on required scopes, and wildcard covering."""

import re
from collections.abc import Collection, Iterable

# A token carrying any patient-scoped grant is a patient or patient-app token and
# is never an administrator, even if it also holds an administrator scope. The
# deny is broader than grant parsing: a scope string is also split on whitespace and
# commas, and a piece that starts with the prefix (trimmed, casefolded) denies, so
# ``openid<TAB>patient/x.read`` or ``openid,patient/x.read`` still denies although
# grants are parsed on the space character only. ``Patient/*.read`` matches but
# ``Patient.read`` (no slash) and ``xpatient/x`` do not.
PATIENT_SCOPE_PREFIX = "patient/"

_DENY_SEPARATORS = re.compile(r"[\s,]+")


def normalize_scope(*, scope: str) -> str:
    """Strip and casefold a scope so scopes that differ only by padding or case compare equal."""
    return scope.strip().casefold()


def has_blank_scope(*, scopes: Iterable[str]) -> bool:
    """True when any scope is not a string, is empty, is whitespace only, or has characters that do not print.

    Characters that do not print include a zero-width space, a byte-order mark and control
    characters, which look blank in a settings file but are not caught by ``str.strip``.
    A blank required scope, for example the ``[""]`` that ``"".split(",")`` gives for an
    unset setting, is satisfied by any held scope list that contains ``""`` (a token
    scope claim split on single spaces with a double or trailing space does). Callers
    treat a requirement list with a blank entry as unsatisfiable.
    """
    return any(not isinstance(scope, str) or not scope.strip() or not scope.isprintable() for scope in scopes)


def _pieces(*, scope: str) -> list[str]:
    """The non-empty pieces of a scope string split on whitespace and commas, trimmed and casefolded.

    Used by deny checks only. Grants are parsed on the space character only, so a string such as
    ``openid<TAB>patient/x.read`` is one scope to the grant side; the deny side looks inside it.
    """
    return [piece for piece in _DENY_SEPARATORS.split(normalize_scope(scope=scope)) if piece]


def _is_denied(*, scope: str, prefixes: tuple[str, ...]) -> bool:
    """True when ``scope`` or any piece of it (see ``_pieces``) starts with one of the normalized ``prefixes``."""
    return normalize_scope(scope=scope).startswith(prefixes) or any(
        piece.startswith(prefixes) for piece in _pieces(scope=scope)
    )


def has_patient_scope(*, scopes: Iterable[str]) -> bool:
    """True when any scope, or any whitespace- or comma-separated piece of one, starts with ``patient/``.

    Trimmed and case-insensitive; non-string entries are ignored. Looking inside pieces keeps the deny
    broader than grant parsing, which splits on the space character only: a hidden
    ``openid<TAB>patient/x.read`` or ``openid,patient/x.read`` still denies.
    """
    prefixes = (PATIENT_SCOPE_PREFIX,)
    return any(isinstance(scope, str) and _is_denied(scope=scope, prefixes=prefixes) for scope in scopes)


def has_admin_scopes(*, scopes: Iterable[str], required_scopes: Collection[str]) -> bool:
    """True when ``scopes`` holds every required scope exactly and no ``patient/`` scope.

    An empty ``required_scopes`` is always False: ``set().issubset(anything)`` is
    True, so an empty requirement (for example an unset setting) would otherwise
    admit every verified token. A requirement list with a blank entry is False for
    the same reason (see ``has_blank_scope``). This is the one check every
    administrator path applies to the merged scope set.

    Args:
        scopes: the scopes the caller holds; non-string entries are ignored.
        required_scopes: every one of these must be held, matched exactly.
    """
    # Materialize first: a generator is always truthy and is used up by the first pass, which
    # would leave an empty requirement that every token satisfies.
    required = tuple(required_scopes)
    if not required or has_blank_scope(scopes=required):
        return False
    held = {scope for scope in scopes if isinstance(scope, str)}
    if has_patient_scope(scopes=held):
        return False
    return set(required).issubset(held)


WILDCARD = "*"

# fhir-server treats ``user/`` and ``system/`` (the SMART v2 name for backend services) as
# interchangeable at the gate. Only these two contexts are aliased, and only when covering a
# reader scope: administrator scopes stay an exact match, and ``patient/`` is never an alias.
USER_CONTEXT = "user"
SYSTEM_CONTEXT = "system"


def _canonical_context(*, context: str) -> str:
    """``system`` read as ``user`` (exact, case-sensitive); every other context unchanged."""
    return USER_CONTEXT if context == SYSTEM_CONTEXT else context


def _split_scope(*, scope: str) -> tuple[str, str, str] | None:
    """``context/resource.action`` as ``(context, resource, action)``; ``None`` for any other shape.

    A scope without a ``/`` or a ``.`` after it, with an empty part, or with a second ``/``
    has no wildcard meaning and is only ever compared exactly. Nothing is trimmed or case-folded.
    """
    context, slash, rest = scope.partition("/")
    resource, dot, action = rest.rpartition(".")
    if not slash or not dot or "/" in rest or not context or not resource or not action:
        return None
    return context, resource, action


def scope_covers(*, held: str, required: str) -> bool:
    """True when the ``held`` scope satisfies the ``required`` scope.

    Equal strings always do. Otherwise both must have the shape ``context/resource.action`` with
    the same context, and the held resource and the held action must each equal the required
    one or be ``*``. So ``user/*.*``, ``user/*.read``, ``user/chat.*`` and ``user/chat.read`` all
    cover ``user/chat.read``, while ``user/*.write``, ``user/other.read`` and ``*/*.*`` do not:
    ``*`` is never accepted as a context, so ``admin/*.*`` does not cover a ``user/`` scope.

    Matching stays as strict as the exact match it extends: no trimming, no case folding, so
    ``User/*.*`` and `` user/*.*`` cover nothing. A required scope that is itself a wildcard
    (``user/*.read``, or a partial one such as ``user/chat*.read``) is covered only by an equal
    one: a requirement is meant to name one permission, and ``validate_reader_configuration``
    refuses a wildcard reader scope.

    The contexts ``user`` and ``system`` are interchangeable (fhir-server's scope model), so a held
    ``system/*.*`` or ``system/chat.read`` covers a required ``user/chat.read`` and a held ``user/*.*``
    covers a required ``system/chat.read``. Nothing else is aliased, and the match stays exact and
    case-sensitive (``System/*.*`` covers nothing).

    The resource and action are split at the last ``.``, so a resource that contains a dot
    (``user/a.b.read`` is resource ``a.b``) is covered by ``user/*.*`` and ``user/*.read`` but not
    by ``user/a.*`` (resource ``a``). That fails closed.
    """
    if held == required:
        return True
    held_parts, required_parts = _split_scope(scope=held), _split_scope(scope=required)
    if held_parts is None or required_parts is None:
        return False
    held_context, held_resource, held_action = held_parts
    required_context, required_resource, required_action = required_parts
    if WILDCARD in required_resource or WILDCARD in required_action:
        return False
    return (
        _canonical_context(context=held_context) == _canonical_context(context=required_context)
        and held_context != WILDCARD
        and held_resource in (WILDCARD, required_resource)
        and held_action in (WILDCARD, required_action)
    )


def has_reader_scopes(*, scopes: Iterable[str], required_scopes: Collection[str]) -> bool:
    """True when every required scope is covered by some held scope (see ``scope_covers``).

    The same guards as ``has_admin_scopes``: an empty requirement or one with a blank entry is
    False, and non-string held entries are ignored. Unlike ``has_admin_scopes`` this is the
    reader tier's check only; administrator scopes stay an exact match. The ``patient/`` deny
    is the caller's job (``resolve_admin_access`` applies it first).
    """
    required = tuple(required_scopes)
    if not required or has_blank_scope(scopes=required):
        return False
    held = [scope for scope in scopes if isinstance(scope, str)]
    return all(any(scope_covers(held=scope, required=need) for scope in held) for need in required)


def _materialize(*, scopes: Iterable[str], name: str) -> tuple[str, ...]:
    """The entries of ``scopes`` as a tuple; a bare ``str`` or ``bytes`` is a caller bug and raises ``TypeError``.

    A string is an iterable of characters, so it would be read as one-character scopes.
    """
    if isinstance(scopes, (str, bytes)):
        raise TypeError(f"{name} must be an iterable of scopes, not a {type(scopes).__name__}")
    return tuple(scopes)


def scopes_satisfy(
    *,
    held_scopes: Iterable[str],
    required_scopes: Iterable[str],
    deny_scope_prefixes: Iterable[str] = (),
) -> bool:
    """True when every required scope is covered by some held scope and no held scope is denied.

    Coverage is ``scope_covers`` unchanged. A held scope is denied when it, or any piece of it split
    on whitespace and commas (as ``has_patient_scope`` does), starts with any deny prefix, all trimmed
    and casefolded, for example ``patient/``. The deny check runs over every held scope, covering or
    not, and wins over coverage; it is broader than the grant side on purpose.

    Fails closed: an empty ``required_scopes``, or a blank or non-string entry in
    ``required_scopes`` or ``deny_scope_prefixes`` (see ``has_blank_scope``; for example an unset
    setting), is False, so a misconfigured requirement never admits a caller and a misconfigured
    deny never switches the deny off. Blank and non-string entries in ``held_scopes`` are ignored.
    A bare ``str`` or ``bytes`` in any of the three arguments raises ``TypeError``. The inputs are
    read once and not modified.
    """
    held_all = _materialize(scopes=held_scopes, name="held_scopes")
    required = _materialize(scopes=required_scopes, name="required_scopes")
    deny_all = _materialize(scopes=deny_scope_prefixes, name="deny_scope_prefixes")
    if not required or has_blank_scope(scopes=required) or has_blank_scope(scopes=deny_all):
        return False
    held = tuple(scope for scope in held_all if isinstance(scope, str) and scope.strip())
    deny = tuple(normalize_scope(scope=prefix) for prefix in deny_all)
    if deny and any(_is_denied(scope=scope, prefixes=deny) for scope in held):
        return False
    return all(any(scope_covers(held=scope, required=need) for scope in held) for need in required)

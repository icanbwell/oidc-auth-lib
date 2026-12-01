"""Scope predicates: the patient deny, the all-of match on required scopes, and wildcard covering."""

from collections.abc import Collection, Iterable

# A token carrying any patient-scoped grant is a patient or patient-app token and
# is never an administrator, even if it also holds an administrator scope. The
# check is a prefix match on the trimmed, casefolded scope, so ``Patient/*.read``
# matches but ``Patient.read`` (no slash) does not.
PATIENT_SCOPE_PREFIX = "patient/"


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


def has_patient_scope(*, scopes: Iterable[str]) -> bool:
    """True when any scope starts with ``patient/`` (trimmed, case-insensitive); non-string entries are ignored."""
    return any(
        isinstance(scope, str) and normalize_scope(scope=scope).startswith(PATIENT_SCOPE_PREFIX) for scope in scopes
    )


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
        held_context == required_context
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


def _present(*, scopes: Iterable[str]) -> tuple[str, ...]:
    """The entries that are non-blank strings; anything else is ignored."""
    return tuple(scope for scope in scopes if isinstance(scope, str) and scope.strip())


def scopes_satisfy(
    *,
    held_scopes: Iterable[str],
    required_scopes: Iterable[str],
    deny_scope_prefixes: Iterable[str] = (),
) -> bool:
    """True when every required scope is covered by some held scope and no held scope is denied.

    Coverage is ``scope_covers`` unchanged. A held scope is denied when, trimmed and casefolded
    (as ``has_patient_scope`` does), it starts with any deny prefix, also trimmed and casefolded,
    for example ``patient/``. The deny check runs over every held scope, covering or not, and
    wins over coverage.

    Fails closed: no required scope left after ignoring blank entries is False, so an unset
    requirement never admits a caller. Blank and non-string entries are ignored in all three
    arguments; the inputs are read once and not modified.
    """
    required = _present(scopes=required_scopes)
    if not required:
        return False
    held = _present(scopes=held_scopes)
    deny = tuple(normalize_scope(scope=prefix) for prefix in _present(scopes=deny_scope_prefixes))
    if any(normalize_scope(scope=scope).startswith(deny) for scope in held if deny):
        return False
    return all(any(scope_covers(held=scope, required=need) for scope in held) for need in required)

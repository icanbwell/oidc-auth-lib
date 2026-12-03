"""One parser from token or userinfo claims to a scope list."""

from collections.abc import Mapping

SCOPE_CLAIM_NAMES = ("scope", "scp")


def _claim_values(*, value: object) -> list[str]:
    """One claim value as scopes.

    A string is a space-separated list (RFC 6749 section 3.3): it is split on the space character only, so
    commas, tabs and newlines stay inside a scope, and empty pieces are dropped. A list item is one scope, taken
    whole: it is never split, so an item such as ``Support user/chat.read`` cannot grant ``user/chat.read``.
    Blank and non-string items, and any other kind of value, are ignored.
    """
    if isinstance(value, str):
        return [piece for piece in value.split(" ") if piece]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str) and item.strip()]
    return []


def scopes_from_claims(*, claims: Mapping[str, object] | None) -> tuple[str, ...]:
    """The scopes carried by the ``scope`` and ``scp`` claims, in order, without duplicates.

    Each claim may be a string or a list (see ``_claim_values``). Parsing is deliberately narrow: an identity
    provider that separates scopes with commas or tabs loses those scopes (fail closed), but the ``patient/``
    deny in ``has_patient_scope`` still looks inside such a string, so a hidden patient scope denies.

    Never raises: ``None``, a value that is not a mapping, or a claim of another type gives no scopes.
    Merge the result with the scopes from userinfo before calling ``check_access``.
    """
    if not isinstance(claims, Mapping):
        return ()
    return tuple(dict.fromkeys(scope for name in SCOPE_CLAIM_NAMES for scope in _claim_values(value=claims.get(name))))

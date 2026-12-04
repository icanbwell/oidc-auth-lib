"""Which client keys an ``access/<slug>.*`` or ``access/<slug>.read`` scope selects.

``slug_from_access_scope`` parses only the ``.*`` and ``.read`` suffixes and its contract is unchanged.
``tenant_selector_from_access_scope`` is the separate, suffix-aware reader that also knows ``.write``.

A slug is the text between ``access/`` and the trailing ``.*`` or ``.read`` of the scope. The
prefix and suffix match exactly and case-sensitively, like the FHIR server's own
``access/`` check. The slug selects the client whose name, stripped of surrounding
whitespace, equals the slug exactly, as in fhir-server (5.0.0): no case folding, so
``access/BWELL.read`` does not select a client named ``bwell``. One slug selects one
key. A slug that matches no name is unmapped; two names that are equal after stripping
make the slug ambiguous, and an ambiguous slug selects nothing (logged by slug only,
never by key). A slug never contains a ``.`` (fhir-server splits the scope at its first
dot), so a client whose name contains a dot cannot be selected by slug (only by the
wildcard). The ``*`` slug is the wildcard and never selects a single key.
"""

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from oidcauthlib.authorization.actions import ANY_ACTION, AccessAction

logger = logging.getLogger(__name__)

ACCESS_SCOPE_PREFIX = "access/"
# The suffixes ``slug_from_access_scope`` accepts. ``.write`` is read only by ``tenant_selector_from_access_scope``,
# which is the one reader of the ``access/`` grammar; ``slug_from_access_scope`` wraps it.
ACCESS_SCOPE_SUFFIXES = (".*", ".read")
# ``access/*.*``, ``access/*.read`` and ``access/*.write``: every eligible client, as in fhir-server (no opt-out).
WILDCARD_SLUG = "*"


def normalize_slug(*, slug: str) -> str:
    """Strip a slug or a client name so they compare equal; the case is never folded (5.0.0).

    fhir-server matches the access code exactly, so ``Alpha`` and ``alpha`` are different slugs.
    """
    return slug.strip()


def slug_from_access_scope(*, scope: str) -> str | None:
    """The slug of an ``access/<slug>.*`` or ``access/<slug>.read`` scope; ``None`` for any other scope.

    This follows the FHIR server's v1 suffix handling for ``access/`` scopes (``access/<code>.read`` grants
    tenant ``<code>`` for reads, ``access/*.read`` is the wildcard code), restricted to the
    suffixes ``.*`` and ``.read``; the suffix must be exactly one of them.
    ``.write``, SMART v2 letter suffixes (``.rs``), a missing suffix (``access/demo``) and an empty slug
    (``access/.*``) all give ``None``.

    The ``access/`` prefix and the suffix match exactly and case-sensitively, so ``Access/Tenant.*``,
    ``ACCESS/TENANT.*`` and ``access/Tenant.Read`` give ``None``. The slug keeps its case, as in fhir-server
    (``access/Tenant.*`` gives ``Tenant``), and ``access/*.*`` and ``access/*.read`` give ``*``. A slug
    containing a ``.`` gives ``None`` (fhir-server splits at the first dot). The scope is not stripped: a padded scope gives ``None``, because a
    held scope must not grant more than the server would. For the same reason a slug with padding or a non-printing character gives ``None``: the raw
    text between the prefix and the suffix must equal its own ``strip()``, contain no whitespace character
    (space, tab, newline, no-break space) and be printable (so a zero-width space or a control character is
    refused). The FHIR server treats such a code as a different, non-matching code. Padding is only tolerated
    in client names, which ``normalize_slug`` strips when the resolver is built.

    Args:
        scope: any scope string.
    """
    selector = tenant_selector_from_access_scope(scope=scope)
    if selector is None:
        return None
    slug, action = selector
    return slug if action in (ANY_ACTION, AccessAction.READ) else None


def _normalized_clean_slug(*, raw: str) -> str | None:
    """``raw`` as is, or ``None`` when it is empty, padded, holds whitespace, a non-printing character or a ``.``."""
    if not raw or raw != raw.strip() or not raw.isprintable() or "." in raw or any(char.isspace() for char in raw):
        return None
    return raw


# Suffix to the action it selects; ``*`` selects every action. Checked longest first.
TENANT_SELECTOR_SUFFIXES = ((".write", AccessAction.WRITE), (".read", AccessAction.READ), (".*", ANY_ACTION))


def tenant_selector_from_access_scope(*, scope: str) -> tuple[str, str] | None:
    """``(slug, action)`` of an ``access/<slug>.<suffix>`` tenant scope; ``None`` for any other scope.

    ``action`` is ``*`` for ``.*``, ``read`` for ``.read`` and ``write`` for ``.write``: the scope selects its
    client for that action only (``*``: any action). The slug follows the same clean-slug and normalization rules
    as ``slug_from_access_scope`` (exact case-sensitive prefix and suffix, no padding, no whitespace, printable),
    and ``access/*.<suffix>`` gives the wildcard slug ``*``. SMART v2 letter suffixes, a missing suffix, an empty
    slug and a padded scope give ``None``. ``.write`` selects like ``.read``, for the action ``write``. This is the
    fhir-server model: ``getAccessCodesFromScopes`` selects per action, so a CRUDS suffix must satisfy the requested
    action (``.*`` satisfies every action, ``.read`` only read, ``.write`` only write). It is unlike
    ``slug_from_access_scope``, which keeps its older ``.*``/``.read``-only contract (see ADR 0002).
    """
    if not scope.startswith(ACCESS_SCOPE_PREFIX):
        return None
    body = scope[len(ACCESS_SCOPE_PREFIX) :]
    for suffix, action in TENANT_SELECTOR_SUFFIXES:
        if body.endswith(suffix):
            slug = _normalized_clean_slug(raw=body[: -len(suffix)])
            return None if slug is None else (slug, action)
    return None


@dataclass(frozen=True)
class ClientSlugResolver:
    """Slug to its one client key, and every eligible client key.

    ``all_keys`` is what the wildcard slug (``access/*.*``, ``access/*.read`` or ``access/*.write``) always selects. It holds every
    eligible client's key, including the keys of clients whose slug is ambiguous or contains a dot (which
    ``keys_for`` refuses one by one). Client keys identify tenants, so both fields stay
    out of ``repr``.
    """

    keys_by_slug: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}), repr=False)
    all_keys: frozenset[str] = field(default=frozenset(), repr=False)

    @classmethod
    def from_client_keys(
        cls,
        *,
        clients: Mapping[str, str],
        is_eligible: Callable[[str, str], bool] | None = None,
    ) -> "ClientSlugResolver":
        """Build the resolver from a ``name -> key`` map.

        Args:
            clients: the client-key mapping. Entries with a blank name or key, or a
                key that is not a string (for example a JSON ``null`` or number), are
                skipped.
            is_eligible: optional strategy ``(name, key) -> bool``. A client it
                rejects is in neither ``keys_by_slug`` nor ``all_keys``, and does
                not take part in ambiguity checks.
        """
        keys_by_slug_candidates: dict[str, list[str]] = {}
        skipped_non_string = 0
        for name, key in clients.items():
            if not isinstance(key, str):
                skipped_non_string += 1
                continue
            slug = normalize_slug(slug=str(name))
            clean_key = key.strip()
            if not slug or not clean_key:
                continue
            if is_eligible is not None and not is_eligible(str(name), clean_key):
                continue
            keys_by_slug_candidates.setdefault(slug, []).append(clean_key)
        if skipped_non_string:
            logger.warning(
                "Skipped %d client-key entries whose key is not a string; their clients select nothing",
                skipped_non_string,
            )
        keys_by_slug: dict[str, str] = {}
        for slug, keys in keys_by_slug_candidates.items():
            if slug == WILDCARD_SLUG or "." in slug:
                # The wildcard never selects one key; a dotted name cannot be named by a scope (first-dot rule).
                continue
            if len(keys) > 1:
                logger.warning(
                    "Client names that are equal after stripping (%s) are ambiguous; the access slug selects no client",
                    slug,
                )
                continue
            keys_by_slug[slug] = keys[0]
        return cls(
            keys_by_slug=MappingProxyType(keys_by_slug),
            all_keys=frozenset(key for keys in keys_by_slug_candidates.values() for key in keys),
        )

    def keys_for(self, *, slug: str) -> frozenset[str]:
        """The one key ``slug`` selects, or an empty set when it is unmapped or ambiguous."""
        key = self.keys_by_slug.get(normalize_slug(slug=slug))
        return frozenset() if key is None else frozenset({key})

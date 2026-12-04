"""The documented flow end to end: parse the client mapping, build the resolver, read the claims, decide."""

import pytest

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
from oidcauthlib.authorization.client_slugs import ClientSlugResolver

RAW_CLIENTS = "one=key-1,two=key-2"


def _clients(*, raw: str = RAW_CLIENTS) -> ClientSlugResolver:
    return ClientSlugResolver.from_client_keys(clients=parse_client_keys_strict(raw=raw))


@pytest.mark.parametrize(
    ("claims", "tenant", "allowed"),
    [
        ({"scope": "user/chat.read access/one.*"}, "key-1", True),
        ({"scope": "user/chat.read access/one.*"}, "key-2", False),
        ({"scp": ["user/chat.read", "access/two.*", "access/one.*"]}, "key-2", True),
        ({"scp": ["user/chat.read", "access/TWO.*", "access/ONE.*"]}, "key-2", False),
        ({"scope": "user/*.* access/*.*"}, "key-2", True),
        ({"scope": "user/chat.read,access/one.*"}, "key-1", False),
        ({"scope": "user/chat.read access/one.* patient/x.read"}, "key-1", False),
        ({"scope": "access/one.*"}, "key-1", False),
    ],
)
def test_claims_to_decision(claims: dict[str, object], tenant: str, allowed: bool) -> None:
    decision = check_access(
        scopes=scopes_from_claims(claims=claims),
        tenant=tenant,
        resource="chat",
        action="read",
        clients=_clients(),
    )

    assert decision.allowed is allowed


def test_claims_to_a_tenant_filter_and_a_denial_reason() -> None:
    scopes = scopes_from_claims(claims={"scope": "user/chat.read access/one.*"})

    selection = allowed_tenants(scopes=scopes, resource="chat", action="read", clients=_clients())
    decision = check_access(scopes=scopes, tenant="key-2", resource="chat", action="read", clients=_clients())

    assert selection == TenantSelection(all_tenants=False, keys=frozenset({"key-1"}))
    assert decision == AccessDecision(allowed=False, reason=AccessDenialReason.TENANT_NOT_SELECTED)


@pytest.mark.parametrize("raw", ["One=key-1,no-equals", "One=key-1,One =key-2", '{"One": null}', '{"One": "key-1"'])
def test_a_malformed_mapping_fails_at_startup_instead_of_reaching_the_resolver(raw: str) -> None:
    with pytest.raises(ClientKeysFormatError):
        _clients(raw=raw)


@pytest.mark.parametrize(
    ("raw", "expected_keys"),
    [
        ('{"One": null, "Two": "key-2"}', frozenset({"key-2"})),
        ('{"One": 12345, "Two": "key-2"}', frozenset({"key-2"})),
        ("One=key-1,{broken", frozenset({"key-1"})),
    ],
)
def test_the_lenient_parser_keeps_what_it_can_read_without_inventing_keys(
    raw: str, expected_keys: frozenset[str]
) -> None:
    clients = ClientSlugResolver.from_client_keys(clients=parse_client_keys_lenient(raw=raw))

    assert clients.all_keys == expected_keys

"""``scopes_from_claims``: one claim parser, space-only (RFC 6749), list items taken whole."""

import pytest

from oidcauthlib.authorization.claims import scopes_from_claims


@pytest.mark.parametrize("claim", ["scope", "scp"])
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("user/chat.read access/alpha.*", ("user/chat.read", "access/alpha.*")),
        ("user/chat.read  access/alpha.*  ", ("user/chat.read", "access/alpha.*")),
        ("", ()),
        ("   ", ()),
        ("a,b", ("a,b",)),
        ("a\tb", ("a\tb",)),
        ("a\nb c", ("a\nb", "c")),
        (["user/chat.read", "access/alpha.*"], ("user/chat.read", "access/alpha.*")),
        (["Support user/chat.read"], ("Support user/chat.read",)),
        (["user/chat.read", "", "   ", None, 5], ("user/chat.read",)),
        ([], ()),
        (7, ()),
        (None, ()),
        ({"user/chat.read": True}, ()),
    ],
    ids=repr,
)
def test_each_scope_claim_is_parsed_the_same_way(claim: str, value: object, expected: tuple[str, ...]) -> None:
    assert scopes_from_claims(claims={claim: value}) == expected


def test_scope_and_scp_are_merged_in_order_without_duplicates() -> None:
    claims = {"scope": "a b", "scp": ["b", "c"]}

    assert scopes_from_claims(claims=claims) == ("a", "b", "c")


@pytest.mark.parametrize("claims", [None, {}, {"sub": "synthetic-subject", "groups": ["x"]}], ids=repr)
def test_claims_without_scopes_give_an_empty_tuple(claims: object) -> None:
    assert scopes_from_claims(claims=claims) == ()  # type: ignore[arg-type]  # deliberately off-type input


@pytest.mark.parametrize("claims", ["scope", 5, ["scope"], object()], ids=repr)
def test_non_mapping_claims_give_an_empty_tuple_and_never_raise(claims: object) -> None:
    assert scopes_from_claims(claims=claims) == ()  # type: ignore[arg-type]  # deliberately off-type input


def test_a_hidden_patient_scope_is_kept_so_the_deny_can_see_it() -> None:
    assert scopes_from_claims(claims={"scope": "openid\tpatient/x.read"}) == ("openid\tpatient/x.read",)

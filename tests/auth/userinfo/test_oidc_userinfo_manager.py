import logging
from typing import Any, override
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from key_value.aio.stores.memory import MemoryStore

from oidcauthlib.auth.config.auth_config import AuthConfig
from oidcauthlib.auth.config.auth_config_reader import AuthConfigReader
from oidcauthlib.auth.models.token import Token
from oidcauthlib.auth.userinfo.oidc_userinfo_manager import OidcUserInfoManager
from oidcauthlib.auth.well_known_configuration.well_known_configuration_cache_result import (
    WellKnownConfigurationCacheResult,
)
from oidcauthlib.auth.well_known_configuration.well_known_configuration_manager import (
    WellKnownConfigurationManager,
)
from oidcauthlib.authorization.access import AccessDenialReason, check_access
from oidcauthlib.authorization.claims import scopes_from_claims
from oidcauthlib.authorization.client_slugs import ClientSlugResolver
from oidcauthlib.authorization.scopes import has_patient_scope

ISSUER = "https://issuer.example.com"
USERINFO_URL = f"{ISSUER}/userinfo"
COLLECTION = "oidc-user-info-cache"
KEY = "oidc-userinfo-scopes:https%3A%2F%2Fissuer.example.com:client-a:user-1|v3"


def _auth_config(
    *,
    provider: str = "PROVIDER_A",
    issuer: str | None = ISSUER,
    client_id: str = "client-a",
) -> AuthConfig:
    return AuthConfig(
        auth_provider=provider,
        friendly_name=provider,
        audience="api://audience-a",
        issuer=issuer,
        client_id=client_id,
        client_secret=None,
        well_known_uri=f"{issuer or ISSUER}/.well-known/openid-configuration",
        scope="openid",
    )


def _token(*, claims: dict[str, Any] | None = None, raw: str = "raw-token") -> Token:
    default = {"sub": "user-1", "client_id": "client-a", "iss": ISSUER}
    return Token(token=raw, claims=default if claims is None else claims)


class _WriteFailingStore(MemoryStore):
    @override
    async def put(self, *args: Any, **kwargs: Any) -> None:
        raise ConnectionError("mongo down")


class _ReadFailingStore(MemoryStore):
    @override
    async def get(self, *args: Any, **kwargs: Any) -> Any:
        raise ConnectionError("mongo down")


class _Fixture:
    def __init__(
        self,
        *,
        userinfo: httpx.Response | None = None,
        endpoint: str | None = USERINFO_URL,
        store: MemoryStore | None = None,
    ) -> None:
        self.requests: list[httpx.Request] = []
        self.userinfo = userinfo or httpx.Response(200, json={"sub": "user-1", "scope": "access/*.* team/admins"})
        self.store = store or MemoryStore()
        self.configs = [_auth_config()]

        reader = MagicMock(spec=AuthConfigReader)
        reader.get_auth_configs_for_all_auth_providers.side_effect = lambda: self.configs
        reader.get_provider_for_client_id.return_value = "PROVIDER_A"
        reader.get_config_for_auth_provider.return_value = self.configs[0]
        self.reader = reader

        well_known = MagicMock(spec=WellKnownConfigurationManager)
        well_known.get_async = AsyncMock(
            return_value=(
                WellKnownConfigurationCacheResult(
                    well_known_uri="x",
                    well_known_config={"userinfo_endpoint": endpoint},
                    client_key_set=None,
                )
                if endpoint
                else None
            )
        )
        self.well_known = well_known

    def _handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.userinfo

    def manager(self, **overrides: Any) -> OidcUserInfoManager:
        kwargs: dict[str, Any] = {
            "auth_config_reader": self.reader,
            "well_known_configuration_manager": self.well_known,
            "store": self.store,
            "cache_collection": COLLECTION,
            "cache_ttl_seconds": 60,
            "fetch_timeout_seconds": 5,
            "transport": httpx.MockTransport(self._handler),
        }
        kwargs.update(overrides)
        return OidcUserInfoManager(**kwargs)


class TestBuildScopes:
    def test_reads_only_scope_and_scp_by_default(self) -> None:
        scopes = (
            _Fixture()
            .manager()
            .build_scopes(
                claims={
                    "scope": "a/*.* b/*.write",
                    "scp": ["openid", "a/*.*"],
                    "groups": ["/okta/team/admins"],
                    "custom:scope": "ignored",
                }
            )
        )
        assert scopes == ["a/*.*", "b/*.write", "openid"]

    @pytest.mark.parametrize(
        ("claims", "expected"),
        [
            ({"scope": "a b"}, ["a", "b"]),
            ({"scope": "a,b"}, ["a,b"]),
            ({"scope": "a, b"}, ["a,", "b"]),
            ({"scope": "  a   b  "}, ["a", "b"]),
            ({"scope": ""}, []),
            ({"scope": "   "}, []),
            ({"scope": "a\tb"}, ["a\tb"]),
            ({"scope": "a\nb c"}, ["a\nb", "c"]),
            ({"scp": ["d,e", "f g", " h "]}, ["d,e", "f g", " h "]),
            ({"scp": ["a", 1, None, {"x": 1}, ["y"], "b"]}, ["a", "b"]),
            ({"scope": "a b", "scp": ["b c"]}, ["a", "b", "b c"]),
        ],
    )
    def test_scopes_are_separated_by_the_space_character_only(
        self, claims: dict[str, Any], expected: list[str]
    ) -> None:
        manager = _Fixture().manager()

        scopes = manager.build_scopes(claims=claims)

        assert scopes == expected

    @pytest.mark.parametrize(
        "claims",
        [
            {"custom:scope": "x,y z"},
            {"groups": ["x,y", "z"]},
        ],
    )
    def test_configured_scope_and_group_claims_do_not_split_on_commas(self, claims: dict[str, Any]) -> None:
        manager = _Fixture().manager(scope_claims=["custom:scope"], group_claims=["groups"])

        scopes = manager.build_scopes(claims=claims)

        assert "x,y" in scopes
        assert "x" not in scopes
        assert "z" in scopes

    def test_group_claims_are_taken_whole_by_default(self) -> None:
        manager = _Fixture().manager(group_claims=["groups"])
        assert manager.build_scopes(claims={"groups": ["/okta/team/admins", "solo"]}) == [
            "/okta/team/admins",
            "solo",
        ]

    @pytest.mark.parametrize(
        "claims, expected",
        [
            ({"groups": ["Support user/chat.read"]}, ["Support user/chat.read"]),
            ({"groups": ["Support  user/chat.read", "x\ty"]}, ["Support  user/chat.read", "x\ty"]),
            ({"groups": ["admins", "  ", ""]}, ["admins"]),
            ({"groups": "   "}, []),
            ({"groups": 7}, []),
        ],
    )
    def test_a_group_name_with_spaces_is_one_scope_and_never_grants_the_scope_inside_it(
        self, claims: dict[str, Any], expected: list[str]
    ) -> None:
        manager = _Fixture().manager(group_claims=["groups"])

        assert manager.build_scopes(claims=claims) == expected

    @pytest.mark.parametrize(
        "claims",
        [
            {"groups": ["fhir/prod/admin", " fhir/prod/patient/x.read"]},
            {"groups": ["fhir/prod/admin", "Ops fhir/prod/patient/x.read"]},
            {"groups": ["fhir/prod/admin", "Ops,fhir/prod/patient/x.read"]},
            {"groups": ["fhir/prod/admin", "Ops\tfhir/prod/patient/x.read"]},
            {"scope": "fhir/prod/admin fhir/prod/openid,fhir/prod/patient/x.read"},
        ],
    )
    def test_a_prefixed_patient_scope_hidden_in_one_item_still_denies_after_prefix_stripping(
        self, claims: dict[str, Any]
    ) -> None:
        manager = _Fixture().manager(scope_claims=[], group_claims=["groups"], scope_remove_prefixes=["fhir/prod/"])

        scopes = manager.build_scopes(claims=claims)
        decision = check_access(
            scopes=scopes,
            tenant="synthetic-key",
            resource="chat",
            action="read",
            clients=ClientSlugResolver.from_client_keys(clients={"Alpha": "synthetic-key"}),
            allow_all_tenants=False,
        )

        assert has_patient_scope(scopes=scopes)
        assert decision.reason is AccessDenialReason.PATIENT_SCOPE

    def test_prefix_stripping_keeps_an_item_with_separators_whole_and_never_grants_a_piece_of_it(self) -> None:
        manager = _Fixture().manager(group_claims=["groups"], scope_remove_prefixes=["fhir/prod/"])

        scopes = manager.build_scopes(claims={"groups": ["Ops fhir/prod/admin", "  fhir/prod/user/chat.read  "]})

        assert scopes == ["Ops admin", "user/chat.read"]

    def test_a_scope_claim_still_splits_on_spaces_while_a_group_claim_does_not(self) -> None:
        manager = _Fixture().manager(scope_claims=["custom:scope"], group_claims=["groups"])

        scopes = manager.build_scopes(claims={"custom:scope": "a b", "groups": ["c d"]})

        assert scopes == ["a", "b", "c d"]

    def test_a_group_claim_given_as_one_string_is_still_split_on_spaces(self) -> None:
        # Known residual (ADR 0001, amendment BAI-2181): a bare string has no item boundaries, so a single group
        # whose name holds a space is split. Providers must send groups as a list. If this behavior changes, update
        # the ADR and docs/security.md with it.
        manager = _Fixture().manager(group_claims=["groups"])

        scopes = manager.build_scopes(claims={"groups": "Support user/chat.read"})

        assert scopes == ["Support", "user/chat.read"]

    @pytest.mark.parametrize(
        "item, expected",
        [
            (" admin ", ["admin"]),  # no-break space padding is trimmed
            (" admin ", ["admin"]),  # em space padding is trimmed
            ("\nadmin\r\n", ["admin"]),  # line breaks are trimmed
            ("​admin", ["​admin"]),  # zero-width space is not whitespace: stays a different scope
            ("ad min", ["ad min"]),  # inner no-break space is not a separator or a trim
        ],
    )
    def test_group_item_padding_is_trimmed_but_only_whitespace_and_only_at_the_ends(
        self, item: str, expected: list[str]
    ) -> None:
        manager = _Fixture().manager(group_claims=["groups"])

        assert manager.build_scopes(claims={"groups": [item]}) == expected

    def test_a_group_item_padded_with_unicode_whitespace_does_not_hide_a_patient_scope(self) -> None:
        manager = _Fixture().manager(group_claims=["groups"])

        scopes = manager.build_scopes(claims={"groups": ["admin", " patient/x.read "]})

        assert has_patient_scope(scopes=scopes)

    def test_scp_as_string(self) -> None:
        assert _Fixture().manager().build_scopes(claims={"scp": "one two"}) == [
            "one",
            "two",
        ]

    def test_ignores_non_string_and_malformed_claims(self) -> None:
        manager = _Fixture().manager()
        manager = _Fixture().manager(group_claims=["groups"])
        assert manager.build_scopes(claims={"scope": 3, "groups": [1, None, ""]}) == []
        assert manager.build_scopes(claims={"groups": {"a": 1}}) == []

    def test_configured_scope_and_group_claims(self) -> None:
        manager = _Fixture().manager(scope_claims=["custom:scope"], group_claims=["cognito:groups"])
        scopes = manager.build_scopes(
            claims={
                "custom:scope": "x y",
                "cognito:groups": ["/okta/team/admins"],
                "groups": ["ignored"],
            }
        )
        assert scopes == ["x", "y", "/okta/team/admins"]

    def test_remove_prefixes_first_match_wins(self) -> None:
        manager = _Fixture().manager(scope_remove_prefixes=["fhir/prod/", "fhir/"])
        assert manager.build_scopes(claims={"scope": "fhir/prod/Patient.read fhir/Obs.read Other"}) == [
            "Patient.read",
            "Obs.read",
            "Other",
        ]


class TestBuildScopesEdgeCases:
    @pytest.mark.parametrize(
        "value",
        [None, 3, 1.5, True, b"a b", ("a", "b"), {"a", "b"}, {"a": "b"}, object()],
        ids=["none", "int", "float", "bool", "bytes", "tuple", "set", "dict", "object"],
    )
    def test_a_claim_that_is_neither_a_string_nor_a_list_gives_no_scopes(self, value: Any) -> None:
        manager = _Fixture().manager(scope_claims=["extra"], group_claims=["groups"])

        scopes = manager.build_scopes(claims={"scope": value, "scp": value, "extra": value, "groups": value})

        assert scopes == []

    def test_no_claims_give_no_scopes(self) -> None:
        assert _Fixture().manager().build_scopes(claims={}) == []

    @pytest.mark.parametrize(
        "separator",
        ["\u00a0", "\u2003", "\r", "\x0b", "\x0c", "\u200b"],
        ids=["nbsp", "em-space", "cr", "vertical-tab", "form-feed", "zero-width-space"],
    )
    def test_only_the_space_character_separates_scopes_so_other_whitespace_stays_inside_one_scope(
        self, separator: str
    ) -> None:
        scopes = _Fixture().manager().build_scopes(claims={"scope": f"a{separator}b"})

        assert scopes == [f"a{separator}b"]

    @pytest.mark.parametrize("hidden", ["openid\tpatient/x.read", "openid,patient/x.read", "openid\npatient/x.read"])
    def test_a_patient_piece_joined_by_a_non_space_separator_stays_one_grant_but_still_denies(
        self, hidden: str
    ) -> None:
        clients = ClientSlugResolver.from_client_keys(clients={"Demo": "synthetic-key"})
        scopes = _Fixture().manager().build_scopes(claims={"scope": f"admin/*.* user/chat.read access/demo.* {hidden}"})

        decision = check_access(
            scopes=scopes,
            tenant="synthetic-key",
            resource="chat",
            action="read",
            clients=clients,
            allow_all_tenants=False,
        )

        assert hidden in scopes
        assert decision.allowed is False
        assert decision.reason is AccessDenialReason.PATIENT_SCOPE

    def test_scopes_keep_their_case(self) -> None:
        scopes = _Fixture().manager().build_scopes(claims={"scope": "User/Chat.Read user/chat.read"})

        assert scopes == ["User/Chat.Read", "user/chat.read"]

    def test_scopes_from_every_claim_are_merged_in_first_seen_order_without_duplicates(self) -> None:
        manager = _Fixture().manager(scope_claims=["extra"], group_claims=["groups"])

        scopes = manager.build_scopes(
            claims={
                "groups": ["g1", "s1"],
                "extra": "e1 s2 g1",
                "scp": ["s2", "p1"],
                "scope": "s1 s2 s3",
            }
        )

        assert scopes == ["s1", "s2", "s3", "p1", "e1", "g1"]

    def test_a_group_claim_value_is_one_scope_even_when_it_contains_no_space_separated_parts(self) -> None:
        manager = _Fixture().manager(group_claims=["groups"])

        assert manager.build_scopes(claims={"groups": ["team/admins", "team/readers"]}) == [
            "team/admins",
            "team/readers",
        ]

    def test_a_group_claim_given_as_one_string_is_split_on_spaces(self) -> None:
        manager = _Fixture().manager(group_claims=["groups"])

        assert manager.build_scopes(claims={"groups": "team/admins team/readers"}) == ["team/admins", "team/readers"]

    def test_a_claim_that_is_not_configured_is_never_read(self) -> None:
        manager = _Fixture().manager(scope_claims=["extra"])

        assert manager.build_scopes(claims={"roles": ["admin/*.*"], "permissions": "admin/*.*"}) == []

    @pytest.mark.parametrize(
        ("prefixes", "scope", "expected"),
        [
            (["fhir/"], "fhir/user/chat.read", "user/chat.read"),
            (["fhir/"], "user/chat.read", "user/chat.read"),
            (["fhir/"], "FHIR/user/chat.read", "FHIR/user/chat.read"),
            (["fhir/"], "xfhir/user/chat.read", "xfhir/user/chat.read"),
            (["fhir/", "fhir/user/"], "fhir/user/chat.read", "user/chat.read"),
            (["fhir/user/", "fhir/"], "fhir/user/chat.read", "chat.read"),
            (["fhir/"], "fhir/fhir/user/chat.read", "fhir/user/chat.read"),
        ],
        ids=[
            "stripped",
            "no-match",
            "case-sensitive",
            "not-a-prefix",
            "first-listed-wins",
            "longer-first",
            "once-only",
        ],
    )
    def test_prefix_stripping_is_exact_case_sensitive_and_applied_once(
        self, prefixes: list[str], scope: str, expected: str
    ) -> None:
        manager = _Fixture().manager(scope_remove_prefixes=prefixes)

        assert manager.build_scopes(claims={"scope": scope}) == [expected]

    def test_prefix_stripping_applies_to_scope_claims_and_group_claims_alike(self) -> None:
        manager = _Fixture().manager(scope_claims=["extra"], group_claims=["groups"], scope_remove_prefixes=["fhir/"])

        scopes = manager.build_scopes(claims={"extra": "fhir/a.read", "groups": ["fhir/team"]})

        assert scopes == ["a.read", "team"]

    def test_a_scope_equal_to_a_removed_prefix_never_elevates_a_caller(self) -> None:
        manager = _Fixture().manager(scope_remove_prefixes=["fhir/"])
        scopes = manager.build_scopes(claims={"scope": "fhir/ fhir/user/other.read"})

        decision = check_access(
            scopes=scopes,
            tenant="synthetic-key-alpha",
            resource="chat",
            action="read",
            clients=ClientSlugResolver.from_client_keys(clients={"Alpha": "synthetic-key-alpha"}),
            allow_all_tenants=False,
        )

        assert decision.allowed is False

    def test_patient_scope_from_any_claim_reaches_the_decision_and_denies(self) -> None:
        manager = _Fixture().manager(group_claims=["groups"])
        scopes = manager.build_scopes(claims={"scope": "admin/*.*", "groups": ["patient/*.read"]})

        decision = check_access(
            scopes=scopes,
            tenant="synthetic-key",
            resource="chat",
            action="read",
            clients=ClientSlugResolver(),
            allow_all_tenants=False,
        )

        assert decision.reason is AccessDenialReason.PATIENT_SCOPE


class TestOneClaimParser:
    @pytest.mark.parametrize(
        "claims",
        [
            {"scope": "user/chat.read access/alpha.*"},
            {"scope": ["Support user/chat.read"]},
            {"scp": ["user/chat.read access/alpha.*", "  user/chat.read"]},
            {"scope": "a,b\tc  d", "scp": ["d", "e f", "", None, 3]},
            {"scope": 5, "scp": None},
        ],
        ids=repr,
    )
    def test_build_scopes_and_scopes_from_claims_agree_for_scope_and_scp(self, claims: dict[str, Any]) -> None:
        assert _Fixture().manager().build_scopes(claims=claims) == list(scopes_from_claims(claims=claims))

    def test_a_list_item_with_a_space_never_grants_the_scope_after_the_space(self) -> None:
        manager = _Fixture().manager(scope_claims=["extra"])
        scopes = manager.build_scopes(claims={"scope": ["Support user/chat.read"], "extra": ["Ops access/alpha.*"]})
        decision = check_access(
            scopes=scopes,
            tenant="synthetic-key",
            resource="chat",
            action="read",
            clients=ClientSlugResolver.from_client_keys(clients={"Alpha": "synthetic-key"}),
            allow_all_tenants=False,
        )

        assert scopes == ["Support user/chat.read", "Ops access/alpha.*"]
        assert decision.allowed is False


class TestBuildCacheKey:
    def test_includes_issuer_client_id_subject_and_version(self) -> None:
        assert OidcUserInfoManager.build_cache_key(issuer=ISSUER, client_id="client-a", subject="user-1") == KEY

    def test_missing_client_id_is_an_empty_segment(self) -> None:
        assert (
            OidcUserInfoManager.build_cache_key(issuer="i", client_id=None, subject="user-1")
            == "oidc-userinfo-scopes:i::user-1|v3"
        )

    @pytest.mark.parametrize("issuer", [None, ""])
    def test_no_issuer_yields_no_key(self, issuer: str | None) -> None:
        """Without an issuer two providers' tokens could share a key."""
        assert OidcUserInfoManager.build_cache_key(issuer=issuer, client_id="client-a", subject="user-1") is None

    @pytest.mark.parametrize("subject", [None, ""])
    def test_no_subject_yields_no_key(self, subject: str | None) -> None:
        assert OidcUserInfoManager.build_cache_key(issuer=ISSUER, client_id="client-a", subject=subject) is None

    def test_different_issuers_do_not_share_a_key(self) -> None:
        a = OidcUserInfoManager.build_cache_key(issuer="https://a.example.com", client_id="c", subject="1")
        b = OidcUserInfoManager.build_cache_key(issuer="https://b.example.com", client_id="c", subject="1")
        assert a != b

    @pytest.mark.parametrize(
        ("first", "second"),
        [
            (("i", "a", "b:c"), ("i", "a:b", "c")),
            (("i:j", "a", "b"), ("i", "j:a", "b")),
            (("i", "a:b", "c"), ("i", "a", "b:c")),
        ],
    )
    def test_colons_in_values_cannot_make_two_users_share_a_key(
        self, first: tuple[str | None, str, str], second: tuple[str | None, str, str]
    ) -> None:
        key_a = OidcUserInfoManager.build_cache_key(issuer=first[0], client_id=first[1], subject=first[2])
        key_b = OidcUserInfoManager.build_cache_key(issuer=second[0], client_id=second[1], subject=second[2])
        assert key_a != key_b


class TestResolveAuthConfig:
    def test_exact_issuer_match(self) -> None:
        fx = _Fixture()
        other = _auth_config(provider="OTHER", issuer="https://other.example.com", client_id="client-b")
        fx.configs[:] = [other, fx.configs[0]]
        assert fx.manager().resolve_auth_config(access_token=_token()).auth_provider == "PROVIDER_A"

    def test_issuer_contained_in_well_known_uri(self) -> None:
        fx = _Fixture()
        fx.configs[:] = [_auth_config(provider="BY_URI", issuer=None, client_id="client-b")]
        token = _token(claims={"sub": "u", "iss": ISSUER})
        assert fx.manager().resolve_auth_config(access_token=token).auth_provider == "BY_URI"

    def test_issuer_is_not_matched_as_a_bare_substring_of_another_host(self) -> None:
        fx = _Fixture()
        lookalike = _auth_config(provider="LOOKALIKE", issuer=None, client_id="client-b")
        lookalike.well_known_uri = "https://issuer.example.com.evil.test/.well-known/openid-configuration"
        fx.configs[:] = [lookalike]
        fx.reader.get_provider_for_client_id.return_value = None
        with pytest.raises(ValueError, match="No auth provider matches"):
            fx.manager().resolve_auth_config(access_token=_token())

    def test_client_id_is_used_only_for_a_token_without_an_issuer(self) -> None:
        fx = _Fixture()
        fx.reader.get_config_for_auth_provider.return_value = _auth_config(provider="BY_CLIENT")
        token = _token(claims={"sub": "u", "client_id": "client-a"})
        assert fx.manager().resolve_auth_config(access_token=token).auth_provider == "BY_CLIENT"

    def test_unmatched_issuer_is_never_routed_by_client_id(self) -> None:
        """Falling back would send the token to whichever provider owns that client id."""
        fx = _Fixture()
        fx.configs[:] = [_auth_config(provider="OTHER", issuer="https://other.example.com")]
        token = _token(
            claims={
                "sub": "u",
                "client_id": "client-a",
                "iss": "https://unknown.example.com",
            }
        )
        with pytest.raises(ValueError, match="No auth provider matches token issuer"):
            fx.manager().resolve_auth_config(access_token=token)
        fx.reader.get_provider_for_client_id.assert_not_called()

    @pytest.mark.parametrize(
        ("uri", "issuer", "expected"),
        [
            ("https://a.example.com/.well-known/openid-configuration", "https://a.example.com", True),
            ("https://a.example.com/.well-known/openid-configuration", "https://a.example.com/", True),
            ("https://A.Example.com/realms/r/.well-known/x", "https://a.example.com/realms/r", True),
            ("https://a.example.com:443/realms/r/.well-known/x", "https://a.example.com/realms/r", True),
            ("https://a.example.com/realms/r", "https://a.example.com/realms/r", True),
            ("https://a.example.com.au/.well-known/x", "https://a.example.com", False),
            ("http://a.example.com/.well-known/x", "https://a.example.com", False),
            ("https://a.example.com:8443/.well-known/x", "https://a.example.com", False),
            ("https://a.example.com/realms/ab/.well-known/x", "https://a.example.com/realms/a", False),
            ("https://a.example.com/realms/a/.well-known/x", "https://a.example.com/realms/ab", False),
            ("https://anything.example.com/.well-known/x", "https://", False),
            ("https://anything.example.com/.well-known/x", "https:", False),
            ("https://anything.example.com/.well-known/x", "", False),
            ("not a url", "https://a.example.com", False),
        ],
    )
    def test_issuer_comparison_is_by_origin_and_path_segments(self, uri: str, issuer: str, expected: bool) -> None:
        assert OidcUserInfoManager._is_under_issuer(uri=uri, issuer=issuer) is expected

    def test_no_match_raises_instead_of_using_first_provider(self) -> None:
        fx = _Fixture()
        fx.reader.get_provider_for_client_id.return_value = None
        token = _token(claims={"sub": "u", "iss": "https://unknown.example.com"})
        with pytest.raises(ValueError, match="No auth provider matches"):
            fx.manager().resolve_auth_config(access_token=token)


@pytest.mark.asyncio
class TestGetUserInfo:
    async def test_sends_bearer_token_and_returns_json(self) -> None:
        fx = _Fixture()
        info = await fx.manager().get_user_info_async(access_token=_token())
        assert info["scope"] == "access/*.* team/admins"
        assert fx.requests[0].headers["Authorization"] == "Bearer raw-token"
        assert str(fx.requests[0].url) == USERINFO_URL

    async def test_missing_well_known_raises(self) -> None:
        with pytest.raises(ValueError, match="Well-known configuration"):
            await _Fixture(endpoint=None).manager().get_user_info_async(access_token=_token())

    async def test_missing_userinfo_endpoint_raises(self) -> None:
        fx = _Fixture()
        fx.well_known.get_async = AsyncMock(
            return_value=WellKnownConfigurationCacheResult(
                well_known_uri="x",
                well_known_config={"issuer": "x"},
                client_key_set=None,
            )
        )
        with pytest.raises(ValueError, match="Userinfo endpoint"):
            await fx.manager().get_user_info_async(access_token=_token())

    async def test_http_error_raises(self) -> None:
        fx = _Fixture(userinfo=httpx.Response(500))
        with pytest.raises(httpx.HTTPStatusError):
            await fx.manager().get_user_info_async(access_token=_token())

    async def test_non_object_response_raises(self) -> None:
        fx = _Fixture(userinfo=httpx.Response(200, json=["nope"]))
        with pytest.raises(ValueError, match="valid JSON object"):
            await fx.manager().get_user_info_async(access_token=_token())


@pytest.mark.asyncio
class TestGetScopes:
    async def test_miss_fetches_and_persists_only_userinfo_scopes(self) -> None:
        fx = _Fixture()
        token = _token(
            claims={
                "sub": "user-1",
                "client_id": "client-a",
                "iss": ISSUER,
                "scp": ["openid"],
            }
        )
        scopes = await fx.manager().get_scopes_from_user_info_async(access_token=token)
        assert scopes == ["openid", "access/*.*", "team/admins"]
        assert await fx.store.get(KEY, collection=COLLECTION) == {
            "cache_version": 3,
            "client_id": None,
            "value": {"scopes": ["access/*.*", "team/admins"]},
        }

    async def test_hit_skips_userinfo_but_rederives_token_scopes(self) -> None:
        fx = _Fixture()
        manager = fx.manager()
        await manager.get_scopes_from_user_info_async(access_token=_token())
        narrower = _token(
            raw="a-new-token",
            claims={
                "sub": "user-1",
                "client_id": "client-a",
                "iss": ISSUER,
                "scp": ["profile"],
            },
        )
        assert await manager.get_scopes_from_user_info_async(access_token=narrower) == [
            "profile",
            "access/*.*",
            "team/admins",
        ]
        assert len(fx.requests) == 1

    async def test_accepts_entries_with_extra_fields(self) -> None:
        fx = _Fixture()
        await fx.store.put(
            KEY,
            {
                "cache_version": 3,
                "client_id": None,
                "value": {"scopes": ["x/y"]},
                "extra": 1,
            },
            collection=COLLECTION,
        )
        assert await fx.manager().get_scopes_from_user_info_async(access_token=_token()) == ["x/y"]
        assert fx.requests == []

    @pytest.mark.parametrize(
        "raw",
        [
            {"unexpected": "shape"},
            {"cache_version": 3, "client_id": None, "value": {}},
            {"cache_version": 3, "client_id": None, "value": {"scopes": "a"}},
            {"cache_version": 3, "client_id": None, "value": {"scopes": [1]}},
        ],
    )
    async def test_invalid_entry_is_refetched_and_overwritten_without_logging_the_subject(
        self, raw: dict[str, Any], caplog: pytest.LogCaptureFixture
    ) -> None:
        """One bad entry must not fail every request for that key until the TTL expires."""
        fx = _Fixture()
        await fx.store.put(KEY, raw, collection=COLLECTION)
        with caplog.at_level(logging.DEBUG):
            scopes = await fx.manager().get_scopes_from_user_info_async(access_token=_token())
        assert scopes == ["access/*.*", "team/admins"]
        assert len(fx.requests) == 1
        stored = await fx.store.get(KEY, collection=COLLECTION)
        assert stored is not None
        assert stored["value"] == {"scopes": ["access/*.*", "team/admins"]}
        assert "invalid" in caplog.text
        assert "user-1" not in caplog.text

    @pytest.mark.parametrize("old_version", [1, 2])
    async def test_an_entry_written_by_an_older_parser_is_never_read(self, old_version: int) -> None:
        # Version 2 entries were written by the 3.x parser, which split a list item of ``scope`` on spaces;
        # they can hold grants the current parser no longer produces, so the key moved to v3.
        fx = _Fixture()
        await fx.store.put(
            KEY.replace("|v3", f"|v{old_version}"),
            {"cache_version": old_version, "client_id": None, "value": {"scopes": ["stale/grant.read"]}},
            collection=COLLECTION,
        )

        scopes = await fx.manager().get_scopes_from_user_info_async(access_token=_token())

        assert "stale/grant.read" not in scopes
        assert "access/*.*" in scopes

    def test_the_cache_version_is_3_after_the_parser_stopped_splitting_list_items(self) -> None:
        assert OidcUserInfoManager.CACHE_VERSION == 3

    async def test_token_without_subject_is_not_cached(self) -> None:
        fx = _Fixture()
        manager = fx.manager()
        token = _token(claims={"client_id": "client-a", "iss": ISSUER})
        await manager.get_scopes_from_user_info_async(access_token=token)
        await manager.get_scopes_from_user_info_async(access_token=token)
        assert len(fx.requests) == 2
        assert await fx.store.keys(collection=COLLECTION) == []

    async def test_token_without_issuer_is_not_cached(self) -> None:
        """Resolved through its client id, but with no issuer its key could be shared across providers."""
        fx = _Fixture()
        manager = fx.manager()
        token = _token(claims={"sub": "user-1", "client_id": "client-a"})
        await manager.get_scopes_from_user_info_async(access_token=token)
        await manager.get_scopes_from_user_info_async(access_token=token)
        assert len(fx.requests) == 2
        assert await fx.store.keys(collection=COLLECTION) == []

    async def test_empty_userinfo_scopes_are_not_cached(self) -> None:
        fx = _Fixture(userinfo=httpx.Response(200, json={"sub": "user-1", "name": "no scopes"}))
        assert await fx.manager().get_scopes_from_user_info_async(access_token=_token()) == []
        assert await fx.store.keys(collection=COLLECTION) == []

    async def test_write_failure_is_swallowed(self) -> None:
        fx = _Fixture(store=_WriteFailingStore())
        assert await fx.manager().get_scopes_from_user_info_async(access_token=_token()) == [
            "access/*.*",
            "team/admins",
        ]

    async def test_store_read_failure_falls_through_to_userinfo(self, caplog: pytest.LogCaptureFixture) -> None:
        fx = _Fixture(store=_ReadFailingStore())
        with caplog.at_level(logging.DEBUG):
            scopes = await fx.manager().get_scopes_from_user_info_async(access_token=_token())
        assert scopes == ["access/*.*", "team/admins"]
        assert len(fx.requests) == 1
        assert "user-1" not in caplog.text

    async def test_userinfo_for_another_subject_is_rejected_and_not_cached(self) -> None:
        fx = _Fixture(userinfo=httpx.Response(200, json={"sub": "someone-else", "scope": "admin/*.*"}))
        with pytest.raises(ValueError, match="missing or differs"):
            await fx.manager().get_scopes_from_user_info_async(access_token=_token())
        assert await fx.store.keys(collection=COLLECTION) == []

    async def test_userinfo_without_a_subject_is_rejected_for_a_token_that_has_one(self) -> None:
        """OIDC Core 5.3.2 requires ``sub`` in the response; one that cannot be tied to the token's subject
        must not be turned into scopes or cached under that subject's key."""
        fx = _Fixture(userinfo=httpx.Response(200, json={"scope": "admin/*.*"}))
        with pytest.raises(ValueError, match="missing or differs"):
            await fx.manager().get_scopes_from_user_info_async(access_token=_token())
        assert await fx.store.keys(collection=COLLECTION) == []

    async def test_userinfo_with_the_same_subject_is_accepted(self) -> None:
        fx = _Fixture(userinfo=httpx.Response(200, json={"sub": "user-1", "scope": "access/*.*"}))
        assert await fx.manager().get_scopes_from_user_info_async(access_token=_token()) == ["access/*.*"]

    async def test_userinfo_subject_equal_to_the_token_uid_is_accepted(self) -> None:
        """Okta org-server access tokens carry the login in ``sub`` and the user id in ``uid``; the userinfo
        response's ``sub`` is that user id."""
        fx = _Fixture(userinfo=httpx.Response(200, json={"sub": "00u1", "scope": "access/*.*"}))
        token = _token(claims={"sub": "a@example.com", "uid": "00u1", "client_id": "client-a", "iss": ISSUER})
        assert await fx.manager().get_scopes_from_user_info_async(access_token=token) == ["access/*.*"]

    async def test_scopes_for_a_token_with_a_uid_are_cached_under_the_uid_not_the_login(self) -> None:
        """A login can be reassigned to another user; the stable user id must key the cache."""
        fx = _Fixture(userinfo=httpx.Response(200, json={"sub": "00u1", "scope": "access/*.*"}))
        manager = fx.manager()
        claims = {"sub": "a@example.com", "uid": "00u1", "client_id": "client-a", "iss": ISSUER}
        await manager.get_scopes_from_user_info_async(access_token=_token(claims=claims))
        assert await fx.store.keys(collection=COLLECTION) == [
            "oidc-userinfo-scopes:https%3A%2F%2Fissuer.example.com:client-a:00u1|v3"
        ]
        assert await manager.get_scopes_from_user_info_async(access_token=_token(claims=claims)) == ["access/*.*"]
        assert len(fx.requests) == 1

    async def test_a_reassigned_login_with_a_new_uid_does_not_reuse_the_previous_users_cache(self) -> None:
        fx = _Fixture(userinfo=httpx.Response(200, json={"sub": "00u1", "scope": "admin/*.*"}))
        manager = fx.manager()
        old_user = {"sub": "a@example.com", "uid": "00u1", "client_id": "client-a", "iss": ISSUER}
        await manager.get_scopes_from_user_info_async(access_token=_token(claims=old_user))
        fx.userinfo = httpx.Response(200, json={"sub": "00u2", "scope": "access/*.*"})
        new_user = {**old_user, "uid": "00u2"}
        assert await manager.get_scopes_from_user_info_async(access_token=_token(claims=new_user)) == ["access/*.*"]
        assert len(fx.requests) == 2

    async def test_token_with_a_uid_but_no_sub_has_nothing_to_compare_and_is_not_cached(self) -> None:
        fx = _Fixture(userinfo=httpx.Response(200, json={"sub": "someone-else", "scope": "access/*.*"}))
        token = _token(claims={"uid": "00u1", "client_id": "client-a", "iss": ISSUER})
        assert await fx.manager().get_scopes_from_user_info_async(access_token=token) == ["access/*.*"]
        assert await fx.store.keys(collection=COLLECTION) == []

    @pytest.mark.parametrize("subject", [123, ["user-1"], {"id": "user-1"}])
    async def test_a_token_with_a_non_string_subject_is_rejected_not_crashed(self, subject: Any) -> None:
        fx = _Fixture(userinfo=httpx.Response(200, json={"sub": "user-1", "scope": "admin/*.*"}))
        token = _token(claims={"sub": subject, "client_id": "client-a", "iss": ISSUER})
        with pytest.raises(ValueError, match="missing or differs"):
            await fx.manager().get_user_info_async(access_token=token)

    @pytest.mark.parametrize("uid", [123, "", None, ["00u1"]])
    async def test_a_uid_that_is_not_a_non_empty_string_is_ignored(self, uid: Any) -> None:
        fx = _Fixture(userinfo=httpx.Response(200, json={"sub": "someone-else", "scope": "admin/*.*"}))
        token = _token(claims={"sub": "user-1", "uid": uid, "client_id": "client-a", "iss": ISSUER})
        with pytest.raises(ValueError, match="missing or differs"):
            await fx.manager().get_user_info_async(access_token=token)

    async def test_userinfo_subject_matching_neither_token_sub_nor_uid_is_rejected_and_not_cached(self) -> None:
        fx = _Fixture(userinfo=httpx.Response(200, json={"sub": "00u2", "scope": "admin/*.*"}))
        token = _token(claims={"sub": "a@example.com", "uid": "00u1", "client_id": "client-a", "iss": ISSUER})
        with pytest.raises(ValueError, match="missing or differs"):
            await fx.manager().get_scopes_from_user_info_async(access_token=token)
        assert await fx.store.keys(collection=COLLECTION) == []

    async def test_userinfo_without_a_subject_is_rejected_for_a_token_with_a_uid(self) -> None:
        fx = _Fixture(userinfo=httpx.Response(200, json={"scope": "admin/*.*"}))
        token = _token(claims={"sub": "a@example.com", "uid": "00u1", "client_id": "client-a", "iss": ISSUER})
        with pytest.raises(ValueError, match="missing or differs"):
            await fx.manager().get_user_info_async(access_token=token)

    async def test_token_without_a_subject_has_nothing_to_compare_and_is_not_cached(self) -> None:
        fx = _Fixture(userinfo=httpx.Response(200, json={"scope": "access/*.*"}))
        token = _token(claims={"client_id": "client-a", "iss": ISSUER})
        assert await fx.manager().get_scopes_from_user_info_async(access_token=token) == ["access/*.*"]
        assert await fx.store.keys(collection=COLLECTION) == []

    async def test_subject_mismatch_error_does_not_contain_either_subject(self) -> None:
        fx = _Fixture(userinfo=httpx.Response(200, json={"sub": "someone-else"}))
        with pytest.raises(ValueError) as error:
            await fx.manager().get_user_info_async(access_token=_token())
        assert "someone-else" not in str(error.value)
        assert "user-1" not in str(error.value)

    async def test_unmatched_provider_never_calls_userinfo(self) -> None:
        fx = _Fixture()
        fx.reader.get_provider_for_client_id.return_value = None
        token = _token(
            claims={
                "sub": "u",
                "client_id": "client-x",
                "iss": "https://unknown.example.com",
            }
        )
        with pytest.raises(ValueError, match="No auth provider matches"):
            await fx.manager().get_scopes_from_user_info_async(access_token=token)
        assert fx.requests == []

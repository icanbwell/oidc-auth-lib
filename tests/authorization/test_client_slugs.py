import logging

import pytest

from oidcauthlib.authorization.client_slugs import (
    WILDCARD_SLUG,
    ClientSlugResolver,
    normalize_slug,
    slug_from_access_scope,
    tenant_selector_from_access_scope,
)


@pytest.mark.parametrize(
    ("scope", "expected"),
    [
        ("access/tenant.*", "tenant"),
        ("access/Tenant.*", "Tenant"),
        ("access/TENANT.*", "TENANT"),
        ("Access/Tenant.*", None),
        ("ACCESS/TENANT.*", None),
        ("access/Tenant.Read", None),
        ("access/tenant.read", "tenant"),
        ("access/Tenant.read", "Tenant"),
        ("access/*.read", "*"),
        ("access/a.b.read", None),
        ("access/tenant.write", None),
        ("access/tenant.rs", None),
        ("access/tenant.r", None),
        ("access/tenant.cruds", None),
        ("access/.read", None),
        ("access/ .read", None),
        (" access/tenant.read", None),
        ("access/tenant.read ", None),
        ("access/tenant.READ", None),
        ("Access/tenant.read", None),
        ("access/Stra\u00dfe.*", "Stra\u00dfe"),
        ("access/\u212a.*", "\u212a"),
        (" access/tenant.* ", None),
        ("access/tenant.*\n", None),
        ("access/*.*", "*"),
        ("access/a.b.*", None),
        ("user/example", None),
        ("access/.*", None),
        ("access/ .*", None),
        ("user/patient/x", None),
        ("xaccess/tenant.*", None),
        ("access/demo", None),
        ("access/*", None),
        ("", None),
    ],
)
def test_slug_from_access_scope(scope: str, expected: str | None) -> None:
    assert slug_from_access_scope(scope=scope) == expected


@pytest.mark.parametrize(
    "scope",
    [
        "access/\t*.*",
        "access/\t*.read",
        "access/*\t.*",
        "access/ *.*",
        "access/* .*",
        "access/\tdemo.read",
        "access/demo\n.read",
        "access/de mo.read",
        "access/de\tmo.*",
        "access/\u00a0demo.read",
        "access/demo\u00a0.read",
        "access/de\u200bmo.read",
        "access/\u200bdemo.*",
        "access/demo\x00.*",
        "access/\u2003demo.*",
        "access/\uff0a.\uff0a",
        "access/.*",
        "access/.read",
        "access/demo.READ",
        "access/demo.Read",
    ],
    ids=[
        "tab-before-wildcard",
        "tab-before-wildcard-read",
        "tab-after-wildcard",
        "space-before-wildcard",
        "space-after-wildcard",
        "tab-before-slug",
        "newline-after-slug",
        "space-inside-slug",
        "tab-inside-slug",
        "nbsp-before-slug",
        "nbsp-after-slug",
        "zero-width-space-inside",
        "zero-width-space-before",
        "nul-after-slug",
        "em-space-before-slug",
        "fullwidth-wildcard",
        "empty-slug-star",
        "empty-slug-read",
        "upper-read",
        "title-read",
    ],
)
def test_a_hostile_access_scope_gives_no_slug(scope: str) -> None:
    assert slug_from_access_scope(scope=scope) is None


@pytest.mark.parametrize(
    "scope",
    ["access/*.*.read", "access/*.*.*", "access/demo.read.read", "access/foo.bar.read", "access/foo.bar.*"],
    ids=["doubled-suffix-wildcard-read", "doubled-suffix-wildcard-star", "doubled-read-suffix", "dot-read", "dot-star"],
)
def test_a_slug_containing_a_dot_gives_no_slug_as_in_fhir_server(scope: str) -> None:
    assert slug_from_access_scope(scope=scope) is None


@pytest.mark.parametrize(
    ("scope", "expected"),
    [("access/demo.read", "demo"), ("access/Demo.*", "Demo"), ("access/*.read", "*"), ("access/d-e_m.*", "d-e_m")],
)
def test_a_clean_access_scope_still_gives_its_slug(scope: str, expected: str) -> None:
    assert slug_from_access_scope(scope=scope) == expected


def test_a_padded_client_name_still_selects_its_client_through_a_clean_slug() -> None:
    resolver = ClientSlugResolver.from_client_keys(clients={" \tPadded ": "synthetic-key"})

    assert resolver.keys_for(slug=slug_from_access_scope(scope="access/Padded.read") or "") == {"synthetic-key"}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("  SyntheticOne ", "SyntheticOne"),
        ("Stra\u00dfe", "Stra\u00dfe"),
        ("STRASSE", "STRASSE"),
        ("\u212a", "\u212a"),
        ("\u0130", "\u0130"),
    ],
)
def test_normalize_slug_strips_and_never_folds_case(value: str, expected: str) -> None:
    assert normalize_slug(slug=value) == expected


def test_wildcard_slug_constant() -> None:
    assert WILDCARD_SLUG == "*"


@pytest.mark.parametrize(
    ("clients", "slug", "expected"),
    [
        ({"SyntheticOne": "synthetic-key-1"}, "SyntheticOne", {"synthetic-key-1"}),
        ({"SyntheticOne": "synthetic-key-1"}, "syntheticone", set()),
        ({"SyntheticOne": "synthetic-key-1"}, "SYNTHETICONE", set()),
        ({" SyntheticOne ": " synthetic-key-1 "}, " SyntheticOne ", {"synthetic-key-1"}),
        ({"synthetic.one": "synthetic-key-1"}, "synthetic.one", set()),
        ({"SyntheticOne": "synthetic-key-1"}, "other", set()),
        ({"SyntheticOne": "k1", "SyntheticOne ": "k2"}, "SyntheticOne", set()),
        ({"SyntheticOne": "k1", "syntheticone": "k2"}, "SyntheticOne", {"k1"}),
        ({}, "syntheticone", set()),
        ({"": "synthetic-key-1"}, "", set()),
        ({"SyntheticOne": ""}, "SyntheticOne", set()),
        ({"*": "synthetic-key-1"}, "*", set()),
    ],
)
def test_keys_for(clients: dict[str, str], slug: str, expected: set[str]) -> None:
    resolver = ClientSlugResolver.from_client_keys(clients=clients)
    assert resolver.keys_for(slug=slug) == frozenset(expected)


def test_all_keys_holds_every_client_key() -> None:
    resolver = ClientSlugResolver.from_client_keys(clients={"One": "k1", "Two": "k2"})
    assert resolver.all_keys == frozenset({"k1", "k2"})


def test_is_eligible_excludes_a_client_from_every_view() -> None:
    resolver = ClientSlugResolver.from_client_keys(
        clients={"One": "k1", "Two": "k2"},
        is_eligible=lambda name, key: name != "Two",
    )
    assert resolver.all_keys == frozenset({"k1"})
    assert resolver.keys_for(slug="Two") == frozenset()
    assert resolver.keys_for(slug="One") == frozenset({"k1"})


def test_ambiguity_is_judged_among_eligible_clients_only() -> None:
    resolver = ClientSlugResolver.from_client_keys(
        clients={"Demo": "k1", "Demo ": "k2"},
        is_eligible=lambda name, key: key == "k2",
    )
    assert resolver.keys_for(slug="Demo") == frozenset({"k2"})


def test_ambiguity_is_logged_by_slug_only(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        ClientSlugResolver.from_client_keys(clients={"Demo": "secret-key-a", "Demo ": "secret-key-b"})
    assert "Demo" in caplog.text
    assert "secret-key-a" not in caplog.text
    assert "secret-key-b" not in caplog.text


@pytest.mark.parametrize("value", [None, 12345, True, ["k"], {"k": "v"}])
def test_a_client_whose_key_is_not_a_string_is_skipped(value: object) -> None:
    resolver = ClientSlugResolver.from_client_keys(
        clients={"Bad": value, "Good": "synthetic-key-1"}  # type: ignore[dict-item]  # deliberately off-type input
    )

    assert resolver.keys_for(slug="Bad") == frozenset()
    assert resolver.all_keys == frozenset({"synthetic-key-1"})


def test_client_keys_do_not_appear_in_repr() -> None:
    resolver = ClientSlugResolver.from_client_keys(clients={"Demo": "synthetic-key-1"})

    assert "synthetic-key-1" not in repr(resolver)


def test_skipped_non_string_keys_are_counted_in_one_warning_without_names_or_keys(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING):
        ClientSlugResolver.from_client_keys(
            clients={"SecretName": 12345, "OtherSecret": None, "Good": "synthetic-key-1"}  # type: ignore[dict-item]  # deliberately off-type input
        )

    messages = [record.getMessage() for record in caplog.records]
    assert messages == ["Skipped 2 client-key entries whose key is not a string; their clients select nothing"]
    assert "SecretName" not in messages[0]
    assert "12345" not in messages[0]


def test_no_warning_when_every_key_is_a_string(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        ClientSlugResolver.from_client_keys(clients={"Good": "synthetic-key-1"})

    assert caplog.records == []


@pytest.mark.parametrize(
    ("scope", "selected"),
    [
        ("access/Two.*", True),
        ("access/Two.read", True),
        ("access/two.*", False),
        ("access/TWO.*", False),
        ("access/two.read", False),
        ("access/TWO.read", False),
    ],
)
def test_an_access_scope_selects_its_client_only_with_the_exact_case_of_the_slug(scope: str, selected: bool) -> None:
    resolver = ClientSlugResolver.from_client_keys(clients={"Two": "synthetic-key-2"})

    slug = slug_from_access_scope(scope=scope)

    assert slug is not None
    assert resolver.keys_for(slug=slug) == (frozenset({"synthetic-key-2"}) if selected else frozenset())


def test_a_client_whose_name_contains_a_dot_is_in_all_keys_but_cannot_be_selected_by_a_slug() -> None:
    resolver = ClientSlugResolver.from_client_keys(clients={"foo.bar": "synthetic-key-1", "foo": "synthetic-key-2"})

    assert resolver.all_keys == frozenset({"synthetic-key-1", "synthetic-key-2"})
    assert resolver.keys_for(slug="foo.bar") == frozenset()
    assert resolver.keys_for(slug="foo") == frozenset({"synthetic-key-2"})


def test_two_aliases_for_one_key_each_select_that_key() -> None:
    resolver = ClientSlugResolver.from_client_keys(clients={"One": "synthetic-key-1", "Alias": "synthetic-key-1"})

    assert resolver.keys_for(slug="One") == frozenset({"synthetic-key-1"})
    assert resolver.keys_for(slug="Alias") == frozenset({"synthetic-key-1"})
    assert resolver.all_keys == frozenset({"synthetic-key-1"})


@pytest.mark.parametrize("scope", ["Access/Two.*", "ACCESS/TWO.*", "access/Two.Read", "Access/Two.read"])
def test_a_scope_with_a_different_prefix_or_suffix_case_selects_no_client(scope: str) -> None:
    assert slug_from_access_scope(scope=scope) is None


def test_names_that_differ_only_by_case_or_non_ascii_folding_are_distinct_clients() -> None:
    resolver = ClientSlugResolver.from_client_keys(
        clients={
            "Stra\u00dfe": "synthetic-key-1",
            "STRASSE": "synthetic-key-2",
            "\u212a": "synthetic-key-3",
            "k": "synthetic-key-4",
        }
    )

    assert resolver.keys_for(slug="Stra\u00dfe") == frozenset({"synthetic-key-1"})
    assert resolver.keys_for(slug="STRASSE") == frozenset({"synthetic-key-2"})
    assert resolver.keys_for(slug="\u212a") == frozenset({"synthetic-key-3"})
    assert resolver.keys_for(slug="k") == frozenset({"synthetic-key-4"})


@pytest.mark.parametrize(
    ("scope", "expected"),
    [
        ("access/alpha.*", ("alpha", "*")),
        ("access/alpha.read", ("alpha", "read")),
        ("access/alpha.write", ("alpha", "write")),
        ("access/ALPHA.write", ("ALPHA", "write")),
        ("access/*.*", ("*", "*")),
        ("access/*.read", ("*", "read")),
        ("access/*.write", ("*", "write")),
        ("access/a.b.write", None),
        ("access/foo.bar.read", None),
        ("access/alpha.rs", None),
        ("access/alpha.Read", None),
        ("access/alpha.WRITE", None),
        ("access/alpha", None),
        ("access/.write", None),
        ("access/.*", None),
        ("access/ alpha.write", None),
        ("access/alpha .write", None),
        ("access/al\tpha.write", None),
        ("access/alpha​.write", None),
        (" access/alpha.write", None),
        ("access/alpha.write ", None),
        ("Access/alpha.write", None),
        ("user/alpha.write", None),
        ("", None),
    ],
    ids=repr,
)
def test_tenant_selector_from_access_scope(scope: str, expected: tuple[str, str] | None) -> None:
    assert tenant_selector_from_access_scope(scope=scope) == expected


@pytest.mark.parametrize(
    "scope", ["access/alpha.*", "access/alpha.read", "access/*.*", "access/*.read", "access/x.write"]
)
def test_slug_from_access_scope_contract_is_unchanged_next_to_the_selector(scope: str) -> None:
    selector = tenant_selector_from_access_scope(scope=scope)
    slug = slug_from_access_scope(scope=scope)

    if scope.endswith(".write"):
        assert slug is None
    else:
        assert selector is not None
        assert slug == selector[0]

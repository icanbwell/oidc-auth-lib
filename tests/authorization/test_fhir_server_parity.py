"""Parity of the tenant selector with fhir-server's own parser, over a fixture generated from fhir-server.

``fhir_server_parity.json`` holds what fhir-server's ``ScopesManager.getAccessCodesFromScopes`` returns for each
scope string and action (``docs/fhir-server-parity.md`` says how it is regenerated; node is not a dependency of this
repository or its CI). The library's side is ``scopes_from_claims`` plus ``tenant_selector_from_access_scope``.
Every difference must be listed in ``KNOWN_DEVIATIONS`` with its reason: an unlisted difference fails, and so does a
listed one that no longer differs.
"""

import json
from pathlib import Path

import pytest

from oidcauthlib.authorization.claims import scopes_from_claims
from oidcauthlib.authorization.actions import ANY_ACTION
from oidcauthlib.authorization.client_slugs import WILDCARD_SLUG, tenant_selector_from_access_scope

FIXTURE = json.loads((Path(__file__).parent / "fhir_server_parity.json").read_text())
ROWS = FIXTURE["rows"]

CASE = "the library folds ASCII case of the slug; fhir-server matches the tag exactly (ADR 0002)"
DOT = "the library accepts a dot inside a slug; fhir-server's scope parser selects nothing for it"
V2 = "the library never selects on SMART v2 letter suffixes (fail closed); fhir-server does when v2 is enabled"
NONPRINT = "the library refuses a slug with a non-printing character; fhir-server keeps it as a literal tag"
COMMA = "the library reads a comma inside a scope as part of the slug (matches no client); fhir-server selects nothing"

# (v2 enabled, scope string, action) -> reason
KNOWN_DEVIATIONS: dict[tuple[bool, str, str], str] = {
    **{
        (v2, scope, action): CASE
        for v2 in (False, True)
        for scope, action in [
            ("access/Alpha.read", "read"),
            ("access/ALPHA.*", "read"),
            ("access/ALPHA.*", "write"),
            ("access/ALPHA.read access/alpha.read", "read"),
        ]
    },
    **{
        (v2, scope, action): DOT
        for v2 in (False, True)
        for scope, action in [
            ("access/a.b.read", "read"),
            ("access/a.b.*", "read"),
            ("access/a.b.*", "write"),
            ("access/a.b.write", "write"),
            ("access/alpha.b.read", "read"),
        ]
    },
    **{
        (True, scope, action): V2
        for scope, action in [
            ("access/alpha.rs", "read"),
            ("access/alpha.cruds", "read"),
            ("access/alpha.cruds", "write"),
            ("access/alpha.cud", "write"),
            ("access/*.rs", "read"),
            ("access/*.cruds", "read"),
            ("access/*.cruds", "write"),
        ]
    },
    **{(v2, "access/alpha​.read", "read"): NONPRINT for v2 in (False, True)},
    **{(v2, "access/alpha.read,access/beta.read", "read"): COMMA for v2 in (False, True)},
}


def _library_slugs(*, scope: str, action: str) -> list[str]:
    selected: set[str] = set()
    for held in scopes_from_claims(claims={"scope": scope}):
        selector = tenant_selector_from_access_scope(scope=held)
        if selector is not None and selector[1] in (ANY_ACTION, action):
            selected.add(selector[0])
    return sorted(selected)


def _differences() -> dict[tuple[bool, str, str], tuple[list[str], list[str]]]:
    found: dict[tuple[bool, str, str], tuple[list[str], list[str]]] = {}
    for row in ROWS:
        fhir_server = sorted(set(row["codes"]))
        library = _library_slugs(scope=row["scope"], action=row["action"])
        if fhir_server != library:
            found[(row["v2"], row["scope"], row["action"])] = (fhir_server, library)
    return found


def test_the_fixture_covers_both_actions_and_both_v2_settings_and_names_its_fhir_server_commit() -> None:
    assert len(FIXTURE["fhir_server_commit"]) == 40
    assert {(row["v2"], row["action"]) for row in ROWS} == {
        (v2, action) for v2 in (False, True) for action in ("read", "write")
    }


def test_every_difference_from_fhir_server_is_a_known_deviation_and_every_known_deviation_still_differs() -> None:
    assert set(_differences()) == set(KNOWN_DEVIATIONS)


@pytest.mark.parametrize(
    "row", [row for row in ROWS if (row["v2"], row["scope"], row["action"]) not in KNOWN_DEVIATIONS]
)
def test_the_library_selects_exactly_what_fhir_server_selects_outside_the_known_deviations(row: dict) -> None:  # type: ignore[type-arg]
    assert _library_slugs(scope=row["scope"], action=row["action"]) == sorted(set(row["codes"]))


def test_the_wildcard_slug_is_the_exact_star_in_both() -> None:
    wildcard_rows = [row for row in ROWS if row["scope"] in ("access/*.*", "access/*.read", "access/*.write")]

    assert wildcard_rows
    assert all(set(row["codes"]) <= {"*"} for row in wildcard_rows)
    assert all(
        _library_slugs(scope=row["scope"], action=row["action"]) == sorted(set(row["codes"])) for row in wildcard_rows
    )
    assert WILDCARD_SLUG == "*"

"""The full combination matrix: every dimension crossed, against the independent oracle in ``decision_matrix``.

Also pins that the committed ``docs/authorization-decision-table.md`` is exactly what the same tables render, so the
document and the tests cannot drift. Regenerate the document with ``python -m tests.authorization.decision_matrix``.
"""

import pytest

from oidcauthlib.authorization.access import AccessDecision, allowed_tenants, check_access
from oidcauthlib.authorization.claims import scopes_from_claims
from oidcauthlib.authorization.client_slugs import ClientSlugResolver
from tests.authorization import decision_matrix as matrix
from tests.authorization.decision_matrix import ADMIN_DIM, PATIENT_DIM, Row


def _resolver() -> ClientSlugResolver:
    return ClientSlugResolver.from_client_keys(clients=matrix.CLIENTS)


def _decide(row: Row) -> AccessDecision:
    return check_access(
        scopes=row.scopes,
        tenant=matrix.TENANT_DIM[row.tenant],
        resource=matrix.RESOURCE,
        action=matrix.ACTION_DIM[row.action],
        clients=_resolver(),
    )


class _FailingResolver:
    """A duck-typed resolver whose lookups raise (an infrastructure fault), with a synthetic secret in the message."""

    @property
    def all_keys(self) -> frozenset[str]:
        raise RuntimeError("synthetic-secret key-alpha")


def _as_result(decision: AccessDecision) -> matrix.Result:
    return decision.allowed, None if decision.reason is None else decision.reason.value


@pytest.mark.parametrize("patient", PATIENT_DIM)
@pytest.mark.parametrize("admin", ADMIN_DIM)
def test_every_combination_matches_the_oracle_allow_or_deny_and_reason(patient: str, admin: str) -> None:
    mismatches = [
        (row, _as_result(_decide(row)), matrix.expected(row))
        for row in matrix.all_rows()
        if row.patient == patient and row.admin == admin and _as_result(_decide(row)) != matrix.expected(row)
    ]

    assert mismatches == []


def test_the_matrix_covers_every_combination_and_every_reason() -> None:
    rows = list(matrix.all_rows())

    assert len(rows) == 3 * 3 * 9 * 4 * 11 * 2
    assert {matrix.expected(row) for row in rows} == {
        (True, None),
        (False, matrix.PATIENT),
        (False, matrix.MISSING),
        (False, matrix.UNKNOWN),
        (False, matrix.NOT_SELECTED),
    }


@pytest.mark.parametrize("patient", PATIENT_DIM)
def test_the_collapsed_document_tables_derive_every_combination(patient: str) -> None:
    mismatches = [
        (row, matrix.derive(row), matrix.expected(row))
        for row in matrix.all_rows()
        if row.patient == patient and matrix.derive(row) != matrix.expected(row)
    ]

    assert mismatches == []


@pytest.mark.parametrize("patient", PATIENT_DIM)
def test_an_admin_scope_has_no_effect_on_any_decision_or_selection(patient: str) -> None:
    clients = _resolver()
    for row in matrix.all_rows():
        if row.patient != patient or row.admin != "no":
            continue
        with_admin = Row(row.patient, row.action, row.coverage, row.tenant, row.selector, "yes (admin/*.*)")
        action = matrix.ACTION_DIM[row.action]

        assert _decide(row) == _decide(with_admin), row
        assert allowed_tenants(
            scopes=row.scopes, resource=matrix.RESOURCE, action=action, clients=clients
        ) == allowed_tenants(scopes=with_admin.scopes, resource=matrix.RESOURCE, action=action, clients=clients), row


@pytest.mark.parametrize("patient", PATIENT_DIM)
@pytest.mark.parametrize("admin", ADMIN_DIM)
def test_the_selection_contains_the_tenant_exactly_when_check_access_allows(patient: str, admin: str) -> None:
    clients = _resolver()
    disagreements = []
    for row in matrix.all_rows():
        if row.patient != patient or row.admin != admin:
            continue
        selection = allowed_tenants(
            scopes=row.scopes,
            resource=matrix.RESOURCE,
            action=matrix.ACTION_DIM[row.action],
            clients=clients,
        )
        tenant = matrix.TENANT_DIM[row.tenant]
        if _decide(row).allowed != (tenant in selection.keys):
            disagreements.append(row)
        assert selection.all_tenants is False or selection.keys == clients.all_keys

    assert disagreements == []


@pytest.mark.parametrize(
    ("label", "claims", "expected"), matrix.CLAIMS_CASES, ids=[case[0] for case in matrix.CLAIMS_CASES]
)
def test_claims_parsing_cases(label: str, claims: object, expected: tuple[str, ...]) -> None:
    assert scopes_from_claims(claims=claims) == expected  # type: ignore[arg-type]  # off-type cases are deliberate


@pytest.mark.parametrize(
    "claims",
    [{"scope": "user/chat.read access/alpha.* openid,patient/x.read"}, {"scp": ["user/chat.read", "patient/x.read"]}],
)
def test_a_patient_scope_in_the_claims_denies_end_to_end(claims: dict[str, object]) -> None:
    decision = check_access(
        scopes=scopes_from_claims(claims=claims),
        tenant="key-alpha",
        resource="chat",
        action="read",
        clients=_resolver(),
    )

    assert decision.reason is not None and decision.reason.value == matrix.PATIENT


def test_the_committed_decision_table_document_matches_what_the_tables_render() -> None:
    committed = matrix.DOC_PATH.read_text()

    assert matrix.render_document(committed=committed) == committed, (
        "docs/authorization-decision-table.md is stale: run `python -m tests.authorization.decision_matrix`"
    )


def test_every_generated_region_of_the_document_exists() -> None:
    committed = matrix.DOC_PATH.read_text()

    assert matrix.regions_missing_markers(document=committed) == []


@pytest.mark.parametrize("region", sorted(matrix.render_regions()))
@pytest.mark.parametrize("broken", ["opening", "closing"])
def test_a_misspelled_region_marker_is_reported_missing(region: str, broken: str) -> None:
    marker = f"<!-- generated:{region} -->" if broken == "opening" else f"<!-- /generated:{region} -->"
    document = matrix.DOC_PATH.read_text().replace(marker, marker.replace("generated", "generatd"))

    assert matrix.regions_missing_markers(document=document) == [region]


@pytest.mark.parametrize("patient", PATIENT_DIM)
def test_a_failing_resolver_denies_with_resolver_error_exactly_where_the_oracle_says(patient: str) -> None:
    mismatches: list[tuple[Row, object, object]] = []
    for row in matrix.all_rows():
        if row.patient != patient:
            continue
        action = matrix.ACTION_DIM[row.action]
        want = matrix.oracle_with_failing_resolver(
            scopes=row.scopes, tenant=matrix.TENANT_DIM[row.tenant], resource=matrix.RESOURCE, action=action
        )
        got = _as_result(
            check_access(
                scopes=row.scopes,
                tenant=matrix.TENANT_DIM[row.tenant],
                resource=matrix.RESOURCE,
                action=action,
                clients=_FailingResolver(),  # type: ignore[arg-type]  # deliberately off-type input
            )
        )
        selection = allowed_tenants(
            scopes=row.scopes,
            resource=matrix.RESOURCE,
            action=action,
            clients=_FailingResolver(),  # type: ignore[arg-type]  # deliberately off-type input
        )
        reached_resolver = want[1] == matrix.RESOLVER_ERROR
        selection_reason = None if selection.reason is None else selection.reason.value
        if got != want or selection.keys or selection.all_tenants:
            mismatches.append((row, got, want))
        if selection_reason != (matrix.RESOLVER_ERROR if reached_resolver else None):
            mismatches.append((row, selection_reason, want))

    assert mismatches == []

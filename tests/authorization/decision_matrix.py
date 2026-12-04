"""The one table behind the authorization tests and ``docs/authorization-decision-table.md``.

It holds the dimensions of the decision (patient scope, action, resource coverage, tenant, tenant selector, admin
scope), a small reference oracle written without calling the code under test, the claims-parsing cases and the
admin route-gate cases. The tests assert the library against these tables; the generated regions of the document are
rendered from them, and a test fails when the committed document differs from what this module renders.

Regenerate the document with one command, from the repository root::

    python -m tests.authorization.decision_matrix

Synthetic scopes and client keys only.
"""

import itertools
import re
import sys
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

DOC_PATH = Path(__file__).resolve().parents[2] / "docs" / "authorization-decision-table.md"

# Client name -> key. "dup" and "dup " are equal after stripping, so the slug ``dup`` is ambiguous. ``foo.bar`` holds a
# dot, so no slug can name it (fhir-server splits at the first dot); only the wildcard selects it.
CLIENTS = {
    "alpha": "key-alpha",
    "beta": "key-beta",
    "gamma": "key-gamma",
    "dup": "key-dup-1",
    "dup ": "key-dup-2",
    "foo.bar": "key-dot",
}
ALL_KEYS = frozenset(CLIENTS.values())
RESOURCE = "chat"

ALLOW = "allow"
PATIENT = "patient_scope"
MISSING = "missing_scope"
UNKNOWN = "unknown_tenant"
NOT_SELECTED = "tenant_not_selected"
RESOLVER_ERROR = "resolver_error"
CONTINUE = "continue"

Result = tuple[bool, str | None]

# Each dimension: label -> the scopes it adds (tenant: label -> the tenant argument; action: label -> the action).
PATIENT_DIM: dict[str, list[str]] = {
    "none": [],
    "patient/x.read": ["patient/x.read"],
    "hidden in a comma-joined string": ["openid,patient/x.read"],
}
ACTION_DIM: dict[str, str] = {"read": "read", "write": "write", "unknown (delete)": "delete"}
COVERAGE_DIM: dict[str, list[str]] = {
    "none": [],
    "user/chat.read": ["user/chat.read"],
    "user/chat.write": ["user/chat.write"],
    "user/chat.*": ["user/chat.*"],
    "system/chat.read": ["system/chat.read"],
    "system/chat.write": ["system/chat.write"],
    "system/chat.*": ["system/chat.*"],
    "user/*.* (wildcard resource)": ["user/*.*"],
    "user/other.* (a different resource)": ["user/other.*"],
}
TENANT_DIM: dict[str, str] = {
    "known key": "key-alpha",
    "unknown key": "key-ghost",
    "blank": "",
    "padded known key": " key-alpha ",
}
SELECTOR_DIM: dict[str, list[str]] = {
    "none": [],
    "access/alpha.read": ["access/alpha.read"],
    "access/alpha.write": ["access/alpha.write"],
    "access/alpha.*": ["access/alpha.*"],
    "access/*.read": ["access/*.read"],
    "access/*.write": ["access/*.write"],
    "access/*.*": ["access/*.*"],
    "access/beta.* (a different slug)": ["access/beta.*"],
    "access/dup.* (ambiguous slug)": ["access/dup.*"],
    "access/Alpha.read (other case, no match)": ["access/Alpha.read"],
    "access/foo.bar.* (dotted slug, no match)": ["access/foo.bar.*"],
    " access/alpha.* (padded)": [" access/alpha.*"],
    "access/alpha (no suffix, malformed)": ["access/alpha"],
}
ADMIN_DIM: dict[str, list[str]] = {"no": [], "yes (admin/*.*)": ["admin/*.*"]}


@dataclass(frozen=True)
class Row:
    """One combination of every dimension, as labels."""

    patient: str
    action: str
    coverage: str
    tenant: str
    selector: str
    admin: str

    @property
    def scopes(self) -> list[str]:
        return [
            *PATIENT_DIM[self.patient],
            *COVERAGE_DIM[self.coverage],
            *SELECTOR_DIM[self.selector],
            *ADMIN_DIM[self.admin],
        ]


def all_rows() -> Iterator[Row]:
    """The full cross product of the six dimensions."""
    for combo in itertools.product(PATIENT_DIM, ACTION_DIM, COVERAGE_DIM, TENANT_DIM, SELECTOR_DIM, ADMIN_DIM):
        yield Row(*combo)


# ---- the reference oracle: string handling only, independent of oidcauthlib ----------------------------------------


def _has_patient(scopes: Sequence[str]) -> bool:
    return any(piece.startswith("patient/") for scope in scopes for piece in re.split(r"[\s,]+", scope.strip().lower()))


def _covers(scopes: Sequence[str], resource: str, action: str) -> bool:
    for scope in scopes:
        context, slash, rest = scope.partition("/")
        if not slash or context not in ("user", "system") or "." not in rest:
            continue
        held_resource, _, held_action = rest.rpartition(".")
        if held_resource in ("*", resource) and held_action in ("*", action):
            return True
    return False


def _selected_keys(scopes: Sequence[str], action: str) -> set[str]:
    keys: set[str] = set()
    for scope in scopes:
        if not scope.startswith("access/"):
            continue
        slug, dot, suffix = scope[len("access/") :].rpartition(".")
        if not dot or not slug or suffix not in ("*", action) or slug != slug.strip() or "." in slug:
            continue
        if slug == "*":
            keys |= ALL_KEYS
            continue
        matches = [key for name, key in CLIENTS.items() if name.strip() == slug]
        if len(matches) == 1:
            keys.add(matches[0])
    return keys


def oracle(*, scopes: Sequence[str], tenant: str, resource: str, action: str) -> Result:
    """The expected ``(allowed, reason)``: patient deny, closed action, coverage, known tenant, selected tenant."""
    if _has_patient(scopes):
        return False, PATIENT
    if action not in ("read", "write") or not _covers(scopes, resource, action):
        return False, MISSING
    if tenant not in ALL_KEYS:
        return False, UNKNOWN
    if tenant not in _selected_keys(scopes, action):
        return False, NOT_SELECTED
    return True, None


def oracle_with_failing_resolver(*, scopes: Sequence[str], tenant: str, resource: str, action: str) -> Result:
    """The expected result when the client resolver raises: the denials decided before it is consulted stand.

    Patient, closed action and resource coverage are decided without the resolver. Every other combination, which
    would have been allowed, ``unknown_tenant`` or ``tenant_not_selected``, becomes ``resolver_error`` (a denial).
    """
    allowed, reason = oracle(scopes=scopes, tenant=tenant, resource=resource, action=action)
    if reason in (PATIENT, MISSING):
        return allowed, reason
    return False, RESOLVER_ERROR


def expected(row: Row) -> Result:
    """The oracle's result for one matrix row."""
    return oracle(scopes=row.scopes, tenant=TENANT_DIM[row.tenant], resource=RESOURCE, action=ACTION_DIM[row.action])


# ---- the collapsed tables of the document, and the derivation that proves the collapse -----------------------------

_BASE = Row("none", "read", "user/*.* (wildcard resource)", "known key", "access/*.*", "no")


def patient_table() -> dict[str, str]:
    """Step 1: patient dimension -> ``patient_scope`` or ``continue`` (decided with everything else permissive)."""
    return {
        label: PATIENT
        if expected(Row(label, _BASE.action, _BASE.coverage, _BASE.tenant, _BASE.selector, "no"))[1] == PATIENT
        else CONTINUE
        for label in PATIENT_DIM
    }


def coverage_table() -> dict[tuple[str, str], str]:
    """Step 2: (action, coverage) -> ``missing_scope`` or ``continue`` (everything else permissive)."""
    table: dict[tuple[str, str], str] = {}
    for action, coverage in itertools.product(ACTION_DIM, COVERAGE_DIM):
        reason = expected(Row("none", action, coverage, "known key", "access/*.*", "no"))[1]
        table[action, coverage] = MISSING if reason == MISSING else CONTINUE
    return table


def tenant_table() -> dict[str, str]:
    """Step 3: tenant dimension -> ``unknown_tenant`` or ``continue``."""
    return {
        label: UNKNOWN
        if expected(Row("none", "read", COVERAGE_KEYS[0], label, "access/*.*", "no"))[1] == UNKNOWN
        else CONTINUE
        for label in TENANT_DIM
    }


COVERAGE_KEYS = ["user/*.* (wildcard resource)"]


def selector_table() -> dict[tuple[str, str], str]:
    """Step 4: (selector, action) for a known tenant and full coverage -> ``allow`` or ``tenant_not_selected``."""
    table: dict[tuple[str, str], str] = {}
    for selector, action in itertools.product(SELECTOR_DIM, ("read", "write")):
        reason = expected(Row("none", action, COVERAGE_KEYS[0], "known key", selector, "no"))[1]
        table[selector, action] = ALLOW if reason is None else reason
    return table


def derive(row: Row) -> Result:
    """The result of ``row`` read off the four collapsed tables, in decision order (the admin dimension is unused)."""
    if patient_table()[row.patient] == PATIENT:
        return False, PATIENT
    if ACTION_DIM[row.action] not in ("read", "write") or coverage_table()[row.action, row.coverage] == MISSING:
        return False, MISSING
    if tenant_table()[row.tenant] == UNKNOWN:
        return False, UNKNOWN
    outcome = selector_table()[row.selector, row.action]
    return (True, None) if outcome == ALLOW else (False, outcome)


# ---- claims parsing ---------------------------------------------------------------------------------------------

# (label, claims, expected scopes)
CLAIMS_CASES: list[tuple[str, object, tuple[str, ...]]] = [
    ("scope string, space separated", {"scope": "openid user/chat.read"}, ("openid", "user/chat.read")),
    ("scope string, double and trailing spaces", {"scope": "openid  user/chat.read "}, ("openid", "user/chat.read")),
    ("scope string, comma separated stays one scope", {"scope": "openid,user/chat.read"}, ("openid,user/chat.read",)),
    ("scope string, tab separated stays one scope", {"scope": "openid\tuser/chat.read"}, ("openid\tuser/chat.read",)),
    (
        "scope string, newline separated stays one scope",
        {"scope": "openid\nuser/chat.read"},
        ("openid\nuser/chat.read",),
    ),
    ("scope list", {"scope": ["openid", "user/chat.read"]}, ("openid", "user/chat.read")),
    ("scp string", {"scp": "openid user/chat.read"}, ("openid", "user/chat.read")),
    ("scp list", {"scp": ["openid", "user/chat.read"]}, ("openid", "user/chat.read")),
    ("scope and scp merged, in order", {"scope": "a b", "scp": ["c"]}, ("a", "b", "c")),
    ("list item with a space is taken whole", {"scope": ["Support user/chat.read"]}, ("Support user/chat.read",)),
    ("list item padded is kept as is", {"scope": [" user/chat.read "]}, (" user/chat.read ",)),
    ("blank list items dropped", {"scope": ["", "  ", "openid"]}, ("openid",)),
    ("non-string list items dropped", {"scope": [None, 5, b"x", "openid"]}, ("openid",)),
    ("duplicates across and within claims removed", {"scope": "a a", "scp": ["a", "b"]}, ("a", "b")),
    (
        "patient/ hidden in a string is kept for the deny",
        {"scope": "openid,patient/x.read"},
        ("openid,patient/x.read",),
    ),
    ("claim of another type ignored", {"scope": 5, "scp": {"x": 1}}, ()),
    ("no scope claims", {"sub": "synthetic"}, ()),
    ("claims None", None, ()),
    ("claims not a mapping", ["scope"], ()),
]

# ---- admin route gate ---------------------------------------------------------------------------------------------

# (label, held scopes, required admin scope set, has_admin_scopes expected)
ADMIN_GATE_CASES: list[tuple[str, list[str], list[str], bool]] = [
    ("every required scope held", ["admin/read", "admin/write", "openid"], ["admin/read", "admin/write"], True),
    ("one required scope missing (all-of)", ["admin/read"], ["admin/read", "admin/write"], False),
    ("wildcard held does not satisfy (exact match)", ["admin/*.*"], ["admin/read"], False),
    ("system/ alias does not apply", ["system/read"], ["user/read"], False),
    ("case differs", ["Admin/read"], ["admin/read"], False),
    ("a patient/ scope denies", ["admin/read", "patient/x.read"], ["admin/read"], False),
    ("a hidden patient/ scope denies", ["admin/read", "openid,patient/x.read"], ["admin/read"], False),
    ("empty required set admits nobody", ["admin/read"], [], False),
    ("blank required entry admits nobody", ["admin/read", ""], ["admin/read", ""], False),
]

# (label, admin scope set, valid for validate_admin_scopes)
ADMIN_VALIDATION_CASES: list[tuple[str, object, bool]] = [
    ("admin/ scopes", ("admin/read", "admin/write"), True),
    ("admin/ scope with a generic scope", ("openid", "admin/read"), True),
    ("empty set (no admin route gate)", (), True),
    ("an access/ entry", ("access/*.*",), False),
    ("an admin/ and an access/ entry", ("admin/*.*", "access/alpha.read"), False),
    ("only generic OIDC scopes", ("openid", "profile"), False),
    ("blank entry", ("",), False),
    ("padded entry", (" admin/read",), False),
    ("non-string entry", ("admin/read", None), False),
    ("a bare string", "admin/read", False),
    ("not an iterable", 5, False),
]


# ---- rendering ---------------------------------------------------------------------------------------------------


def _table(header: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    def cell(value: str) -> str:
        return "`" + value + "`" if value else "(empty)"

    lines = ["| " + " | ".join(header) + " |", "|" + "|".join(" --- " for _ in header) + "|"]
    lines += ["| " + " | ".join(cell(item) for item in row) + " |" for row in rows]
    return "\n".join(lines)


def render_regions() -> Mapping[str, str]:
    """Region name -> generated markdown for the document."""
    patient = _table(["patient/ scope held", "result"], [[label, result] for label, result in patient_table().items()])
    coverage = _table(
        ["action", "resource coverage held", "result"],
        [[action, coverage, result] for (action, coverage), result in coverage_table().items()],
    )
    tenant = _table(["tenant argument", "result"], [[label, result] for label, result in tenant_table().items()])
    selector = _table(
        ["tenant selector held", "action", "result"],
        [[sel, action, result] for (sel, action), result in selector_table().items()],
    )
    claims = _table(
        ["case", "claims", "scopes"],
        [[label, repr(claims), repr(scopes)] for label, claims, scopes in CLAIMS_CASES],
    )
    gate = _table(
        ["case", "held", "required", "has_admin_scopes"],
        [[label, repr(held), repr(required), str(result)] for label, held, required, result in ADMIN_GATE_CASES],
    )
    validation = _table(
        ["admin scope set", "validate_admin_scopes"],
        [
            [repr(scopes), "accepted" if ok else "AdminScopesConfigurationError"]
            for _, scopes, ok in ADMIN_VALIDATION_CASES
        ],
    )
    sizes = (
        f"{len(PATIENT_DIM)} patient x {len(ACTION_DIM)} action x {len(COVERAGE_DIM)} coverage x {len(TENANT_DIM)} tenant "
        f"x {len(SELECTOR_DIM)} selector x {len(ADMIN_DIM)} admin = {len(list(all_rows()))} combinations"
    )
    return {
        "dimensions": "\n".join(
            [
                f"The tests enumerate every combination ({sizes}).",
                "",
                _table(
                    ["dimension", "values"],
                    [
                        ["patient/ scope", ", ".join(PATIENT_DIM)],
                        ["action", ", ".join(ACTION_DIM)],
                        ["resource coverage", ", ".join(COVERAGE_DIM)],
                        ["tenant", ", ".join(repr(v) for v in TENANT_DIM.values())],
                        ["tenant selector", ", ".join(SELECTOR_DIM)],
                        ["admin/ scope", ", ".join(ADMIN_DIM)],
                    ],
                ),
            ]
        ),
        "patient": patient,
        "coverage": coverage,
        "tenant": tenant,
        "selector": selector,
        "claims": claims,
        "admin-gate": gate,
        "admin-validation": validation,
    }


_REGION = re.compile(r"(<!-- generated:(?P<name>[a-z-]+) -->\n)(?P<body>.*?)(<!-- /generated:(?P=name) -->)", re.S)


def regions_missing_markers(*, document: str) -> list[str]:
    """The generated regions whose opening or closing marker is absent from ``document`` (empty when complete)."""
    return [
        name
        for name in render_regions()
        if f"<!-- generated:{name} -->\n" not in document or f"<!-- /generated:{name} -->" not in document
    ]


def render_document(*, committed: str) -> str:
    """``committed`` with every generated region replaced by its current rendering."""
    regions = render_regions()

    def replace(match: re.Match[str]) -> str:
        return match.group(1) + regions[match.group("name")] + "\n" + match.group(4)

    return _REGION.sub(replace, committed)


def main() -> None:
    """Rewrite the generated regions of ``docs/authorization-decision-table.md`` in place."""
    DOC_PATH.write_text(render_document(committed=DOC_PATH.read_text()))
    sys.stdout.write(f"updated {DOC_PATH}\n")


if __name__ == "__main__":
    main()

import itertools
import re

import pytest

from oidcauthlib.authorization.scopes import (
    PATIENT_SCOPE_PREFIX,
    has_admin_scopes,
    has_blank_scope,
    has_patient_scope,
    has_reader_scopes,
    normalize_scope,
    scope_covers,
    scopes_satisfy,
)


def test_patient_scope_prefix_constant() -> None:
    assert PATIENT_SCOPE_PREFIX == "patient/"


@pytest.mark.parametrize(
    ("scopes", "expected"),
    [
        (["Patient/x"], True),
        ([" patient/x"], True),
        (["patient/*.read"], True),
        (["PATIENT/*.*"], True),
        (["Patient.read"], False),
        (["user/patient"], False),
        (["xpatient/x"], False),
        (["example/admin"], False),
        ([], False),
    ],
)
def test_has_patient_scope(scopes: list[str], expected: bool) -> None:
    assert has_patient_scope(scopes=scopes) is expected


@pytest.mark.parametrize(
    ("scopes", "required", "expected"),
    [
        (["example/admin"], ["example/admin"], True),
        (["example/admin", "other"], ["example/admin"], True),
        (["example/admin"], ["example/admin", "example/second"], False),
        (["example/other"], ["example/admin"], False),
        (["example/admin"], [], False),
        ([], ["example/admin"], False),
        (["example/admin", "patient/x"], ["example/admin"], False),
        (["example/admin", " Patient/x"], ["example/admin"], False),
        (["Example/Admin"], ["example/admin"], False),
    ],
)
def test_has_admin_scopes(scopes: list[str], required: list[str], expected: bool) -> None:
    assert has_admin_scopes(scopes=scopes, required_scopes=required) is expected


@pytest.mark.parametrize(
    ("scopes", "expected"),
    [
        ([""], True),
        (["   "], True),
        (["a", ""], True),
        (["\u200b"], True),
        (["\ufeff"], True),
        (["\x00"], True),
        ([None], True),
        (["a", "b"], False),
        ([], False),
    ],
)
def test_has_blank_scope(scopes: list[str], expected: bool) -> None:
    assert has_blank_scope(scopes=scopes) is expected


@pytest.mark.parametrize("required", [[""], [" "], ["example/admin", ""]])
def test_a_blank_required_scope_admits_nobody_even_when_the_held_scopes_contain_a_blank(required: list[str]) -> None:
    held = "example/admin  other".split(" ")

    assert "" in held
    assert has_admin_scopes(scopes=held, required_scopes=required) is False


@pytest.mark.parametrize(
    ("scope", "expected"),
    [("  Example/Admin ", "example/admin"), ("STRASSE", "strasse"), ("Straße", "strasse"), ("", "")],
)
def test_normalize_scope(scope: str, expected: str) -> None:
    assert normalize_scope(scope=scope) == expected


@pytest.mark.parametrize("required", [["\u200b"], ["\ufeff"], [None], ["example/admin", "\u200b"]])
def test_an_invisible_or_non_string_required_scope_admits_nobody(required: list[str]) -> None:
    held = ["example/admin", "\u200b", "\ufeff"]

    assert has_admin_scopes(scopes=held, required_scopes=required) is False


def test_non_string_held_scopes_are_ignored_by_the_predicates() -> None:
    held: list[str] = ["example/admin", None, 5]  # type: ignore[list-item]  # deliberately off-type input
    assert has_admin_scopes(scopes=held, required_scopes=["example/admin"]) is True
    assert has_patient_scope(scopes=held) is False


def test_a_one_shot_iterator_requirement_is_read_once_and_never_admits_everyone() -> None:
    requirement = (scope for scope in ["example/admin"])

    first = has_admin_scopes(scopes=["example/admin"], required_scopes=requirement)  # type: ignore[arg-type]  # deliberately off-type input
    second = has_admin_scopes(scopes=["other"], required_scopes=iter(()))  # type: ignore[arg-type]  # deliberately off-type input

    assert first is True
    assert second is False


@pytest.mark.parametrize(
    ("held", "required", "expected"),
    [
        ("user/chat.read", "user/chat.read", True),
        ("user/*.*", "user/chat.read", True),
        ("user/*.read", "user/chat.read", True),
        ("user/chat.*", "user/chat.read", True),
        ("user/*.write", "user/chat.read", False),
        ("user/other.read", "user/chat.read", False),
        ("user/other.*", "user/chat.read", False),
        ("user/chat.write", "user/chat.read", False),
        ("admin/*.*", "user/chat.read", False),
        ("*/*.*", "user/chat.read", False),
        ("*/chat.read", "user/chat.read", False),
        ("patient/*.*", "user/chat.read", False),
        ("access/*.*", "user/chat.read", False),
        ("User/*.*", "user/chat.read", False),
        (" user/*.*", "user/chat.read", False),
        ("user/*.* ", "user/chat.read", False),
        ("USER/CHAT.READ", "user/chat.read", False),
        ("user/chat.read", "user/*.*", False),
        ("user/*.read", "user/*.*", False),
        ("user/*.*", "user/*.*", True),
        ("user/*.*/x", "user/chat.read", False),
        ("user/*", "user/chat.read", False),
        ("user", "user/chat.read", False),
        ("user/.read", "user/chat.read", False),
        ("user/chat.", "user/chat.read", False),
        ("/chat.read", "user/chat.read", False),
        ("", "user/chat.read", False),
        ("example/reader", "example/reader", True),
        ("example/*", "example/reader", False),
        # A required wildcard is covered only by an equal scope.
        ("user/*.*", "user/*.read", False),
        ("user/*.*", "user/*.write", False),
        ("user/*.*", "user/chat.*", False),
        ("access/*.*", "access/x.*", False),
        ("user/*.read", "user/*.read", True),
        # A required PARTIAL wildcard (a `*` anywhere in the resource or action) is covered only by an equal scope.
        ("user/*.read", "user/*x.read", False),
        ("user/*.*", "user/chat*.read", False),
        ("user/*.*", "user/chat.re*", False),
        ("user/*.*", "user/*x.*", False),
        ("user/chat*.read", "user/chat*.read", True),
        ("*/x.y", "*/x.y", True),
        # A resource with a dot is split at the last dot; fail closed for a narrower held wildcard.
        ("user/*.*", "user/a.b.read", True),
        ("user/*.read", "user/a.b.read", True),
        ("user/a.*", "user/a.b.read", False),
        ("user/chat.*", "user/chat..read", False),
        # Look-alikes and stray whitespace cover nothing.
        ("user/\uff0a.\uff0a", "user/chat.read", False),
        ("user/*.*\n", "user/chat.read", False),
        ("user/*.*\t", "user/chat.read", False),
        ("access/*.*", "access/x.y", True),
        # user/ and system/ are interchangeable, in both directions, and nothing else is aliased.
        ("system/*.*", "user/chat.read", True),
        ("system/*.read", "user/chat.read", True),
        ("system/chat.*", "user/chat.read", True),
        ("system/chat.read", "user/chat.read", True),
        ("user/*.*", "system/chat.read", True),
        ("user/chat.read", "system/chat.read", True),
        ("system/chat.write", "user/chat.read", False),
        ("system/other.*", "user/chat.read", False),
        ("System/*.*", "user/chat.read", False),
        ("user/*.*", "System/chat.read", False),
        ("system/*.*", "system/chat.read", True),
        # A required wildcard is still covered only by an equal scope, aliased or not.
        ("system/*.*", "user/*.read", False),
        ("user/*.*", "system/*.read", False),
        # The alias never reaches admin, patient, access or a wildcard context.
        ("system/*.*", "admin/chat.read", False),
        ("system/*.*", "patient/chat.read", False),
        ("system/*.*", "access/x.*", False),
        ("*/*.*", "system/chat.read", False),
        ("admin/*.*", "system/chat.read", False),
        ("patient/*.*", "system/chat.read", False),
    ],
)
def test_scope_covers(held: str, required: str, expected: bool) -> None:
    assert scope_covers(held=held, required=required) is expected


@pytest.mark.parametrize(
    ("scopes", "required", "expected"),
    [
        (["user/*.*"], ["user/chat.read"], True),
        (["user/*.read", "access/x.*"], ["user/chat.read"], True),
        (["user/*.*"], ["user/chat.read", "user/other.read"], True),
        (["user/chat.*"], ["user/chat.read", "user/other.read"], False),
        (["user/chat.read", "user/other.read"], ["user/chat.read", "user/other.read"], True),
        (["user/*.write"], ["user/chat.read"], False),
        ([], ["user/chat.read"], False),
        (["user/*.*"], [], False),
        (["user/*.*"], [""], False),
        (["user/*.*"], ["   "], False),
        ([], [], False),
    ],
)
def test_has_reader_scopes(scopes: list[str], required: list[str], expected: bool) -> None:
    assert has_reader_scopes(scopes=scopes, required_scopes=required) is expected


def test_has_reader_scopes_ignores_non_string_held_entries() -> None:
    held: list[object] = [None, 3, "user/*.*"]

    assert has_reader_scopes(scopes=held, required_scopes=["user/chat.read"])  # type: ignore[arg-type]


def test_administrator_scopes_stay_an_exact_match() -> None:
    # Only the reader check understands wildcards: a held wildcard never satisfies an administrator scope.
    assert not has_admin_scopes(scopes=["admin/*.*"], required_scopes=["admin/chat.read"])
    assert not has_admin_scopes(scopes=["user/*.*"], required_scopes=["user/chat.read"])


# An independent statement of the rule, written as a regular expression so it shares no code with
# ``scope_covers``: ``context/resource.action`` where the context has no ``/``, the resource has no ``/``
# (it may contain dots), and the action is everything after the last dot (no dot, no slash).
_SHAPE = re.compile(r"(?P<context>[^/]+)/(?P<resource>[^/]+)\.(?P<action>[^./]+)")


def _oracle_covers(*, held: str, required: str) -> bool:
    if held == required:
        return True
    held_match, required_match = _SHAPE.fullmatch(held), _SHAPE.fullmatch(required)
    if held_match is None or required_match is None:
        return False
    aliased = {"system": "user"}
    held_context = aliased.get(held_match["context"], held_match["context"])
    required_context = aliased.get(required_match["context"], required_match["context"])
    if held_context != required_context or held_match["context"] == "*":
        return False
    if "*" in required_match["resource"] or "*" in required_match["action"]:
        return False
    return held_match["resource"] in ("*", required_match["resource"]) and held_match["action"] in (
        "*",
        required_match["action"],
    )


_CONTEXTS = ["user", "admin", "access", "patient", "*", "User", " user", "user ", "", "a.b"]
_RESOURCES = ["chat", "other", "*", "", "chat.sub", "Chat", "\uff0a", "a/b"]
_ACTIONS = ["read", "write", "*", "", "Read", "re.ad", "*\n"]
_GRID = ["/".join([c, f"{r}.{a}"]) for c, r, a in itertools.product(_CONTEXTS, _RESOURCES, _ACTIONS)]
_GRID += ["user", "user/chat", "user/chat.", "/chat.read", ".read", "user/.", "*", "*/*", "", " "]


def test_scope_covers_agrees_with_an_independent_oracle_over_a_large_grid() -> None:
    mismatches = [
        (held, required)
        for held, required in itertools.product(_GRID, _GRID)
        if scope_covers(held=held, required=required) != _oracle_covers(held=held, required=required)
    ]

    assert mismatches == []


def test_the_grid_exercises_both_outcomes_and_the_intended_wildcards() -> None:
    covered = [
        (held, required)
        for held, required in itertools.product(_GRID, _GRID)
        if held != required and scope_covers(held=held, required=required)
    ]

    assert len(covered) > 100
    assert ("user/*.*", "user/chat.read") in covered
    assert ("user/*.read", "user/chat.read") in covered
    assert ("user/chat.*", "user/chat.read") in covered


@pytest.mark.parametrize("scope", _GRID)
def test_every_scope_covers_itself(scope: str) -> None:
    assert scope_covers(held=scope, required=scope)


@pytest.mark.parametrize("held", ["other/*.*", "admin/*.*", "access/*.*", "*/*.*", "patient/*.*"])
def test_a_wildcard_from_another_context_never_covers_a_user_scope(held: str) -> None:
    assert not scope_covers(held=held, required="user/chat.read")


@pytest.mark.parametrize(
    ("held", "required", "expected"),
    [
        (["user/*.*"], ["user/skills.write"], True),
        (["user/*.write"], ["user/skills.write"], True),
        (["user/skills.write"], ["user/skills.write"], True),
        (["user/skills.*"], ["user/skills.write"], True),
        (["user/skills.read"], ["user/skills.read"], True),
        (["user/*.*"], ["user/skills.read"], True),
        (["user/*.read"], ["user/skills.write"], False),
        (["user/chat.write"], ["user/skills.write"], False),
        (["user/skills.read"], ["user/skills.write"], False),
        (["admin/*.*"], ["user/skills.write"], False),
        (["*/*.*"], ["user/skills.write"], False),
        (["patient/*.*"], ["user/skills.write"], False),
        (["user/*x.write"], ["user/skills.write"], False),
        (["user/s*.write"], ["user/skills.write"], False),
        (["User/*.*"], ["user/skills.write"], False),
        (["user/*.*"], ["user/*.write"], False),
        (["user/*.*"], ["user/skills*.write"], False),
        (["user/*.write"], ["user/*.write"], True),
        (["user/*.*"], ["user/*.*"], True),
        (["user/*.write", "user/skills.read"], ["user/skills.write", "user/skills.read"], True),
        (["user/*.write"], ["user/skills.write", "user/skills.read"], False),
        (["openid", "email"], ["openid"], True),
        (["openid"], ["email"], False),
        ([], ["user/skills.write"], False),
    ],
)
def test_scopes_satisfy_matrix(held: list[str], required: list[str], expected: bool) -> None:
    assert scopes_satisfy(held_scopes=held, required_scopes=required) is expected


@pytest.mark.parametrize(
    ("held", "required", "expected"),
    [
        (["user/*.*", "patient/*.*"], ["user/skills.write"], False),
        (["user/skills.write", "Patient/x"], ["user/skills.write"], False),
        ([" patient/x", "user/skills.write"], ["user/skills.write"], False),
        (["user/skills.write"], ["user/skills.write"], True),
        (["patient/*.*"], ["user/skills.write"], False),
        (["user/skills.write", "patient.read"], ["user/skills.write"], True),
    ],
)
def test_scopes_satisfy_deny_prefix(held: list[str], required: list[str], expected: bool) -> None:
    assert (
        scopes_satisfy(held_scopes=held, required_scopes=required, deny_scope_prefixes=[PATIENT_SCOPE_PREFIX])
        is expected
    )


@pytest.mark.parametrize(
    "required",
    [[], [""], ["  "], [None], iter(()), ["user/a.read", None], ["user/a.read", ""], ["user/a.read", "\u200b"]],
)
def test_scopes_satisfy_bad_requirement_fails_closed(required: object) -> None:
    assert scopes_satisfy(held_scopes=["user/*.*", ""], required_scopes=required) is False  # type: ignore[arg-type]


@pytest.mark.parametrize("deny", [[None], [""], ["  "], ["patient/", None], ["patient/", ""], iter([None])])
def test_scopes_satisfy_bad_deny_prefix_fails_closed(deny: object) -> None:
    assert (
        scopes_satisfy(held_scopes=["user/*.*"], required_scopes=["user/a.read"], deny_scope_prefixes=deny)  # type: ignore[arg-type]
        is False
    )


def test_scopes_satisfy_ignores_blank_and_non_string_held_entries() -> None:
    assert (
        scopes_satisfy(
            held_scopes=["", " ", None, "user/*.*"],  # type: ignore[list-item]
            required_scopes=["user/skills.write"],
            deny_scope_prefixes=["patient/"],
        )
        is True
    )


@pytest.mark.parametrize("bare", ["user/a.read", b"user/a.read", ""])
@pytest.mark.parametrize("argument", ["held_scopes", "required_scopes", "deny_scope_prefixes"])
def test_scopes_satisfy_rejects_bare_string(argument: str, bare: object) -> None:
    kwargs: dict[str, object] = {
        "held_scopes": ["user/a.read"],
        "required_scopes": ["user/a.read"],
        "deny_scope_prefixes": ["patient/"],
    }
    kwargs[argument] = bare
    with pytest.raises(TypeError, match=argument):
        scopes_satisfy(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("wrap", [list, tuple, set, frozenset, lambda v: iter(v), lambda v: (x for x in v)])
def test_scopes_satisfy_accepts_any_non_string_iterable(wrap: object) -> None:
    assert (
        scopes_satisfy(
            held_scopes=wrap(["user/a.read"]),  # type: ignore[operator]
            required_scopes=wrap(["user/a.read"]),  # type: ignore[operator]
            deny_scope_prefixes=wrap(["patient/"]),  # type: ignore[operator]
        )
        is True
    )


def test_scopes_satisfy_does_not_mutate_inputs_and_accepts_one_shot_iterables() -> None:
    held = ("user/*.*",)
    required = frozenset({"user/skills.write"})
    deny = ("patient/",)
    assert scopes_satisfy(held_scopes=held, required_scopes=required, deny_scope_prefixes=deny) is True
    assert (held, required, deny) == (("user/*.*",), frozenset({"user/skills.write"}), ("patient/",))
    assert scopes_satisfy(held_scopes=iter(held), required_scopes=iter(required), deny_scope_prefixes=iter(deny))


def test_scopes_satisfy_is_exported() -> None:
    from oidcauthlib import authorization

    assert authorization.scopes_satisfy is scopes_satisfy
    assert "scopes_satisfy" in authorization.__all__


@pytest.mark.parametrize(
    ("held", "required", "deny", "expected"),
    [
        (["system/*.*"], ["user/chat.read"], [], True),
        (["user/*.*"], ["system/chat.read"], [], True),
        (["system/*.*"], ["user/chat.read"], ["patient/"], True),
        (["patient/*.*", "system/*.*"], ["user/chat.read"], ["patient/"], False),
        (["patient/*.*", "user/*.*", "access/*.*"], ["system/chat.read"], ["patient/"], False),
        (["system/*.*"], ["admin/chat.read"], [], False),
    ],
)
def test_scopes_satisfy_treats_system_and_user_alike_and_patient_still_denies(
    held: list[str], required: list[str], deny: list[str], expected: bool
) -> None:
    assert scopes_satisfy(held_scopes=held, required_scopes=required, deny_scope_prefixes=deny) is expected


@pytest.mark.parametrize(
    ("held", "required", "expected"),
    [
        (["system/*.*"], ["user/chat.read"], True),
        (["system/chat.read"], ["user/chat.read", "user/other.read"], False),
        (["system/*.*", "user/other.read"], ["user/chat.read", "user/other.read"], True),
    ],
)
def test_has_reader_scopes_treats_system_as_user(held: list[str], required: list[str], expected: bool) -> None:
    assert has_reader_scopes(scopes=held, required_scopes=required) is expected


@pytest.mark.parametrize("held", [["system/*.*"], ["system/admin.read"], ["system/chat.read"]])
def test_system_scopes_never_satisfy_an_exact_administrator_requirement(held: list[str]) -> None:
    assert not has_admin_scopes(scopes=held, required_scopes=["user/*.*"])
    assert not has_admin_scopes(scopes=held, required_scopes=["admin/*.*"])


# --- Predicates over generated (held, required) pairs, checked against an independent reference. -------------

_HELD_POOL: list[object] = [
    "user/chat.read",
    "user/*.*",
    "system/*.read",
    "system/chat.*",
    "admin/*.*",
    "access/*.*",
    "patient/*.read",
    "Patient/x",
    " user/chat.read",
    "openid\tpatient/x.read",
    "a,Patient/x",
    "patient.read x",
    "",
    "   ",
    None,
    7,
]
_REQUIRED_POOL: list[object] = ["user/chat.read", "system/chat.read", "admin/*.*", "user/*.read", "user/other.read"]
_BLANK_REQUIRED: list[object] = ["", "  ", "​", None, 3]
_DENY_POOL: list[object] = ["patient/", " Patient/", "admin/", "user/chat"]


def _held_sets() -> list[list[object]]:
    return [
        [_HELD_POOL[i] for i in indexes]
        for size in range(4)
        for indexes in itertools.combinations(range(len(_HELD_POOL)), size)
    ]


def _required_lists() -> list[list[object]]:
    pools = [*_REQUIRED_POOL, *_BLANK_REQUIRED]
    return [[]] + [[a] for a in pools] + [[a, b] for a, b in itertools.combinations(pools, 2)]


def _reference_blank(entry: object) -> bool:
    return not isinstance(entry, str) or entry.strip() == "" or not entry.isprintable()


def _reference_reader(*, held: list[object], required: list[object]) -> bool:
    if not required or any(_reference_blank(entry) for entry in required):
        return False
    strings = [entry for entry in held if isinstance(entry, str)]
    return all(any(_oracle_covers(held=have, required=need) for have in strings) for need in required)  # type: ignore[arg-type]


def _reference_words(entry: str) -> list[str]:
    """The words of a scope string, commas read as spaces, casefolded."""
    return entry.replace(",", " ").casefold().split()


def _reference_satisfy(*, held: list[object], required: list[object], deny: list[object]) -> bool:
    if not required or any(_reference_blank(entry) for entry in [*required, *deny]):
        return False
    strings = [entry for entry in held if isinstance(entry, str) and entry.strip()]
    prefixes = [entry.strip().casefold() for entry in deny if isinstance(entry, str)]
    if any(
        have.strip().casefold().startswith(prefix) or any(word.startswith(prefix) for word in _reference_words(have))
        for have in strings
        for prefix in prefixes
    ):
        return False
    return all(any(_oracle_covers(held=have, required=need) for have in strings) for need in required)  # type: ignore[arg-type]


def test_has_reader_scopes_agrees_with_an_independent_reference_over_a_generated_grid() -> None:
    mismatches = [
        (held, required)
        for held in _held_sets()
        for required in _required_lists()
        if has_reader_scopes(scopes=held, required_scopes=required)  # type: ignore[arg-type]
        != _reference_reader(held=held, required=required)
    ]

    assert mismatches == []


@pytest.mark.parametrize(
    "deny", [[], ["patient/"], ["patient/", "admin/"], [" Patient/"], ["user/chat"], [""], [None]], ids=repr
)
def test_scopes_satisfy_agrees_with_an_independent_reference_over_a_generated_grid(deny: list[object]) -> None:
    mismatches = [
        (held, required)
        for held in _held_sets()
        for required in _required_lists()
        if scopes_satisfy(held_scopes=held, required_scopes=required, deny_scope_prefixes=deny)  # type: ignore[arg-type]
        != _reference_satisfy(held=held, required=required, deny=deny)
    ]

    assert mismatches == []


def test_the_predicate_grid_reaches_both_outcomes_for_scopes_satisfy() -> None:
    outcomes = {
        scopes_satisfy(held_scopes=held, required_scopes=required, deny_scope_prefixes=["patient/"])  # type: ignore[arg-type]
        for held in _held_sets()
        for required in _required_lists()
    }

    assert outcomes == {True, False}


def test_has_patient_scope_agrees_with_an_independent_reference_over_a_generated_grid() -> None:
    mismatches = [
        held
        for held in _held_sets()
        if has_patient_scope(scopes=held)  # type: ignore[arg-type]
        != any(
            isinstance(entry, str) and any(word.startswith("patient/") for word in _reference_words(entry))
            for entry in held
        )
    ]

    assert mismatches == []


def test_has_admin_scopes_agrees_with_an_independent_reference_over_a_generated_grid() -> None:
    def reference(held: list[object], required: list[object]) -> bool:
        if not required or any(_reference_blank(entry) for entry in required):
            return False
        strings = {entry for entry in held if isinstance(entry, str)}
        if any(word.startswith("patient/") for entry in strings for word in _reference_words(entry)):
            return False
        return set(required) <= strings

    mismatches = [
        (held, required)
        for held in _held_sets()
        for required in _required_lists()
        if has_admin_scopes(scopes=held, required_scopes=required) != reference(held, required)  # type: ignore[arg-type]
    ]

    assert mismatches == []


@pytest.mark.parametrize(
    ("held", "required"),
    [
        ("user/*.*", "user/chat.read"),
        ("system/*.*", "user/chat.read"),
        ("user/*.*", "system/chat.read"),
        ("system/chat.*", "user/chat.read"),
    ],
)
def test_scopes_satisfy_is_monotonic_adding_an_unrelated_scope_never_revokes_a_grant(held: str, required: str) -> None:
    base = scopes_satisfy(held_scopes=[held], required_scopes=[required])
    widened = scopes_satisfy(held_scopes=[held, "unrelated/thing.read", "access/*.*"], required_scopes=[required])

    assert base is True
    assert widened is True


@pytest.mark.parametrize("deny_prefix", ["patient/", " PATIENT/ "], ids=repr)
def test_a_deny_prefix_revokes_a_grant_that_would_otherwise_hold(deny_prefix: str) -> None:
    held = ["user/*.*", "Patient/x"]

    assert scopes_satisfy(held_scopes=held, required_scopes=["user/chat.read"]) is True
    assert (
        scopes_satisfy(held_scopes=held, required_scopes=["user/chat.read"], deny_scope_prefixes=[deny_prefix]) is False
    )


# --- The patient deny looks inside whitespace- and comma-separated pieces; grants do not. ------------------------

HIDDEN_PATIENT_SCOPES = [
    "openid\tpatient/x.read",
    "openid,patient/x.read",
    "openid\npatient/x.read",
    "a patient/x.read",
    "openid\u00a0patient/x.read",
    "a, patient/x.read",
    "  openid\tPATIENT/x.read  ",
    "openid,Patient/*.*",
    "patient/x.read",
]
NOT_PATIENT_SCOPES = [
    "xpatient/x.read",
    "patient.read",
    "openid,xpatient/x.read",
    "openid\tpatient.read",
    "user/patient/x",
    "",
]


@pytest.mark.parametrize("scope", HIDDEN_PATIENT_SCOPES)
def test_has_patient_scope_finds_a_patient_piece_inside_one_scope_string(scope: str) -> None:
    assert has_patient_scope(scopes=["user/chat.read", scope]) is True


@pytest.mark.parametrize("scope", NOT_PATIENT_SCOPES)
def test_has_patient_scope_ignores_lookalikes(scope: str) -> None:
    assert has_patient_scope(scopes=[scope]) is False


@pytest.mark.parametrize("scope", HIDDEN_PATIENT_SCOPES)
def test_scopes_satisfy_deny_prefix_finds_a_prefix_piece_inside_one_scope_string(scope: str) -> None:
    held = ["user/*.*", scope]

    assert scopes_satisfy(held_scopes=held, required_scopes=["user/chat.read"]) is True
    assert (
        scopes_satisfy(held_scopes=held, required_scopes=["user/chat.read"], deny_scope_prefixes=["patient/"]) is False
    )


@pytest.mark.parametrize("scope", NOT_PATIENT_SCOPES[:-1])
def test_scopes_satisfy_deny_prefix_ignores_lookalikes(scope: str) -> None:
    held = ["user/*.*", scope]

    assert (
        scopes_satisfy(held_scopes=held, required_scopes=["user/chat.read"], deny_scope_prefixes=["patient/"]) is True
    )


@pytest.mark.parametrize("scope", HIDDEN_PATIENT_SCOPES)
def test_has_admin_scopes_is_false_when_a_patient_piece_is_hidden_in_a_scope_string(scope: str) -> None:
    assert has_admin_scopes(scopes=["example/admin"], required_scopes=["example/admin"]) is True
    assert has_admin_scopes(scopes=["example/admin", scope], required_scopes=["example/admin"]) is False


@pytest.mark.parametrize("scope", NOT_PATIENT_SCOPES[:-1])
def test_has_admin_scopes_ignores_patient_lookalikes(scope: str) -> None:
    assert has_admin_scopes(scopes=["example/admin", scope], required_scopes=["example/admin"]) is True


@pytest.mark.parametrize("held", ["openid\tuser/chat.read", "openid,user/chat.read", "user/chat.read,"])
def test_grant_matching_does_not_look_inside_pieces(held: str) -> None:
    assert scopes_satisfy(held_scopes=[held], required_scopes=["user/chat.read"]) is False
    assert has_reader_scopes(scopes=[held], required_scopes=["user/chat.read"]) is False

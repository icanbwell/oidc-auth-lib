import pytest

from oidcauthlib.authorization.scopes import (
    PATIENT_SCOPE_PREFIX,
    has_admin_scopes,
    has_blank_scope,
    has_patient_scope,
    has_reader_scopes,
    normalize_scope,
    scope_covers,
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

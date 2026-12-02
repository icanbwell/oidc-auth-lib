import pytest

from oidcauthlib.authorization.admin_access import (
    AdminAccess,
    AdminTier,
    DenialReason,
    resolve_admin_access,
)
from oidcauthlib.authorization.client_slugs import ClientSlugResolver

CLIENTS = ClientSlugResolver.from_client_keys(
    clients={
        "SyntheticOne": "synthetic-key-1",
        "SyntheticTwo": "synthetic-key-2",
        "Dup": "synthetic-key-3",
        "dup": "synthetic-key-4",
    }
)
ADMIN = ["example/admin"]
READER = ["example/reader"]


def _resolve(
    *, scopes: list[str], allow_all_tenants: bool = False, reader_scopes: list[str] | None = None
) -> AdminAccess:
    return resolve_admin_access(
        scopes=scopes,
        admin_scopes=ADMIN,
        reader_scopes=READER if reader_scopes is None else reader_scopes,
        clients=CLIENTS,
        allow_all_tenants=allow_all_tenants,
    )


@pytest.mark.parametrize(
    ("scopes", "allow_all", "tier", "keys", "reason"),
    [
        (["patient/x", "example/admin"], False, None, frozenset(), DenialReason.PATIENT_SCOPE),
        (
            ["Patient/x", "example/reader", "access/syntheticone.*"],
            False,
            None,
            frozenset(),
            DenialReason.PATIENT_SCOPE,
        ),
        (["example/admin", "example/reader"], False, AdminTier.ADMIN, None, None),
        (["example/admin"], False, AdminTier.ADMIN, None, None),
        (["example/reader"], False, None, frozenset(), DenialReason.NO_ACCESS_SCOPE),
        (["example/reader", "access/unknown.*"], False, None, frozenset(), DenialReason.UNMAPPED_ACCESS_SCOPE),
        (["example/reader", "access/dup.*"], False, None, frozenset(), DenialReason.UNMAPPED_ACCESS_SCOPE),
        (["example/reader", "access/*.*"], True, AdminTier.READER, CLIENTS.all_keys, None),
        (["example/reader", "access/*.*"], False, None, frozenset(), DenialReason.UNMAPPED_ACCESS_SCOPE),
        (["example/other", "access/syntheticone.*"], False, None, frozenset(), DenialReason.NOT_A_READER),
        (["access/syntheticone.*"], False, None, frozenset(), DenialReason.NOT_A_READER),
        (["example/reader", "access/syntheticone.*"], False, AdminTier.READER, frozenset({"synthetic-key-1"}), None),
        (["example/reader", "access/SyntheticOne.*"], False, AdminTier.READER, frozenset({"synthetic-key-1"}), None),
        (["example/reader", "Access/SyntheticOne.*"], False, None, frozenset(), DenialReason.NO_ACCESS_SCOPE),
        (["example/reader", "ACCESS/SYNTHETICONE.*"], False, None, frozenset(), DenialReason.NO_ACCESS_SCOPE),
        (
            ["example/reader", "access/syntheticone.*", "access/synthetictwo.*"],
            False,
            AdminTier.READER,
            frozenset({"synthetic-key-1", "synthetic-key-2"}),
            None,
        ),
        (
            ["example/reader", "access/syntheticone.read"],
            False,
            AdminTier.READER,
            frozenset({"synthetic-key-1"}),
            None,
        ),
        (["example/reader", "access/*.read"], True, AdminTier.READER, CLIENTS.all_keys, None),
        (["example/reader", "access/*.read"], False, None, frozenset(), DenialReason.UNMAPPED_ACCESS_SCOPE),
        (["example/reader", "access/syntheticone.write"], False, None, frozenset(), DenialReason.NO_ACCESS_SCOPE),
        (["example/reader", "access/syntheticone.rs"], False, None, frozenset(), DenialReason.NO_ACCESS_SCOPE),
        ([], False, None, frozenset(), DenialReason.NOT_A_READER),
    ],
)
def test_resolve_admin_access(
    scopes: list[str],
    allow_all: bool,
    tier: AdminTier | None,
    keys: frozenset[str] | None,
    reason: DenialReason | None,
) -> None:
    access = _resolve(scopes=scopes, allow_all_tenants=allow_all)
    assert access.tier is tier
    assert access.allowed_client_keys == keys
    assert access.denial_reason == reason


def test_empty_reader_scopes_deny_readers() -> None:
    access = _resolve(scopes=["access/syntheticone.*"], reader_scopes=[])
    assert access.tier is None
    assert access.denial_reason is DenialReason.NOT_A_READER


def test_wildcard_with_no_clients_is_denied() -> None:
    empty = ClientSlugResolver.from_client_keys(clients={})
    access = resolve_admin_access(
        scopes=["example/reader", "access/*.*"],
        admin_scopes=ADMIN,
        reader_scopes=READER,
        clients=empty,
        allow_all_tenants=True,
    )
    assert access.tier is None
    assert access.denial_reason is DenialReason.UNMAPPED_ACCESS_SCOPE


def test_empty_admin_scopes_admit_nobody_as_admin() -> None:
    access = resolve_admin_access(
        scopes=["example/admin"],
        admin_scopes=[],
        reader_scopes=READER,
        clients=CLIENTS,
        allow_all_tenants=False,
    )
    assert access.tier is None


def test_denied_access_has_empty_allowed_set() -> None:
    for scopes in (["patient/x"], ["example/reader"], ["example/reader", "access/none.*"], []):
        access = _resolve(scopes=scopes)
        assert access.tier is None
        assert access.allowed_client_keys == frozenset()
        assert access.allowed_client_keys is not None


def test_denial_reason_values_are_stable_strings() -> None:
    assert [reason.value for reason in DenialReason] == [
        "patient_scope",
        "not_a_reader",
        "no_access_scope",
        "unmapped_access_scope",
    ]


def test_constructors_build_valid_values() -> None:
    assert AdminAccess.admin().allowed_client_keys is None
    reader = AdminAccess.reader(allowed_client_keys=frozenset({"k"}))
    assert reader.tier is AdminTier.READER
    denied = AdminAccess.denied(reason=DenialReason.NOT_A_READER)
    assert denied.allowed_client_keys == frozenset()


@pytest.mark.parametrize(
    ("tier", "keys", "reason"),
    [
        (AdminTier.READER, None, None),
        (AdminTier.READER, frozenset(), None),
        (None, frozenset(), None),
        (None, None, DenialReason.NOT_A_READER),
        (None, frozenset({"k"}), DenialReason.NOT_A_READER),
        (AdminTier.ADMIN, frozenset(), None),
        (AdminTier.ADMIN, frozenset({"k"}), None),
    ],
)
def test_admin_access_invariants(
    tier: AdminTier | None, keys: frozenset[str] | None, reason: DenialReason | None
) -> None:
    with pytest.raises(ValueError):
        AdminAccess(tier=tier, allowed_client_keys=keys, denial_reason=reason)


@pytest.mark.parametrize(
    ("admin_scopes", "reader_scopes", "held", "reason"),
    [
        ([""], READER, ["openid", "", "profile"], DenialReason.NOT_A_READER),
        (ADMIN, [""], ["openid", "", "access/syntheticone.*"], DenialReason.NOT_A_READER),
        (ADMIN, ["example/reader", " "], ["example/reader", " ", "access/syntheticone.*"], DenialReason.NOT_A_READER),
    ],
)
def test_a_blank_required_scope_never_grants_a_tier(
    admin_scopes: list[str], reader_scopes: list[str], held: list[str], reason: DenialReason
) -> None:
    access = resolve_admin_access(
        scopes=held,
        admin_scopes=admin_scopes,
        reader_scopes=reader_scopes,
        clients=CLIENTS,
        allow_all_tenants=False,
    )

    assert access == AdminAccess.denied(reason=reason)


def test_non_string_scopes_are_ignored_instead_of_raising() -> None:
    access = _resolve(scopes=["example/reader", 5, None, "access/syntheticone.*"])  # type: ignore[list-item]  # deliberately off-type input
    assert access == AdminAccess.reader(allowed_client_keys=frozenset({"synthetic-key-1"}))


def test_a_mutable_key_set_is_frozen_and_cannot_widen_the_decision() -> None:
    keys = {"synthetic-key-1"}
    access = AdminAccess(tier=AdminTier.READER, allowed_client_keys=keys, denial_reason=None)  # type: ignore[arg-type]  # deliberately off-type input
    keys.add("synthetic-key-2")

    assert access.allowed_client_keys == frozenset({"synthetic-key-1"})
    assert isinstance(access.allowed_client_keys, frozenset)


def test_client_keys_do_not_appear_in_repr() -> None:
    access = AdminAccess.reader(allowed_client_keys=frozenset({"synthetic-key-1"}))

    assert "synthetic-key-1" not in repr(access)
    assert "synthetic-key-1" not in str(access)


def test_wildcard_selects_every_client_including_one_whose_slug_is_ambiguous() -> None:
    access = _resolve(scopes=["example/reader", "access/*.*"], allow_all_tenants=True)

    assert access.allowed_client_keys == CLIENTS.all_keys
    assert {"synthetic-key-3", "synthetic-key-4"} <= (access.allowed_client_keys or frozenset())
    assert CLIENTS.keys_for(slug="dup") == frozenset()


@pytest.mark.parametrize("keys", ["key-1", b"key-1"])
def test_a_bare_string_is_refused_instead_of_becoming_a_set_of_characters(keys: str | bytes) -> None:
    with pytest.raises(TypeError):
        AdminAccess.reader(allowed_client_keys=keys)  # type: ignore[arg-type]  # deliberately off-type input


def test_an_invisible_character_requirement_never_grants_a_tier() -> None:
    access = resolve_admin_access(
        scopes=["\u200b", "access/syntheticone.*"],
        admin_scopes=["\u200b"],
        reader_scopes=["\u200b"],
        clients=CLIENTS,
        allow_all_tenants=False,
    )

    assert access == AdminAccess.denied(reason=DenialReason.NOT_A_READER)


@pytest.mark.parametrize(
    ("admin_scopes", "reader_scopes", "expected"),
    [
        # A malformed admin requirement can never grant admin; a caller that holds the reader scopes stays a reader.
        ([None], READER, AdminAccess.reader(allowed_client_keys=frozenset({"synthetic-key-1"}))),
        ([5], READER, AdminAccess.reader(allowed_client_keys=frozenset({"synthetic-key-1"}))),
        (ADMIN, [None], AdminAccess.denied(reason=DenialReason.NOT_A_READER)),
        (ADMIN, [5], AdminAccess.denied(reason=DenialReason.NOT_A_READER)),
        ([None], [None], AdminAccess.denied(reason=DenialReason.NOT_A_READER)),
    ],
)
def test_a_non_string_requirement_entry_never_grants_a_tier_and_never_raises(
    admin_scopes: list[object], reader_scopes: list[object], expected: AdminAccess
) -> None:
    access = resolve_admin_access(
        scopes=["example/reader", "access/syntheticone.*"],
        admin_scopes=admin_scopes,  # type: ignore[arg-type]  # deliberately off-type input
        reader_scopes=reader_scopes,  # type: ignore[arg-type]  # deliberately off-type input
        clients=CLIENTS,
        allow_all_tenants=False,
    )

    assert access == expected
    assert access.tier is not AdminTier.ADMIN


def test_ignored_non_string_held_scopes_are_counted_in_one_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING"):
        _resolve(scopes=["example/reader", 5, None, "access/syntheticone.*"])  # type: ignore[list-item]  # deliberately off-type input

    assert [record.getMessage() for record in caplog.records] == ["Ignored 2 held scope entries that are not strings"]


def test_no_warning_when_every_held_scope_is_a_string(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING"):
        _resolve(scopes=["example/reader", "access/syntheticone.*"])

    assert caplog.records == []


def test_one_shot_iterator_requirements_never_grant_a_tier() -> None:
    admin_from_empty = resolve_admin_access(
        scopes=["other"],
        admin_scopes=iter(()),  # type: ignore[arg-type]  # deliberately off-type input
        reader_scopes=READER,
        clients=CLIENTS,
        allow_all_tenants=False,
    )
    reader_from_empty = resolve_admin_access(
        scopes=["other", "access/syntheticone.*"],
        admin_scopes=ADMIN,
        reader_scopes=iter(()),  # type: ignore[arg-type]  # deliberately off-type input
        clients=CLIENTS,
        allow_all_tenants=False,
    )
    reader_from_generator = resolve_admin_access(
        scopes=["example/reader", "access/syntheticone.*"],
        admin_scopes=ADMIN,
        reader_scopes=(scope for scope in READER),  # type: ignore[arg-type]  # deliberately off-type input
        clients=CLIENTS,
        allow_all_tenants=False,
    )

    assert admin_from_empty == AdminAccess.denied(reason=DenialReason.NOT_A_READER)
    assert reader_from_empty == AdminAccess.denied(reason=DenialReason.NOT_A_READER)
    assert reader_from_generator == AdminAccess.reader(allowed_client_keys=frozenset({"synthetic-key-1"}))


@pytest.mark.parametrize(
    ("tier", "keys", "reason"),
    [
        ("reader", None, None),
        ("reader", frozenset(), None),
        ("admin", frozenset({"synthetic-key-1"}), None),
        ("admn", None, None),
        (5, None, None),
        (AdminTier.ADMIN, None, DenialReason.NOT_A_READER),
        (AdminTier.READER, frozenset({"synthetic-key-1"}), DenialReason.PATIENT_SCOPE),
    ],
)
def test_access_with_an_inconsistent_or_unknown_tier_is_refused(
    tier: object, keys: frozenset[str] | None, reason: DenialReason | None
) -> None:
    with pytest.raises(ValueError):
        AdminAccess(tier=tier, allowed_client_keys=keys, denial_reason=reason)  # type: ignore[arg-type]  # deliberately off-type input


@pytest.mark.parametrize(("tier", "expected"), [("admin", AdminTier.ADMIN), ("reader", AdminTier.READER)])
def test_a_plain_string_tier_is_coerced_to_the_enum(tier: str, expected: AdminTier) -> None:
    keys = None if expected is AdminTier.ADMIN else frozenset({"synthetic-key-1"})

    access = AdminAccess(tier=tier, allowed_client_keys=keys, denial_reason=None)  # type: ignore[arg-type]  # deliberately off-type input

    assert access.tier is expected


def test_the_all_tenants_grant_is_logged_once_with_a_count_only(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("INFO"):
        access = _resolve(scopes=["example/reader", "access/*.*"], allow_all_tenants=True)

    assert access.tier is AdminTier.READER
    assert [record.getMessage() for record in caplog.records] == [
        f"Granted reader access to all {len(CLIENTS.all_keys)} clients through the all-tenants scope"
    ]


@pytest.mark.parametrize(
    ("scopes", "allow_all_tenants"),
    [
        (["example/reader", "access/*.*"], False),
        (["example/reader", "access/syntheticone.*"], True),
    ],
)
def test_no_all_tenants_log_when_the_wildcard_grant_is_not_used(
    scopes: list[str], allow_all_tenants: bool, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level("INFO"):
        _resolve(scopes=scopes, allow_all_tenants=allow_all_tenants)

    assert caplog.records == []


CHAT_READ = ["user/chat.read"]


@pytest.mark.parametrize(
    ("scopes", "tier", "keys", "reason"),
    [
        (["user/chat.read", "access/syntheticone.*"], AdminTier.READER, frozenset({"synthetic-key-1"}), None),
        (["user/*.*", "access/syntheticone.*"], AdminTier.READER, frozenset({"synthetic-key-1"}), None),
        (["user/*.read", "access/syntheticone.*"], AdminTier.READER, frozenset({"synthetic-key-1"}), None),
        (["user/chat.*", "access/syntheticone.*"], AdminTier.READER, frozenset({"synthetic-key-1"}), None),
        (["user/*.*"], None, frozenset(), DenialReason.NO_ACCESS_SCOPE),
        (["user/*.write", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["user/other.read", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["User/*.*", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        ([" user/*.*", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["*/*.*", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["access/*.*", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["patient/*.*", "user/*.*", "access/syntheticone.*"], None, frozenset(), DenialReason.PATIENT_SCOPE),
        (["patient/x", "user/chat.read", "access/syntheticone.*"], None, frozenset(), DenialReason.PATIENT_SCOPE),
        (["example/admin", "user/*.*", "access/syntheticone.*"], AdminTier.ADMIN, None, None),
    ],
)
def test_a_held_wildcard_satisfies_the_reader_scope(
    scopes: list[str], tier: AdminTier | None, keys: frozenset[str] | None, reason: DenialReason | None
) -> None:
    access = _resolve(scopes=scopes, reader_scopes=CHAT_READ)

    assert access.tier is tier
    assert access.allowed_client_keys == keys
    assert access.denial_reason == reason


@pytest.mark.parametrize(
    ("required", "tier"),
    [
        (["user/*.read"], None),
        (["user/chat.*"], None),
        (["user/*x.read"], None),
        (["user/chat*.read"], None),
    ],
)
def test_a_broader_held_wildcard_does_not_satisfy_a_different_wildcard_requirement(
    required: list[str], tier: AdminTier | None
) -> None:
    access = _resolve(scopes=["user/*.*", "access/syntheticone.*"], reader_scopes=required)

    assert access.tier is tier


def test_an_equal_wildcard_requirement_is_still_satisfied_exactly() -> None:
    # An equal scope matches by equality; validate_reader_configuration refuses such a config at startup.
    access = _resolve(scopes=["user/*.*", "access/syntheticone.*"], reader_scopes=["user/*.*"])

    assert access.tier is AdminTier.READER


def test_a_held_wildcard_does_not_select_every_client_without_the_all_tenants_flag() -> None:
    access = _resolve(scopes=["user/*.*", "access/*.*"], reader_scopes=CHAT_READ)

    assert access.tier is None
    assert access.denial_reason == DenialReason.UNMAPPED_ACCESS_SCOPE


def test_a_held_wildcard_with_the_all_tenants_flag_selects_every_client() -> None:
    access = _resolve(scopes=["user/*.*", "access/*.*"], reader_scopes=CHAT_READ, allow_all_tenants=True)

    assert access.tier is AdminTier.READER
    assert access.allowed_client_keys == CLIENTS.all_keys


ADMIN_REQUIREMENT = ["admin/*.*"]
READER_REQUIREMENT = ["user/chat.read"]


def _resolve_representative(*, scopes: list[str], allow_all_tenants: bool = False) -> AdminAccess:
    """A representative scope configuration: one administrator scope set and one reader scope set."""
    return resolve_admin_access(
        scopes=scopes,
        admin_scopes=ADMIN_REQUIREMENT,
        reader_scopes=READER_REQUIREMENT,
        clients=CLIENTS,
        allow_all_tenants=allow_all_tenants,
    )


ONE = frozenset({"synthetic-key-1"})
TWO = frozenset({"synthetic-key-2"})


@pytest.mark.parametrize(
    ("scopes", "tier", "keys", "reason"),
    [
        # Reader by the exact scope or by a covering wildcard, limited to the client the access scope names.
        (["user/chat.read", "access/syntheticone.*"], AdminTier.READER, ONE, None),
        (["user/*.*", "access/syntheticone.*"], AdminTier.READER, ONE, None),
        (["user/*.read", "access/synthetictwo.*"], AdminTier.READER, TWO, None),
        (["user/chat.*", "access/syntheticone.*", "access/synthetictwo.*"], AdminTier.READER, ONE | TWO, None),
        # The wildcard alone never selects a tenant, and a tenant scope alone never makes a reader.
        (["user/*.*"], None, frozenset(), DenialReason.NO_ACCESS_SCOPE),
        (["access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["access/*.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["user/*.*", "access/unknown.*"], None, frozenset(), DenialReason.UNMAPPED_ACCESS_SCOPE),
        (["user/*.*", "access/*.*"], None, frozenset(), DenialReason.UNMAPPED_ACCESS_SCOPE),
        # A wildcard from any other context, a narrower action or another resource is not a reader scope.
        (["admin/chat.*", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["system/*.*", "access/syntheticone.*"], AdminTier.READER, ONE, None),
        (["system/chat.read", "access/syntheticone.*"], AdminTier.READER, ONE, None),
        (["system/other.*", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["System/*.*", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["fhir/*.*", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["*/*.*", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["user/*.write", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["user/other.*", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        # Case and padding are never folded.
        (["USER/*.*", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        ([" user/*.*", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["user/*.* ", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        (["User/chat.read", "access/syntheticone.*"], None, frozenset(), DenialReason.NOT_A_READER),
        # A wildcard never makes an administrator: only the exact administrator scope does.
        (["user/*.*", "access/*.*", "system/*.*"], None, frozenset(), DenialReason.UNMAPPED_ACCESS_SCOPE),
        (["admin/chat.read"], None, frozenset(), DenialReason.NOT_A_READER),
        (["admin/*.*"], AdminTier.ADMIN, None, None),
        (["admin/*.*", "user/*.*", "access/syntheticone.*"], AdminTier.ADMIN, None, None),
    ],
)
def test_the_representative_scope_configuration(
    scopes: list[str], tier: AdminTier | None, keys: frozenset[str] | None, reason: DenialReason | None
) -> None:
    access = _resolve_representative(scopes=scopes)

    assert access.tier is tier
    assert access.allowed_client_keys == keys
    assert access.denial_reason == reason


@pytest.mark.parametrize(
    "patient_scope",
    ["patient/*.*", "patient/Observation.read", "Patient/x", "PATIENT/*.read", " patient/x", "patient/*.* "],
)
@pytest.mark.parametrize(
    "other_scopes",
    [
        ["admin/*.*"],
        ["user/*.*", "access/syntheticone.*"],
        ["user/chat.read", "access/syntheticone.*"],
        ["user/*.read", "access/*.*"],
        ["admin/*.*", "user/*.*", "access/*.*", "system/*.*"],
        [],
    ],
)
@pytest.mark.parametrize("allow_all_tenants", [False, True])
def test_a_patient_scope_denies_every_tier_whatever_else_is_held(
    patient_scope: str, other_scopes: list[str], allow_all_tenants: bool
) -> None:
    access = _resolve_representative(scopes=[*other_scopes, patient_scope], allow_all_tenants=allow_all_tenants)

    assert access.tier is None
    assert access.allowed_client_keys == frozenset()
    assert access.denial_reason == DenialReason.PATIENT_SCOPE


@pytest.mark.parametrize("held", ["user/chat.read", "user/*.*", "user/*.read", "user/chat.*"])
def test_reader_status_survives_unrelated_extra_scopes_but_not_a_patient_scope(held: str) -> None:
    base = [held, "access/syntheticone.*"]

    with_noise = _resolve_representative(scopes=[*base, "openid", "profile", "email", "groups", "x/y.z"])
    with_patient = _resolve_representative(scopes=[*base, "patient/*.*"])

    assert with_noise.tier is AdminTier.READER and with_noise.allowed_client_keys == ONE
    assert with_patient.tier is None and with_patient.denial_reason == DenialReason.PATIENT_SCOPE


@pytest.mark.parametrize(
    ("scopes", "tier"),
    [
        (["user/*.*", "access/syntheticone.*"], AdminTier.READER),
        (["user/chat.*", "access/syntheticone.*"], None),
        (["user/chat.read", "user/other.*", "access/syntheticone.*"], AdminTier.READER),
        (["user/chat.read", "access/syntheticone.*"], None),
        (["user/other.read", "user/chat.read", "access/syntheticone.*"], AdminTier.READER),
    ],
)
def test_every_required_reader_scope_must_be_covered(scopes: list[str], tier: AdminTier | None) -> None:
    access = resolve_admin_access(
        scopes=scopes,
        admin_scopes=ADMIN_REQUIREMENT,
        reader_scopes=["user/chat.read", "user/other.read"],
        clients=CLIENTS,
        allow_all_tenants=False,
    )

    assert access.tier is tier


def test_a_generator_of_reader_scopes_is_read_once_and_still_decided_correctly() -> None:
    access = resolve_admin_access(
        scopes=["user/*.*", "access/syntheticone.*"],
        admin_scopes=ADMIN_REQUIREMENT,
        reader_scopes=(scope for scope in ["user/chat.read"]),  # type: ignore[arg-type]  # one-shot input
        clients=CLIENTS,
        allow_all_tenants=False,
    )

    assert access.tier is AdminTier.READER
    assert access.allowed_client_keys == ONE


def test_a_wildcard_requirement_is_never_satisfied_by_a_broader_wildcard_even_with_a_tenant() -> None:
    access = resolve_admin_access(
        scopes=["user/*.*", "access/syntheticone.*"],
        admin_scopes=ADMIN_REQUIREMENT,
        reader_scopes=["user/*.read"],
        clients=CLIENTS,
        allow_all_tenants=False,
    )

    assert access.tier is None
    assert access.denial_reason == DenialReason.NOT_A_READER


def test_a_wildcard_reader_never_gets_the_all_tenants_grant_without_the_flag() -> None:
    without_flag = _resolve_representative(scopes=["user/*.*", "access/*.*"])
    with_flag = _resolve_representative(scopes=["user/*.*", "access/*.*"], allow_all_tenants=True)

    assert without_flag.tier is None
    assert with_flag.tier is AdminTier.READER and with_flag.allowed_client_keys == CLIENTS.all_keys


ALL_KEYS = CLIENTS.all_keys
USER_AND_ACCESS_WILDCARDS = ["user/*.*", "access/*.*"]
PATIENT_APP = ["patient/*.*", "user/*.*", "access/*.*"]


def _resolve_default_flag(*, scopes: list[str]) -> AdminAccess:
    """The call a service makes when it does not pass ``allow_all_tenants`` at all."""
    return resolve_admin_access(
        scopes=scopes, admin_scopes=ADMIN_REQUIREMENT, reader_scopes=READER_REQUIREMENT, clients=CLIENTS
    )


@pytest.mark.parametrize(
    "scopes",
    [
        USER_AND_ACCESS_WILDCARDS,
        ["system/*.*", "access/*.*"],
        ["system/chat.read", "access/*.*"],
        ["user/chat.read", "access/*.*"],
        ["user/*.*", "access/*.*", "access/syntheticone.*"],
    ],
)
def test_access_wildcard_selects_every_client_by_default(scopes: list[str]) -> None:
    access = _resolve_default_flag(scopes=scopes)

    assert access.tier is AdminTier.READER
    assert access.allowed_client_keys == ALL_KEYS


@pytest.mark.parametrize(
    "scopes", [USER_AND_ACCESS_WILDCARDS, ["system/*.*", "access/*.*"], ["user/chat.read", "access/*.*"]]
)
def test_an_explicit_false_keeps_the_all_tenants_scope_selecting_nothing(scopes: list[str]) -> None:
    access = _resolve_representative(scopes=scopes, allow_all_tenants=False)

    assert access.tier is None
    assert access.denial_reason is DenialReason.UNMAPPED_ACCESS_SCOPE
    assert access.allowed_client_keys == frozenset()


@pytest.mark.parametrize("allow_all_tenants", [False, True])
def test_a_named_tenant_scope_is_a_union_unchanged_by_the_flag(allow_all_tenants: bool) -> None:
    access = _resolve_representative(
        scopes=["system/*.*", "access/syntheticone.*", "access/synthetictwo.*"], allow_all_tenants=allow_all_tenants
    )

    assert access.tier is AdminTier.READER
    assert access.allowed_client_keys == ONE | TWO


@pytest.mark.parametrize("scopes", [["system/*.*", "access/syntheticone.*"], ["access/*.*"], ["system/*.*"]])
def test_system_scopes_never_make_an_administrator(scopes: list[str]) -> None:
    for flag in (False, True):
        assert _resolve_representative(scopes=scopes, allow_all_tenants=flag).tier is not AdminTier.ADMIN


@pytest.mark.parametrize("flag", [False, True, None])
@pytest.mark.parametrize(
    "scopes",
    [
        PATIENT_APP,
        ["patient/Observation.read", *USER_AND_ACCESS_WILDCARDS],
        ["patient/*.*", "system/*.*", "access/*.*"],
        ["patient/*.*", "system/chat.read", "access/syntheticone.*"],
        ["patient/*.*", "admin/*.*", "system/*.*", "access/*.*"],
    ],
)
def test_patient_scope_still_denies_before_user_system_and_access_scopes(scopes: list[str], flag: bool | None) -> None:
    access = (
        _resolve_default_flag(scopes=scopes)
        if flag is None
        else _resolve_representative(scopes=scopes, allow_all_tenants=flag)
    )

    assert access.tier is None
    assert access.denial_reason is DenialReason.PATIENT_SCOPE
    assert access.allowed_client_keys == frozenset()


# --- Hostile access scopes never select a tenant, and never the wildcard. -----------------------------------------

SLUG_LESS_ACCESS_SCOPES = [
    "access/\t*.*",
    "access/\t*.read",
    "access/ *.*",
    "access/* .*",
    "access/\tsyntheticone.read",
    "access/synthetic one.read",
    "access/syntheticone\n.read",
    "access/\u00a0syntheticone.*",
    "access/synthetic\u200bone.*",
    "access/\uff0a.\uff0a",
    "access/.*",
    "access/syntheticone.READ",
]
DOTTED_SLUG_ACCESS_SCOPES = ["access/*.*.read", "access/*.*.*", "access/syntheticone.read.read"]


@pytest.mark.parametrize("allow_all_tenants", [False, True])
@pytest.mark.parametrize("hostile", SLUG_LESS_ACCESS_SCOPES)
def test_a_hostile_access_scope_selects_no_tenant_even_with_the_all_tenants_flag(
    hostile: str, allow_all_tenants: bool
) -> None:
    access = _resolve_representative(scopes=["user/chat.read", hostile], allow_all_tenants=allow_all_tenants)

    assert access.tier is None
    assert access.denial_reason is DenialReason.NO_ACCESS_SCOPE
    assert access.allowed_client_keys == frozenset()


@pytest.mark.parametrize("allow_all_tenants", [False, True])
@pytest.mark.parametrize("hostile", DOTTED_SLUG_ACCESS_SCOPES)
def test_a_doubled_suffix_access_scope_selects_no_tenant_even_with_the_all_tenants_flag(
    hostile: str, allow_all_tenants: bool
) -> None:
    access = _resolve_representative(scopes=["user/chat.read", hostile], allow_all_tenants=allow_all_tenants)

    assert access.tier is None
    assert access.denial_reason is DenialReason.UNMAPPED_ACCESS_SCOPE
    assert access.allowed_client_keys == frozenset()


@pytest.mark.parametrize("hostile", [*SLUG_LESS_ACCESS_SCOPES, *DOTTED_SLUG_ACCESS_SCOPES])
def test_a_hostile_access_scope_next_to_a_clean_one_adds_nothing_to_the_selection(hostile: str) -> None:
    access = _resolve_representative(
        scopes=["user/chat.read", "access/syntheticone.*", hostile], allow_all_tenants=True
    )

    assert access.tier is AdminTier.READER
    assert access.allowed_client_keys == ONE


# --- A patient scope hidden inside one scope string still denies. -------------------------------------------------

HIDDEN_PATIENT_SCOPES = [
    "openid\tpatient/x.read",
    "openid,patient/x.read",
    "openid\npatient/x.read",
    "a patient/x.read",
    "  openid\tPATIENT/x.read  ",
    "openid,Patient/*.*",
]
PATIENT_LOOKALIKES = ["xpatient/x.read", "patient.read", "openid,xpatient/x.read", "openid\tpatient.read"]


@pytest.mark.parametrize("allow_all_tenants", [False, True])
@pytest.mark.parametrize("hidden", HIDDEN_PATIENT_SCOPES)
@pytest.mark.parametrize(
    "others",
    [["admin/*.*"], ["user/chat.read", "access/syntheticone.*"], ["user/*.*", "access/*.*"]],
    ids=["administrator", "reader", "all-tenants-reader"],
)
def test_a_hidden_patient_piece_denies_every_tier(others: list[str], hidden: str, allow_all_tenants: bool) -> None:
    access = _resolve_representative(scopes=[*others, hidden], allow_all_tenants=allow_all_tenants)

    assert access.tier is None
    assert access.denial_reason is DenialReason.PATIENT_SCOPE
    assert access.allowed_client_keys == frozenset()


@pytest.mark.parametrize("lookalike", PATIENT_LOOKALIKES)
def test_a_patient_lookalike_does_not_deny(lookalike: str) -> None:
    admin = _resolve_representative(scopes=["admin/*.*", lookalike])
    reader = _resolve_representative(scopes=["user/chat.read", "access/syntheticone.*", lookalike])

    assert admin.tier is AdminTier.ADMIN
    assert reader.tier is AdminTier.READER

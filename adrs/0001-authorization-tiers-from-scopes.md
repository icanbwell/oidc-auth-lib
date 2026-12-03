# 0001. Administrator and tenant-reader tiers from OAuth scopes

- Status: superseded by [ADR 0002](0002-resource-action-access-check.md) (resource-and-action access check; the administrator and reader tiers, `resolve_admin_access`, `AdminAccess`, `DenialReason`, `has_admin_scopes` and `validate_reader_configuration` described below are removed in 4.0.0). The text below is kept as history and describes releases up to 3.5.0. It was: proposed. No Tech Design Review is required, decided by Imran Qureshi (BAI-1945). Scope: this package moves scope-to-tier logic that services already run into one shared, tested place. It adds no service, datastore, event, FHIR resource usage or client-facing API, and it changes no existing behavior, with two exceptions. The BAI-2105 amendment below changes reader-tier outcomes (a held `user/*.*`, `user/*.read` or `user/chat.*` now satisfies a required `user/chat.read`, and any reader scope containing `*` is refused at startup). The BAI-2168 amendment below changes behavior too: `allow_all_tenants` defaults to `True`; `user/` and `system/` are interchangeable for reader scopes; `access/<slug>.read` selects tenants like `access/<slug>.*`; slugs with padding or non-printing characters select nothing; `OidcUserInfoManager` splits scope claims on the space character only (and its cache version moves to 2); and the `patient/` deny also looks inside whitespace- and comma-separated pieces. The BAI-2105 amendment is an owner decision (Imran Qureshi, 2026-12-01); the BAI-2168 amendment is an owner decision recorded below. The owner's position is that it is not a new pattern: the FHIR server already treats `user/*.*` and `user/*.read` as covering scopes (security guide section 5.1, implemented in `evaluateResourceTypeScopeMatch` in `src/operations/security/scopesValidator.js`), so a Tech Design Review for a pattern new to the org does not apply. No design review and no EA waiver is recorded for either amendment, and none is claimed. No EA review was held and no EA approval is claimed. A change beyond that scope needs its own review. The scope convention it builds on is documented in the [FHIR server security guide](https://github.com/icanbwell/fhir-server/blob/main/readme/security.md), section 5.
- Ticket: BAI-1945. Amendment BAI-2168 (fhir-server scope pattern: `system/` alias, `access/*.*` all tenants by default): owner decision, Imran Qureshi, 2026-12-02. The owner decided that no Tech Design Review is needed for it, because the FHIR server already implements this scope behavior; no EA waiver is recorded for it, and none is claimed.

## Context and problem statement

Services that verify tokens with this library each carry their own copy of the logic that turns a caller's
merged scopes into an authorization tier. The copies drift, and the failure that matters is a denial that is
read as "all tenants". The scope convention itself (`access/<access code>.*` selects the tenants a caller may
see, a `patient/` scope marks a patient token, an administrator scope marks an operator) already exists in the
FHIR server and is documented in its security guide. What is missing is one tested implementation of the
decision.

## Decision drivers

- A denial must never be representable as unrestricted access.
- Misconfiguration (an unset or blank scope setting, a malformed client-key mapping) must fail at startup, not
  silently widen or narrow access in production.
- The library must keep control of token verification, user lookup and configuration out of this package, so
  the package stays reusable and testable.

## Considered options

1. Leave each service with its own copy.
2. A pure subpackage, `oidcauthlib.authorization`, with explicit inputs, no file or network I/O, no environment
   reads and no logging configuration of its own (it only calls the standard `logging` module) (chosen).
3. A class that reads settings from the environment and verifies tokens itself.

## Decision outcome

Option 2. `resolve_admin_access` takes scopes, the all-of administrator and reader scope requirements, a
`ClientSlugResolver` and `allow_all_tenants`, and returns an `AdminAccess` of `admin`, `reader` or denied.

- Order: a `patient/` scope denies first; then every administrator scope gives `admin`; then every reader scope
  plus an `access/<slug>.*` that selects a client gives `reader`; anything else is denied with a `DenialReason`.
- `allowed_client_keys` is `None` only for `admin`; a denied caller carries `frozenset()`. `AdminAccess` enforces
  this on construction.
- An empty requirement list, or one with a blank entry, admits nobody.
- `access/*.*` selects every client unless the caller passes `allow_all_tenants=False` (default `True` since BAI-2168; it was a required keyword and only `True` selected every client).
- The `access/` prefix and `.*` suffix match exactly and case-sensitively, as the FHIR server's `access/` check does,
  so this package never grants more than the server would. Only the `patient/` deny is case-insensitive, because it
  can only deny, and it is broader than grant parsing (see the BAI-2168 amendment). A slug matches a client name with ASCII letters lowercased and no other folding.
- Reader scopes are matched with a covering rule, not an exact subset (amendment, BAI-2105, decided by Imran
  Qureshi): a held scope covers a required one when the context is equal and the resource and the action each
  equal the required one or are `*`, so `user/*.*` and `user/*.read` satisfy `user/chat.read`, as in the FHIR scope
  model (security guide section 5.1; `evaluateResourceTypeScopeMatch` in the FHIR server's `scopesValidator.js`). `*` is never accepted as a context, there is still no trimming or case folding, and administrator
  scopes stay an exact match. A *required* wildcard is covered only by an equal scope, and
  `validate_reader_configuration` refuses any reader scope that contains `*`. The cost: anyone holding a broad `user/` wildcard plus an `access/<slug>.*` scope is a
  reader of that tenant, so the reader group is as wide as the wildcard's holders. `patient/` still denies first.
  Why the wildcard is wanted despite that: SMART on FHIR scope syntax defines `*` for the resource type and the
  permission, and the FHIR server already honors it, so a caller authorized with `user/*.*` is a reader by the same
  rule the server applies to that token. Exact matching made this library the one place where a broader scope
  authorized less than a narrower one. The alternative, an exact `user/chat.read` only, keeps the tier separate from
  FHIR data scopes but needs the identity provider to issue that scope to every operator; that remains the
  narrower grant and services can keep configuring it. The rule is on by default; a reviewer asked for an
  opt-in flag defaulting to exact match, and the owner declined it (PR #81). `scopes_satisfy` (BAI-2117) exports the same covering rule as a general all-of check with optional deny prefixes, for services that gate a route on a scope other than the tiers; it adds no new rule.
- Two client names that lowercase alike make their slug ambiguous: the slug selects nothing. The wildcard still
  covers those clients, because it means every client in the mapping.
- Two parsers read the client-key mapping. The lenient one keeps the behavior existing services rely on; the
  strict one is for `validate_reader_configuration`, which a service calls once at startup.

### Amendment BAI-2168: follow fhir-server's scope pattern

- Decision owner: Imran Qureshi, 2026-12-02. Reference: the FHIR server security guide (`readme/security.md`,
  section 5) and `src/operations/security/scopesManager.js`. The owner decided that no Tech Design Review is needed, because the FHIR server already implements this scope behavior (including the wildcard access code); no EA waiver is recorded.
- Options considered:
  1. The full pattern (chosen). Consequence: the library matches the FHIR server, so one token behaves the same at
     both gates. A service that omits `allow_all_tenants` gets all-tenant reader access for `access/*.*` and
     `access/*.read`, and `system/` holders pass the reader gate; each service must pass `allow_all_tenants=False`
     to stay narrow.
  2. The `system/` alias only, keeping `access/*.*` opt-in. Consequence: a caller that omits the keyword stays
     narrow, but the library differs from the FHIR server on the wildcard access code, and every service that wants
     the server's behavior must opt in and carry that decision in its own config.
  3. Document the difference and change nothing. Consequence: no behavior change and no consumer impact, but
     backend-services tokens (`system/`) and wildcard access scopes keep being refused here while the FHIR server
     accepts them, so services work around the gap locally.
- What changed:
  - `user/` and `system/` (the SMART v2 name for backend services) are interchangeable when a held scope covers a
    reader scope, in both directions: held `system/*.*` or `system/chat.read` satisfies required `user/chat.read`, and
    held `user/*.*` satisfies required `system/chat.read`. Only those two contexts, case-sensitive; every other rule of
    `scope_covers` is unchanged (`*` is never a context, a required wildcard is covered only by an equal scope).
  - Administrator scopes stay an exact match, with no alias and no wildcard. The `patient/` deny still wins first,
    over `user/`, `system/`, `access/` and administrator scopes.
  - `validate_reader_configuration` accepts an exact `system/<resource>.<action>` reader scope (the same one permission
    `user/` and `system/` holders both satisfy) and still refuses any reader scope containing `*`, including
    `system/*.*`. A reader scope that overlaps an administrator scope through the alias is refused.
  - `allow_all_tenants` defaults to `True`: `access/*.*` selects every client in the resolver. The keyword stays; the
    library reads no environment variable, so there is no env wiring to change. Passing `False` keeps the old behavior.
  - Read-capable `access/` scopes select tenants: a slug is selected by an `access/` scope whose suffix is exactly
    `.*` or exactly `.read`, the v1 suffixes that grant read (the FHIR server: `readme/security.md` section 5,
    `docs/resource-authorization.md` section 7, `src/operations/security/scopesManager.js`). `access/*.read` and
    `access/*.*` both give the wildcard slug `*` and follow the same `allow_all_tenants` handling. `.write`, SMART v2
    letter suffixes, an empty slug, a missing suffix, wrong case and padded scopes still select nothing. The reader
    tier is read-only, so the other suffixes are deliberately not accepted. `validate_reader_configuration` still
    refuses any `access/` reader or administrator scope.
  - Scopes are separated by the space character only: `OidcUserInfoManager` no longer splits claim values on commas
    or on other whitespace (RFC 6749; the FHIR server splits on single spaces). A value such as `a,b` stays one
    scope. Tabs and newlines are not separators, to match the FHIR server; empty pieces are dropped. This applies to
    the `scope`, `scp` and configured scope claims, and to a group claim given as one string; a group claim given as a
    list is taken item by item (see amendment BAI-2181). The userinfo scope cache version was bumped from 1 to
    2 so entries built by the earlier comma-splitting parser are not reused after upgrade.
  - A slug must be clean: the raw text between `access/` and the suffix must equal its own `strip()`, contain no
    whitespace character and be printable. `access/\t*.*`, `access/ a.read` and `access/a\u200b.read` select nothing,
    because the FHIR server treats them as different, non-matching codes. Padding is still tolerated in client names.
  - The `patient/` deny is broader than grant parsing. `has_patient_scope` and the deny prefixes of `scopes_satisfy`
    split each scope string on whitespace and commas and deny when any piece starts with the prefix (trimmed,
    case-insensitive), so a hidden `openid<TAB>patient/x.read` or `openid,patient/x.read` still denies. Grant-side
    matching (`scope_covers`, slug parsing) is unchanged.
  - API change: the constant `ACCESS_SCOPE_SUFFIX` is replaced by the tuple `ACCESS_SCOPE_SUFFIXES` (`(".*", ".read")`),
    an importable module constant of `oidcauthlib.authorization.client_slugs` that is not in `__all__`.
  - Direction of the two behavior changes: read-capable `access/` scopes widen the reader tier to read-only tenant
    scopes; space-only splitting narrows what is parsed as grants (a comma, tab or newline no longer separates one
    grant from another). It does not weaken the `patient/` deny, which now also looks inside whitespace- and
    comma-separated pieces, so a hidden `patient/` scope still denies. Both are Minor release items.
- Risk, stated plainly: any holder of a reader scope (a `user/` or `system/` wildcard or the exact scope) plus
  `access/*.*` becomes an all-tenant reader in a service that does not pass `allow_all_tenants=False`. A service that
  passes `False` is unaffected until it changes that setting; changing it is what widens that service. Before a
  service stops passing `False`, check which callers hold both a reader scope and `access/*.*`.

### Amendment BAI-2181: group-claim list items are whole scopes

- Origin: a security review of the BAI-2168 package (#83). This is a fix, not a design choice: the
  `OidcUserInfoManager` docstring already said group values are "taken whole as scopes", but the code split every
  list item on spaces. Direction: narrowing. No owner decision or design review is claimed or needed beyond the
  BAI-2168 record above.
- Problem: a group named `Support user/chat.read` produced the scope `user/chat.read`, so the name of a group
  granted a reader scope.
- What changed (`OidcUserInfoManager.build_scopes`):
  - Each non-blank item of a group claim given as a list is one scope, trimmed. It is not split on spaces. A group
    whose name contains a space stays one scope that no exact or wildcard requirement matches (`scope_covers`
    compares the whole string).
  - A group claim given as one string has no item boundaries and is still split on the space character, like
    `scope`. An existing test pins this. Residual: if an identity provider sends a single group as a bare string,
    a group name with a space is still split. Services should configure the provider to send groups as a list.
  - Non-string and blank items are ignored.
  - Prefix removal (`scope_remove_prefixes`) is applied to each whitespace- or comma-separated piece of a scope and
    keeps the separators, so a scope with a separator stays one scope (`Ops fhir/prod/admin` becomes
    `Ops admin`) and is never turned into a grant. A scope with no separator is the plain prefix strip, as before.
  - The `patient/` deny is unchanged and still looks inside such a scope piece by piece, after prefix removal, so
    `Ops fhir/prod/patient/x.read` still denies when `fhir/prod/` is a removed prefix.
- Consequence: a deployment that relied on a group list item holding several space-separated scopes loses those
  grants and must issue them as separate items or in the `scope` claim. Minor release item with the BAI-2168 changes.
- Tests: `tests/auth/userinfo/test_oidc_userinfo_manager.py` (group names with spaces, hidden prefixed `patient/`
  scopes, prefix stripping) and `tests/authorization/test_security_invariants.py` (every subset of a 12-scope
  universe against an independent oracle).

#### Differences from the FHIR server that are deliberate

1. Userinfo scopes are merged with the token's own scopes. The FHIR server queries userinfo only when the token has
   no scope and then replaces it. This library merges both because some providers put the authorizing scopes only on
   the userinfo response.
2. The administrator tier is a configured exact all-of match and grants unrestricted access across clients. The FHIR
   server's `admin/` namespace gates admin routes and debug options and does not bypass tenant filtering; that
   bypass is the `access/*` wildcard (`docs/resource-authorization.md` section 7).
3. A `patient/` scope denies the administrator and reader tiers outright. The FHIR server applies patient scopes to
   patient resources and ignores user and access scopes there.
4. SMART v2 CRUDS suffixes (`.rs`, `.cru`) are not recognised. The FHIR server parses them only behind a feature
   flag.
5. The resource and action of a scope are split at the last `.`; the FHIR server splits at the first `.`. Both fail
   closed for dotted resource names.

### Consequences

- Good: one implementation, with the tenant-isolation rules in tests.
- Good: the package imports nothing from the rest of `oidcauthlib` and performs no file or network I/O (tests enforce both; its only side effect is a standard `logging` warning with a slug or a count).
- Bad: safety depends on the service calling `validate_reader_configuration` at startup and building the
  resolver from the same raw setting. The package cannot enforce that.
- Bad: the lenient parser can still repair or drop malformed input for services that skip validation.

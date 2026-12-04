# 0002. Resource-and-action access check; the administrator tier objects are replaced (amended 2026-12-03: admin gates routes only, the wildcard always selects every client)

- Status: proposed; **amended 2026-12-03 for 5.0.0** (decisions 12 and 13 below supersede the `admin_scopes` and `allow_all_tenants` parts of the 2026-12-02 text; superseded passages are marked). Supersedes the tier model of [ADR 0001](0001-authorization-tiers-from-scopes.md). Not accepted until the Tech Design Review, the security review and the X1 to X3 decisions below are done. Do not merge or release before then.
- Ticket: BAI-2168 (follow-on). Decision owner: Imran Qureshi, decisions of 2026-12-02. Design: [docs/design/per-tenant-access-check.md](../docs/design/per-tenant-access-check.md) (v3). Release: 4.0.0 (major, breaking); the 2026-12-03 amendment ships as 5.0.0, which intentionally changes the 4.0.0/4.0.1 contract.
- No EA approval, Tech Design Review or security sign-off is recorded or claimed.

## Context and problem statement

`resolve_admin_access` answers "which tier is this caller?" and returns `AdminAccess` (`tier`, `allowed_client_keys`). The tenant and the
action are never inputs, so every consumer re-derives the per-tenant answer from `allowed_client_keys`, and a caller that checks
only the tier and forgets the tenant leaks across tenants. Scope-claim parsing is duplicated and inconsistent across services
(any whitespace; spaces and commas; spaces only). The library is read-only by design: `access/<slug>.write` selects nothing.
The product owner asked for a function that takes a tenant and a type of access and returns yes or no, and for the old admin API
to be removed; after fhir-server and fhir-server-ui were found to gate admin on `admin/` scopes, the owner kept a dedicated exact admin scope set as well (decision 6).

## Decision drivers

- The tenant must be an input, so omitting the tenant check is not possible.
- Match the fhir-server scope model (`user/<resource>.<action>`, `access/<code>.<suffix>`) so one token behaves alike at both gates.
- A denial must never be representable as access; a wildcard must never widen silently.
- Callers need the denial reason for metrics.
- Fewer concepts: no tier objects and no reader scope configuration; the administrator stays a dedicated exact scope set (or wildcards).

## Considered options

1. **Tier check per tenant (READ + ADMIN).** Keep today's tiers, add a tenant argument. No break. Consumers keep four adapter layers and the admin/reader configuration; write stays unrepresentable.
2. **Tiers plus a WRITE tier.** As 1, plus `.write`. No break, but a third tier and still no resource or action input.
3. **[Amended 2026-12-03, 5.0.0: the `admin_scopes` set and the administrator step were removed, see decisions 12 and 13; the resource-plus-action shape is unchanged.]** **Resource plus action, administrator kept as an exact `admin_scopes` set, wildcard admin also supported (chosen).** `check_access` for one tenant, resource and action; `allowed_tenants` for filters; `scopes_from_claims` as the parser that `OidcUserInfoManager.build_scopes` also uses; admin is either the configured exact `admin_scopes` set or whoever holds wildcard scopes (owner decision 6, 2026-12-02, superseding decision 4's "admin is dropped"). Breaking (4.0.0).
4. **Do nothing.** Consumers keep deriving the answer; the cross-tenant leak risk persists.

Transition alternatives for option 3 (design section 5a): (i) expand-contract (ship the new functions in 3.x, deprecate, remove later; the org's default for a breaking change) or (ii) a clean break in 4.0.0 with all four consumers migrated together (chosen by the owner; EA decision X2 is open and (i) remains available).

## Decision outcome

Option 3, as a clean break in 4.0.0.

- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** `check_access(*, scopes, tenant, resource, action, clients, allow_all_tenants, admin_scopes=())` returns an `AccessDecision` (`allowed`; `reason` is `None` if and only if `allowed`). Order: `patient/` deny, then the administrator check (below), then `MISSING_SCOPE` (no held scope covers `user/<resource>.<action>`, `system/` interchangeable, via `scope_covers`), then `UNKNOWN_TENANT`, then `TENANT_NOT_SELECTED`, then allow.
- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** `allowed_tenants(..., admin_scopes=())` returns a `TenantSelection` in one of four shapes: administrator (`unrestricted=True`, `all_tenants=True`, `keys=clients.all_keys`: apply no filter at all, including to records with no tenant tag, as the 3.5.0 administrator did), wildcard grant (`unrestricted=False`, `all_tenants=True`, `keys=clients.all_keys`), named tenants (`all_tenants=False`, exactly those keys) or denied (`all_tenants=False`, no keys). `keys` never stands empty for "all"; `unrestricted` implies `all_tenants`, enforced on construction. `check_access(...).allowed` equals membership in `keys` for every tenant in `clients.all_keys` (an exhaustive agreement test over every scope combination and several resolvers); an administrator is also allowed outside `clients.all_keys`, by design.
- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** **Administrator (owner decision 6): both forms are supported.** (a) `admin_scopes`: when non-empty, with no blank, padded or non-string entry, and every entry held exactly (`has_admin_scopes`: no wildcard, no `system/` alias), the caller is an administrator and `check_access` allows any resource, action and non-blank tenant, without checking the tenant against `clients.all_keys` (3.5.0's administrator was unrestricted; a mistyped tenant key is allowed for an administrator). An empty or unusable list admits nobody as administrator and the ordinary rules continue. (b) Wildcard scopes (`user/*.*` plus `access/*.*`) with `allow_all_tenants=True`. **Recommended per service:** `admin_scopes=("admin/*.*",)` with `allow_all_tenants=False`: machine tokens that carry `access/*.*` stay single-tenant, administrators keep working with no identity-provider regrant, and it is the only form fhir-server and fhir-server-ui understand (they gate on `admin/` scopes). `has_admin_scopes` stays exported with its 3.5.0 semantics for routes that name no tenant.
- `scopes_from_claims(*, claims)` reads `scope` and `scp`, string or list; strings are split on the space character only; list items are taken whole (as in the BAI-2181 amendment of ADR 0001). `OidcUserInfoManager.build_scopes` uses it for `scope`, `scp` and configured scope claims, which is a behavior change (narrowing, fail closed): a list item such as `Support user/chat.read` no longer grants `user/chat.read`, closing for `scope`/`scp` the shape BAI-2181 closed for group claims.
- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** `allow_all_tenants` is a required keyword with no default, as before 3.5.0. A default of `True` would let machine tokens that carry `access/*.*` reach every tenant. Every consumer pins `False` today.
- `tenant` is the exact client key, case-sensitive; under a wildcard grant it must still be in `clients.all_keys`.
- `resource` and `action` must be one concrete name; a wildcard or malformed name denies, because `scope_covers` accepts an equal string.
- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** Tenant selectors (X1, new grant semantics, **unreviewed**): `access/<slug>.*` both actions; `.read` the action `read` only; `.write` the action `write` only; wildcard slug analogues gated by `allow_all_tenants`. Read by the new `tenant_selector_from_access_scope`; `slug_from_access_scope` keeps its contract. An action other than `read` and `write` is selected by `.*` only (the library's reading of "read" and "write" actions; to be confirmed with X1).
- A bare `str` or `bytes` as `scopes` raises `TypeError` (as `scopes_satisfy` does); every other bad input denies and never raises.
- SMART v2 letter scopes on the resource scope (`user/chat.rs`, `user/*.cruds`) never cover `user/chat.read` (fail closed).
- A failing resolver or scope iterator denies and logs a warning with the exception type name only (never a scope, key or message). A resolver failure now has its own reason, `RESOLVER_ERROR` (5.0.0, see the amendment); an unreadable scope list still denies `MISSING_SCOPE`.
- Reasons are metric labels only; `UNKNOWN_TENANT` and `TENANT_NOT_SELECTED` must not reach a response body. Consumers branch on `AccessDenialReason` with a default case.
- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** Added after review: `validate_admin_scopes` (startup check, `AdminScopesConfigurationError`) and the same refusals inside `check_access` and `allowed_tenants`: an admin set containing an `access/` scope, or made only of generic OIDC scopes, admits nobody, as `validate_reader_configuration` refused in 3.x. `CACHE_VERSION` is 3 so userinfo entries written by the 3.x parser are not reused.
- Removed: `resolve_admin_access`, `AdminAccess`, `AdminTier`, `DenialReason`, `validate_reader_configuration`, `ReaderConfigurationError`, and `has_reader_scopes` (its only caller was the removed tier code; `scopes_satisfy` and `scope_covers` cover the general case). `scope_covers` stays a helper of `oidcauthlib.authorization.scopes`; with the package `__init__` empty there is no `__all__`, so U4 is moot. Kept: `ClientSlugResolver`, `slug_from_access_scope`, `parse_client_keys_lenient`/`_strict`, `ClientKeysFormatError`, `has_admin_scopes` (unchanged), `has_patient_scope`, `scopes_satisfy`.

### Owner decisions of 2026-12-02 applied after the first draft

- **Closed action set.** `AccessAction` is exactly `READ = "read"` and `WRITE = "write"`. `check_access` and `allowed_tenants` accept an `AccessAction` or the exact strings `read` and `write` (case-sensitive, no trimming, no wildcard); any other value denies `MISSING_SCOPE` (empty selection for `allowed_tenants`), never raises, even for an administrator or a wildcard holder. `ANY_ACTION` (`*`) survives only as the suffix wildcard of an `access/` scope. Additions are additive later.
- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** **Check order implemented:** `patient/` deny, then the closed-action check, then the administrator check (`admin_scopes`), then resource coverage, then known tenant, then selected tenant. The closed-action check sits right after `patient/` so that no later path, administrator included, can see an unknown action.
- **`access/<slug>.*` selects for both actions** (matches fhir-server); `.read` read only; `.write` write only. **Accepted risk:** a live reader holding `access/<slug>.*` plus a write-covering resource scope gains tenant-scoped write after migration. The holder audit must include those holders.
- **Admin form: the library is neutral.** Each service decides what is administrator versus tenant-scoped access from its `user/` and `access/` scopes and records the choice in its migration PR. `admin_scopes=("admin/*.*",)` with `allow_all_tenants=False` is guidance, not a rule. mcp-fhir-agent's consumer-side `access/*.*` bypasses (reads and writes) are that service's decision in its own migration PR; X3 is delegated, not open at library level.
- **No Tech Design Review will be filed** (owner's reasoning: the model follows the FHIR server's). The library follows the FHIR server's scope model with these deliberate differences: an exact `admin_scopes` tier, the tenant identified by client key, `allow_all_tenants` required with no default, space-only claim parsing, and the `patient/` deny first. EA's agreement to skipping the TDR is not recorded; org policy requires EA approval for an exception.
- **One 4.0.0 PR, no split.** X2 (EA on clean break versus expand-contract) stays open as EA's call; no EA review of the removal is recorded.
- **Jira ticket:** BAI-2233 (filed 2026-12-03) tracks this work; earlier commits used BAI-2168 (the merged 3.5.0 ticket) and are not rewritten; the Gecko acceptance and the TDR-exception status are recorded on BAI-2233.
- **Empty package `__init__` and import paths.** `oidcauthlib/authorization/__init__.py` is empty by project convention (there is no package-level import, and `__all__` is gone), and compatibility may break because this is a major release. Import from the submodule: `access` (`check_access`, `allowed_tenants`, `AccessDecision`, `AccessDenialReason`, `TenantSelection`), `actions` (`AccessAction`, `ANY_ACTION`), `claims` (`scopes_from_claims`), `client_slugs` (`ClientSlugResolver`, `slug_from_access_scope`, `tenant_selector_from_access_scope`), `client_keys` (`parse_client_keys_lenient`/`_strict`, `ClientKeysFormatError`), `scopes` (`has_admin_scopes`, `has_patient_scope`, `scopes_satisfy`, `scope_covers`). Every consumer migration PR must update its imports.

## Consequences

- Good: the tenant, resource and action are inputs; one parser on both the claims and userinfo paths; one function for point checks and one for filters; four consumer adapter layers and the admin/reader configuration go away.
- Good: tests enumerate scope combinations against an independent oracle for tenant isolation, and pin the `check_access` / `allowed_tenants` agreement.
- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** Bad, **administrator model**: with the recommended setup (`admin_scopes=("admin/*.*",)`, `allow_all_tenants=False`) no identity-provider regrant is needed, because administrators who hold `admin/*.*` keep working. The wildcard-admin-versus-machine-token risk applies only to a service that chooses to rely on wildcards for administrators: anyone holding `user/*.*` plus `access/*.*` is then an administrator. An administrator is not checked against `clients.all_keys`, so a mistyped tenant key is allowed for one.
- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** Bad, **machine tokens**: service and client-credentials tokens carry `access/*.*`. They stay tenant-less only because `allow_all_tenants=False` is required and passed; a consumer that passes `True` gives them every tenant.
- Bad, **claim-parsing narrowing**: an issuer that separates scopes with commas or tabs loses scopes (fail closed). The most exposed consumer is code-mapping-service, which parses commas today.
- Bad, **`scopes_satisfy` widens `has_admin_scopes`**: wildcards and the `system/` alias satisfy a concrete required scope (`user/*.*` satisfies `user/admin.all`; `has_admin_scopes` refused it), and the default has no `patient/` deny, so consumers must pass `deny_scope_prefixes=["patient/"]`. A consumer that wants exact matching compares with `in`.
- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** Bad, **administrator writes to an unknown tenant** (owner decision, 2026-12-02: keep administrators unrestricted): an administrator is allowed for any non-blank tenant key, in or out of the client list, for read and write actions, so `["admin/*.*"]` with `admin_scopes=("admin/*.*",)` is allowed to write to a mistyped key. For reads this is harmless (a typo returns nothing, as in 3.5.0). For writes it lets an administrator create data under a tenant that does not exist. **Every consumer with a write route must validate the tenant itself** (for example against `clients.all_keys`) before writing, and `TenantSelection.unrestricted` must not drive a write filter or a write target. The alternative of requiring client-list membership for `write` even for administrators was raised in review (Alvin Henrick, 2026-12-03) and declined.
- Bad, **`.write` selection** (Gecko finding accepted by the owner on 2026-12-03 and recorded on BAI-2233, justification: the FHIR server already implements per-action access-code selection in `getAccessCodesFromScopes`; Gecko's own "Accept Risk" triage is still to be clicked) is new grant semantics and interacts with patient-ownership write checks (`FhirWriteAuthorizationChecker` in mcp-fhir-agent already lets `access/*.*` bypass it); `access/<slug>.write` must not be read as a substitute (X3).
- Bad: breaking release. Consumers cannot adopt 4.0.0 without code changes; mixed versions across services give inconsistent 403/200 for one token, so the four migrations deploy together. Rollback per service is a pin to 3.5.x plus restoring the removed configuration.
- Metrics that consumers derive from the old tiers and reasons must be remapped to `AccessDenialReason` in each migration.

## Amendment 2026-12-03 (5.0.0): align with fhir-server

The owner (Imran Qureshi) reviewed each deliberate difference between this library and fhir-server on 2026-12-03 and decided as below. **5.0.0
intentionally changes the 4.0.0/4.0.1 contract**: it removes parameters and changes results of calls that were valid in 4.0.0 and 4.0.1. It is released as
a major version (5.0.0; first planned as the patch 4.0.2, relabelled after the PR #86 review, rule 12, owner decision 2026-12-04) because it breaks
the 4.0.0/4.0.1 signatures. No consumer had adopted 4.0.x in production (each consumer pins its own version and none had
shipped a migration), so the correction breaks nothing in the field; consumers with open floors must cap them below 5 until they migrate. Reference: `fhir-server/src/operations/security/scopesManager.js`
(`getAccessCodesFromScopes(action, user, scope)`, `parseScopes` which is `scope.split(' ')`) and `smartScopeParser.js`. The expected result for
every combination is in [docs/authorization-decision-table.md](../docs/authorization-decision-table.md), generated from the table the tests use.

The five reviewed differences and the outcome:

| # | Difference | Outcome |
| --- | --- | --- |
| 1 | Administrator: a dedicated exact `admin_scopes` set (and wildcard scopes) bypassed resource, tenant and action-selection checks; fhir-server's `admin/` scopes gate admin routes only | **Changed: follow fhir-server (decision 12).** |
| 2 | Tenant: the exact client key, `access/<slug>` resolved through `ClientSlugResolver`; fhir-server uses the `access/<code>` security tag | **Accepted as is.** |
| 3 | Wildcard: `access/*.*` selected every client only if the caller passed `allow_all_tenants=True`; fhir-server's `*` always selects all | **Changed: match fhir-server (decision 13).** |
| 4 | Claims: space-only split of string claims, list items whole, both `scope` and `scp`; fhir-server uses `scope.split(' ')` on the string | **Accepted as is.** |
| 5 | `patient/`: any `patient/` scope (also inside malformed strings) denies first | **Accepted as is.** |

**Every remaining difference from fhir-server (after the PR #86 review decisions: exact slug match and first-dot rule).**

| # | topic | fhir-server | oidc-auth-lib 5.0.0 |
| --- | --- | --- | --- |
| a | SMART v2 CRUDS letter suffixes on `access/` scopes (`access/alpha.rs`, `.cruds`, `.cud`) | honoured when `enableSmartV2CrudsScopes` is on (a letter suffix selects the code for the actions it satisfies) | select nothing, always (fail closed); only `.*`, `.read` and `.write` select. Checked by the parity fixture |
| b | an ambiguous slug | not applicable: the `access/<code>` tag is matched as is | two client names equal after stripping make the slug select nothing (logged by slug only); the wildcard still selects both |
| c | the tenant under a wildcard | `*` selects every code and never asks whether a tenant exists | the tenant must still be a known client key (`unknown_tenant`, fail closed); stricter, see difference 3 above |
| d | `system/` and `user/` | the resource gate evaluates `user/` and `system/` scopes together | `system/<resource>.<action>` and `user/<resource>.<action>` are interchangeable for resource coverage, in both directions; nothing else is aliased |
| e | `patient/` | handled by the patient context of the scope model | any `patient/` scope, also inside a malformed or comma-joined string, denies first |
| f | the tenant | the `access/<code>` security tag on the resource | the exact client key, resolved from the client mapping; the mapping is the library's input |
| g | a slug with a non-printing or whitespace character | a zero-width character is kept as a literal tag (it equals no client); whitespace inside a scope splits it | selects nothing (refused when the scope is read); checked by the parity fixture |
| h | the action | `read`, `write`, a single CRUDS letter or a letter combination | the closed set `read` and `write`; anything else denies `MISSING_SCOPE`, a wildcard resource or action never matches |
| i | the client name in the mapping | not applicable | surrounding whitespace is stripped from client names and keys when the resolver is built |

Matched with fhir-server since the owner's decisions on the PR #86 review (2026-12-03), so they are no longer differences: the slug matches
the client name exactly with no case folding; a `.` in a slug or in a resource name selects nothing (the scope is split at its first dot, so
`access/foo.bar.read` and `user/a.b.read` never match `foo.bar` and `a.b`); a comma inside a scope is part of that scope. A client or
resource whose name contains a dot can therefore not be selected by slug or named by a scope (the wildcard still selects such a client).
The fixture `tests/authorization/fhir_server_parity.json` and `docs/fhir-server-parity.md` record what fhir-server's parser returns for these
cases, and the parity test lists the differences it still finds (a and g above) and fails on any other.

- **Decision 12 (admin follows fhir-server).** `admin/` scopes gate admin ROUTES only and give no tenant, resource or data bypass. Removed: the
  `admin_scopes` parameter of `check_access` and `allowed_tenants`, the administrator step, the unknown-tenant allowance for administrators, and
  `TenantSelection.unrestricted` (nothing can be unrestricted any more). Kept: `has_admin_scopes` (the exact all-of route gate),
  `validate_admin_scopes` and `AdminScopesConfigurationError` for validating a service's admin route-gate scope set at startup. The refusal of a set
  containing an `access/` scope or only generic OIDC scopes is kept: such a set would let ordinary machine tokens through the route gate. This
  supersedes decision 6 of 2026-12-02 and the 2026-12-03 decision that administrators stay unrestricted for writes; the review comment that asked
  for client-list membership for administrator writes is resolved by there being no administrator bypass.
- **Decision 13 (wildcard matches fhir-server).** `access/*.*`, `access/*.read` and `access/*.write` always select every eligible client key
  (`clients.all_keys`) for the suffix's action or actions. `allow_all_tenants` is removed from every signature (no default, no switch). **Known
  tenant under a wildcard:** the owner's default was kept: `tenant` must still be a known client key, so an unknown, blank or padded tenant denies
  `UNKNOWN_TENANT` even under a wildcard grant (fail closed). This is stricter than fhir-server, which compares the access codes with the resource's own
  tags and does not ask whether a tenant exists under `*`. Reason: the decision order, the agreement of `allowed_tenants` with `check_access` and the
  metric labels stay unchanged, and a mistyped tenant cannot create data under a tenant that does not exist. It can be relaxed later without breaking a
  caller that passes a known key.
- **Docstring correction.** `tenant_selector_from_access_scope` said fhir-server treats `access/` suffixes as read-only. That was wrong:
  `getAccessCodesFromScopes` selects per action, so the suffix's CRUDS letters must satisfy the requested action (`.*` satisfies every action, `.read` only
  read, `.write` only write). `.write` selection is therefore not new grant semantics relative to fhir-server.
- **Decision order after the amendment:** `patient/` deny, closed action (`read` or `write`, else `MISSING_SCOPE`), resource coverage (a `user/` or
  `system/` scope covering resource and action, else `MISSING_SCOPE`), known tenant (`UNKNOWN_TENANT`), selected tenant (`TENANT_NOT_SELECTED`), allow.
  Everything fails closed, nothing raises (except a bare `str` or `bytes` as `scopes`), and no scope or client value is logged or in a `repr`.
- **`AccessDenialReason` keeps its four members** (`PATIENT_SCOPE`, `UNKNOWN_TENANT`, `TENANT_NOT_SELECTED`, `MISSING_SCOPE`) **and gains one, additively: `RESOLVER_ERROR`** (review of PR #86, rule 07, owner decision 2026-12-03): a client resolver that raises is an infrastructure fault, so `check_access` returns `RESOLVER_ERROR` instead of `UNKNOWN_TENANT` and `allowed_tenants` returns an empty `TenantSelection` whose new optional field `reason` is `RESOLVER_ERROR` (`None` in every other case). Still a denial, never raises, logged by exception type name only. No member was admin-specific, and each
  old one can still occur, so no reason was removed and the metric labels stay stable. What changed is when they occur: an administrator is now denied
  like anyone else, and the wildcard no longer yields `TENANT_NOT_SELECTED` for a known tenant.
- **Unreadable scope input maps to `MISSING_SCOPE` (trade-off, review of PR #86, rule 07).** `_held_scopes` catches an exception raised while
  iterating `scopes` and treats the caller as holding none, so `check_access` returns `MISSING_SCOPE` and `allowed_tenants` an empty selection. This
  fails closed but, unlike a failing resolver (`RESOLVER_ERROR`), loses the cause in the decision; the cause is logged by exception type name only.
  Accepted for 5.0.0: the input is caller-built (merged token and userinfo scopes), so a raising iterator is a caller bug, and a new reason member
  would change the metric labels and the decision table in this re-cut. A distinct reason for unreadable scope input stays a follow-up (additive).
- **Admin route-gate names kept in 5.0.0 (review of PR #86, rule 09).** `validate_admin_scopes(*, admin_scopes)` and `AdminScopesConfigurationError`
  keep the retired administrator-tier vocabulary for what is now an admin route-gate scope set. Kept because 3.x consumers already import them and
  the breaking changes of 5.0.0 are about behavior, not these names; rename them (for example to a route-gate name, with the old names as aliases for one
  release) in the next major.
- **Public API removed in 5.0.0:** `admin_scopes` and `allow_all_tenants` parameters (a call that passes either raises `TypeError`),
  `TenantSelection.unrestricted`. Everything else is kept. Contract tests pin the new shapes.
- **Consequences.** (1) Services that relied on `admin_scopes` for data access must grant those admins `user/` and `access/` scopes; the holder
  audit is extended to them. (2) A machine token holding `access/*.*` plus a covering `user/` scope now reaches every known tenant, as in fhir-server;
  this reverses the `allow_all_tenants=False` setup that kept those tokens tenant-less. (3) The nine consumer PRs written against 4.0.0/4.0.1 must
  be reworked after 5.0.0 releases. (4) The open items B1 and U13 are narrowed further: there is no administrator bypass left to misuse, and the
  `admin/` scope keeps only its fhir-server meaning; the security review of BAI-2233 and the holder audit remain required before any grant change.
  (5) No EA approval, Tech Design Review or security sign-off is recorded for this amendment either.

## Open decisions

- X1: the per-action tenant-selector semantics above (owner and security review).
- X2: clean 4.0.0 with simultaneous migration, or expand-contract with 3.x kept available (EA). Owner decision (2026-12-02, reaffirmed 2026-12-03): accept the clean break because all consuming projects will be updated after the merge. A consumer breaks only when it adopts 4.0.0 (each pins its own version), so each migration PR lands with its bump. EA's agreement and an EA-approved migration plan are not recorded.
- X3: confirm no consumer intends a tenant-write scope to replace patient-ownership checks (each consumer owner).
- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** B1 (blocking, open; narrowed by decision 6: both forms supported; owner-accepted; EA agreement not recorded; mcp-fhir-agent's consumer-side `access/*.*` bypasses still need enumeration): wildcard admin (`user/*.*` + `access/*.*`) cannot tell a human administrator from a service or client-credentials token, which also carries `access/*.*` (baileyai#691). mcp-fhir-agent already lets `access/*.*` bypass person ownership for reads (`fhir_scopes_manager.py:249-252`) and writes (`fhir_write_authorization_checker.py:223`), so regranting admins `access/*.*` would give human admins act-as-any-person access to patient data. baileyai ADR 017 (BAI-1925) moved admin off `access/*.*` for this reason; with decision 6 the rationale is no longer a reversal, because a dedicated admin scope is supported again (`admin_scopes`). The independent design review (v3, attached to Jira BAI-2233 as `per-tenant-access-check.review-v3.md`) marked this blocking. The owner kept wildcard admin on 2026-12-02 and accepted the risk; it is not closed. Before any IdP grant change or release: enumerate and decide every consumer-side `access/*.*` bypass, define (or explicitly forgo) a per-caller human-versus-machine discriminator, run the holder audit and the security review. EA's agreement is not recorded.
- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** U13 (bears on B1; narrowed by decision 6: both supported; owner-accepted; EA agreement not recorded): fhir-server and fhir-server-ui (JavaScript, not library consumers) gate admin on the `admin/` scope namespace: fhir-server for every `/admin/*` route and for `_explain`/`_debug`/`_setIndexHint` (`scopesManager.js:390`, `scopesValidator.js:447`, `routeHandlers/admin.js`), fhir-server-ui for showing the admin pages (`src/utils/jwtParser.ts:67`). In fhir-server admin does not bypass tenant filtering; only `access/*` does. If admins move to `user/*.*` + `access/*.*` and lose `admin/*.*`, they lose those routes, parameters and pages. Keeping `admin/*.*` alongside the new scopes avoids that but makes admin a dedicated scope again. The owner decided on wildcard admin before these two repos were checked; decision 6 (2026-12-02) then made the dedicated `admin_scopes` set supported alongside wildcards, so admins keep `admin/*.*` and these routes and pages keep working.
- **[Superseded by decisions 12 and 13 (2026-12-03, 5.0.0): the `admin_scopes` and `allow_all_tenants` parameters and the administrator step were removed.]** U-parity (partly done): `TenantSelection` now carries `clients.all_keys` rather than an empty set for all tenants, and `unrestricted` covers records with no tenant tag for administrators. `action` as a closed set is still open (design v4, section 6).

## Out of scope

The consumer migrations (baileyai, baileyai-skills-service, mcp-fhir-agent, code-mapping-service), the 4.0.0 release, the Tech Design Review and the security review.

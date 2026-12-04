Status: DRAFT v7 (5.0.0 re-cut, owner decisions of 2026-12-03: admin follows fhir-server, the wildcard matches fhir-server; see the v7 summary; sections 6, 8, 11, 13 and 16 below describe the 4.0.0/4.0.1 design where they mention `admin_scopes`, `allow_all_tenants` or `unrestricted`, and are superseded on those points) | previously DRAFT v6.4 (owner decisions 7-11 of 2026-12-02 applied on top of decision 6: dedicated admin scope AND wildcard scopes are both supported; the v3 review's blocking finding is narrowed, not closed, see section 11; not submitted for EA review) | Author: Imran Qureshi | Date: 2026-12-02 | Jira: BAI-2233 (BAI-2168 was the merged 3.5.0 work, #83; #84 was BAI-2181) | Library baseline: `oidcauthlib` 3.5.0 (`oidc-auth-lib@d21443b`) | Proposed release: 4.0.0 (breaking); the v7 amendment ships as 5.0.0

Review records: the verbatim independent EA reviews and the author's triage are attached to Jira BAI-2233 (https://icanbwell.atlassian.net/browse/BAI-2233) as `per-tenant-access-check.review-v2.md` (v2: Needs-revision, one blocking finding, fixed in v3) and `per-tenant-access-check.review-v3.md` (v3: Needs-revision, one blocking finding narrowed by decision 6, not closed). They are not kept in this repository (owner decision 2026-12-03).

**v7 summary of changes (owner decisions of 2026-12-03, after reviewing each deliberate difference from fhir-server one at a time; the re-cut is released as the major 5.0.0 (first planned as the patch 4.0.2; relabelled after the PR #86 review, rule 12) although no consumer had adopted 4.0.x in production; it intentionally changes the 4.0.0/4.0.1 contract):** ADR 0002 decision 12 (row 13 of the section 0 table): `admin/` scopes gate admin routes only, as in fhir-server: the `admin_scopes` parameter, the administrator step and `TenantSelection.unrestricted` are removed, while `has_admin_scopes`, `validate_admin_scopes` and `AdminScopesConfigurationError` stay as the route gate and its startup validation; this supersedes decision 6 and the old row 12 (administrators unrestricted for writes). ADR 0002 decision 13 (row 14): `access/*.*`, `.read` and `.write` always select every eligible client for the suffix's action(s), as in fhir-server: `allow_all_tenants` is removed; the known-tenant check is kept under a wildcard (fail closed, an owner-default choice stricter than fhir-server). Accepted as is: tenant = client key, claims parsing, `patient/` deny first. The `tenant_selector_from_access_scope` docstring was corrected (fhir-server selects per action). `AccessDenialReason` keeps its four members and gains the additive `RESOLVER_ERROR` for a resolver that raises (`TenantSelection` gains the optional `reason`). Decision order: `patient/`, closed action, resource coverage, known tenant, selected tenant. Reference table: [../authorization-decision-table.md](../authorization-decision-table.md); record: ADR 0002 amendment of 2026-12-03. The nine consumer PRs must be reworked after 5.0.0 releases; the security review and holder audit still gate that.

**v6 summary of changes (owner decisions of 2026-12-02, answered one at a time):** (7) `access/<slug>.*` selects for any action, matching fhir-server, with the live-reader widening an accepted risk; (8) `action` is a closed set, `read` and `write` only, anything else denies; (9) each service decides what is admin versus tenant-scoped access from its `user/` and `access/` scopes, and the library stays neutral; (10) no Tech Design Review will be filed, EA's agreement to skipping it is not recorded; (11) one 4.0.0 PR, no split, X2 remains EA's call. **v5 summary of changes:** decision 6 (owner, 2026-12-02): `check_access` and `allowed_tenants` accept an optional exact `admin_scopes` set alongside the wildcard path; `has_admin_scopes` is kept; `TenantSelection` gains `unrestricted`; no IdP regrant is needed for admins who keep `admin/*.*`; B1 and U13 are narrowed (sections 6, 8, 11, 13, 16). **v4 summary of changes:** decision 4 is reaffirmed by the owner with the blocking finding left open (section 11); added the missing predecessor (baileyai ADR 017, BAI-1925, #691); corrected the inventory (skills-service `has_admin_scopes`, mcp-fhir-agent `validate_reader_configuration`, mcp-server-gateway parser); audit-field remap, consumer isolation tests and a deploy-and-soak precondition added to the migration plan; the claim-parser change is implemented in PR #85 (`build_scopes` now uses `scopes_from_claims`); `TenantSelection` and `action` follow-ups recorded.

# Technical Design: resource-and-action access check, replacing the admin-tier API, in `oidcauthlib.authorization`

## 0. Decisions applied

| # | Decision (owner: Imran Qureshi) | Date | Effect |
|---|---|---|---|
| 1 | One check function, `check_access`; no `has_access`. | 2026-12-02 | Callers need the denial reason for metrics. |
| 2 | The old admin API is removed in a major release; all consumers are migrated. | 2026-12-02 | 4.0.0; plan in section 8. Compliance with the org's "breaking change runs in parallel" rule is open (X2). |
| 3 | Access type is **resource + action** (`user/Patient.read` style), not a tier. | 2026-12-02 | No tier enum; write is an action. |
| 4 | **Admin is dropped** as a distinct tier: admin means wildcard scopes. **Reaffirmed 2026-12-02 after the v3 review showed it cannot tell a human administrator from a service token (both carry `access/*.*`) and that mcp-fhir-agent's `access/*.*` bypasses person ownership.** The owner chose to keep it rather than a dedicated admin scope. | 2026-12-02 | Real widening and an IdP grant change; the review's blocking finding stays **open**, with the owner's risk acceptance recorded in section 11. EA's agreement is not recorded. |
| 5 | **The library owns scope-claim parsing** (space-only, RFC 6749). | 2026-12-02 | One parser replaces the consumers' local ones. |
| 6 | **Both admin forms are supported:** a dedicated exact admin scope set (`admin_scopes`, e.g. `admin/*.*`) **and** wildcard scopes. Made after fhir-server and fhir-server-ui were found to gate admin on `admin/` scopes. **Supersedes decision 4's "admin is dropped".** | 2026-12-02 | Admins who keep `admin/*.*` need no IdP regrant and keep working in fhir-server and fhir-server-ui; machine tokens that carry `access/*.*` are not administrators unless a service chooses wildcard admin. B1 and U13 narrowed, not closed. |
| 7 | `access/<slug>.*` selects a tenant for **any action** (read and write), as fhir-server does; `.read` read only; `.write` write only. The alternative (read-only `.*` until a holder audit) was offered and declined. | 2026-12-02 | **Accepted risk:** a live reader holding `access/<slug>.*` plus a write-covering resource scope gains tenant-scoped write after migration (today readers are refused on write routes). The holder audit (U6) covers those holders. X1 is resolved at the library level. |
| 8 | `action` is a **closed set**: `read` and `write`; any other value denies at the boundary, even for administrators and wildcard holders. | 2026-12-02 | Matches fhir-server's fail-closed vocabulary (`smartScopeParser.js:157-166`); adding `delete` or SMART v2 letters later is additive. Implemented in PR #85 after this decision. |
| 9 | **Each service decides** what is admin versus tenant-scoped access from its `user/` and `access/` scopes; the library supports both forms and prescribes neither. The dedicated `admin_scopes=("admin/*.*",)` plus `allow_all_tenants=False` setup is guidance. | 2026-12-02 | Each migration PR records the service's choice. mcp-fhir-agent's consumer-side `access/*.*` bypasses (reads and writes) are that service's decision in its own migration PR; X3 is delegated, not open at the library level. |
| 10 | **No Tech Design Review** will be filed; the owner's reasoning is that the model follows the FHIR server's. | 2026-12-02 | Stated accurately: it follows fhir-server's scope model **with deliberate differences** (exact `admin_scopes` tier, tenant identified by client key, `allow_all_tenants` required with no default, space-only claim parsing, `patient/` deny first; ADR 0001 lists them). **EA's agreement to skipping the TDR is not recorded**; the org's rules require EA approval, with a documented rationale, for an exception. The Jira ticket for this work is BAI-2233 (filed 2026-12-03). |
| 11 | **One 4.0.0 PR**, no split into an additive release and a later removal. **Reaffirmed 2026-12-03:** the owner accepts breaking the contract because all consuming projects will be updated after the merge. | 2026-12-02, reaffirmed 2026-12-03 | The org's additive-only rule is not met by this choice. A merge does not by itself break a consumer: every consumer pins its own `oidcauthlib` version (floors and lockfiles on `origin/main`), so a consumer breaks only when it adopts 4.0.0, which is why its migration PR (imports, removed names, `allow_all_tenants`, metrics and audit remap) must land with the bump. EA's decision on the clean break (X2) is open and no EA review of the removal is recorded. |
| 12 | **Administrators stay unrestricted for writes too** (Alvin Henrick's review of PR #85, 2026-12-03, asked for client-list membership on `write`; the owner declined on 2026-12-03). | 2026-12-03 | An administrator is allowed for any non-blank tenant key, in or out of the client list, for reads and writes, so a mistyped key is allowed. Every consumer with a write route must validate the tenant itself; `TenantSelection.unrestricted` must not drive a write filter or target. Documented in the `check_access` and `TenantSelection` docstrings, ADR 0002 and the README. 3.5.0 had no admin write path, so the alternative would not have broken existing behaviour. |
| 13 | **Admin follows fhir-server (5.0.0):** `admin/` scopes gate admin routes only; no tenant or data bypass; `admin_scopes` and `TenantSelection.unrestricted` removed; `has_admin_scopes` and `validate_admin_scopes` kept as the route gate. **Supersedes decisions 6 and 12.** | 2026-12-03 | An administrator is denied like any caller; admins who need data hold ordinary `user/` and `access/` scopes. ADR 0002 decision 12. |
| 14 | **Wildcard matches fhir-server (5.0.0):** `access/*.*`, `.read`, `.write` always select every eligible client for the suffix's action(s); `allow_all_tenants` removed; the known-tenant check is kept under a wildcard. | 2026-12-03 | Machine tokens with `access/*.*` plus a covering `user/` scope reach every known tenant. ADR 0002 decision 13. |

Added by the v2 review (author's fix, not an owner decision; the owner may reverse it): **`allow_all_tenants` has no default** (section 6). The review showed that the 3.5.0 default of `True` would fail open for machine tokens once the consumers' production pins are removed.

## 1. Problem (TD1)

`oidcauthlib.authorization` answers "which tier is this caller?" (`resolve_admin_access`, `oidcauthlib/authorization/admin_access.py:116`), returning an `AdminAccess` (`tier`, `allowed_client_keys`). The tenant and the action are never inputs.

Observed (each repo's `origin/main`, 2026-12-02, verified by `git grep`/`git show`):
- Every consumer re-derives the per-tenant answer from `allowed_client_keys`: `baileyai` (`utilities/security/admin_access.py`, `routers/admin_api_support.py`), `baileyai-skills-service` (`mcp_servers/auth/admin_access.py`, which imports `AdminTier` from the library and re-declares `AdminAccess` and `DenialReason`), `mcp-fhir-agent` (`admin/admin_access.py`, `admin/tool_call_logs/authorization.py`) and `code-mapping-service` (`auth/oidc_authenticator.py:96`, refusing unless the tier is `READER` and exactly one tenant is selected).
- A caller that checks only `tier` and forgets the tenant leaks across tenants; nothing makes the tenant check hard to omit.
- Scope-claim parsing is duplicated and inconsistent: `document-scanner@origin/main:documentscanner/scanning/adapters/oidc_token_verifier.py:121-130` (`value.split()`, any whitespace); `code-mapping-service@origin/main:codemappingservice/auth/scopes.py:11` (`value.replace(",", " ").split()`: whitespace and commas); baileyai, skills-service and mcp-fhir-agent split on any whitespace (reported by the rollout agents, not re-cited line by line here: `unproven` until the migration PRs cite them); the library splits on spaces only, internally in the userinfo path.
- The library is read-only by design: `access/<slug>.write` selects nothing (`client_slugs.py:22-23`, ADR 0001 amendment BAI-2168).

Driving requirement: product-owner request (Imran Qureshi, 2026-12-02): "the caller can ask what type of access the user has by passing in a tenant and type of access and the code should return yes or no", then "remove old admin api since we can fix all the project that use it". No PRD exists; recorded as such.

## 2. Requirements and NFRs (TD2)

Functional
- F1. `check_access(...)`: for one tenant, resource and action, return allow or deny plus a metric-safe reason.
- F2. `allowed_tenants(...)`: for one resource and action, every tenant the caller may use (all, or a set), so callers build query filters without a per-tenant loop.
- F3. `scopes_from_claims(...)`: one parser from token claims to a scope list.
- F4. Pure: no I/O, no environment. Any malformed element of `scopes` denies and never raises. A bare `str` passed as `scopes` raises `TypeError` (a programming error, the same convention as the kept `scopes_satisfy`).
- F5. The admin-tier API is removed (section 8).

Non-functional
- N1. Cost O(held scopes), no I/O. Target under 100 µs for 50 scopes (`unproven`: benchmark test in the PR).
- N2. Fail closed: blank, non-string, padded or non-printing elements deny (property test).
- N3. Tenant isolation: for any tenants A and B, a scope set that selects only A never allows B, for every resource and action; **and** a wildcard grant (`access/*.*`) never allows when `allow_all_tenants=False` (exhaustive decision-table test, as PR #84 did for tiers).
- N4. No client key or slug appears in `repr`, logs or reasons (existing `repr=False` rule).

## 3. Workload and datastore (TD3)

No datastore, I/O or new cache. Input is one token's merged scopes (tens of entries). `decision-guides/datastore-selection.md`: not applicable. No new cache, so the cache-ADR rule does not apply.

## 4. Abstract problem and reduction (TD4)

A **permission check on a (subject, resource-set, action) triple with wildcard-capable grants**, i.e. scope-based access control with OAuth scopes as capabilities. It reduces to primitives that exist:
1. *Grant covering*: `scope_covers` (`scopes.py:114`), reused unchanged.
2. *Resource-set selection*: `ClientSlugResolver` (`client_slugs.py:81`) and the fhir-server `access/` model: `icanbwell/fhir-server@208219b12:src/operations/security/scopesManager.js:53-83` (`getAccessCodesFromScopes(action, ...)` adds an `access/<code>` only when its suffix satisfies the requested action; per the independent review, 2026-12-02; the author has not re-read it, `unproven` until read).

**Not purely reuse:** `slug_from_access_scope` accepts only `.*` and `.read`, returns the same slug for both, and returns `None` for `.write` (`client_slugs.py:23`, `64-70`). Per-action selection (X1) therefore needs a **new suffix-aware selector** with its own tests; `slug_from_access_scope`'s contract stays unchanged. Anti-patterns checked: no state on FHIR `Task`, no policy on `meta.security`, no orchestrator, no second writer for an event hop.

## 5. Options (TD5)

Two axes are decided: the API shape (including whether the old API is removed or deprecated) and the admin model. They are compared separately.

**5a. API shape and transition**

| | (i) Expand-contract: add the new functions in 3.x, deprecate the tier API, remove it later | (ii) Clean break in 4.0.0 (chosen by owner) | (iii) Do nothing |
|---|---|---|---|
| Consumers | Migrate one at a time, but the semantic changes (admin model, space-only parsing, `.write`) still pass through a mixed state, so this is not free of lockstep risk | All four must deploy together | Keep deriving it themselves |
| Org rule ("breaking change runs in parallel", additive-only) | Satisfied: old contract intact during transition (`api-design-rubric.md#rub-api-breaking`) | Needs EA-approved migration plan (X2) | n/a |
| Rollback | Pin to previous 3.x; old API still present | Pin to 3.5.x and restore helm values (section 8) | n/a |
| Reversibility | High | Low once 4.0.0 is adopted | n/a |
| Feasibility | The new names (`check_access`, `allowed_tenants`, `scopes_from_claims`, ...) do not collide with the 3.5.0 `__all__` (`oidcauthlib/authorization/__init__.py:35-50`, per the review) | Same | n/a |

The owner chose (ii) on 2026-12-02; no hard constraint that outranks (i)'s org-rule compliance and rollback granularity is recorded beyond that choice. (i) is the org's default path and remains available if EA rejects (ii) at X2; the implementation is structured so the new functions can ship in a 3.x release first without rework.

**5b. Admin model**

| | Exact-match configured admin tier (today) | **Wildcards (`user/*.*` + `access/*.*`) (chosen)** |
|---|---|---|
| fhir-server parity | Differs (ADR 0001 lists it as deliberate) | Matches for tenant selection; fhir-server's `admin/` does not bypass tenant filtering (ADR 0001:153-155, per the review) |
| IdP grants | `admin/*.*` via group mapping (`baileyai@08206584:.helm/baileyai/common.values.yaml:35-47`, per the review) | Admins must hold `user/*.*` + `access/*.*`; `scope_covers` never lets `admin/` cover `user/` (`scopes.py:147-152`) |
| Risk | Current model | Existing admins lose access until IdP grants change; existing holders of `user/*.*` + `access/*.*` gain admin |
| Reversibility | n/a | Reverting is an IdP change plus a library pin |

Decision 4 (2026-12-02) chose wildcards; **decision 6 (same day, after fhir-server and fhir-server-ui were checked) supports both**: a dedicated exact `admin_scopes` set (for example `admin/*.*`) and wildcard scopes. Trade-off accepted: the library keeps one extra parameter and `has_admin_scopes`, in exchange for no IdP regrant, no lockout, and admins who keep working in fhir-server and fhir-server-ui; wildcard admin remains available to services that want it and accept its machine-token risk.

## 6. Contract (public API, breaking: 4.0.0)

```python
class AccessDenialReason(StrEnum):             # metric-label safe; consumers need a default branch
    PATIENT_SCOPE = "patient_scope"
    UNKNOWN_TENANT = "unknown_tenant"
    TENANT_NOT_SELECTED = "tenant_not_selected"
    MISSING_SCOPE = "missing_scope"            # no held scope covers user|system/<resource>.<action>

@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    reason: AccessDenialReason | None          # __post_init__ enforces: None iff allowed

@dataclass(frozen=True)
class TenantSelection:
    unrestricted: bool                          # administrator only: no tenant filter at all, untagged records included
    all_tenants: bool                           # administrator or wildcard grant: every client in the resolver
    keys: frozenset[str] = field(repr=False)    # clients.all_keys when all_tenants; the named keys otherwise; empty only for a denial
    # __post_init__: unrestricted implies all_tenants; a denial (all_tenants False, keys empty) can never read as "all tenants" 

def check_access(*, scopes: Iterable[str], tenant: str, resource: str, action: str,
                 clients: ClientSlugResolver, allow_all_tenants: bool,
                 admin_scopes: Sequence[str] = ()) -> AccessDecision: ...
def allowed_tenants(*, scopes: Iterable[str], resource: str, action: str,
                    clients: ClientSlugResolver, allow_all_tenants: bool,
                    admin_scopes: Sequence[str] = ()) -> TenantSelection: ...
def scopes_from_claims(*, claims: Mapping[str, object] | None) -> tuple[str, ...]: ...
    # `scope` and `scp`, string or list; space character only; blanks dropped; list items taken whole (PR #84)
```

- **`allow_all_tenants` is a required keyword with no default** (review blocking finding; it was a required keyword before 3.5.0, ADR 0001:40). All four consumers pass or pin `False` today, so no consumer relies on a default. A `TenantWildcard` enum instead of a bool is an alternative if a boolean-flag parameter is rejected at review (API rubric B1).
- **`tenant` is the exact client key** (the key `ClientSlugResolver.all_keys` and `keys_by_slug` values hold): case-sensitive, never trimmed or case-folded. Consumers already compare keys exactly (`baileyai@08206584:baileyai/utilities/security/admin_access.py:84-86`; `mcp-fhir-agent:mcpfhiragent/admin/tenant_filter.py:4-5`, per the review). Under a wildcard grant the tenant must still be in `clients.all_keys`, otherwise `UNKNOWN_TENANT`. fhir-server uses an access code (slug) as the tenant; this library uses the key (decided here, to match the existing consumers).
- **Claim parsing is now implemented once.** PR #85 (commit 1cfdd8c) makes `OidcUserInfoManager.build_scopes` call `scopes_from_claims`, so the live path and the public function parse `scope`/`scp` identically (list items whole, strings split on the space character). Before that change the live path split list items on spaces, so `{"scope": ["Support user/chat.read"]}` granted `user/chat.read`; this is a narrowing that fails closed. (The existing parser is public, not internal; v3 said otherwise.)
- **Required follow-ups to the contract above (from the v3 review, not yet in PR #85):** (a) `TenantSelection` must carry `clients.all_keys` when all tenants are selected, never an empty set, and enforce that in `__post_init__`, as `AccessDecision` does, because an empty `keys` currently means both "all tenants" and "none"; (b) `action` should be a closed set (`read`, `write`, and the SMART v2 letters only if adopted), with unknown values denied at the boundary, as fhir-server does (`smartScopeParser.js:157-166`); (c) a rule, owned and tested, for records with no tenant tag and for records keyed to clients outside the mapping (3.5.0 shows them only to the admin tier).
- **Reasons are metric labels only.** `UNKNOWN_TENANT` and `TENANT_NOT_SELECTED` together reveal whether a tenant exists; a consumer must not return the reason in a client-facing response body. Stated as a contract rule in the docstrings and README.

`check_access` order: (0) any `patient/` scope: deny `PATIENT_SCOPE`, before everything including admin; (0b) **administrator** (decision 6): if `admin_scopes` is non-empty with no blank, padded or non-string entry and **every** entry is held **exactly** (`has_admin_scopes`: no wildcard, no `system/`-`user/` alias, so `admin/*.read` never satisfies a configured `admin/*.*`), allow for any resource, action and non-blank tenant, **without** requiring the tenant to be in `clients.all_keys` (3.5.0's admin tier was unrestricted; a typo'd tenant key is therefore allowed for administrators, by design, as today); an empty or malformed `admin_scopes` admits nobody as administrator and evaluation continues; (1) the remaining steps are the wildcard and named-tenant path, unchanged: (2) no held scope covers `user/<resource>.<action>` (`system/` interchangeable): deny `MISSING_SCOPE`; (3) tenant not in `clients.all_keys`: deny `UNKNOWN_TENANT`; (4) tenant not selected: deny `TENANT_NOT_SELECTED`; (5) allow.

**Tenant selection (X1, proposal, needs security sign-off).** `access/<slug>.*` selects its client for any action; `access/<slug>.read` for read actions only; `access/<slug>.write` for write actions only; the `*` slug selects every client only when `allow_all_tenants` is true. Today `.write` selects nothing: this is **new grant semantics**, implemented with a new suffix-aware selector (section 4). fhir-server already scopes access codes by action (section 4).

**Admin (decision 6): two supported forms.** (a) a **dedicated exact scope set** passed as `admin_scopes` (for example `("admin/*.*",)`): the only form fhir-server and fhir-server-ui understand, requiring no IdP regrant, and, with `allow_all_tenants=False`, the recommended setup for any service whose machine tokens carry `access/*.*` (machine tokens are then not administrators and stay single-tenant); (b) **wildcard scopes**, i.e. whoever holds scopes covering the resource and action (typically `user/*.*`) plus `access/*.*`, which is an all-tenant reader/writer only where the service passes `allow_all_tenants=True`. Which form a service relies on is that service's choice and must be recorded in its migration PR. `allowed_tenants` returns `unrestricted=True` (with `all_tenants=True`, `keys=clients.all_keys`) for administrators, `unrestricted=False, all_tenants=True, keys=clients.all_keys` for the wildcard path, the named keys otherwise, and `all_tenants=False` with an empty `keys` only for a denial; `unrestricted` is how a consumer keeps showing records that carry no tenant tag to administrators only, as the 3.5.0 admin tier does.

Removed in 4.0.0: `resolve_admin_access`, `AdminAccess`, `AdminTier`, `DenialReason`, `validate_reader_configuration`, `ReaderConfigurationError`, and `has_reader_scopes`. **Restored after PR review (2026-12-03):** the 3.x startup refusals of an unsafe admin set live on as `validate_admin_scopes` (startup, raises `AdminScopesConfigurationError`) and inside `check_access` and `allowed_tenants` (an admin set containing an `access/` scope, or only generic OIDC scopes, admits nobody), because every service token carries `access/*.*` and every token carries `openid`; and `CACHE_VERSION` is 3 so userinfo entries written by the 3.x parser are not reused. Kept: `has_admin_scopes` (decision 6: exact all-of match; the gate for admin routes that name no tenant, replacing the earlier plan to use `scopes_satisfy` there, which would widen to wildcard holders), `ClientSlugResolver`, `slug_from_access_scope` (contract unchanged), `parse_client_keys_lenient`/`_strict`, `ClientKeysFormatError`, `has_patient_scope`, `scopes_satisfy` (for non-admin, tenant-less checks). Whether `scope_covers`/`has_reader_scopes` are exported must be settled at implementation (U4).

Invariants (each tested): no tenant, no allow; a `read` grant never allows `write`; `patient/` always denies; unknown tenant never allows; different-case key is outside the set; `access/*.*` plus `system/*.*` or `user/*.*` denies every tenant when `allow_all_tenants=False`; `system/` and `user/` interchangeable only for covering; `check_access(...).allowed` equals membership in `allowed_tenants(...)` for every tenant. Contract tests (`test_public_contract.py`, `test_public_exports.py`) are rewritten in the same PR.

## 7. Why a major release, and the way back

Removing exported names is a breaking change; the org rule is additive-only, with a break as a new `.vN` and an EA-approved migration plan run in parallel. The owner chose a clean break (decision 2). **X2 (owner: EA, before build is released, not before it is built on a branch):** accept 4.0.0 with simultaneous migration, or require expand-contract (option 5a-i). Until X2 is resolved the PR stays a draft and no release is cut.

## 8. Removal review, migration inventory and rollback

Evidence: each repo's `origin/main`, 2026-12-02.

| Symbol / behavior | baileyai | baileyai-skills-service | mcp-fhir-agent | code-mapping-service |
|---|---|---|---|---|
| `resolve_admin_access` | wrapper `resolve_admin_access_with_user_info` | wrapped, re-exported | `admin_access.py`, `tool_call_logs/authorization.py` | `oidc_authenticator.py:96` |
| `AdminAccess` / `AdminTier` / `DenialReason` | `admin_api_support.py`, `security/admin_access.py` | **imports `AdminTier` from the library** (`mcp_servers/auth/admin_access.py:23-24`); re-declares `AdminAccess` and `DenialReason` | yes | `AdminTier` |
| `has_admin_scopes` / `has_patient_scope` | **`utilities/security/request_auth.py:24-25`, `:176` (`has_admin_scopes`)** | **`mcp_servers/auth/bearer_auth_manager.py:11`, `:367` (`has_admin_scopes`)** | yes | n/a |
| `validate_reader_configuration` / `ReaderConfigurationError` | env vars | `api.py:184`; also re-declares `ReaderConfigurationError` and re-exports `AdminTier` (`admin_access.py:33,175`) | **`utilities/environment/mcp_fhir_agent_environment_variables.py:11-14`, call and re-raise at `:871-877`** | `settings.py` |
| local claim parser | `request_auth.py` `_claim_scopes` (any whitespace; reported) | `mcp_servers/auth/__init__.py` (any whitespace; reported) | `scopes_from_claims` x2 (any whitespace; reported) | `auth/scopes.py:11` (whitespace and commas) |
| `allow_all_tenants` today | `ADMIN_READER_ALLOW_ALL_TENANTS=false` in helm | `false` in helm | `false` in helm | `allow_all_tenants=False` (`oidc_authenticator.py:101`) |
| metrics that disappear | `reader_write_attempt`, `scope_resolution_failed` (`admin_api_support.py:71-72`, per the review) | `scope_check_denied_total` labels | `admin_tier_total`, reasons `unmapped_access_scope`, `reader_write_attempt` (`admin/admin_access_metrics.py`, per the review) | none found |

Metrics the v3 review found missing from the table: mcp-fhir-agent also emits `scope_check_denied_total`, `admin_tenant_filter_denied_total` and `admin_tenant_filter_applied_total` (`admin/admin_access_metrics.py:63,73,78`). Audit events (separate from metrics): baileyai writes `admin_tier` and `allowed_client_key_count`, and writes the request client key only for the admin tier (`routers/admin_api_support.py:178-196`); dropping the tier changes these compliance records.

Plus `document-scanner`: has its own parser (`oidc_token_verifier.py:125-131`), so it joins the parser migration even though it uses no removed API; `mcp-server-gateway` also parses scopes itself (`mcp_server_gateway/mcp_servers/auth/token_reader_verifier.py:90`, `scope_text.split(" ")`, per the v3 review). mcp-fhir-agent's `scopes_from_claims` in `fhir_scopes_manager.py` is space-only with strip (its second parser, in `admin/tool_call_logs/authorization.py`, splits on any whitespace). `mcp-server-gateway`, `language-model-common`, `fhir-notes-vector-store`, `kill-the-clipboard-scanner` and the cookiecutter template use no removed API (rollout agents' greps, 2026-12-02): floor bump only; `unproven` for parsers until each is cited.

Test references to the removed API: counts differ by pattern and method (the review's `git grep -c` and the red team's gave different numbers); the exact pattern and per-repo counts are an `unproven` item until the migration PRs produce them.

**Per-repo migration** (each its own PR): replace tier gates with `check_access` (point checks) and `allowed_tenants` (filters); delete local `AdminAccess`/`DenialReason` re-declarations and the local claim parsers; remove admin/reader env configuration and helm values; **pass `allow_all_tenants=False` explicitly (today's value) at every call site**; `code-mapping-service`'s "exactly one tenant" rule becomes `allowed_tenants(...)` with one key. Admin routes that name no tenant use `has_admin_scopes` (exact all-of, kept), not `scopes_satisfy`. `FhirWriteAuthorizationChecker` stays (section 9).

**Metric and alert remap (required before each migration PR merges):** map each removed metric label to an `AccessDenialReason` or a consumer-owned counter; add a consumer-side counter for allows granted through `access/*` wildcards (the new failure mode). The mapping is part of each PR, with the alert definitions that reference the old labels updated in the same change.

**Rollback (per service):** restore is "pin `oidcauthlib` to 3.5.x, restore the removed helm values and env keys, redeploy". The removed values are today's documented rollback lever (`baileyai@08206584:.helm/prod-ue1.values.yaml:68`, per the review), so each migration PR keeps the old values in a clearly marked revert commit or note. Order: because mixed versions give inconsistent 403/200 for one token, roll back all four services together, in the reverse of the deploy order. Deploy order and the exact per-service revert steps are to be written into each migration PR (open item U5).

**Non-library consumers of the `admin/` scope (added in v4; neither imports `oidcauthlib`, both are JavaScript; verified on each repo's `origin/main`, 2026-12-02):**
- `fhir-server`: `ScopesManager.getAdminScopes` returns any scope starting with `admin/` (`src/operations/security/scopesManager.js:390`) and gates every `/admin/*` route (`src/routeHandlers/admin.js:119, 251, 480`); `hasAdminScopeForAction` additionally requires the CRUDS letter from the suffix (`admin/*.read` grants read and search, `admin/*.write` grants create, update and delete, `admin/*.*` all five; `readme/scopes_v2.md:186-198`). `ScopesValidator.isAdminScope` (`scopesValidator.js:447`, resource segment must be `*`) allows `_explain`, `_debug` and `_setIndexHint` on search, graph, history, `$everything` and GraphQL paging. Admin does **not** bypass tenant filtering there; only the `access/*` wildcard does (`docs/resource-authorization.md` §7). Its integration tests mint `admin/*.*` tokens (`src/tests/integration/common.js:393-395`).
- `fhir-server-ui`: sets `isAdmin` when any space-separated scope starts with `admin/` (`src/utils/jwtParser.ts:67`); `src/App.tsx:68` shows the admin route tree only for `isAdmin`, and `src/pages/HomePage.tsx:76` shows the admin section the same way. This is display-only gating; fhir-server enforces. It never reads `access/*`, `user/*` or `system/*` to decide admin.

Consequence (resolved by decision 6): the `admin/*.*` scope is the one admin discriminator shared by baileyai, fhir-server and fhir-server-ui (the Okta groups that deliver it, `fhir/prod/admin/*.*` among them, serve all three). Under decision 4 alone, admins who moved to `user/*.*` + `access/*.*` and dropped `admin/*.*` would get 403 on every fhir-server `/admin/*` route, lose the debug parameters, and lose the fhir-server-ui admin pages. Decision 6 avoids that: admins keep `admin/*.*`, which `check_access` accepts as `admin_scopes`. No migration PR is planned for either repo; whether any environment's admins lack `admin/*.*` today is part of the holder audit (U13).

**`cache_gate` import paths (owner instruction 2026-12-02: keep `__init__.py` empty in this project):** `oidcauthlib/cache_gate/__init__.py` is now empty too, so `from oidcauthlib.cache_gate import VersionGate` and `AdvisoryLock` no longer work. Consumers that import from the package (verified on each repo's `origin/main`, 2026-12-02): `baileyai` (`baileyai/services/release_cache_gate_service.py:6`, `VersionGate`) and `baileyai-skills-service` (`baileyai_skills_service/container/container_factory.py:69`, `mcp_servers/skills_initialization.py:27`, `mcp_servers/tool_catalog/registry_loader.py:24`, and two test files, all `VersionGate`). They must switch to `from oidcauthlib.cache_gate.version_gate import VersionGate` (and `...advisory_lock import AdvisoryLock` for `AdvisoryLock`) in their 4.0.0 migration PRs, even though they use no removed authorization API. `language-model-common` already imports from the `cache_gate` submodules (per its migration agent's report; not re-cited here). No other repo under `~/git` imports `oidcauthlib.cache_gate`.

**Required content of every migration PR (added by the v3 review):** (1) an audit-field remap alongside the metric remap: define what replaces `admin_tier` and `allowed_client_key_count`, and when a request key may be audited; (2) a cross-tenant integration test: tenant A's token never returns tenant B's rows, including rows with no tenant tag; (3) the required scope set per admin-only route that names no tenant (for example `/reload`, skills-service Copy and change-author), since `scopes_satisfy` with a concrete requirement is covered by machine `user/*.write` or `system/*.*` and a wildcard requirement is matched only by an identical string.

**Sequencing and a deploy-and-soak precondition:** merge the open 3.5.0 bump PRs first (baileyai #715, baileyai-skills-service #438, mcp-fhir-agent #1233, code-mapping-service #19, plus the non-authorization bumps), **and deploy and soak 3.5.0 in all four services before any 4.0.0 migration merges**: the rollback target "pin 3.5.x" has never run in production (the lockfiles on `origin/main` are on 3.2.0 or 3.3.0, and 3.5.0 itself changed behavior). The soak criterion and the ordered deploy-and-revert steps, including reverting IdP grants, are open (U5) and must be written here before the 4.0.0 PR merges.

## 9. Related prior art: write authorization (corrected)

`mcp-fhir-agent@origin/main:mcpfhiragent/fhir/fhir_write_authorization_checker.py` (354 lines) authorizes writes by **patient ownership** (the caller's own `clientFhirPatientId` claim) **and already lets `access/*.*` bypass it**: line 223 `if "access/*.*" in scopes and not has_patient_scope(scopes=scopes):` sets `has_unrestricted_write_scope`, and lines 268-272 then return `allowed=True, reason="User has access/*.* scope to write any FHIR resource"` (verified 2026-12-02; the rest of the file, and what it does with `patient/` scopes in the other branches, is not read: `unproven`). So a tenant-wide wildcard grant is **already** a substitute for the ownership check in that service. X3 (owner: mcp-fhir-agent owner): decide whether `access/*.write` under X1 gains the same bypass, and whether it should. `check_access` does not replace or call this checker.

## 10. Diagrams (TD18)

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Consumer service
    participant L as oidcauthlib.authorization
    C->>S: request (bearer token) for tenant T, resource R, action A
    S->>S: verify token (identity = token subject)
    S->>L: scopes_from_claims(claims) merged with userinfo scopes
    L-->>S: scope list
    alt single tenant
        S->>L: check_access(scopes, T, R, A, clients, allow_all_tenants=False)
        L-->>S: AccessDecision(allowed, reason)
    else list or filter
        S->>L: allowed_tenants(scopes, R, A, clients, allow_all_tenants=False)
        L-->>S: TenantSelection(all or keys)
    end
    S-->>C: 200 scoped data, or 403 (reason is a metric label only)
```

Render: `unproven` (GitHub markdown; not yet viewed rendered).

## 11. Scale, multitenancy and security (TD8, TD11)

**[v7, 5.0.0: the paragraph below describes the 4.0.0/4.0.1 mitigation (`admin_scopes`, `allow_all_tenants=False`), which was removed. In 5.0.0 a machine token holding `access/*.*` plus a covering `user/` scope is allowed for every known tenant, as in fhir-server; the mitigation is now per consumer (regrant single-tenant tokens `access/<slug>.*`, restrict `ClientSlugResolver` with `is_eligible`, audit holders); see README "Security risks" item 2 and ADR 0002 decision 13. The TD11 finding is therefore not narrowed any more; it stays open for the security review.]**

No data volume. Multitenancy is the feature: N3 is the isolation test. **Blocking finding (v3 review, TD11): narrowed by decision 6, not closed.** Decision 6 supplies fix (1) of the review (a dedicated admin discriminator) without removing wildcard support: a service whose machine tokens carry `access/*.*` passes `admin_scopes=("admin/*.*",)` and `allow_all_tenants=False`, so machine tokens are not administrators and stay single-tenant, and admins keep working with no IdP regrant. The finding is **not** recorded as closed: the reviewer has not agreed, each service must record which form it uses, and mcp-fhir-agent's consumer-side `access/*.*` bypasses still need enumeration and a decision. The original finding text follows for the record; its "regrant" premise applies only to a service that chooses wildcard admin. **Original text:** Wildcard admin cannot tell a human administrator from a service or client-credentials token: both carry `access/*.*` (`baileyai@08206584:.helm/prod-ue1.values.yaml:73-74`, baileyai#691; `mcp-fhir-agent:playbooks/RELATIONSHIPS.md:19` records a client-credentials token with `access/*.*`, `user/*.read`, `user/*.write`). Two outcomes follow, and the design cannot yet choose between them: with `allow_all_tenants=False` (the pinned value everywhere) no wildcard holder reaches any tenant-bound resource, so the "admins keep working after the IdP regrant" intent fails; with `True`, every machine token holding a covering scope becomes an all-tenant principal. In mcp-fhir-agent, `access/*.*` also already bypasses person ownership for reads (`fhir_scopes_manager.py:249-252`) and writes (`fhir_write_authorization_checker.py:223, 270-272`); `admin/*.*` triggers neither, so regranting admins `access/*.*` would give human admins act-as-any-person access to patient data outside this library. The v3 review's two fixes were (1) keep a dedicated admin or all-tenants discriminator scope, which ADR 017 in baileyai chose on 2026-11-20 for this reason, or (2) enumerate and decide every consumer-side `access/*.*` bypass before any grant change. fhir-server and fhir-server-ui add a second reason against dropping the dedicated scope: both gate admin on the `admin/` namespace (section 8, "Non-library consumers"), so admins who lose `admin/*.*` lose the fhir-server admin routes and debug parameters and the fhir-server-ui admin pages. **The owner was asked on 2026-12-02, before these two repos were checked, and chose to keep wildcard admin, i.e. fix (2) or accept the risk; the owner has not yet been asked again with this information (U13).** Until (2) is done (every consumer-side `access/*.*` bypass enumerated and decided, a per-caller human-versus-machine discriminator defined or its absence accepted explicitly, the holder audit run, the security review held), **no IdP grant changes and no release.** EA's agreement to carrying this forward rather than closing it is not recorded.

Security risks, all needing security review (owner to be assigned, section 15) before 4.0.0 is adopted:
0. **`access/<slug>.*` widens from read-only to read and write.** Today the reader tier is read-only (`client_slugs.py:22`); under X1 a live reader holding `access/<slug>.*` plus a write-covering resource scope gains tenant-scoped write. The holder audit (U6) must include holders of `access/<slug>.*` plus `user/*.*` or `user/*.write`, or `.*` must stay read-only until it does.
1. **Admin widening and lockout (only for services that choose wildcard admin).** With decision 6 no IdP regrant is needed for admins who keep `admin/*.*`. A service that instead relies on wildcards for admin changes the admin set from an exact configured scope to `user/*.*` + `access/*.*`: existing admins lose access until their IdP grants change, and existing holders of `user/*.*` + `access/*.*` become admins. A per-environment holder audit (IdP holders of `admin/*.*`, of `user/*.*` + `access/*.*`, and of `system/*.*` + `access/*.*`) is a **before-build** item (U6, U13).
2. **Machine tokens.** Service and client-credentials tokens carry `access/*.*` (`baileyai@08206584:.helm/prod-ue1.values.yaml:73-77`, baileyai#691, per the review). With the required `allow_all_tenants=False` argument they stay single-tenant-or-nothing; the tests in section 6 cover it.
3. **Claim-parsing narrowing.** Space-only parsing fails closed; an IdP that emits commas or tabs loses scopes. `code-mapping-service` parses commas today and is the most exposed. Per-IdP claim format is `unproven` until sample tokens per issuer are checked (U7).
4. **`.write` tenant selection (X1)** is new grant semantics and interacts with the existing write-checker bypass (section 9).
5. **Reason disclosure:** reasons are metric labels only (section 6).
No PHI handled by the library; tests use synthetic scopes and tenant keys. Auth stays OAuth/OIDC scopes only.

## 12. Failure and observability (TD9-TD10)

Pure function: no retries, timeouts or circuit breakers apply. Idempotent by construction. The kept `ClientSlugResolver` and `parse_client_keys_*` still log warnings, and the ambiguity warning names the slug by design (`client_slugs.py:133-136`; asserted by `tests/authorization/test_no_sensitive_values_in_output.py:36`), so the earlier claim of "never a slug or key" was wrong; no client key is logged, and `check_access`'s own fail-closed warnings (PR #85) carry the exception type name only. Removing the slug from the ambiguity warning is a possible 4.0.0 change, not made here. Reasons are metric labels; consumers own counters and alerts, remapped per section 8, including a counter for wildcard-derived allows. No library-side metric is added.

## 13. Infrastructure and access footprint

- **AWS resources, IAM permissions, public endpoints:** none new. The artifact is a PyPI release of `oidcauthlib` through the existing `python-publish.yml`.
- **IdP scope dependency outside the library:** fhir-server and fhir-server-ui require an `admin/` scope for admin routes, debug parameters and admin pages (section 8). With decision 6, admins keep `admin/*.*` and nothing changes for them; only a service that chooses wildcard admin needs `user/*.*` + `access/*.*` granted to admins (and must not drop `admin/*.*` while fhir-server and fhir-server-ui are in use).
- **IdP / Descope scope changes (not N/A):** (1) **only for a service that chooses wildcard admin:** admins move from `admin/*.*` (Okta group mapping, `baileyai@08206584:.helm/baileyai/common.values.yaml:35-47`, per the review) to `user/*.*` + `access/*.*`; (2) `access/<slug>.write` becomes a grant (X1); (3) machine clients' scopes are unchanged but now matter under `allow_all_tenants=False`. Exact per-client scope grants are to be listed per environment in the holder audit (U6).
- **Helm keys removed** (per consumer, per environment): `ADMIN_SCOPES`, `ADMIN_READER_SCOPES`, `ADMIN_READER_ALLOW_ALL_TENANTS` (and equivalents) in baileyai, baileyai-skills-service and mcp-fhir-agent; the exact list per repo and environment comes from each migration PR (U5).
- **Cost:** N/A: library release, no infrastructure.

## 14. Step 0: prior-art record (TD15)

| # | Query | Where | Hits | Date |
|---|---|---|---|---|
| 1 | `def has_access` | `gh search code --owner icanbwell --language python` | 0 | 2026-12-02 |
| 2 | `def check_access` | same | 1 (`bwell_platform/apps/mychart/parsers/mychart.py`, unrelated) | 2026-12-02 |
| 3 | `oidcauthlib.authorization` | same | 25 files: 4 consumers plus the library and its tests | 2026-12-02 |
| 4 | removed-symbol pattern (`resolve_admin_access\|AdminAccess\|AdminTier\|DenialReason\|has_admin_scopes\|validate_reader_configuration\|has_patient_scope\|scopes_satisfy\|ClientSlugResolver\|parse_client_keys\|slug_from_access_scope`) | `git grep` on `origin/main`, four consumers, excluding `tests/` | section 8 (corrected by the v2 review) | 2026-12-02 |
| 5 | fhir-server access-code scoping | `icanbwell/fhir-server@208219b12:src/operations/security/scopesManager.js:53-83` | read by the independent reviewer, **not by the author** | 2026-12-02 |
| 6 | write authorization | `mcp-fhir-agent@origin/main:mcpfhiragent/fhir/fhir_write_authorization_checker.py` | lines 221-225, 268-273 read by the author; the other lines not | 2026-12-02 |
| 8 | `admin/` scope handling in non-library consumers | `git grep` and `git show` on `origin/main` of `fhir-server` (`scopesManager.js`, `scopesValidator.js`, `admin.js`, `docs/resource-authorization.md`, `readme/scopes_v2.md`) and `fhir-server-ui` (`jwtParser.ts`, `App.tsx`, `HomePage.tsx`) | both use the `admin/` namespace (section 8) | 2026-12-02 |
| 7 | Confluence approved-design corpus | independent reviewer's CQL on `access/*.*` / `tenant reader` / `oidcauthlib` | 6,380 results (too broad); surfaced ENTARCH "TDD: Code Mapping Service" (6914670739, EA-3047), a consumer whose single-tenant gate this design rewrites | 2026-12-02 |

**Predecessor designs (cited, as required):** `baileyai-skills-service@origin/main:docs/superpowers/specs/2026-11-20-admin-chat-read-scope-design.md` (F3: `user/chat.read` never grants a write or privileged action, a rule X1 must be reconciled with; OI-8: slug equals client name is unverified, which `check_access` inherits unless `tenant` is the exact key as defined in section 6) and `docs/adr/0021-admin-rule-shared-library-or-copies.md` (the decision that created the shared library). 4.0.0 keeps the shared library and changes the admin model they describe.

**Decision this design no longer reverses (v5):** `baileyai@origin/main:adrs/017-admin-gate-patient-deny-and-strict-userinfo.md` and baileyai PR #691 (BAI-1925, merged 2026-11-23; cutover 2026-11-20) moved the admin gate off `access/*.*` on purpose: "`access/*.*` is a broad resource-access scope, not an admin scope" (ADR 017:13-14, 59-62, per the v3 review). Decision 4 would have abandoned that dedicated scope; decision 6 restores it as a supported form (`admin_scopes`), so baileyai can keep ADR 017's model. Wildcard admin stays supported for services that want it; any service that adopts it is departing from ADR 017 for that service and must say why (U9).

Not yet run by the author: a scoped Confluence CQL search filtered to `Status: Approved`; the substrate `reference-architectures/` check; reading `scopesManager.js` and the rest of the write checker. **Open (U3, owner: author), to be done before submission.** Reuse: `scope_covers`, `ClientSlugResolver`, `has_patient_scope`, `scopes_satisfy`; **not** reused: `slug_from_access_scope` (section 4).

## 15. Governance (TD13-TD14)

- **Ticket:** BAI-2233 (filed 2026-12-03 with the owner's approval) tracks the 4.0.0 work. Commits before that date used `BAI-2168` (the merged 3.5.0 ticket, #83 and #84) and are not rewritten on the pushed branch; new commits and the PR title use BAI-2233. The Gecko acceptance and the status of the TDR exception are recorded on BAI-2233.
- **Tech Design Review:** the owner decided on 2026-12-02 that none is needed because the model follows the FHIR server's. **EA's agreement to this exception is not recorded**; the org's rules require EA approval with a documented rationale, scope, owner, Jira ticket and expiry for a true exception. The design differs from fhir-server in the ways listed in decision 10, so "just matches fhir-server" is not the whole story. No TDR is filed.
- **ADR:** new `adrs/0002-resource-action-access-check.md` (MADR) superseding ADR 0001's tier model. Note ADR 0001 is itself "Status: proposed ... No EA review was held and no EA approval is claimed" (`adrs/0001-authorization-tiers-from-scopes.md:3-4`, per the review); **this design inherits that unreviewed state** for the `system/` alias and space-only parsing, and cannot cite ADR 0001 as an approved authority.
- **Security review:** owner to be assigned (U8).
- No FHIR resource use: no FDR. No new technology: no registry proposal.
- Cite in every PR: this doc, the review record, ADR 0001 (as unreviewed predecessor), library release 3.5.0.
- The "for EA review" status is withheld until Step 0 (U3) is complete.

## 16. Open decisions and unproven items

| # | Item | Owner | Status |
|---|---|---|---|
| X1 | `.read`/`.write`/`.*` tenant-selector semantics | Imran Qureshi | **decided 2026-12-02 (decision 7)**; the live-reader write widening is an accepted risk; security review and holder audit still outstanding |
| X2 | 4.0.0 clean break vs expand-contract under the org's rule | EA | **owner decision (2026-12-02, reaffirmed 2026-12-03): accept the clean break, all consumers updated after merge**; EA's agreement and an EA-approved migration plan are **not recorded** |
| X3 | mcp-fhir-agent's `access/*.*` write and read bypasses | mcp-fhir-agent owner | **delegated to that service's migration PR (decision 9)**, not a library-level item |
| U1 | N1 latency target | author | `unproven` until benchmarked |
| U2 | Mermaid render | author | `unproven` (not viewed) |
| U3 | Step 0: scoped Confluence CQL, substrate check, read `scopesManager.js` and the whole write checker | author | not run |
| U4 | Whether `scope_covers`/`has_reader_scopes` are exported | author | verify at implementation |
| U5 | Per-service rollback and deploy order; exact helm keys per repo and environment | each migration PR | open |
| U6 | Per-environment IdP holder audit (`user/*.*` + `access/*.*`, `system/*.*` + `access/*.*`) and the admin grant change | owner / IdP admins | open, before build |
| U7 | Per-IdP scope-claim format (commas/tabs) and parser citations for baileyai, skills-service, mcp-fhir-agent | each consumer | `unproven` |
| U8 | Security review owner and ticket | Imran Qureshi | open |
| B1 | **Blocking (v3 review), narrowed by decision 6, not closed:** wildcard admin cannot distinguish human admins from machine tokens, and mcp-fhir-agent's `access/*.*` bypasses widen PHI access. Decision 6 offers the dedicated discriminator (`admin_scopes`); still required: each service records which form it uses, every consumer-side `access/*.*` bypass is enumerated and decided, the holder audit and security review are held | Imran Qureshi (reviewer agreement and EA's agreement not recorded) | **open, blocks any grant change and release** |
| U9 | Under decision 6 baileyai can keep ADR 017's model. Any service that chooses wildcard admin must record its rationale for departing from ADR 017 | each service owner | open |
| U13 | fhir-server and fhir-server-ui gate admin on `admin/` scopes. **Answered by decision 6:** admins keep `admin/*.*` and `admin_scopes` accepts it. Remaining: extend the holder audit to `admin/*.*` holders per environment and confirm that no environment's admins lack it | Imran Qureshi | open (audit only) |
| U10 | `TenantSelection` invariants are implemented (PR #85, commit ea8347e); closed `action` set decided (decision 8) and implemented after this version; the untagged-record rule is `TenantSelection.unrestricted` (administrator only) | author | closed action set pending PR #85 merge of the latest commit |
| U11 | Deploy-and-soak 3.5.0 in all four services; ordered cutover and revert runbook including IdP revert (section 8) | each consumer owner | open |
| U12 | Corrected citation points from the v3 review (write checker `return` at `:270`; baileyai prod chart is `.helm/common.values.yaml`, not `.helm/baileyai/common.values.yaml`) | author | open |

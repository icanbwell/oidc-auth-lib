Status: DRAFT v3 (v2 independent review findings applied; review of v3 pending) | Author: Imran Qureshi | Date: 2026-12-02 | Jira: none for the 4.0.0 work yet (BAI-2168 was the merged 3.5.0 work; a ticket for this work and a Tech Design Review are to be filed, see section 15) | Library baseline: `oidcauthlib` 3.5.0 (`oidc-auth-lib@d21443b`) | Proposed release: 4.0.0 (breaking)

Review record: the independent EA review of v2 (verdict Needs-revision, one blocking finding) is in `docs/design/per-tenant-access-check.review-v2.md`, verbatim, with the author's triage beneath it.

# Technical Design: resource-and-action access check, replacing the admin-tier API, in `oidcauthlib.authorization`

## 0. Decisions applied

| # | Decision (owner: Imran Qureshi) | Date | Effect |
|---|---|---|---|
| 1 | One check function, `check_access`; no `has_access`. | 2026-12-02 | Callers need the denial reason for metrics. |
| 2 | The old admin API is removed in a major release; all consumers are migrated. | 2026-12-02 | 4.0.0; plan in section 8. Compliance with the org's "breaking change runs in parallel" rule is open (X2). |
| 3 | Access type is **resource + action** (`user/Patient.read` style), not a tier. | 2026-12-02 | No tier enum; write is an action. |
| 4 | **Admin is dropped** as a distinct tier: admin means wildcard scopes. | 2026-12-02 | Real widening and an IdP grant change; section 11 and 13. |
| 5 | **The library owns scope-claim parsing** (space-only, RFC 6749). | 2026-12-02 | One parser replaces the consumers' local ones. |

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
| Consumers | Migrate one at a time; no lockstep | All four must deploy together | Keep deriving it themselves |
| Org rule ("breaking change runs in parallel", additive-only) | Satisfied: old contract intact during transition (`api-design-rubric.md#rub-api-breaking`) | Needs EA-approved migration plan (X2) | n/a |
| Rollback | Pin to previous 3.x; old API still present | Pin to 3.5.x and restore helm values (section 8) | n/a |
| Reversibility | High | Low once 4.0.0 is adopted | n/a |
| Feasibility | The new names (`check_access`, `allowed_tenants`, `scopes_from_claims`, ...) do not collide with the 3.5.0 `__all__` (`oidcauthlib/authorization/__init__.py:35-50`, per the review) | Same | n/a |

The owner chose (ii) on 2026-12-02. (i) is the org's default path and remains available if EA rejects (ii) at X2; the implementation is structured so the new functions can ship in a 3.x release first without rework.

**5b. Admin model**

| | Exact-match configured admin tier (today) | **Wildcards (`user/*.*` + `access/*.*`) (chosen)** |
|---|---|---|
| fhir-server parity | Differs (ADR 0001 lists it as deliberate) | Matches for tenant selection; fhir-server's `admin/` does not bypass tenant filtering (ADR 0001:153-155, per the review) |
| IdP grants | `admin/*.*` via group mapping (`baileyai@08206584:.helm/baileyai/common.values.yaml:35-47`, per the review) | Admins must hold `user/*.*` + `access/*.*`; `scope_covers` never lets `admin/` cover `user/` (`scopes.py:147-152`) |
| Risk | Current model | Existing admins lose access until IdP grants change; existing holders of `user/*.*` + `access/*.*` gain admin |
| Reversibility | n/a | Reverting is an IdP change plus a library pin |

Chosen by the owner on 2026-12-02 (decision 4). Trade-off accepted: removes four adapter layers and one concept, at the cost of an IdP grant change and an admin widening.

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
    all_tenants: bool
    keys: frozenset[str] = field(repr=False)   # empty when all_tenants

def check_access(*, scopes: Iterable[str], tenant: str, resource: str, action: str,
                 clients: ClientSlugResolver, allow_all_tenants: bool) -> AccessDecision: ...
def allowed_tenants(*, scopes: Iterable[str], resource: str, action: str,
                    clients: ClientSlugResolver, allow_all_tenants: bool) -> TenantSelection: ...
def scopes_from_claims(*, claims: Mapping[str, object] | None) -> tuple[str, ...]: ...
    # `scope` and `scp`, string or list; space character only; blanks dropped; list items taken whole (PR #84)
```

- **`allow_all_tenants` is a required keyword with no default** (review blocking finding; it was a required keyword before 3.5.0, ADR 0001:40). All four consumers pass or pin `False` today, so no consumer relies on a default. A `TenantWildcard` enum instead of a bool is an alternative if a boolean-flag parameter is rejected at review (API rubric B1).
- **`tenant` is the exact client key** (the key `ClientSlugResolver.all_keys` and `keys_by_slug` values hold): case-sensitive, never trimmed or case-folded. Consumers already compare keys exactly (`baileyai@08206584:baileyai/utilities/security/admin_access.py:84-86`; `mcp-fhir-agent:mcpfhiragent/admin/tenant_filter.py:4-5`, per the review). Under a wildcard grant the tenant must still be in `clients.all_keys`, otherwise `UNKNOWN_TENANT`. fhir-server uses an access code (slug) as the tenant; this library uses the key (decided here, to match the existing consumers).
- **Reasons are metric labels only.** `UNKNOWN_TENANT` and `TENANT_NOT_SELECTED` together reveal whether a tenant exists; a consumer must not return the reason in a client-facing response body. Stated as a contract rule in the docstrings and README.

`check_access` order: (1) any `patient/` scope: deny `PATIENT_SCOPE`; (2) no held scope covers `user/<resource>.<action>` (`system/` interchangeable): deny `MISSING_SCOPE`; (3) tenant not in `clients.all_keys`: deny `UNKNOWN_TENANT`; (4) tenant not selected: deny `TENANT_NOT_SELECTED`; (5) allow.

**Tenant selection (X1, proposal, needs security sign-off).** `access/<slug>.*` selects its client for any action; `access/<slug>.read` for read actions only; `access/<slug>.write` for write actions only; the `*` slug selects every client only when `allow_all_tenants` is true. Today `.write` selects nothing: this is **new grant semantics**, implemented with a new suffix-aware selector (section 4). fhir-server already scopes access codes by action (section 4).

**Admin** is not a separate path: whoever holds scopes covering the resource and action (typically `user/*.*`) plus a wildcard tenant scope.

Removed in 4.0.0: `resolve_admin_access`, `AdminAccess`, `AdminTier`, `DenialReason`, `has_admin_scopes`, `validate_reader_configuration`, `ReaderConfigurationError`. Kept: `ClientSlugResolver`, `slug_from_access_scope` (contract unchanged), `parse_client_keys_lenient`/`_strict`, `ClientKeysFormatError`, `has_patient_scope`, `scopes_satisfy` (for checks that are not tenant-bound). Whether `scope_covers`/`has_reader_scopes` are exported must be settled at implementation (U4).

Invariants (each tested): no tenant, no allow; a `read` grant never allows `write`; `patient/` always denies; unknown tenant never allows; different-case key is outside the set; `access/*.*` plus `system/*.*` or `user/*.*` denies every tenant when `allow_all_tenants=False`; `system/` and `user/` interchangeable only for covering; `check_access(...).allowed` equals membership in `allowed_tenants(...)` for every tenant. Contract tests (`test_public_contract.py`, `test_public_exports.py`) are rewritten in the same PR.

## 7. Why a major release, and the way back

Removing exported names is a breaking change; the org rule is additive-only, with a break as a new `.vN` and an EA-approved migration plan run in parallel. The owner chose a clean break (decision 2). **X2 (owner: EA, before build is released, not before it is built on a branch):** accept 4.0.0 with simultaneous migration, or require expand-contract (option 5a-i). Until X2 is resolved the PR stays a draft and no release is cut.

## 8. Removal review, migration inventory and rollback

Evidence: each repo's `origin/main`, 2026-12-02.

| Symbol / behavior | baileyai | baileyai-skills-service | mcp-fhir-agent | code-mapping-service |
|---|---|---|---|---|
| `resolve_admin_access` | wrapper `resolve_admin_access_with_user_info` | wrapped, re-exported | `admin_access.py`, `tool_call_logs/authorization.py` | `oidc_authenticator.py:96` |
| `AdminAccess` / `AdminTier` / `DenialReason` | `admin_api_support.py`, `security/admin_access.py` | **imports `AdminTier` from the library** (`mcp_servers/auth/admin_access.py:23-24`); re-declares `AdminAccess` and `DenialReason` | yes | `AdminTier` |
| `has_admin_scopes` / `has_patient_scope` | **`utilities/security/request_auth.py:24-25`, `:176` (`has_admin_scopes`)** | n/a | yes | n/a |
| `validate_reader_configuration` | env vars | `api.py:184` | n/a | `settings.py` |
| local claim parser | `request_auth.py` `_claim_scopes` (any whitespace; reported) | `mcp_servers/auth/__init__.py` (any whitespace; reported) | `scopes_from_claims` x2 (any whitespace; reported) | `auth/scopes.py:11` (whitespace and commas) |
| `allow_all_tenants` today | `ADMIN_READER_ALLOW_ALL_TENANTS=false` in helm | `false` in helm | `false` in helm | `allow_all_tenants=False` (`oidc_authenticator.py:101`) |
| metrics that disappear | `reader_write_attempt`, `scope_resolution_failed` (`admin_api_support.py:71-72`, per the review) | `scope_check_denied_total` labels | `admin_tier_total`, reasons `unmapped_access_scope`, `reader_write_attempt` (`admin/admin_access_metrics.py`, per the review) | none found |

Plus `document-scanner`: has its own parser (`oidc_token_verifier.py:121-130`), so it joins the parser migration even though it uses no removed API. `mcp-server-gateway`, `language-model-common`, `fhir-notes-vector-store`, `kill-the-clipboard-scanner` and the cookiecutter template use no removed API (rollout agents' greps, 2026-12-02): floor bump only; `unproven` for parsers until each is cited.

Test references to the removed API: counts differ by pattern and method (the review's `git grep -c` and the red team's gave different numbers); the exact pattern and per-repo counts are an `unproven` item until the migration PRs produce them.

**Per-repo migration** (each its own PR): replace tier gates with `check_access` (point checks) and `allowed_tenants` (filters); delete local `AdminAccess`/`DenialReason` re-declarations and the local claim parsers; remove admin/reader env configuration and helm values; **pass `allow_all_tenants=False` explicitly (today's value) at every call site**; `code-mapping-service`'s "exactly one tenant" rule becomes `allowed_tenants(...)` with one key. Admin routes that name no tenant use `scopes_satisfy`. `FhirWriteAuthorizationChecker` stays (section 9).

**Metric and alert remap (required before each migration PR merges):** map each removed metric label to an `AccessDenialReason` or a consumer-owned counter; add a consumer-side counter for allows granted through `access/*` wildcards (the new failure mode). The mapping is part of each PR, with the alert definitions that reference the old labels updated in the same change.

**Rollback (per service):** restore is "pin `oidcauthlib` to 3.5.x, restore the removed helm values and env keys, redeploy". The removed values are today's documented rollback lever (`baileyai@08206584:.helm/prod-ue1.values.yaml:68`, per the review), so each migration PR keeps the old values in a clearly marked revert commit or note. Order: because mixed versions give inconsistent 403/200 for one token, roll back all four services together, in the reverse of the deploy order. Deploy order and the exact per-service revert steps are to be written into each migration PR (open item U5).

**Sequencing:** merge the open 3.5.0 bump PRs first (baileyai #715, baileyai-skills-service #438, mcp-fhir-agent #1233, code-mapping-service #19, plus the non-authorization bumps), so each service changes auth code once per release.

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

No data volume. Multitenancy is the feature: N3 is the isolation test. Security risks, all needing security review (owner to be assigned, section 15) before 4.0.0 is adopted:
1. **Admin widening and lockout.** Admin changes from an exact configured scope set (`admin/*.*` in baileyai) to `user/*.*` + `access/*.*`. Existing admins lose access until their IdP grants change; existing holders of `user/*.*` + `access/*.*` become admins. A **per-environment holder audit** (IdP holders of `user/*.*` + `access/*.*` and of `system/*.*` + `access/*.*`) is a **before-build** item, not an adoption-time one (U6).
2. **Machine tokens.** Service and client-credentials tokens carry `access/*.*` (`baileyai@08206584:.helm/prod-ue1.values.yaml:73-77`, baileyai#691, per the review). With the required `allow_all_tenants=False` argument they stay single-tenant-or-nothing; the tests in section 6 cover it.
3. **Claim-parsing narrowing.** Space-only parsing fails closed; an IdP that emits commas or tabs loses scopes. `code-mapping-service` parses commas today and is the most exposed. Per-IdP claim format is `unproven` until sample tokens per issuer are checked (U7).
4. **`.write` tenant selection (X1)** is new grant semantics and interacts with the existing write-checker bypass (section 9).
5. **Reason disclosure:** reasons are metric labels only (section 6).
No PHI handled by the library; tests use synthetic scopes and tenant keys. Auth stays OAuth/OIDC scopes only.

## 12. Failure and observability (TD9-TD10)

Pure function: no retries, timeouts or circuit breakers apply. Idempotent by construction. The library keeps its one standard-library `logging` warning carrying counts, never a slug or key. Reasons are metric labels; consumers own counters and alerts, remapped per section 8, including a counter for wildcard-derived allows. No library-side metric is added.

## 13. Infrastructure and access footprint

- **AWS resources, IAM permissions, public endpoints:** none new. The artifact is a PyPI release of `oidcauthlib` through the existing `python-publish.yml`.
- **IdP / Descope scope changes (not N/A):** (1) admins move from `admin/*.*` (Okta group mapping, `baileyai@08206584:.helm/baileyai/common.values.yaml:35-47`, per the review) to `user/*.*` + `access/*.*`; (2) `access/<slug>.write` becomes a grant (X1); (3) machine clients' scopes are unchanged but now matter under `allow_all_tenants=False`. Exact per-client scope grants are to be listed per environment in the holder audit (U6).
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
| 7 | Confluence approved-design corpus | independent reviewer's CQL on `access/*.*` / `tenant reader` / `oidcauthlib` | 6,380 results (too broad); surfaced ENTARCH "TDD: Code Mapping Service" (6914670739, EA-3047), a consumer whose single-tenant gate this design rewrites | 2026-12-02 |

**Predecessor designs (cited, as required):** `baileyai-skills-service@origin/main:docs/superpowers/specs/2026-11-20-admin-chat-read-scope-design.md` (F3: `user/chat.read` never grants a write or privileged action, a rule X1 must be reconciled with; OI-8: slug equals client name is unverified, which `check_access` inherits unless `tenant` is the exact key as defined in section 6) and `docs/adr/0021-admin-rule-shared-library-or-copies.md` (the decision that created the shared library). 4.0.0 keeps the shared library and changes the admin model they describe.

Not yet run by the author: a scoped Confluence CQL search filtered to `Status: Approved`; the substrate `reference-architectures/` check; reading `scopesManager.js` and the rest of the write checker. **Open (U3, owner: author), to be done before submission.** Reuse: `scope_covers`, `ClientSlugResolver`, `has_patient_scope`, `scopes_satisfy`; **not** reused: `slug_from_access_scope` (section 4).

## 15. Governance (TD13-TD14)

- **Ticket:** none exists for the 4.0.0 work (BAI-2168 was the merged 3.5.0 work, #83 and #84). To be filed with the owner's approval (the owner's convention is to ask before filing). Commit and branch names use `BAI-2168` until then.
- **Tech Design Review** (Jira "Tech Design Review", this doc linked): to be filed.
- **ADR:** new `adrs/0002-resource-action-access-check.md` (MADR) superseding ADR 0001's tier model. Note ADR 0001 is itself "Status: proposed ... No EA review was held and no EA approval is claimed" (`adrs/0001-authorization-tiers-from-scopes.md:3-4`, per the review); **this design inherits that unreviewed state** for the `system/` alias and space-only parsing, and cannot cite ADR 0001 as an approved authority.
- **Security review:** owner to be assigned (U8).
- No FHIR resource use: no FDR. No new technology: no registry proposal.
- Cite in every PR: this doc, the review record, ADR 0001 (as unreviewed predecessor), library release 3.5.0.
- The "for EA review" status is withheld until Step 0 (U3) is complete.

## 16. Open decisions and unproven items

| # | Item | Owner | Status |
|---|---|---|---|
| X1 | `.read`/`.write` tenant-selector semantics per action | Imran Qureshi, security review | open |
| X2 | 4.0.0 clean break vs expand-contract under the org's rule | EA | open |
| X3 | Does `access/*.write` gain the existing `access/*.*` write-checker bypass in mcp-fhir-agent? | mcp-fhir-agent owner | open |
| U1 | N1 latency target | author | `unproven` until benchmarked |
| U2 | Mermaid render | author | `unproven` (not viewed) |
| U3 | Step 0: scoped Confluence CQL, substrate check, read `scopesManager.js` and the whole write checker | author | not run |
| U4 | Whether `scope_covers`/`has_reader_scopes` are exported | author | verify at implementation |
| U5 | Per-service rollback and deploy order; exact helm keys per repo and environment | each migration PR | open |
| U6 | Per-environment IdP holder audit (`user/*.*` + `access/*.*`, `system/*.*` + `access/*.*`) and the admin grant change | owner / IdP admins | open, before build |
| U7 | Per-IdP scope-claim format (commas/tabs) and parser citations for baileyai, skills-service, mcp-fhir-agent | each consumer | `unproven` |
| U8 | Security review owner and ticket | Imran Qureshi | open |

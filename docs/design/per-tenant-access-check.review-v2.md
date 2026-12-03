# Independent EA review of design v2: grade of record

Source: dispatched-fresh `general-purpose` reviewer (model: opus) running the `ea-tech-design-review` skill, 2026-12-02. The review text below is verbatim from the reviewer's report. The author's triage is beneath it, in a separate section.

---

Note for the caller, not part of the review: the design file changed while I was reviewing it. I first read v1 (196 lines, an additive `check_access` in 3.x). The inverted-mandate red team then read v2 (219 lines, saved 15:28:51, "DRAFT v2 ... Proposed release: 4.0.0 (breaking)"). That v2 drops the admin tier and removes the old API. Everything below is a re-grade of v2. The v1 findings appear only where they still apply to v2.

# Design Review: resource-and-action access check, replacing the admin-tier API, in `oidcauthlib.authorization` — Verdict: Needs-revision
Graded: uncommitted local file /Users/imranqureshi/git/oidc-auth-lib/docs/design/per-tenant-access-check.md, "DRAFT v2", 219 lines, saved 2026-12-02 15:28:51, sha256 f611b8f6138b0a5c3ba560ff37fb7617f5b77b55ea5422f65668f44e657e33d2. Library baseline oidc-auth-lib@origin/main d21443b. The file is not committed, so a later reader cannot re-fetch this exact version; v1 (196 lines) was read first and replaced during the review.
Reviewer context: dispatched fresh
Model tiering: uniform opus; 1 Agent dispatch at depth 1, 0 at depth 2; delegated below opus: none. A second dispatch (the red team on draft findings) was denied by the permission classifier, so I ran that mandate in-turn.
Rubrics applied: tech-design-rubric (TD1-TD18); api-design-rubric (this is a public SDK contract change). fhir-feasibility: n-a.
Phase 0: passed. All four checks were reviewable: framing plus a stated verbal driver, an options table, no placeholders, and the mandatory sections present. Phases 1-2 ran.
Phase 2.5: 14 draft findings attacked in-turn after the dispatch was denied. 3 were dropped because v2 fixed them: the semicolon in the Mermaid diagram, the WRITE-under-option-A contradiction, and ADMIN-does-not-imply-READ. 2 were downgraded. 12 passes and 5 n-a rows were re-attacked by one dispatched inverted-mandate verifier (against v2). It overturned TD5, TD7, TD8, TD10, TD12, TD14, TD17 and the infrastructure-footprint N/A. I re-verified each overturn myself at origin/main before filing it.
Security cluster: run in-turn. The `threat-model` skill was not invoked because it writes `threat-model-<repo>.md`, and the caller mandated read-only.
Metrics recording (`model-tier-experiment` store append): skipped for the same read-only reason.

## Blocking
- TD8/TD11, tenant isolation. The migration drops the production `ALLOW_ALL_TENANTS=false` pins while the library default stays `True`. Anti-pattern: a fail-open default on a widened grant.
  — **fail**  [evidence: code]
  — The design removes every consumer's admin/reader env and helm configuration: "drop `ADMIN_SCOPES`/`ADMIN_READER_SCOPES` env configuration and helm values" (l.127), "drop admin/reader env config and helm values" (l.128), "No scope-list configuration remains" (l.101). It also keeps "`allow_all_tenants` keeps its 3.5.0 default (`True`)" (l.173, signatures l.87/90). It records no per-consumer `allow_all_tenants` choice. Production currently pins the wildcard off because machine tokens carry it. After migration, any service or client-credentials token holding `access/*.*` plus a covering `system/` or `user/` wildcard (they are interchangeable, l.97) is allowed in every tenant. Under decision 4 that token is also an administrator. The design never analyzes this path, and N3 only tests single-tenant selection, so it would not catch it.
  — baileyai@08206584:.helm/prod-ue1.values.yaml:73-77, comment "default false: service and client-credentials tokens carry access/*.*, baileyai#691", and `ADMIN_READER_ALLOW_ALL_TENANTS` = `'false'`. mcp-fhir-agent@14ff4f5bc:.helm/prod-ue1.values.yaml:519-524, "access/*.* (carried by service and client-credentials tokens) ... `ADMIN_READER_ALLOW_ALL_TENANTS` value: "false"". baileyai-skills-service@7a4b6e08:.helm/prod-ue1.values.yaml:206-207, "ADMIN_READER_ALLOW_ALL_TENANTS stays false". code-mapping-service@8849f55:codemappingservice/auth/oidc_authenticator.py:101, `allow_all_tenants=False`. ADR 0001 states this risk (oidc-auth-lib@d21443b:adrs/0001-authorization-tiers-from-scopes.md:116-119). Cite `tech-design-rubric.md#rub-td-scale` and `#rub-td-security`.
  — Fix: make `allow_all_tenants` a required keyword on `check_access`/`allowed_tenants`, with no default. Before BAI-2168 it was exactly that (ADR 0001:40, "it was a required keyword"). Record each consumer's value in the migration table (all four are `false` today). Add a test that a token with `access/*.*` plus `system/*.*` is denied when `allow_all_tenants=False`.
  — The fix rests on existing ground: the required-keyword form is the library's own pre-3.5.0 contract (ADR 0001:40), and every consumer already passes or pins `False` (references above).

## Required changes
- TD5, options at the right altitude. The highest-blast-radius decisions were settled by owner decision, without the org-default alternative.
  — **fail**  [evidence: proposed-design]
  — Decision 2 (the clean break) and decision 4 (admin widening) are bundled into option C and settled by "Chosen by the product owner on 2026-12-02 (decisions 2-4)" (l.65). Two options are missing: (i) add `check_access`/`allowed_tenants` in 3.x, deprecate the tier API and remove it later (expand-contract, the org's default path for breaking changes); (ii) resource-and-action checks with an exact-match admin kept. The table has no reversibility row (l.56-63). Its evidence rows are unbacked: "4 of 4 (their admin gates become resource/action checks)" describes the plan, not a need; option B's "none found" has no matching query in Step 0 (l.188-195); and C's main reason, "matches fhir-server", rests on an artifact whose "contents [were] not re-read for this draft" (l.194).
  — `tech-design-rubric.md#rub-td-options`; `api-design-rubric.md#rub-api-breaking`, whose pass condition is "deprecate-and-add, or a new version, with the old contract intact during transition".
  — Fix: add options (i) and (ii) with risk, reversibility and migration cost, and compare the admin model separately from the API shape.
  — Option (i) is feasible as an additive change: none of the new names (l.69-92) collide with the 3.5.0 `__all__` (oidc-auth-lib@d21443b:oidcauthlib/authorization/__init__.py:35-50).
- TD7 / API A1-A2, the breaking removal has no deprecation window. Per the API rubric, A-axis failures block release.
  — **fail**  [evidence: proposed-design]
  — "Removed in 4.0.0: `resolve_admin_access`, `AdminAccess`, `AdminTier`, `DenialReason`, `has_admin_scopes`, `validate_reader_configuration`, `ReaderConfigurationError`" (l.103). All are exported today (__init__.py:35-50). The contract tests are to be "replace[d]" (l.107), not kept as a guard. Whether "run in parallel" is satisfied is left open and assigned to EA (X2, l.111/214).
  — `api-design-rubric.md#rub-api-breaking`, `#rub-api-additive`; the org rule that a break is a new `.vN` with an EA-approved migration plan run in parallel.
  — Fix: resolve X2 before build. Either keep a supported 3.x line with the new functions added and the old ones deprecated, or obtain the EA-approved plan the org rule requires.
  — The fix's evidence is the same as TD5 option (i): the additions do not collide with today's exports.
- TD12/TD11, no rollback for a coordinated four-service auth change.
  — **fail**  [evidence: proposed-design]
  — "the four migrations deploy together" (l.131); mixed versions give "inconsistent 403/200 for the same token" (l.131); "a published 4.0.0 cannot be un-published" (l.176). There is no rollback sequence, although the plan deletes the helm values that are today's documented rollback lever ("Rollback: set this empty or unset it", baileyai@08206584:.helm/prod-ue1.values.yaml:68).
  — `#rub-td-deploy`; `#rub-td-security` ("Auth changes: ... rollback path verified").
  — Fix: specify the rollback per service: pin the library to 3.5.x, restore the env values, and give the order. Or remove the need for lockstep by shipping additively (TD5 option (i)).
  — Restoring 3.5.x restores the current behavior, because the helm pins are the 3.5.0 configuration surface (references above).
- TD13, the infrastructure and access footprint is marked "N/A", but scope semantics and IdP grants change.
  — **fail**  [evidence: code]
  — l.184 says "N/A: no new ... Descope/FHIR scopes". In fact: (1) admin today is `admin/*.*`, delivered by Okta group mapping (baileyai@08206584:.helm/baileyai/common.values.yaml:35-47, `ADMIN_SCOPES` `'admin/*.*'` and `AUTH_GROUP_CLAIMS` `'groups'`). Under decision 4 admin becomes `user/*.*` + `access/*.*`, and `scope_covers` never lets `admin/` cover `user/` (oidc-auth-lib@d21443b:oidcauthlib/authorization/scopes.py:147-152, the context must match). So current admins lose access unless their IdP grants change, and existing holders of `user/*.*` + `access/*.*` gain admin. (2) X1 turns `access/<slug>.write` into a grant; today it selects nothing (oidcauthlib/authorization/client_slugs.py:22-23). (3) Helm removals in three repos. The design notes these only in a parenthesis.
  — `#rub-td-completeness`, plus `ea-tech-design`'s footprint requirement (every Descope/FHIR access change).
  — Fix: list each grant change, the IdP group-mapping change, the helm keys removed per repo and environment, and the holder audit. Risk 1 (l.170) defers that audit to "before adoption"; make it a before-build item.
  — Each item above is cited at origin/main.
- TD16, the migration inventory is wrong for a breaking change: consumers would break in ways the plan does not list.
  — **fail**  [evidence: code]
  — (a) The table says baileyai's `has_admin_scopes`/`has_patient_scope` usage is "n/a" (l.121), but baileyai@08206584:baileyai/utilities/security/request_auth.py:24-25 imports both and line 176 calls `has_admin_scopes`, which 4.0.0 removes. The baileyai migration step (l.127) does not mention it. (b) l.20/120/128 say skills-service re-declares `AdminTier`. It imports `AdminTier` from the library (baileyai-skills-service@7a4b6e08:baileyai_skills_service/mcp_servers/auth/admin_access.py:23-24 import block), so the removal breaks it; it re-declares only `DenialReason` and `AdminAccess`. (c) l.132 says document-scanner needs "only the floor bump", while decision 5 says "One parser replaces the consumers' local ones" (l.13). document-scanner has its own parser (document-scanner@origin/main:documentscanner/scanning/adapters/oidc_token_verifier.py:121-130, `value.split()`, any whitespace). (d) code-mapping-service splits on all whitespace and commas, `value.replace(",", " ").split()` (code-mapping-service@8849f55:codemappingservice/auth/scopes.py:11), not on "spaces and commas" (l.22/123).
  — `#rub-td-as-built` (verify on the default branch, cite `repo@ref:path:line`).
  — Fix: rebuild the section 8 table from `git grep` at each origin/main, covering every removed symbol (including `has_admin_scopes` in baileyai and the `AdminTier` import in skills-service), and add document-scanner to the parser migration.
  — The locations above are the evidence.
- TD16, §9 says the write checker "authorizes writes by patient ownership" and that conflating tenant write with ownership "would let a tenant-write scope bypass patient ownership". The checker already does exactly that.
  — **fail**  [evidence: code]
  — mcp-fhir-agent@14ff4f5bc:mcpfhiragent/fhir/fhir_write_authorization_checker.py:223, `if "access/*.*" in scopes and not has_patient_scope(scopes=scopes):`, sets `has_unrestricted_write_scope`. Lines 270-272 then return `allowed=True, reason="User has access/*.* scope to write any FHIR resource"`, skipping the ownership check. The design read 80 of 354 lines (l.195). So X3 ("confirm no consumer intends a tenant-write scope to substitute for patient-ownership checks") already has one counter-example for the wildcard. Under X1, `access/*.write` would be a second scope with the same reach.
  — `#rub-td-as-built`; `#rub-td-prior-art` ("open the artifact's contract").
  — Fix: correct §9, record the existing `access/*.*` bypass, and analyze X1 against it: does `access/*.write` gain the same bypass, and should it?
  — Lines 223 and 270-272 are the evidence.
- TD8, the tenant identifier is undefined.
  — **fail**  [evidence: proposed-design]
  — `tenant: str` (l.86) and "the tenant is not in `clients`" (l.97) never say whether `tenant` is a client key, an `access/` slug or a client name, or whether the comparison is case-sensitive. Both consumers' existing point checks compare client keys exactly: baileyai@08206584:baileyai/utilities/security/admin_access.py:84-86 ("a different case is outside the set, never a silent widening") and mcp-fhir-agent@14ff4f5bc:mcpfhiragent/admin/tenant_filter.py:4-5. In fhir-server the tenant is an access code (slug), not a key (fhir-server@208219b12:src/operations/security/scopesManager.js:79). The org rule asks for value objects for identifiers. This is an undocumented spec in a DRAFT, not a forced leak, so it is Required-before-build.
  — `#rub-td-scale`.
  — Fix: define `tenant` as the exact client key, ideally a frozen `ClientKey` value object. Specify that under a wildcard grant the tenant must still be in `clients.all_keys`, and add both to the invariants.
  — `ClientSlugResolver.all_keys` exists for this purpose (client_slugs.py:91).
- TD4/TD16, "reused, not reimplemented" does not hold for the per-action tenant selection in X1.
  — **fail**  [evidence: code]
  — §4/§14 say the API is "a composition of two existing primitives" and that `slug_from_access_scope` is reused (l.52, l.199). But `slug_from_access_scope` accepts only `.*` and `.read`, returns the same slug for both, and returns `None` for `.write` (client_slugs.py:23 `ACCESS_SCOPE_SUFFIXES = (".*", ".read")`, lines 64-70). X1's rule (".read for read actions only; .write for write actions only", l.99) therefore needs a new suffix-aware parser.
  — `#rub-td-abstraction`.
  — Fix: state that X1 needs a new suffix-aware selector, give its test plan, and keep `slug_from_access_scope`'s current contract unchanged.
  — client_slugs.py:23 and 64-70 are the evidence.
- TD10, the consumers' existing alert and metric contracts are removed with no remap.
  — **fail**  [evidence: code]
  — mcp-fhir-agent emits `admin_tier_total` and the reasons `unmapped_access_scope`/`reader_write_attempt` (mcp-fhir-agent@14ff4f5bc:mcpfhiragent/admin/admin_access_metrics.py:15, 55-58, 68). baileyai counts `reader_write_attempt` and `scope_resolution_failed` (baileyai@08206584:baileyai/routers/admin_api_support.py:71-72). The new `AccessDenialReason` (l.75-79) has none of these values, and `AdminTier` disappears. Only skills-service gets a label-mapping step (l.128). The new failure mode, wildcard-derived admin and all-tenant allows, has no proposed signal.
  — `#rub-td-observability`; the org rule to add traces and metrics for each new interaction or failure mode.
  — Fix: add a per-consumer metric and alert remap to section 8, and specify a consumer-side counter for allows granted through `access/*` wildcards.
  — The metric definitions cited are the evidence.
- TD14, governance rests on unreviewed decisions, and the document is labelled "for EA review" with its own pre-review items not done.
  — **fail**  [evidence: approved-design]
  — l.207 tells every PR to cite "ADR 0001 and its BAI-2168 amendment" as governance. That ADR is "Status: proposed ... No EA review was held and no EA approval is claimed" (adrs/0001-authorization-tiers-from-scopes.md:3), and the amendment's "no Tech Design Review is needed ... no EA waiver is recorded" (:4). The design inherits those defaults: the `allow_all_tenants=True` default, the `system/` alias and space-only parsing. The TDR is not filed (l.203). The security review has no owner or ticket (l.205). Step 0 is "Not run ... run both before submitting for review" (l.197), yet the status line is "for EA review" (l.1). The breaking 4.0.0 work has no ticket of its own (l.1, "BAI-2168 (follow-on; no new ticket filed)"); BAI-2168 is the merged #83 work.
  — `#rub-td-governance`.
  — Fix: file the TDR and a ticket for the 4.0.0 work, assign the security review an owner, and finish Step 0 before submitting.
  — The ADR lines quoted are the evidence.
- TD15, prior art is incomplete, and the predecessor design is uncited.
  — **fail**  [evidence: not-found → see note]
  — The design admits that the Confluence approved-design search, the substrate reference-architecture check, and reading fhir-server's `scopesManager.js` were not done (l.194, 197, U3). It does not cite the predecessor design of the tier model it removes: baileyai-skills-service@7a4b6e08:docs/superpowers/specs/2026-11-20-admin-chat-read-scope-design.md. That design has F3, "`user/chat.read` never grants a write or privileged action" (l.29-30), and OI-8, which leaves slug equals client name unverified (l.318). It also does not cite docs/adr/0021-admin-rule-shared-library-or-copies.md, the decision that created this shared library. Note on the evidence class: the finding is not an absence claim. The predecessor artifacts exist and are uncited, so this is a fail.
  — `#rub-td-prior-art`.
  — Fix: cite both and say how 4.0.0 changes their decisions, especially F3 (no write via reader) against X1, and OI-8, which `check_access` inherits.
  — The paths above are the evidence.

## Suggestions
- TD13: there is no cost section. Add "Cost: N/A — library release, no infrastructure". **fail** [evidence: proposed-design] — no section heading for cost in l.1-219.
- TD16: F4 says "never raises on caller input", yet the kept `scopes_satisfy` raises `TypeError` on a bare `str` (scopes.py:170-177). Choose one convention for the new functions and state how a bare `str` passed as `scopes` is handled. **fail** [evidence: code].
- TD11/security: `UNKNOWN_TENANT` and `TENANT_NOT_SELECTED` together reveal whether a tenant exists if a consumer returns the reason in a 403 body. "reason is a metric label only" appears only as a diagram note (l.160). Make it a contract rule, or collapse the two reasons in client-facing output. **fail** [evidence: proposed-design].
- API A3 / C1: say that consumers branching on `AccessDenialReason` need a default branch. Enforce "None iff allowed" in `AccessDecision.__post_init__`, as `AdminAccess` does (admin_access.py:73-94). **fail** [evidence: proposed-design].
- API B1: `allow_all_tenants: bool` is a boolean-flag parameter. Consider a `TenantWildcard` enum, which would also support the Blocking fix. **fail** [evidence: proposed-design] (l.87, 90).

## Verified claims — what checked out, with evidence
- `resolve_admin_access` is at admin_access.py:116 — **pass** [evidence: code] — oidc-auth-lib@d21443b:oidcauthlib/authorization/admin_access.py:116 `def resolve_admin_access(`.
- `scope_covers` is at scopes.py:114 — **pass** [evidence: code] — scopes.py:114 `def scope_covers(*, held: str, required: str) -> bool:`.
- `.write` selects nothing today — **pass** [evidence: code] — client_slugs.py:22-23, "The reader tier is read-only, so `.write` and the others are not accepted."
- The 3.5.0 default `allow_all_tenants=True` — **pass** [evidence: code] — admin_access.py:122 `allow_all_tenants: bool = True,`.
- The code-mapping-service tier gate — **pass** [evidence: code] — code-mapping-service@8849f55:codemappingservice/auth/oidc_authenticator.py:96 `access = resolve_admin_access(` and :104 `if access.tier is not AdminTier.READER or len(tenants) != 1:`.
- skills-service startup validation and its metric — **pass** [evidence: code] — baileyai-skills-service@7a4b6e08:baileyai_skills_service/api.py:184 `validate_reader_configuration(`; observability/metrics.py:216 `name="scope_check_denied_total",`.
- baileyai tier gate names — **pass** [evidence: code] — baileyai@08206584:baileyai/routers/admin_api_support.py:68 `READER_READ_ROUTE_TEMPLATES = frozenset(`; utilities/security/admin_access.py:52 `def tenant_scope_of(*, access: AdminAccess) -> TenantScope:`.
- The write checker is 354 lines — **pass** [evidence: code] — `git show origin/main:mcpfhiragent/fhir/fhir_write_authorization_checker.py | wc -l` → 354.
- Contract-test, invariant-test and publish files exist — **pass** [evidence: code] — oidc-auth-lib@d21443b tree: tests/authorization/test_public_contract.py, test_public_exports.py, test_security_invariants.py ("checked over every combination of a small scope universe", line 1), .github/workflows/python-publish.yml.
- TD1, problem and driver — **pass** [evidence: proposed-design] — l.25: "Driving requirement: product-owner request (Imran Qureshi, 2026-12-02): ... No PRD exists beyond BAI-2168; recorded as such." (The work's ticket gap is filed under TD14.)
- TD2, NFRs quantified — **pass** [evidence: proposed-design] — l.37: "Target under 100 µs for 50 scopes (`unproven`: benchmark test in the PR)."
- TD3, workload fit — **pass** [evidence: proposed-design] — l.44: "No datastore, I/O or new cache. Input is one token's merged scopes (tens of entries)."
- TD4, abstraction named — **pass** for naming and reduction (the X1 reuse gap is filed separately) [evidence: proposed-design] — l.48: "a **permission check on a (subject, resource-set, action) triple with wildcard-capable grants**".
- TD17, citations and named anti-patterns — **pass**, with the caveats filed under TD15/TD16 [evidence: proposed-design] — l.52: "Anti-patterns checked: no state on FHIR `Task`, no policy on `meta.security`, no orchestrator, no second writer for an event hop."
- TD18, a sequence diagram is present and the v1 parse hazard is gone — **pass** for presence [evidence: proposed-design] — l.150 `S->>S: verify token (identity = token subject)`, with no `;`. Mermaid's sequence grammar treats `;` as a statement separator (mermaid-js develop sequenceDiagram.jison:85, 122), which broke v1's line. Render is under Unproven.

## Not applicable
- TD6, FHIR conformance and feasibility — **n-a** — no FHIR resource is read, written or profiled (l.206).
- TD9, retries, timeouts, circuit breakers, DLQ, outbox — **n-a** — a pure in-process function with no external call (l.180).
- TD12, infrastructure deploy safety (chart, PDB, terraform) — **n-a** — no infrastructure is provisioned. The release and rollback gap is filed as a fail above.
- API B2, B3, D1 — **n-a** — a library: no internal types are exposed over a wire, there are no list endpoints, and no gateway is involved.
- Datastore and cache ADR — **n-a** — no datastore or cache (l.44).

## Unproven — needs author to substantiate
- N1 latency (<100 µs for 50 scopes) — **unproven** [evidence: proposed-design] — no benchmark exists — a benchmark test in the PR would settle it — [caps verdict at: Approved-with-changes] (not load-bearing for safety).
- Mermaid render on GitHub — **unproven** [evidence: not-found] — the syntax was checked against the grammar for the known `;` hazard; I did not view it rendered — a GitHub preview would settle it — [caps verdict at: Approved-with-changes].
- Test counts "27 / 49 / 38 / 0" (l.124) — **unproven** [evidence: not-found] — the pattern is not stated. My `git grep -c` over baileyai tests gave 44 lines in 7 files; the red team got 30/87/68 lines with its own pattern — the exact pattern plus a re-run would settle it — [caps verdict at: Approved-with-changes].
- "Reported by the rollout agents" parser behavior and the template-consumer greps (l.22, l.132) — **unproven** [evidence: verbal-intent] — hearsay, partly refuted for document-scanner (Required changes) — citing `repo@ref:path:line` per consumer would settle it — [caps verdict at: Approved-with-changes].
- No approved design on this seam (approved-design corpus) — **unproven** [evidence: not-found] — the author did not search. My Confluence CQL (text "access/*.*" / "tenant reader" / "oidcauthlib") returned 6,380 results, too broad to be conclusive. It did surface ENTARCH "TDD: Code Mapping Service" (6914670739, EA-3047), a consumer under EA review whose single-tenant gate this design rewrites — a scoped CQL search for `Status: Approved` plus reading the EA-3047 TDD would settle it — [caps verdict at: Approved-with-changes].
- Admin widening is safe after the holder audit (Risk 1, l.170) — **unproven** [evidence: verbal-intent] — no audit exists — a per-environment IdP list of holders of `user/*.*`+`access/*.*` and `system/*.*`+`access/*.*` would settle it — [caps verdict at: Needs-revision] (TD11).
- Space-only parsing is safe for each IdP (Risk 2, l.171) — **unproven** [evidence: verbal-intent] — the per-IdP claim format is unchecked — sample tokens per issuer would settle it — [caps verdict at: Needs-revision] (TD11; fails closed, but it is an access change).

## Reviewer-supplied context — not graded, not a pass
- fhir-server already scopes tenant access codes by action. `getAccessCodesFromScopes(action, ...)` adds an `access/<code>` only when its suffix satisfies the requested CRUDS, so `access/<code>.write` is a per-tenant write grant there — fhir-server@208219b12:src/operations/security/scopesManager.js:53-83 — This supports X1's shape and confirms C's "matches fhir-server" claim for tenant selection. The author must still open and cite it under TD15 (l.194 says it was not read), and it does not settle the admin-model choice: ADR 0001:153-155 records that fhir-server's `admin/` does not bypass tenant filtering.
- The ADMIN-implies-READ question raised against v1 no longer applies, because v2 removes the admin tier. It is replaced by the admin-lockout item under the TD13 footprint row.

---
Summary for the caller:
- **Verdict: Needs-revision.** One Blocking item, plus a TD5 fail.
- **Blocking (TD8/TD11).** The v2 migration deletes the `ADMIN_READER_ALLOW_ALL_TENANTS=false` prod pins in baileyai, mcp-fhir-agent and skills-service, and keeps the library default `allow_all_tenants=True`. After migration, machine tokens that carry `access/*.*` plus a `system/` or `user/` wildcard would be allowed in every tenant, and under decision 4 would also be admins.
- **Other required items:**
  - No expand-contract option, and no deprecation window for a breaking API.
  - No rollback plan for the lockstep four-service deploy.
  - The footprint section is wrongly marked N/A: current `admin/*.*` holders get locked out, and `.write` becomes a grant.
  - The migration inventory is wrong: baileyai uses `has_admin_scopes`, skills-service imports `AdminTier`, and document-scanner has its own parser.
  - §9 is contradicted: the write checker already bypasses ownership for `access/*.*`.
  - The tenant identifier is undefined.
  - The X1 "reuse" claim is false.
  - Consumer metric and alert contracts are removed with no remap.
  - Governance cites ADR 0001, which has no EA review.
  - The predecessor design and ADR 0021 in skills-service are uncited.
- **Process notes:**
  - The file was revised from v1 to v2 during the review and is uncommitted, so the version graded is pinned by sha256 only.
  - One red-team dispatch was denied by the permission classifier; I ran that mandate in-turn.
  - `threat-model` and metrics recording were skipped to honor the read-only instruction.
  - No files were edited.

---

# Author triage (separate from the review above)

The author verified the review's code claims against each repo's `origin/main` on 2026-12-02 before acting (baileyai `request_auth.py:24-25,176`; skills-service `admin_access.py:23-24`; mcp-fhir-agent write checker lines 221-225 and 268-273; document-scanner `oidc_token_verifier.py:121-130`; code-mapping-service `auth/scopes.py:11` and `oidc_authenticator.py:101`; baileyai helm pins). All of those checks matched the review. The other cited lines (helm line numbers in prod values, ADR 0001 line numbers, `scopesManager.js:53-83`, metrics file lines) were taken from the review and are marked "per the review" in v3.

| Finding | Verdict | Action in v3 |
|---|---|---|
| Blocking: fail-open `allow_all_tenants=True` default | Accepted | `allow_all_tenants` is a required keyword with no default (section 6); invariant and test added; per-consumer values recorded (section 8); machine-token risk added (section 11). Implementation agent told to apply it. Authored by the author, not an owner decision: the owner may reverse it. |
| TD5 missing options / bundled decisions | Accepted | Section 5 now has 5a (API shape: expand-contract vs clean break) and 5b (admin model) with reversibility rows. The owner's choices (clean break, wildcard admin) are unchanged and recorded as the owner's. |
| TD7 no deprecation window | Partly accepted | Not changed unilaterally: the owner chose the clean break. Recorded as X2 (EA), PR stays a draft, no release until resolved; 5a-i stays available. |
| TD12 no rollback | Accepted | Per-service rollback and order added (section 8); per-service exact steps are open item U5. |
| TD13 footprint marked N/A | Accepted | Section 13 rewritten (IdP grant change, helm keys, cost line); holder audit made a before-build item (U6). |
| TD16 inventory wrong | Accepted, verified | Section 8 table rebuilt (baileyai `has_admin_scopes`, skills-service `AdminTier` import, document-scanner parser, code-mapping parser). Other parser claims marked `unproven` (U7). |
| TD16 write checker already bypasses ownership | Accepted, verified | Section 9 corrected with lines 223 and 268-272; X3 reworded. |
| TD8 tenant identifier undefined | Accepted | `tenant` is the exact client key; wildcard still needs membership in `clients.all_keys` (section 6). A `ClientKey` value object is not added in this design (kept as `str`, flagged for the PR review). |
| TD4/TD16 X1 reuse claim false | Accepted | Section 4 and 6: new suffix-aware selector; `slug_from_access_scope` unchanged. |
| TD10 metrics removed without remap | Accepted | Remap table column and a required remap step (section 8); wildcard-allow counter added. |
| TD14 governance on unreviewed ADR | Accepted | Section 15 states ADR 0001 is unreviewed, ticket and TDR to be filed (with the owner's approval: not filed here), security review owner open (U8), "for EA review" withheld. |
| TD15 prior art incomplete | Partly accepted | Predecessor design and ADR 0021 cited (section 14). The scoped Confluence CQL, substrate check and full file reads are still not done by the author (U3). |
| Suggestions (cost, F4 vs `scopes_satisfy` TypeError, reason disclosure, `AccessDecision` invariant, `TenantWildcard` enum) | Accepted except enum | Cost line, F4 wording, reasons-as-labels contract rule and `__post_init__` invariant added. `TenantWildcard` enum noted as an alternative, not adopted (B1 flagged for review). |
| Unproven items (N1, render, test counts, parser hearsay, approved-design corpus, holder audit, per-IdP format) | Carried | Listed as open items U1, U2, U3, U6, U7; test counts removed from the doc and marked unproven. |

No finding marked blocking was dismissed. The review of v3 has not been run; v3 should be re-reviewed by a fresh reviewer before it is submitted.

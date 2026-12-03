# Independent EA review of design v3: grade of record

Source: dispatched-fresh `general-purpose` reviewer (model: opus) running the `ea-tech-design-review` skill, 2026-12-02. The review text below is verbatim from the reviewer's report. The author's triage is beneath it, in a separate section.

---

# Design Review: resource-and-action access check, replacing the admin-tier API, in `oidcauthlib.authorization` — Verdict: Needs-revision

**Graded:** local file `/Users/imranqureshi/git/oidc-auth-lib/docs/design/per-tenant-access-check.md`.
- Uncommitted: it is untracked on `main`, and there is no `origin/main` copy to pin to.
- 244 lines; sha256 `d88a1c31a465d707e3ae14c58e74833c73ae01b89f28eab38c23cecc83546ce8`.
- Read 2026-12-02. It describes itself as "DRAFT v3".
- A later reader cannot re-fetch this exact text from git.

**Reviewer context:** dispatched fresh.

**Model tiering:** uniform opus. 3 Agent dispatches at depth 1, 0 at depth 2. Nothing was delegated below opus.

**Rubrics applied:** `substrate/rubrics/tech-design-rubric.md` (TD1-TD18) and `substrate/rubrics/api-design-rubric.md`, because this changes a public library API. The FHIR feasibility rubric was not applied (n-a: no FHIR resource usage).

**Phase 0:** passed.
- TD1: the problem is framed with code evidence, and the requirement is quoted at :29.
- TD5: there are two option tables (5a, 5b).
- TD13: there are no placeholders, and the footprint section (§13) is present.
- Phases 1-2 ran.

**Phase 2.5:**
- Findings red team: 11 draft findings attacked. 0 dropped. 4 corrected: F9 reframed, and F2 date, F6 count and F4 line fixed.
- Security-cluster threats T1-T7 were attacked in-turn: the decisive lines were re-read on origin/main.
- 7 passes plus 11 verified-claim groups re-attacked. 3 overturned: TD2 to unproven, TD12 to fail, TD17 to fail. One verified claim was partly overturned (parser line numbers and semantics).
- 3 n-a rows re-attacked. 1 partly overturned: the TD9 partial-apply part moved to unproven.

**Run notes:**
- The Phase 1 metrics record (model-tier-experiment store) was **not** appended, because the caller made this run read-only.
- The prior review record under `docs/design/` was deliberately not read.
- All code evidence comes from origin/main at these commits:

| Repo | Commit |
|---|---|
| oidc-auth-lib (= tag 3.5.0) | d21443b |
| baileyai | 08206584 |
| baileyai-skills-service | 7a4b6e08 |
| mcp-fhir-agent | 648bc3dc9 |
| code-mapping-service | 8849f55 |
| fhir-server | 208219b12 |
| document-scanner | 72596d6 |
| mcp-server-gateway | 4a8a493 |

**Root cause (read this first).** Most of the findings below are symptoms of one decision.
- Decision 4 ("admin means wildcard scopes") removes the only scope that tells a human administrator apart from a machine token.
- Service and client-credentials tokens already carry `access/*.*`.
- So the design can do only one of two things: lock admins out (as §8 does), or give every machine token all-tenant access. In mcp-fhir-agent, the IdP regrant it requires also gives human admins act-as-any-person access to patient data.
- Fix the discriminator first. R1, R3, R5, R6 and B1 then mostly collapse.

---

## Blocking

- **TD11 (`#rub-td-security`): the required IdP regrant widens patient-data (PHI) access in a consumer on a real path. Anti-pattern: distributed policy enforcement. `access/*.*` is interpreted independently by each consumer.**
  - **fail** [evidence: code]
  - What's wrong:
    - §13 makes it a required step: "(1) admins move from `admin/*.*` ... to `user/*.*` + `access/*.*`".
    - In mcp-fhir-agent, holding `access/*.*` already bypasses person ownership:
      - for reads, through the person gate;
      - for writes, through the write checker, when the scope is in the JWT.
    - Today `admin/*.*` grants neither.
    - So the regrant gives every human admin act-as-any-person access to patient data, outside the library.
    - §9 names the write bypass only to frame X3. §11.1 and §13 present the widening as library-internal. U6 audits holders, not consumers.
  - Evidence:
    - `mcp-fhir-agent@648bc3dc9:mcpfhiragent/fhir/fhir_scopes_manager.py:249-252` `if "access/*.*" in all_scopes: return FhirScopesManagerResult(allowed=True, reason="User has access/*.* scope to access any FHIR resource"`
    - `mcp-fhir-agent@648bc3dc9:mcpfhiragent/fhir/fhir_write_authorization_checker.py:223` `if "access/*.*" in scopes and not has_patient_scope(scopes=scopes):` and `:270-272` `allowed=True, reason="User has access/*.* scope to write any FHIR resource"`
    - Okta group scopes reach the merged scope set: `oidc-auth-lib@d21443b:oidcauthlib/auth/userinfo/oidc_userinfo_manager.py:311-312`.
    - Authority: `baileyai@08206584:adrs/017-admin-gate-patient-deny-and-strict-userinfo.md:13-14` "`access/*.*` is a broad resource-access scope, not an admin scope."
  - Fix (either one):
    - Keep a dedicated admin or all-tenants discriminator scope (`admin/*.*`, or a required configured all-tenants scope set), and do not grant `access/*.*` to admins.
    - Or enumerate every consumer-side `access/*.*` bypass (at least the two above), decide each one, and add it to §11 and the migration plan before any grant change.
  - Evidence the fix works:
    - `admin/*.*` never satisfies a `user/` requirement: `oidc-auth-lib@d21443b:oidcauthlib/authorization/scopes.py:148-149` (context equality, and `held_context != WILDCARD`).
    - Both mcp-fhir-agent bypasses match the literal string `"access/*.*"`, so an `admin/*.*` holder does not trigger them (lines cited above).

## Required changes

- **R1. TD4 (`#rub-td-pattern-fit`) and TD11: the admin model contradicts itself.**
  - **fail** [evidence: proposed-design + code]
  - What's wrong:
    - §6:120 defines admin as "scopes covering the resource and action ... plus a wildcard tenant scope".
    - §8:148 says to "pass `allow_all_tenants=False` explicitly ... at every call site".
    - The :124 invariant says `access/*.*` "denies every tenant when `allow_all_tenants=False`".
    - Together these mean no admin reaches any tenant-bound resource, even after the IdP grants change. So §11.1 ("Existing admins lose access until their IdP grants change"; "existing holders ... become admins") is false under the design's own §8.
    - The only lever left is `True`, which makes every machine token holding a covering scope an all-tenant principal.
    - A consumer could compute the bool per caller only by reintroducing a consumer-side admin discriminator, which contradicts decision 4.
  - Evidence:
    - `baileyai@08206584:.helm/prod-ue1.values.yaml:73-74` "service and client-credentials tokens carry access/*.*, baileyai#691".
    - `mcp-fhir-agent@648bc3dc9:playbooks/RELATIONSHIPS.md:19` records a client-credentials token with `access/*.*`, `user/*.read`, `user/*.write`. That set covers every `user/<R>.read|write` (`scopes.py:150-151`).
  - Fix: the discriminator in the Blocking item. Rewrite §11.1 and decision 4's "real widening" claim against the corrected model.
  - Evidence the fix works: `admin/*.*` is not held by machine tokens today, since the admin gate moved off `access/*.*` precisely for this reason (`adrs/017...md:59-62`).

- **R2. TD15 (`#rub-td-prior-art`): a decision made 12 days earlier is reversed without citation.**
  - **fail** [evidence: approved-design (owner-decided ADR) + code]
  - What's wrong:
    - baileyai PR #691 (BAI-1925, "tighten the admin gate security: require admin/*.* instead of access/*.*", merged 2026-11-23; cutover dated 2026-11-20 in ADR 017) and baileyai ADR 017 moved admin off `access/*.*` on purpose.
    - The design cites #691 only for "machine tokens carry access/*.*" (§11.2). It never names ADR 017 or BAI-1925 as the decision it reverses.
    - The reversal is not exact (it adds a `user/*.*` conjunct), but it does abandon the dedicated admin scope.
    - Step 0's approved-corpus search is admitted as not run (U3).
  - Evidence:
    - `baileyai@08206584:adrs/017-admin-gate-patient-deny-and-strict-userinfo.md:59-62` "A caller holding only `access/*.*` is no longer admin."
    - `.helm/common.values.yaml:31-32` "what it grants, the Okta groups and the rollback are in adrs/017".
  - Fix: cite ADR 017, BAI-1925 and #691 as predecessors. State why their rationale no longer holds, or adopt it. Run U3 before submission.
  - Evidence the fix works: n/a (documentation).

- **R3. TD8 (`#rub-td-scale`): `TenantSelection` drops two invariants that 3.5.0 enforces, and leaves untagged records undefined.**
  - **fail** [evidence: code]
  - What's wrong:
    - `keys` is empty both for "all tenants" and for "none". No `__post_init__` invariant is stated, unlike `AccessDecision` (:97). A consumer writing `sel.keys or None` fails open on a denial.
    - 3.5.0's all-tenants answer is the bounded set `clients.all_keys`. Today only the admin tier (`None`) sees records with no `client_key`.
    - 4.0.0 provides no signal for "untagged visible". Mapping `all_tenants` to unrestricted exposes untagged records, and records keyed to clients outside the mapping. Not mapping it makes them visible to nobody.
    - The :124 invariant ("`.allowed` equals membership in `allowed_tenants`") is undefined under `all_tenants` for an unknown tenant.
  - Evidence:
    - `oidc-auth-lib@d21443b:oidcauthlib/authorization/admin_access.py:62` "A denied caller never carries ``None``, so no code path can read a denial as 'all tenants'".
    - `:158-161` returns `AdminAccess.reader(allowed_client_keys=clients.all_keys)`.
    - `baileyai@08206584:baileyai/utilities/security/admin_access.py:47-49` "records without a ``client_key`` must be hidden (every tier but admin)" and `:102-103`.
    - `mcp-fhir-agent@648bc3dc9:mcpfhiragent/admin/tenant_filter.py:3-4` "None means unrestricted (the admin tier only)".
    - `baileyai .helm/prod-ue1.values.yaml:74-75` "A record in none of those clients stays admin-only."
  - Fix:
    - Make `TenantSelection` carry `clients.all_keys` when all tenants are selected, never an empty set, and add a `__post_init__` invariant.
    - Add an explicit rule, owned and tested, for untagged and out-of-mapping records.
    - Add both to the §8 migration plan.
  - Evidence the fix works: this is the 3.5.0 shape at `admin_access.py:158-161`, which consumers already rely on (`baileyai admin_access.py:9-10`).

- **R4. TD7 (`#rub-td-contracts`) and API C1 (`#rub-api-errors`): `action` is an open string, yet tenant selection depends on read/write classes.**
  - **fail** [evidence: code]
  - What's wrong:
    - §6:118 says "`access/<slug>.read` for read actions only; `access/<slug>.write` for write actions only", but no action set is defined.
    - `search`, `delete`, `*` and typos are unclassified.
    - A held `user/*.*` covers `user/R.<any string>` (`scope_covers`), so an open `action` passes step 2 for wildcard holders and then reaches an unspecified selector. Also, `held == required` at `scopes.py:138-139` lets a literal `user/*.*` pass for `resource="*", action="*"`.
  - Evidence:
    - `fhir-server@208219b12:src/operations/security/smartScopeParser.js:157-166`: `getRequiredCrudsForAccessRequested` returns `null` for anything other than `read`/`write`/CRUDS letters, and `isCrudsRequirementSatisfied` returns false on null (:139-141).
    - That is fail-closed. v2 letters are accepted as the requested action without a flag; the flag gates only parsing of held-scope suffixes.
  - Fix:
    - Make `action` a closed `StrEnum` (`read`, `write`, plus v2 letters if they are adopted), where an unknown value denies or raises at the boundary.
    - Reject wildcard `resource`/`action` inputs.
    - Add the read/write mapping to the X1 decision.
  - Evidence the fix works: this mirrors fhir-server's `V1_ACTION_TO_REQUIRED_CRUDS` and null-deny (`smartScopeParser.js:25-28`, `:157-166`).

- **R5. TD11: `access/<slug>.*` widens from a read-only selector to a read+write selector, and this is not listed.**
  - **fail** [evidence: code]
  - What's wrong:
    - §6:118 "`access/<slug>.*` selects its client for any action".
    - Today the reader tier is read-only, and readers on write routes are refused (`reader_write_attempt`).
    - Any live reader holding `access/<slug>.*` plus a write-covering resource scope gains tenant-scoped write.
    - §11.4 and U6 list only `.write` and the wildcard combinations.
  - Evidence:
    - `oidc-auth-lib@d21443b:oidcauthlib/authorization/client_slugs.py:22` "The reader tier is read-only, so ``.write`` and the others are not accepted."
    - The reader tier is live in prod: `baileyai .helm/prod-ue1.values.yaml:69` "Enabled in prod by BAI-2089".
  - Fix: list this as a security risk under X1. Extend U6 to audit holders of `access/<slug>.*` plus `user/*.*` or `user/*.write`, or keep `.*` read-only for now.
  - Evidence the fix works: n/a (decision and audit item).

- **R6. TD4: admin-only routes that name no tenant move to `scopes_satisfy` with unspecified required scopes.**
  - **fail** [evidence: code]
  - What's wrong:
    - §8:148 "Admin routes that name no tenant use `scopes_satisfy`."
    - Any concrete requirement (for example `user/reload.write`) is covered by machine `user/*.write` or `system/*.*`.
    - A wildcard requirement is matched only by an identical string, which locks out admins holding `system/*.*`.
    - Affected: /reload in three services, and skills-service admin-only actions such as Copy and change-author.
  - Evidence:
    - `scopes.py:145-146` (a wildcard requirement is covered only by an equal string) and `:96-98, :150-151`.
    - `baileyai-skills-service@7a4b6e08:baileyai_skills_service/web_ui/router.py:947` ("Copy is admin-only even for the caller's own skill").
  - Fix: specify the required scope set per admin-only route, using the discriminator from the Blocking item.
  - Evidence the fix works: `has_admin_scopes`' exact all-of match on `admin/*.*` is what these routes use today (`bearer_auth_manager.py:367`, `request_auth.py:176`).

- **R7. TD16 (`#rub-td-as-built`) and TD17: the §8 removal inventory has wrong "n/a" cells. As written, two services break on 4.0.0 off the migration list.**
  - **fail** [evidence: code]
  - What's wrong:
    - (a) baileyai-skills-service `has_admin_scopes` is marked "n/a", but it is imported and called.
    - (b) mcp-fhir-agent `validate_reader_configuration` is marked "n/a", but it is imported with `ReaderConfigurationError` and called at startup.
    - skills-service also re-declares `ReaderConfigurationError` and re-exports `AdminTier` in its `__all__`.
    - The mcp-fhir-agent metrics row omits `scope_check_denied_total`, `admin_tenant_filter_denied_total` and `admin_tenant_filter_applied_total`.
    - The parser inventory misses mcp-server-gateway.
  - Evidence:
    - `baileyai-skills-service@7a4b6e08:baileyai_skills_service/mcp_servers/auth/bearer_auth_manager.py:11` `from oidcauthlib.authorization import has_admin_scopes`, and `:367`.
    - `mcp-fhir-agent@648bc3dc9:mcpfhiragent/utilities/environment/mcp_fhir_agent_environment_variables.py:11-14` (import) and `:871-877` (call and re-raise).
    - `baileyai-skills-service .../mcp_servers/auth/admin_access.py:175, :33`.
    - `mcp-fhir-agent .../admin/admin_access_metrics.py:63, :73, :78`.
    - `mcp-server-gateway@4a8a493:mcp_server_gateway/mcp_servers/auth/token_reader_verifier.py:90` `scope_text.split(" ")`.
  - Fix: regenerate the §8 table with a stated `git grep` pattern over each consumer's origin/main, covering imports and calls. Add the missing rows.
  - Evidence the fix works: the cited lines are themselves the regenerated rows.

- **R8. TD4 (`#rub-td-abstraction`) and TD15 reuse: decision 5's "one parser" would ship a second parser with different semantics.**
  - **fail** [evidence: code]
  - What's wrong:
    - The library already has a public, space-only parser, `OidcUserInfoManager.build_scopes`. It handles `scope`/`scp`, configured claims, group claims and prefix stripping.
    - It splits **scope/scp list items** on spaces. Only group-claim list items are taken whole; that was PR #84's change.
    - The design's `scopes_from_claims` reads only `scope`/`scp`, and says "list items taken whole (PR #84)". That attributes #84 to the wrong claim and contradicts the existing parser.
    - The diagram (:169) merges the two outputs in one request, so the same claim shape would be parsed two ways.
    - skills-service reads configured scope and group claims from the token itself, which the new contract drops.
    - The design calls the existing parser "internal" (:26). It is public.
  - Evidence:
    - `oidc-auth-lib@d21443b:oidcauthlib/auth/userinfo/oidc_userinfo_manager.py:301-317` (`build_scopes`), `:330` `for piece in item.split(" ")`, and `:333-345` (`_group_values`, whole items).
    - The d21443b commit title: "take group-claim list items whole".
    - `baileyai-skills-service@7a4b6e08:baileyai_skills_service/mcp_servers/auth/__init__.py:20` loops over `env.auth_scope_claims + env.auth_group_claims`.
  - Fix: extract and expose `build_scopes` / `_claim_values` as the single parser. Either define list-item semantics once and apply them in both paths, or list "reuse `build_scopes`" as a §5 option and reject it with a reason.
  - Evidence the fix works: `build_scopes` is already space-only per RFC 6749 (`:321-326`), which satisfies decision 5.

- **R9. TD10 (`#rub-td-observability`) and TD9 audit path: dropping the tier changes compliance audit records, and there is no plan.**
  - **fail** [evidence: code]
  - What's wrong:
    - §8's remap covers metrics and alerts only.
    - baileyai audit events carry `admin_tier` and `allowed_client_key_count`.
    - The request `client_key` is written to audit only for `AdminTier.ADMIN`.
  - Evidence: `baileyai@08206584:baileyai/routers/admin_api_support.py:178-186` (`tier_audit_fields`: `AUDIT_ADMIN_TIER: access.tier.value`) and `:189-196` (`audit_client_key`: "admin only").
  - Fix: add an audit-field remap to each migration PR's required content, alongside the metric remap. Define what replaces `admin_tier`, and when a request key may be audited.
  - Evidence the fix works: n/a (plan item). The fields to remap are enumerated at the cited lines.

- **R10. TD12 (`#rub-td-deploy`): the rollback target has never run in production.**
  - **fail** [evidence: code]
  - What's wrong:
    - Rollback is "pin `oidcauthlib` to 3.5.x" (§8:152). Every consumer's lockfile is on 3.2.0 or 3.3.0, and all four 3.5.0 bump PRs are open.
    - 3.5.0 changed behavior itself (`allow_all_tenants` default `True`, `system/` alias, `.read` selection).
    - Sequencing (:154) merges the bumps but never deploys and soaks them.
    - Deploy order and per-service revert steps are deferred to U5, even though the design says mixed versions give inconsistent 403/200.
    - There are no IdP-grant revert steps.
  - Evidence:
    - `uv.lock` on origin/main: baileyai, baileyai-skills-service and mcp-fhir-agent are on `version = "3.2.0"`; code-mapping-service is on `"3.3.0"`.
    - PRs baileyai #715, baileyai-skills-service #438, mcp-fhir-agent #1233 and code-mapping-service #19 are all OPEN (`gh pr view`).
  - Fix:
    - Require 3.5.0 to be deployed and soaked in all four services before 4.0.0 work merges, and name the soak criterion.
    - Write the deploy and revert order, and the IdP revert, into this design rather than U5.
  - Evidence the fix works: the bump PRs exist and are ready to merge (cited above).

- **R11. TD8: consumer tenant isolation is not required to be tested.**
  - **fail** [evidence: proposed-design]
  - What's wrong:
    - §8's per-repo migration rewrites every consumer's tenant gate. It requires only the metric and alert remap (:148-150).
    - N3 and the contract tests are library-only.
    - The org rule says integration tests verify tenant isolation.
  - Evidence: design :148-150 lists no consumer test requirement. Library-only tests are at :43 and :124.
  - Fix: add a cross-tenant integration test (tenant A's token never returns tenant B's rows, including untagged rows) to each migration PR's required content.
  - Evidence the fix works: n/a (plan item).

- **R12. API A1 (`#rub-api-breaking`): the reason given for rejecting expand-contract does not outrank its credited advantages, and the "no lockstep" credit is overstated.**
  - **fail** [evidence: proposed-design]
  - What's wrong:
    - (i) is credited with org-rule compliance and high reversibility, and the doc says "the implementation is structured so the new functions can ship in a 3.x release first without rework" (:72).
    - The only reason given for (ii) is "The owner chose" (:72).
    - (i)'s "Migrate one at a time; no lockstep" (:66) is itself overstated. The 403/200 divergence (:152) comes from the 5b semantic changes (admin model, space-only parsing, `.write`), not from removing the API, so (i) also passes through a mixed state.
  - Evidence: design :64-72, :152.
  - Fix:
    - Correct the 5a row: the real differences are org-rule compliance and rollback granularity.
    - Either name the hard constraint that beats (i), or adopt (i).
    - X2 already gates the release, which is correct. Keep it.
  - Evidence the fix works: n/a (decision record).

## Suggestions

- **TD16: the logging claim contradicts the as-built code.**
  - **fail** [evidence: code]
  - §12 says "one standard-library `logging` warning carrying counts, never a slug or key". N4 says "No client key or slug appears in ... logs".
  - The kept `ClientSlugResolver` logs the slug, and the library's own test says it does so by design. Six warnings remain after 4.0.0.
  - Evidence: `oidc-auth-lib@d21443b:oidcauthlib/authorization/client_slugs.py:133-136` "Client names that lowercase to %s are ambiguous". `tests/authorization/test_no_sensitive_values_in_output.py:36` "The ambiguity warning names the slug ... by design". Remaining warnings: `client_keys.py:44,58,75,77` and `client_slugs.py:124,133`.
  - Fix: correct the claim, or state that the slug is removed from the warning as a 4.0.0 change and update that test.
  - Evidence the fix works: the test file is the one to change.

- **TD14 (`#rub-td-governance`): a ticket key is reused.**
  - **fail** [evidence: proposed-design + code]
  - §15 says "Commit and branch names use `BAI-2168` until then". That reuses a merged ticket for new work; org Git rules require creating a ticket before committing.
  - #84 is BAI-2181, not BAI-2168: `oidc-auth-lib` log shows 00e6e78 = BAI-2168 (#83) and d21443b = BAI-2181 (#84).
  - Fix: file the 4.0.0 ticket first, and correct the #84 attribution.

- **TD16: citation drift. None of these changes a conclusion.**
  - **fail** [evidence: code]
  - The write checker's `return` starts at :270, not :268.
  - The document-scanner parser is at `oidc_token_verifier.py:125-131`.
  - mcp-fhir-agent `fhir_scopes_manager.py:57` is `scope.split(" ")` with strip, which is space-only, not "any whitespace" (:140). It trims list items, so N2's "padded denies" changes behavior there.
  - The baileyai prod chart is `.helm/common.values.yaml`. The cited `.helm/baileyai/common.values.yaml` is the EKS dev/stg chart.
  - Fix: correct the citations.

- **API B1 (`#rub-api-boolean-flags`).**
  - **fail** [evidence: proposed-design]
  - `allow_all_tenants: bool` is a flag parameter. R1 shows it cannot express the principal distinction anyway.
  - Prefer the design's own `TenantWildcard` enum alternative (:112), once the discriminator is settled.

- **TD11, OI-8 (T7): the stated mitigation does not apply.**
  - **fail** [evidence: code]
  - :216 says OI-8 is inherited "unless `tenant` is the exact key". But the key a scope selects is decided by the client name: `client_slugs.py:116` `slug = normalize_slug(slug=str(name))`.
  - Defining `tenant` as the key on the caller side does not close OI-8. Keep OI-8 open, and link it to X1.

## Verified claims — what checked out, with evidence

- **3.5.0 baseline is d21443b** — **pass** [evidence: code] — `git ls-remote --tags origin`: `d21443b303ed... refs/tags/3.5.0`, equal to origin/main.
- **3.5.0 defaults `allow_all_tenants` to True** — **pass** [evidence: code] — `admin_access.py:122` `allow_all_tenants: bool = True,`.
- **ADR 0001 records that it used to be required** — **pass** [evidence: code] — ADR 0001 `:40` "(default `True` since BAI-2168; it was a required keyword ...)".
- **`.write` selects nothing today** — **pass** [evidence: code] — `client_slugs.py:23` `ACCESS_SCOPE_SUFFIXES = (".*", ".read")`; `:64-70` returns `None` otherwise.
- **`scope_covers` never lets `admin/` cover `user/`** — **pass** [evidence: code] — `scopes.py:148-149` `canonical_context(...) == canonical_context(...) and held_context != WILDCARD`.
- **New names don't collide with `__all__`** — **pass** [evidence: code] — `__init__.py:35-50` lists only the 3.5.0 names. None of `check_access`, `allowed_tenants` or `scopes_from_claims` appear anywhere in the library.
- **ADR 0001 is unreviewed** — **pass** [evidence: code] — `adrs/0001-authorization-tiers-from-scopes.md:3` "No EA review was held and no EA approval is claimed."
- **fhir-server's `admin/` does not bypass tenant filtering** — **pass** [evidence: code] — ADR 0001 `:153-155` "does not bypass tenant filtering; that bypass is the `access/*` wildcard".
- **fhir-server selects access codes per action** — **pass** [evidence: code] — `fhir-server@208219b12:src/operations/security/scopesManager.js:79-80` `if (parsed && isCrudsRequirementSatisfied(parsed.cruds, requiredCruds)) { access_codes.push(parsed.resourceType);`. This resolves the design's "author has not re-read it" note.
- **fhir-server splits scopes on the space character only (supports decision 5)** — **pass** [evidence: code] — `scopesManager.js:42` `return scope.split(' ');`.
- **All four consumers pass or pin False today** — **pass** [evidence: code]
  - `code-mapping-service@8849f55:codemappingservice/auth/oidc_authenticator.py:101` `allow_all_tenants=False,`
  - `baileyai .helm/prod-ue1.values.yaml:76-77` `ADMIN_READER_ALLOW_ALL_TENANTS` `'false'`
  - The env defaults in baileyai, skills-service and mcp-fhir-agent are false, per the red team's citations (`baileyai_environment_variables.py:436-437`, skills `environment_variables.py:425-427`, mcp-fhir-agent `:828-830`).
- **code-mapping-service requires exactly one READER tenant** — **pass** [evidence: code] — `oidc_authenticator.py:104` `if access.tier is not AdminTier.READER or len(tenants) != 1:`.
- **code-mapping-service parses commas** — **pass** [evidence: code] — `auth/scopes.py:11` `value.replace(",", " ").split()`.
- **Consumer parsers split on any whitespace (the design's "reported" claims, now verified)** — **pass** [evidence: code]
  - baileyai `request_auth.py:155` `return set(raw.split())`
  - skills-service `baileyai_skills_service/mcp_servers/auth/__init__.py:54,60` `scopes.extend(scope_text.split())`
  - mcp-fhir-agent `admin/tool_call_logs/authorization.py:113` `scopes.update(str(raw).split())`
  - Exception: mcp-fhir-agent's second parser is space-only (see Suggestions).
- **baileyai imports `has_admin_scopes` and calls it** — **pass** [evidence: code] — `request_auth.py:24-25` (import) and `:176` `return has_admin_scopes(scopes=granted, required_scopes=admin_scopes)`.
- **skills-service imports `AdminTier` from the library** — **pass** [evidence: code] — `mcp_servers/auth/admin_access.py:23-24` `from oidcauthlib.authorization import (AdminTier,`.
- **Machine tokens carry `access/*.*`** — **pass** [evidence: code] — `.helm/prod-ue1.values.yaml:73-74` "service and client-credentials tokens carry access/*.*".
- **The current rollback lever exists** — **pass** [evidence: code] — `.helm/prod-ue1.values.yaml:68` "Rollback: set this empty or unset it."
- **Admins get `admin/*.*` via Okta groups** — **pass** [evidence: code] — `.helm/common.values.yaml:34-35` `ADMIN_SCOPES` `'admin/*.*'`, and :42-44 "groups such as fhir/prod/access/*.* and fhir/prod/admin/*.*".
- **The cited metric names exist** — **pass** [evidence: code]
  - baileyai `admin_api_support.py:71-72` `REASON_READER_WRITE_ATTEMPT = "reader_write_attempt"` / `REASON_SCOPE_RESOLUTION_FAILED`
  - mcp-fhir-agent `admin_access_metrics.py:68` `name="admin_tier_total"`
  - skills-service `observability/metrics.py:216` `name="scope_check_denied_total"`
- **The write checker is 354 lines and `access/*.*` bypasses ownership** — **pass** [evidence: code] — `fhir_write_authorization_checker.py:223` (quoted under Blocking). It is gated on a userinfo not-patient check (`:229-237`).
- **The cited 3.5.0 bump PRs are open** — **pass** [evidence: code] — `gh pr view`: baileyai #715, baileyai-skills-service #438, mcp-fhir-agent #1233 and code-mapping-service #19 are all OPEN.
- **The four other repos use no removed API** — **pass** [evidence: code] — `git grep -E 'resolve_admin_access|AdminAccess|AdminTier|DenialReason|has_admin_scopes|validate_reader_configuration|ReaderConfigurationError'` on origin/main of mcp-server-gateway, language-model-common, fhir-notes-vector-store and kill-the-clipboard-scanner returns no hits.
- **The predecessor spec's F3 and OI-8 exist as cited** — **pass** [evidence: proposed-design] — `baileyai-skills-service .../2026-11-20-admin-chat-read-scope-design.md:29` "F3. `user/chat.read` never grants a write or privileged action", and `:318` (OI-8).
- **ADR 0021 exists as cited** — **pass** [evidence: code] — `docs/adr/0021-admin-rule-shared-library-or-copies.md:1` "Share the admin-scope rule ... across three services".
- **TD1 (`#rub-td-framing`)** — **pass** [evidence: proposed-design] — :29 quotes the owner ("the caller can ask ... return yes or no") and states "No PRD exists; recorded as such." This is weak: it gives no reason why there is no PRD, and there is no ticket.
- **TD3** — **pass** [evidence: proposed-design] — :48 "Input is one token's merged scopes (tens of entries)". No datastore or cache. This is consistent with a pure-function library.
- **TD5** — **pass** [evidence: proposed-design] — :64-83: the 5a and 5b comparison tables cover the highest-blast-radius decisions, and X2 is escalated to EA. Gaps: decision 5 and X1 have no options (see R8 and R12).
- **TD13** — **pass** [evidence: proposed-design] — the scanner found no placeholders. §13 lists the IdP and helm changes and states "AWS resources, IAM permissions, public endpoints: none new", with a reason.

## Not applicable

- TD6 / FDR — **n-a** — no FHIR resource is created or modeled; the design handles OAuth scope strings only.
- TD7, events part — **n-a** — no Kafka topic, event or command.
- TD9 retries / timeouts / circuit breakers — **n-a** — pure in-process functions with no I/O (F4). The partial-apply part of TD9 is not n-a; it is listed under Unproven.

## Unproven — needs author to substantiate

- **TD11: per-environment IdP holder audit (U6).**
  - **unproven** [evidence: not-found]
  - Who holds `user/*.*`/`system/*.*` plus `access/*.*` (and `access/<slug>.*` plus write-covering scopes, per R5) in each environment is unknown. Okta groups already include `fhir/prod/access/*.*` (`.helm/common.values.yaml:42-43`).
  - What I tried: repo and helm reads only; IdP group membership is not in any repo.
  - What would settle it: an exported holder list per environment and per client.
  - Caps verdict at: Needs-revision.
- **TD2: the N1 latency target.**
  - **unproven** [evidence: proposed-design]
  - :41 "Target under 100 µs for 50 scopes (`unproven`: benchmark test in the PR)".
  - What would settle it: the benchmark result.
  - Caps verdict at: Approved-with-changes (low weight: a pure function over tens of strings).
- **TD9: partial apply across a four-service lockstep migration plus an IdP change (U5).**
  - **unproven** [evidence: proposed-design]
  - Deploy order and revert steps are deferred to the migration PRs (:152), while mixed versions give inconsistent 403/200.
  - What would settle it: an ordered cutover and revert runbook in this design.
  - Caps verdict at: Approved-with-changes.
- **TD11: per-IdP scope-claim format (U7).**
  - **unproven** [evidence: not-found]
  - Whether any issuer emits comma- or tab-separated scopes that space-only parsing would drop. code-mapping-service parses commas today (`auth/scopes.py:11`).
  - What would settle it: a sample token per issuer per environment.
  - Caps verdict at: Approved-with-changes.
- **TD18: diagram render.**
  - **unproven** [evidence: proposed-design]
  - One sequence diagram is present (:162-179). It shows the identity step ("verify token (identity = token subject)") and the authorization gate at the library call. The syntax looks valid, but the render was not viewed; the design also lists this as U2.
  - What would settle it: viewing it on GitHub after commit.
  - Caps verdict at: Approved-with-changes.

## Reviewer-supplied context — not graded, not a pass

- Confluence ENFS page 6868697128, "Delegated User: Read and Write Flow in FHIR Server", is listed in a CQL search with an excerpt saying fhir-server's "v2 letter scopes are still pending".
  - This is a single source. I did not open the page beyond the search excerpt.
  - If SMART v2 letters are coming to fhir-server, R4's closed action vocabulary should decide now whether to include CRUDS letters. The author would argue that under TD7 and X1.
- The approved-corpus CQL I ran (`oidcauthlib` / `admin scope` / `"admin/*.*"`) returned 1,720 results, too broad to be decisive. It surfaced nothing beyond the design's own EA-3047 / 6914670739. U3 remains the author's to run.

---

# Author triage (separate from the review above)

**Owner decision on the root cause (2026-12-02, asked and answered in this session):** the owner was shown the blocking finding and the root cause and chose to **keep wildcard admin** (decision 4) rather than a dedicated admin scope. Per the review's own fix list, the blocking finding is therefore not closed by the first fix; it is carried to the second fix ("enumerate every consumer-side `access/*.*` bypass, decide each one, add it to section 11 and the migration plan before any grant change"). **That is a downgrade of the review's blocking item by the author's side only if recorded as closed; it is NOT recorded as closed.** The finding stays open and blocking, owned by the owner, with the recorded risk acceptance below. Release and any grant change remain gated on it; the review has not been asked to agree, and EA's agreement is still required.

| Finding | Verdict | Action |
|---|---|---|
| Blocking: wildcard admin widens PHI access (mcp-fhir-agent `access/*.*` bypasses) | **Open, blocking.** Owner chose to keep wildcard admin | Recorded as an owner-accepted risk in design v4 section 11; requires (a) enumeration and a decision for every consumer-side `access/*.*` bypass (at least `fhir_scopes_manager.py:249-252` and `fhir_write_authorization_checker.py:223` in mcp-fhir-agent), (b) a per-caller human-vs-machine discriminator or an explicit statement that none exists, (c) the holder audit, (d) security review, before any IdP grant change or release. EA's agreement to this carry-forward is not recorded. |
| R1 admin model self-contradicts (`allow_all_tenants=False` vs wildcard admin) | Open; the contradiction stands until the discriminator question in the blocking item is answered | v4 section 11 states the contradiction explicitly instead of the earlier "lock out" wording. |
| R2 reverses ADR 017 / BAI-1925 / #691 without citation | Accepted | Cited as predecessors in v4 section 14, with the owner's statement that the reversal is deliberate; the rationale for abandoning ADR 017 is not written and is listed as an owner action. |
| R3 `TenantSelection` invariants and untagged records | Accepted for the design; the PR's `TenantSelection` still needs the change | v4 section 6 lists the required invariant (carry `clients.all_keys`, never an empty set for all-tenants) as a code follow-up to PR #85; untagged-record rule is an open item. |
| R4 `action` open string | Accepted as a follow-up to PR #85 | v4 section 6: closed action set; PR #85 currently accepts `read`/`write` literals and other strings. Open item. |
| R5 `access/<slug>.*` widens read-only to read+write | Accepted | v4 section 11 risk added; holder audit extended. |
| R6 admin-only routes with no tenant | Accepted | v4 section 8 states required scope sets per route are owed per migration PR. |
| R7 inventory wrong | Accepted | v4 section 8 corrected (skills-service `has_admin_scopes` at `bearer_auth_manager.py:11,367`; mcp-fhir-agent `validate_reader_configuration`; extra metrics; mcp-server-gateway parser). |
| R8 "one parser" | Fixed in PR #85 commit 1cfdd8c (`build_scopes` now uses `scopes_from_claims`) | v4 section 6 updated; the design text that said the existing parser was internal is corrected. |
| R9 audit fields | Accepted | v4 section 8: audit-field remap added to each migration PR's required content. |
| R10 rollback target never ran | Accepted | v4 section 8: 3.5.0 must be deployed and soaked in all four services before the 4.0.0 work merges; soak criterion is an open item. |
| R11 consumer isolation tests | Accepted | v4 section 8: cross-tenant integration test required per migration PR. |
| R12 5a reason for rejecting expand-contract | Accepted | v4 section 5a corrected; the owner's choice stands and X2 stays open. |
| Suggestions (logging claim, ticket key reuse and #84 attribution, citation drift, boolean flag, OI-8) | Accepted | Corrected in v4. The ticket for the 4.0.0 work is still not filed (owner convention: ask first). |
| Unproven items (holder audit, N1, deploy order, per-IdP format, render) | Carried | Listed as open in v4 section 16. |

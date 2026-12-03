# 0002. Resource-and-action access check; the administrator tier objects are replaced by an exact `admin_scopes` set or wildcard scopes

- Status: proposed. Supersedes the tier model of [ADR 0001](0001-authorization-tiers-from-scopes.md). Not accepted until the Tech Design Review, the security review and the X1 to X3 decisions below are done. Do not merge or release before then.
- Ticket: BAI-2168 (follow-on). Decision owner: Imran Qureshi, decisions of 2026-12-02. Design: [docs/design/per-tenant-access-check.md](../docs/design/per-tenant-access-check.md) (v3). Release: 4.0.0 (major, breaking).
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
3. **Resource plus action, administrator kept as an exact `admin_scopes` set, wildcard admin also supported (chosen).** `check_access` for one tenant, resource and action; `allowed_tenants` for filters; `scopes_from_claims` as the parser that `OidcUserInfoManager.build_scopes` also uses; admin is either the configured exact `admin_scopes` set or whoever holds wildcard scopes (owner decision 6, 2026-12-02, superseding decision 4's "admin is dropped"). Breaking (4.0.0).
4. **Do nothing.** Consumers keep deriving the answer; the cross-tenant leak risk persists.

Transition alternatives for option 3 (design section 5a): (i) expand-contract (ship the new functions in 3.x, deprecate, remove later; the org's default for a breaking change) or (ii) a clean break in 4.0.0 with all four consumers migrated together (chosen by the owner; EA decision X2 is open and (i) remains available).

## Decision outcome

Option 3, as a clean break in 4.0.0.

- `check_access(*, scopes, tenant, resource, action, clients, allow_all_tenants, admin_scopes=())` returns an `AccessDecision` (`allowed`; `reason` is `None` if and only if `allowed`). Order: `patient/` deny, then the administrator check (below), then `MISSING_SCOPE` (no held scope covers `user/<resource>.<action>`, `system/` interchangeable, via `scope_covers`), then `UNKNOWN_TENANT`, then `TENANT_NOT_SELECTED`, then allow.
- `allowed_tenants(..., admin_scopes=())` returns a `TenantSelection` in one of four shapes: administrator (`unrestricted=True`, `all_tenants=True`, `keys=clients.all_keys`: apply no filter at all, including to records with no tenant tag, as the 3.5.0 administrator did), wildcard grant (`unrestricted=False`, `all_tenants=True`, `keys=clients.all_keys`), named tenants (`all_tenants=False`, exactly those keys) or denied (`all_tenants=False`, no keys). `keys` never stands empty for "all"; `unrestricted` implies `all_tenants`, enforced on construction. `check_access(...).allowed` equals membership in `keys` for every tenant in `clients.all_keys` (an exhaustive agreement test over every scope combination and several resolvers); an administrator is also allowed outside `clients.all_keys`, by design.
- **Administrator (owner decision 6): both forms are supported.** (a) `admin_scopes`: when non-empty, with no blank, padded or non-string entry, and every entry held exactly (`has_admin_scopes`: no wildcard, no `system/` alias), the caller is an administrator and `check_access` allows any resource, action and non-blank tenant, without checking the tenant against `clients.all_keys` (3.5.0's administrator was unrestricted; a mistyped tenant key is allowed for an administrator). An empty or unusable list admits nobody as administrator and the ordinary rules continue. (b) Wildcard scopes (`user/*.*` plus `access/*.*`) with `allow_all_tenants=True`. **Recommended per service:** `admin_scopes=("admin/*.*",)` with `allow_all_tenants=False`: machine tokens that carry `access/*.*` stay single-tenant, administrators keep working with no identity-provider regrant, and it is the only form fhir-server and fhir-server-ui understand (they gate on `admin/` scopes). `has_admin_scopes` stays exported with its 3.5.0 semantics for routes that name no tenant.
- `scopes_from_claims(*, claims)` reads `scope` and `scp`, string or list; strings are split on the space character only; list items are taken whole (as in the BAI-2181 amendment of ADR 0001). `OidcUserInfoManager.build_scopes` uses it for `scope`, `scp` and configured scope claims, which is a behavior change (narrowing, fail closed): a list item such as `Support user/chat.read` no longer grants `user/chat.read`, closing for `scope`/`scp` the shape BAI-2181 closed for group claims.
- `allow_all_tenants` is a required keyword with no default, as before 3.5.0. A default of `True` would let machine tokens that carry `access/*.*` reach every tenant. Every consumer pins `False` today.
- `tenant` is the exact client key, case-sensitive; under a wildcard grant it must still be in `clients.all_keys`.
- `resource` and `action` must be one concrete name; a wildcard or malformed name denies, because `scope_covers` accepts an equal string.
- Tenant selectors (X1, new grant semantics, **unreviewed**): `access/<slug>.*` both actions; `.read` the action `read` only; `.write` the action `write` only; wildcard slug analogues gated by `allow_all_tenants`. Read by the new `tenant_selector_from_access_scope`; `slug_from_access_scope` keeps its contract. An action other than `read` and `write` is selected by `.*` only (the library's reading of "read" and "write" actions; to be confirmed with X1).
- A bare `str` or `bytes` as `scopes` raises `TypeError` (as `scopes_satisfy` does); every other bad input denies and never raises.
- SMART v2 letter scopes on the resource scope (`user/chat.rs`, `user/*.cruds`) never cover `user/chat.read` (fail closed).
- A failing resolver or scope iterator denies and logs a warning with the exception type name only (never a scope, key or message). Open suggestion, not done here because it is a design change: a distinct `AccessDenialReason` for "input could not be read", so consumers can alert on it.
- Reasons are metric labels only; `UNKNOWN_TENANT` and `TENANT_NOT_SELECTED` must not reach a response body. Consumers branch on `AccessDenialReason` with a default case.
- Removed: `resolve_admin_access`, `AdminAccess`, `AdminTier`, `DenialReason`, `validate_reader_configuration`, `ReaderConfigurationError`, and `has_reader_scopes` (its only caller was the removed tier code; `scopes_satisfy` and `scope_covers` cover the general case). `scope_covers` stays a helper of `oidcauthlib.authorization.scopes`; with the package `__init__` empty there is no `__all__`, so U4 is moot. Kept: `ClientSlugResolver`, `slug_from_access_scope`, `parse_client_keys_lenient`/`_strict`, `ClientKeysFormatError`, `has_admin_scopes` (unchanged), `has_patient_scope`, `scopes_satisfy`.

### Owner decisions of 2026-12-02 applied after the first draft

- **Closed action set.** `AccessAction` is exactly `READ = "read"` and `WRITE = "write"`. `check_access` and `allowed_tenants` accept an `AccessAction` or the exact strings `read` and `write` (case-sensitive, no trimming, no wildcard); any other value denies `MISSING_SCOPE` (empty selection for `allowed_tenants`), never raises, even for an administrator or a wildcard holder. `ANY_ACTION` (`*`) survives only as the suffix wildcard of an `access/` scope. Additions are additive later.
- **Check order implemented:** `patient/` deny, then the closed-action check, then the administrator check (`admin_scopes`), then resource coverage, then known tenant, then selected tenant. The closed-action check sits right after `patient/` so that no later path, administrator included, can see an unknown action.
- **`access/<slug>.*` selects for both actions** (matches fhir-server); `.read` read only; `.write` write only. **Accepted risk:** a live reader holding `access/<slug>.*` plus a write-covering resource scope gains tenant-scoped write after migration. The holder audit must include those holders.
- **Admin form: the library is neutral.** Each service decides what is administrator versus tenant-scoped access from its `user/` and `access/` scopes and records the choice in its migration PR. `admin_scopes=("admin/*.*",)` with `allow_all_tenants=False` is guidance, not a rule. mcp-fhir-agent's consumer-side `access/*.*` bypasses (reads and writes) are that service's decision in its own migration PR; X3 is delegated, not open at library level.
- **No Tech Design Review will be filed** (owner's reasoning: the model follows the FHIR server's). The library follows the FHIR server's scope model with these deliberate differences: an exact `admin_scopes` tier, the tenant identified by client key, `allow_all_tenants` required with no default, space-only claim parsing, and the `patient/` deny first. EA's agreement to skipping the TDR is not recorded; org policy requires EA approval for an exception.
- **One 4.0.0 PR, no split.** X2 (EA on clean break versus expand-contract) stays open as EA's call; no EA review of the removal is recorded.
- **No Jira ticket** has been filed for this work; commits keep using BAI-2168 (the merged 3.5.0 ticket) until the owner says otherwise.
- **Empty package `__init__` and import paths.** `oidcauthlib/authorization/__init__.py` is empty by project convention (there is no package-level import, and `__all__` is gone), and compatibility may break because this is a major release. Import from the submodule: `access` (`check_access`, `allowed_tenants`, `AccessDecision`, `AccessDenialReason`, `TenantSelection`), `actions` (`AccessAction`, `ANY_ACTION`), `claims` (`scopes_from_claims`), `client_slugs` (`ClientSlugResolver`, `slug_from_access_scope`, `tenant_selector_from_access_scope`), `client_keys` (`parse_client_keys_lenient`/`_strict`, `ClientKeysFormatError`), `scopes` (`has_admin_scopes`, `has_patient_scope`, `scopes_satisfy`, `scope_covers`). Every consumer migration PR must update its imports.

## Consequences

- Good: the tenant, resource and action are inputs; one parser on both the claims and userinfo paths; one function for point checks and one for filters; four consumer adapter layers and the admin/reader configuration go away.
- Good: tests enumerate scope combinations against an independent oracle for tenant isolation, and pin the `check_access` / `allowed_tenants` agreement.
- Bad, **administrator model**: with the recommended setup (`admin_scopes=("admin/*.*",)`, `allow_all_tenants=False`) no identity-provider regrant is needed, because administrators who hold `admin/*.*` keep working. The wildcard-admin-versus-machine-token risk applies only to a service that chooses to rely on wildcards for administrators: anyone holding `user/*.*` plus `access/*.*` is then an administrator. An administrator is not checked against `clients.all_keys`, so a mistyped tenant key is allowed for one.
- Bad, **machine tokens**: service and client-credentials tokens carry `access/*.*`. They stay tenant-less only because `allow_all_tenants=False` is required and passed; a consumer that passes `True` gives them every tenant.
- Bad, **claim-parsing narrowing**: an issuer that separates scopes with commas or tabs loses scopes (fail closed). The most exposed consumer is code-mapping-service, which parses commas today.
- Bad, **`scopes_satisfy` widens `has_admin_scopes`**: wildcards and the `system/` alias satisfy a concrete required scope (`user/*.*` satisfies `user/admin.all`; `has_admin_scopes` refused it), and the default has no `patient/` deny, so consumers must pass `deny_scope_prefixes=["patient/"]`. A consumer that wants exact matching compares with `in`.
- Bad, **`.write` selection** is new grant semantics and interacts with patient-ownership write checks (`FhirWriteAuthorizationChecker` in mcp-fhir-agent already lets `access/*.*` bypass it); `access/<slug>.write` must not be read as a substitute (X3).
- Bad: breaking release. Consumers cannot adopt 4.0.0 without code changes; mixed versions across services give inconsistent 403/200 for one token, so the four migrations deploy together. Rollback per service is a pin to 3.5.x plus restoring the removed configuration.
- Metrics that consumers derive from the old tiers and reasons must be remapped to `AccessDenialReason` in each migration.

## Open decisions

- X1: the per-action tenant-selector semantics above (owner and security review).
- X2: clean 4.0.0 with simultaneous migration, or expand-contract with 3.x kept available (EA).
- X3: confirm no consumer intends a tenant-write scope to replace patient-ownership checks (each consumer owner).
- B1 (blocking, open; narrowed by decision 6: both forms supported; owner-accepted; EA agreement not recorded; mcp-fhir-agent's consumer-side `access/*.*` bypasses still need enumeration): wildcard admin (`user/*.*` + `access/*.*`) cannot tell a human administrator from a service or client-credentials token, which also carries `access/*.*` (baileyai#691). mcp-fhir-agent already lets `access/*.*` bypass person ownership for reads (`fhir_scopes_manager.py:249-252`) and writes (`fhir_write_authorization_checker.py:223`), so regranting admins `access/*.*` would give human admins act-as-any-person access to patient data. baileyai ADR 017 (BAI-1925) moved admin off `access/*.*` for this reason; with decision 6 the rationale is no longer a reversal, because a dedicated admin scope is supported again (`admin_scopes`). The independent design review (v3, `docs/design/per-tenant-access-check.review-v3.md`) marked this blocking. The owner kept wildcard admin on 2026-12-02 and accepted the risk; it is not closed. Before any IdP grant change or release: enumerate and decide every consumer-side `access/*.*` bypass, define (or explicitly forgo) a per-caller human-versus-machine discriminator, run the holder audit and the security review. EA's agreement is not recorded.
- U13 (bears on B1; narrowed by decision 6: both supported; owner-accepted; EA agreement not recorded): fhir-server and fhir-server-ui (JavaScript, not library consumers) gate admin on the `admin/` scope namespace: fhir-server for every `/admin/*` route and for `_explain`/`_debug`/`_setIndexHint` (`scopesManager.js:390`, `scopesValidator.js:447`, `routeHandlers/admin.js`), fhir-server-ui for showing the admin pages (`src/utils/jwtParser.ts:67`). In fhir-server admin does not bypass tenant filtering; only `access/*` does. If admins move to `user/*.*` + `access/*.*` and lose `admin/*.*`, they lose those routes, parameters and pages. Keeping `admin/*.*` alongside the new scopes avoids that but makes admin a dedicated scope again. The owner decided on wildcard admin before these two repos were checked; decision 6 (2026-12-02) then made the dedicated `admin_scopes` set supported alongside wildcards, so admins keep `admin/*.*` and these routes and pages keep working.
- U-parity (partly done): `TenantSelection` now carries `clients.all_keys` rather than an empty set for all tenants, and `unrestricted` covers records with no tenant tag for administrators. `action` as a closed set is still open (design v4, section 6).

## Out of scope

The consumer migrations (baileyai, baileyai-skills-service, mcp-fhir-agent, code-mapping-service), the 4.0.0 release, the Tech Design Review and the security review.

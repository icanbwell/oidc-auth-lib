# Scope security

How `oidc-auth-lib` turns a caller's OAuth scopes into an authorization decision, and which checks protect that
decision. It follows the scope model of the
[FHIR server security guide](https://github.com/icanbwell/fhir-server/blob/main/readme/security.md) (section 5), so
one token behaves the same at both gates. The design record is [ADR 0002](../adrs/0002-resource-action-access-check.md),
which supersedes [ADR 0001](../adrs/0001-authorization-tiers-from-scopes.md) (history of the earlier tier model).

## 1. High level sequence

1. A service verifies the access token (signature, issuer, audience). This library does not do that for you here;
   `oidcauthlib.authorization` is pure and trusts the scopes it is given. Import from its submodules (`access`, `claims`, `client_slugs`, `client_keys`, `scopes`, `actions`); the package `__init__` is empty.
2. `OidcUserInfoManager.get_scopes_from_user_info_async` merges the token's scopes with the scopes on the provider's userinfo
   response (section 2); `scopes_from_claims` is the parser `OidcUserInfoManager` itself uses for `scope`, `scp` and configured scope claims, for services that read claims themselves.
   Resource scopes in SMART v2 letter form (`user/chat.rs`, `user/*.cruds`) never cover `user/chat.read` (fail closed).
3. The service calls `check_access(...)` for one tenant, resource and action (section 3), or `allowed_tenants(...)`
   to build a tenant filter, and enforces the result. It always passes `allow_all_tenants` (required, no default).
4. The denial reason is a metric label only; it is never returned to the client.

## 2. Where scopes come from (`oidcauthlib/auth/userinfo/oidc_userinfo_manager.py`)

`build_scopes(claims=...)` reads, in order: the `scope` and `scp` claims, any configured `scope_claims`, then any
configured `group_claims`. It de-duplicates, then applies `scope_remove_prefixes`.

| Claim | How a value becomes scopes |
| --- | --- |
| `scope`, `scp`, `scope_claims` | Split on the **space character only** (RFC 6749 section 3.3). `a,b` is one scope. Tabs and newlines are not separators. Empty pieces are dropped. In a list claim each non-blank item is **one scope, taken whole** (since 4.0.0; before, items were split on spaces, so `Support user/chat.read` granted `user/chat.read`). |
| `group_claims`, list | **Each non-blank item is one scope**, trimmed, never split. A group named `Support user/chat.read` is one scope that nothing matches. |
| `group_claims`, one string | Split on the space character, like `scope`. A single group sent as a bare string with a space in its name is still split, so configure the provider to send groups as a list. |
| any other type | Ignored. |

`scope_remove_prefixes` strips the first matching prefix from each whitespace- or comma-separated piece of a scope
and keeps the separators. A scope with a separator therefore stays one scope (`Ops fhir/prod/admin` becomes
`Ops admin`) and is never turned into a grant.

Userinfo scopes are cached per issuer, client id and user id (key version `CACHE_VERSION`, now 3: version 2 entries were written by the 3.x parser, which split a list item of `scope` or `scp` on spaces, so they can hold grants the current parser no longer produces; the bump makes every service refetch once after upgrading instead of honoring those grants until `cache_ttl_seconds` expires). A cached entry
outlives an entitlement change by up to `cache_ttl_seconds`. The token's own scopes are never cached.

## 3. The access decision (`check_access`, `allowed_tenants`)

Rules run in this order; the first match wins (see ADR 0002).

1. **`patient/` deny.** Any scope, or any whitespace- or comma-separated piece of one, that starts with `patient/`
   (trimmed, case-insensitive) denies with `PATIENT_SCOPE`. This wins over every other scope, wildcards included.
2. **Closed action.** `action` must be exactly `read` or `write` (an `AccessAction` or that exact string); anything else denies `MISSING_SCOPE`, even for an administrator or a wildcard holder.
3. **Administrator.** If `admin_scopes` is usable and every entry is held exactly, allow (see below); no further rule applies.
4. **Resource.** Some held scope must cover `user/<resource>.<action>` (section 3.1; `system/` is
   interchangeable). Otherwise `MISSING_SCOPE`. The resource and action must each be one concrete name: a wildcard, blank,
   padded or non-printing name is `MISSING_SCOPE`.
5. **Known tenant.** `tenant` is the exact client key (case-sensitive, never trimmed) and must be in
   `clients.all_keys`, even under a wildcard grant; otherwise `UNKNOWN_TENANT`.
6. **Selected tenant.** An `access/` scope must select the tenant for the action (section 3.2); otherwise `TENANT_NOT_SELECTED`.
7. **Allowed.**

`AccessDecision.reason` is `None` if and only if `allowed` (enforced on construction). `TenantSelection.keys` is kept out of `repr`.
`allowed_tenants` applies the same rules and agrees with `check_access` for every tenant in `clients.all_keys`.

Administrator: **either** the configured exact `admin_scopes` set **or** wildcard scopes.

- `admin_scopes` (default empty: no administrator). When non-empty, with no blank, padded or non-string entry, and every entry held
  exactly (`has_admin_scopes`: no wildcard, no `system/` alias; `admin/*.read` does not satisfy `admin/*.*`), the caller is an
  administrator. After the `patient/` deny (which still wins), `check_access` allows any resource, action and non-blank tenant and does
  **not** check the tenant against `clients.all_keys`: the 3.5.0 administrator was unrestricted, so a mistyped tenant key is allowed for
  an administrator. An empty or unusable list admits nobody as administrator and the ordinary rules continue.
- Wildcards: `user/*.*` plus `access/*.*` with `allow_all_tenants=True`.
- Recommended per service: `admin_scopes=("admin/*.*",)` with `allow_all_tenants=False`. Machine tokens that carry `access/*.*` stay
  single-tenant, and administrators keep working with no identity-provider regrant. The exact set is also the only form fhir-server and
  fhir-server-ui understand (they gate on `admin/` scopes).
- `allowed_tenants` returns, for an administrator, `unrestricted=True`, `all_tenants=True`, `keys=clients.all_keys` (apply no filter,
  including to records with no tenant tag); for the wildcard grant `all_tenants=True`, `keys=clients.all_keys`; for named tenants
  `all_tenants=False` and those keys; for a denial no keys. `keys` never stands empty for "all".

Fail-closed rules:

- A bare `str` or `bytes` passed as `scopes` raises `TypeError` (as in `scopes_satisfy`); every other bad input denies and
  never raises. Non-string held scopes are ignored (and counted in one warning).
- `allow_all_tenants` has no default; only the value `True` enables the wildcard tenant scope.
- `UNKNOWN_TENANT` and `TENANT_NOT_SELECTED` reveal whether a tenant exists: metric labels only, never response text.
  Consumers branch on `AccessDenialReason` with a default case.

### 3.1 Covering a required scope (`scope_covers`)

A held scope covers a required one when they are equal, or when both have the shape `context/resource.action`, the
contexts are equal, and the held resource and action each equal the required one or are `*`. So `user/*.*`,
`user/*.read` and `user/chat.*` cover `user/chat.read`; `user/*.write`, `*/*.*` and `User/*.*` do not.

- `user/` and `system/` are interchangeable, both directions. Nothing else is aliased.
- `*` is never accepted as a context. No trimming and no case folding.
- A required wildcard is covered only by an equal scope.
- The resource and action split at the last `.`, so a dotted resource fails closed.

### 3.2 Selecting tenants (`tenant_selector_from_access_scope`, `ClientSlugResolver`)

An `access/<slug>.<suffix>` scope selects the client whose name (stripped, ASCII letters lowercased) equals the slug:
`.*` for both actions (as in fhir-server), `.read` for the action `read` only, `.write` for the action `write` only (new grant semantics,
unreviewed). SMART v2 letter suffixes, a missing suffix and an
empty slug select nothing. The prefix and suffix match case-sensitively; a padded scope, or a slug with whitespace or a
non-printing character, selects nothing. `slug_from_access_scope` is unchanged and knows only `.*` and `.read`.

- Two client names that lowercase alike make the slug ambiguous: it selects nothing.
- `access/*.*` (and `.read`, `.write` forms, per action) select every client in the resolver when `allow_all_tenants=True`.
  Pass `False` to ignore the wildcard. The wildcard includes clients whose own slug is ambiguous.
- `access/*.*` alone grants nothing: a covering resource scope is also required.

## 4. General scope checks (`scopes_satisfy`)

For routes that name no tenant (gated on a scope alone). Admin routes that name no tenant use `has_admin_scopes` (exact all-of match, unchanged from 3.5.0), not this function, which widens. True when every required scope is covered by a held scope
(section 3.1) and no held scope, or piece of one, starts with a deny prefix (for example `patient/`). The deny wins
over coverage. An empty, blank or non-string requirement or deny prefix returns False.

## 5. Residual risks

- Wildcard administrators: only in a service that chooses to rely on wildcards for administrators, anyone holding `user/*.*` (or
  `system/*.*`) plus `access/*.*` is an administrator (`allow_all_tenants=True`). With the recommended `admin_scopes` setup no regrant is needed. A holder of a broad wildcard plus `access/<slug>.*` reaches that tenant for any action.
- Machine tokens (service and client-credentials) carry `access/*.*`; they reach every tenant if a service passes `True`. With `False` (and `admin_scopes` configured) they are single-tenant or nothing and are not administrators.
- An administrator is not checked against `clients.all_keys`: a mistyped tenant key is allowed for an administrator.
- `access/<slug>.*` selects for both actions: a reader holding it plus a write-covering resource scope gains tenant-scoped write (accepted risk, 2026-12-02; include them in the holder audit).
- `.write` tenant selection is new grant semantics; it is not a substitute for patient-ownership checks.
- Cached userinfo scopes outlive an entitlement change by up to the cache TTL.
- A group claim sent as one string is split on spaces (section 2).
- Space-only claim parsing drops scopes from an issuer that separates them with commas or tabs (fail closed).

## 6. Tests

| Concern | Tests |
| --- | --- |
| Scope parsing, group claims, prefix stripping | `tests/auth/userinfo/test_oidc_userinfo_manager.py` |
| `patient/` deny, exact and covering matches | `tests/authorization/test_scopes.py` |
| Admin precedence, exact admin match, machine-token regression, selection shapes, admin dimension of the oracle | `tests/authorization/test_access_admin.py` |
| Decision table, every scope combination against an independent oracle, `check_access` / `allowed_tenants` agreement, machine tokens, exact tenant key, junk input | `tests/authorization/test_access_check.py` |
| Claim parsing | `tests/authorization/test_scopes_from_claims.py` |
| Slug and tenant-selector parsing, ambiguity, wildcard | `tests/authorization/test_client_slugs.py` |
| Client-key parsers, end-to-end flow | `tests/authorization/test_client_keys.py`, `test_wiring.py` |
| No keys or names in logs or reprs | `tests/authorization/test_no_sensitive_values_in_output.py` |
| Public API shape | `test_public_contract.py`, `test_public_exports.py`, `test_purity.py` |

Most of these tests need no services. The shared `tests/conftest.py` autouse fixture connects to MongoDB, so run them
through `make tests` (or pass `--noconftest` to run just the pure suites).

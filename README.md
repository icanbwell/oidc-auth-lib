# oidcauthlib

## OIDC userinfo scopes (`OidcUserInfoManager`)

Some providers (e.g. Okta employee access tokens) only carry `openid profile email groups` in the JWT;
the scopes that authorize a caller appear only on the OIDC userinfo response.
`oidcauthlib.auth.userinfo.oidc_userinfo_manager.OidcUserInfoManager` resolves a token's effective
scopes from the token's own claims plus the userinfo endpoint, and caches the userinfo-derived scopes in
a key-value store.

```python
manager = OidcUserInfoManager(
    auth_config_reader=auth_config_reader,
    well_known_configuration_manager=well_known_configuration_manager,
    store=store,  # py-key-value-aio store; yours, not shared with other services
    cache_collection="oidc-user-info-cache",
    cache_ttl_seconds=86400,
    fetch_timeout_seconds=30,
    scope_claims=["custom:scope"],  # optional extra claims holding scopes
    group_claims=["groups"],  # optional claims holding group names, used whole as scopes
    scope_remove_prefixes=["fhir/prod/"],
)
scopes = await manager.get_scopes_from_user_info_async(access_token=token)
```

- **Scope derivation** follows fhir-server-ui's `jwtParser`: the `scope` claim (plus `scp`), then
  `scope_claims`, then `group_claims` (each value taken whole). Commas separate like spaces, results are
  de-duplicated, and `scope_remove_prefixes` are stripped (first match wins). Nothing beyond `scope`/`scp`
  is read unless configured.
- **Provider** is matched to the token's `iss`: an exact `issuer`, else a `well_known_uri` on the same scheme,
  host and port whose path segments start with the issuer's. Only a token with no `iss` at all is matched by
  its client id. A token matching no provider raises `ValueError`; it is never sent to another provider.
- **Subject check:** for a token that has a `sub`, the userinfo response must carry the same `sub`
  (OIDC Core 5.3.2); a missing or different one raises `ValueError` and nothing is cached.
- **Cache** key is `oidc-userinfo-scopes:<issuer>:<client_id>:<sub>|v3` with each segment percent-encoded
  (so values containing `:` cannot collide, and two providers never share an entry); only the
  userinfo-derived scopes are stored, never the userinfo response. The token's own scopes are re-derived on every call. A token without
  `sub` or without an issuer, or an empty scope list, is not cached. Changes to a user's entitlements are visible after at most
  `cache_ttl_seconds`.
- **Failures:** the cache never fails a lookup. A write failure is logged and swallowed; a read failure or a
  malformed entry is logged and treated as a miss, and the refetched scopes overwrite the bad entry. A
  userinfo HTTP error, a missing provider or a mismatched subject is raised, so each service decides whether
  to fail closed or degrade.

## Per-tenant access checks (`oidcauthlib.authorization`)

**Release note: 5.0.0 intentionally changes the 4.0.0 and 4.0.1 contract.** 4.0.0 (a major release) removed the administrator and tenant-reader tier objects
(`resolve_admin_access`, `AdminAccess`, `AdminTier`) and added a resource-and-action check. 5.0.0 then aligns that check with fhir-server and
**breaks the 4.0.0/4.0.1 signatures**: the `admin_scopes` and `allow_all_tenants` parameters are removed, `admin/` scopes no longer grant any tenant or
data access, and `access/*.*` always selects every client. This was an owner decision (Imran Qureshi, 2026-12-03, after reviewing each deliberate
difference from fhir-server), released as a major version (5.0.0) because it breaks the 4.0.0/4.0.1 signatures. If you pinned 4.0.0
or 4.0.1, read "Changes in 5.0.0" below. Every decision for every scope, tenant, resource and action combination is in
[docs/authorization-decision-table.md](docs/authorization-decision-table.md).

Pure helpers that answer, from a caller's merged scopes (for example the result of `OidcUserInfoManager`): "may this caller
do this action on this resource for this tenant?" (`check_access`), "which tenants?" (`allowed_tenants`), and "what scopes do
these claims carry?" (`scopes_from_claims`). The subpackage reads no environment variable, does no file or network I/O (its
only side effect is a standard `logging` warning with a count or a slug) and imports nothing else from `oidcauthlib`; the
caller verifies the token, looks up the user and passes the configuration in. The model is the FHIR server's
([security guide](https://github.com/icanbwell/fhir-server/blob/main/readme/security.md), section 5):
`user/<resource>.<action>` scopes say what a caller may do, `access/<slug>.<suffix>` scopes say on which tenants. The decision
is recorded in [ADR 0002](adrs/0002-resource-action-access-check.md) (it supersedes the tier model of
[ADR 0001](adrs/0001-authorization-tiers-from-scopes.md)); the design is
[docs/design/per-tenant-access-check.md](docs/design/per-tenant-access-check.md).

```python
from oidcauthlib.authorization.access import allowed_tenants, check_access
from oidcauthlib.authorization.claims import scopes_from_claims
from oidcauthlib.authorization.client_keys import parse_client_keys_lenient
from oidcauthlib.authorization.client_slugs import ClientSlugResolver

clients = ClientSlugResolver.from_client_keys(clients=parse_client_keys_lenient(raw="One=key-1,Two=key-2"))
scopes = scopes_from_claims(claims={"scope": "user/chat.read access/one.*"})  # merge with userinfo scopes

decision = check_access(scopes=scopes, tenant="key-1", resource="chat", action="read", clients=clients)
# decision.allowed is True and decision.reason is None
selection = allowed_tenants(scopes=scopes, resource="chat", action="read", clients=clients)
# selection.all_tenants is False and selection.keys == frozenset({"key-1"})
```

- **Order in `check_access`:** (1) any `patient/` scope denies `PATIENT_SCOPE`, even with wildcard scopes; (2) an `action`
  that is not exactly `read` or `write` denies `MISSING_SCOPE`, even for a wildcard holder; (3) no held scope covers
  `user/<resource>.<action>` (`system/` is interchangeable with `user/`;
  `user/*.*`, `user/*.read`, `user/chat.*` cover `user/chat.read`; see `scope_covers`) denies `MISSING_SCOPE`; (4) a tenant that is
  not a client in the resolver denies `UNKNOWN_TENANT`; (5) a tenant no `access/` scope selects for the action denies
  `TENANT_NOT_SELECTED`; (6) otherwise allowed. `AccessDecision.reason` is `None` if and only if `allowed` (enforced on construction).
  There is no administrator step: see "Admin scopes gate routes only".
- **`tenant` is the exact client key** (the values of the client-key mapping): case-sensitive, never trimmed. Under a wildcard
  grant the tenant must still be one of `clients.all_keys`, otherwise `UNKNOWN_TENANT`.
- **`resource` is one concrete name.** A wildcard, blank, padded or non-printing name denies `MISSING_SCOPE`, so a caller passing `*`
  is never allowed by a held `user/*.*`.
- **`action` is a closed set (owner decision, 2026-12-02): `AccessAction.READ` (`"read"`) and `AccessAction.WRITE` (`"write"`).** A string is
  accepted only if it equals `read` or `write` exactly (case-sensitive, no trimming, no wildcard). Anything else (`delete`, `*`, `Read`,
  padded, `None`, a non-string) denies `MISSING_SCOPE` (`allowed_tenants`: an empty selection), never raises, even for a wildcard holder.
  Additions to the set would be additive later; consumers that switch on `AccessAction` need a default branch. `*` is only the
  suffix wildcard of an `access/` scope (`ANY_ACTION` in `actions.py`), never a request action.
- **Tenant selectors follow fhir-server, per action** (`getAccessCodesFromScopes` in fhir-server selects an `access/<code>` scope only when its
  suffix satisfies the requested action): `access/<slug>.*` selects its client for both actions; `access/<slug>.read` only for `read`;
  `access/<slug>.write` only for `write`. The wildcard slug (`access/*.*`, `access/*.read`, `access/*.write`) **always** selects every
  eligible client (`clients.all_keys`) for the suffix's action or actions; there is no switch and no parameter (4.0.0 and 4.0.1 had
  `allow_all_tenants`). The tenant must still be a known client key under a wildcard grant (`UNKNOWN_TENANT` otherwise, fail closed: a deliberate
  stricter-than-fhir-server choice, see ADR 0002 decision 13). Slug rules (as in fhir-server, 5.0.0): the slug matches the client name exactly
  (the name is stripped of surrounding whitespace; **no case folding**, so `access/BWELL.read` does not select a client named `bwell`),
  the prefix and suffix match case-sensitively, a padded scope or a slug with whitespace or a non-printing character selects nothing, and
  an ambiguous slug (two client names equal after stripping) selects nothing. **A slug and a resource name never contain a `.`**:
  fhir-server splits `access/<code>.<suffix>` and `user/<resource>.<action>` at the first dot, so `access/foo.bar.read` selects nothing
  and `user/a.b.read` never covers a resource named `a.b`. A client whose name contains a dot therefore cannot be selected by slug (only by
  the wildcard, which still selects it), and `check_access` denies a resource name containing a dot (`MISSING_SCOPE`). `slug_from_access_scope` keeps its contract (`.*` and `.read` only); the suffix-aware reader is
  `oidcauthlib.authorization.client_slugs.tenant_selector_from_access_scope`.
- **Admin scopes gate routes only (as in fhir-server).** `admin/` scopes give no tenant, resource or data access: `check_access` and
  `allowed_tenants` ignore them and an administrator has no bypass. A service gates its admin routes with `has_admin_scopes(scopes=..., required_scopes=...)`
  (an exact all-of match: no wildcard, no `system/` alias, a `patient/` scope denies, an empty set admits nobody) and validates its admin scope
  set once at startup with `validate_admin_scopes` (raises `AdminScopesConfigurationError` for a set with an `access/` entry or only generic
  OIDC scopes such as `openid`, because every machine token carries `access/*.*` and every token carries `openid`).
  An administrator who must also read or write tenant data needs the ordinary `user/` and `access/` scopes like anyone else.
- **`allowed_tenants`** returns a `TenantSelection` with one of three shapes. Wildcard grant: `all_tenants=True`,
  `keys=clients.all_keys`. Named tenants: `all_tenants=False` and exactly those `keys`. Denied: `all_tenants=False` and no keys (`reason` is `RESOLVER_ERROR` when the resolver raised, otherwise `None`: an empty selection is a denial whichever `reason` it has, and a `TenantSelection` is falsy exactly when it holds no tenant, so `if selection:` is false for every denial).
  `keys` never stands empty for "all", so a denial cannot be read as all tenants. `TenantSelection.unrestricted` was removed in 5.0.0 (it
  marked the administrator, who no longer exists). For every tenant, `check_access(...).allowed` equals membership in `keys` (an exhaustive agreement
  test over the full combination matrix and several resolvers, not a randomized property test). `keys` is kept out of `repr`.
- **`scopes_from_claims(claims=...)`** reads the `scope` and `scp` claims, each a string or a list. A string is split on the
  space character only (RFC 6749): `a,b` is one scope, tabs and newlines do not separate. A list item is one scope, taken
  whole and never split. Blank and non-string items are dropped; duplicates are removed. The `patient/` deny still looks inside
  whitespace- and comma-separated pieces, so a hidden `patient/` scope denies. `OidcUserInfoManager.build_scopes` now uses this same parser for `scope`, `scp` and every configured scope claim, so there is one
  parser on both paths. **Behavior change (narrowing, fail closed):** a list item such as `Support user/chat.read` in `scope` or `scp` used to
  grant `user/chat.read` (items were split on spaces); it is now one scope that nothing matches. An identity provider that sends several
  scopes inside one list item loses them; send them as separate items or as one space-separated string.
  Resource scopes in SMART v2 letter form (`user/chat.rs`, `user/*.cruds`) never cover `user/chat.read` (fail closed), as the `access/` letter suffixes select nothing.
- **Failure behaviour:** a bare `str` or `bytes` passed as `scopes` raises `TypeError` (as in `scopes_satisfy`). Every other
  bad input (a non-string entry, a non-iterable, a bad tenant) denies and never raises; a resolver that raises denies `RESOLVER_ERROR` (`allowed_tenants`: an empty selection whose `reason` is `RESOLVER_ERROR`), logged by exception type name only, so a broken resolver can be alerted on instead of looking like an unknown tenant; non-string scope entries are counted in
  one `logging` warning without values.
- **Denial reasons are metric labels, never response text.** `UNKNOWN_TENANT` and `TENANT_NOT_SELECTED` together reveal whether a
  tenant exists, so do not return them in a response body. `RESOLVER_ERROR` is an infrastructure fault: alert on it. Branch on `AccessDenialReason` with a default case; members may be added.
- **Handling `RESOLVER_ERROR`.** It means the library's own client resolver failed, not that the caller lacks access. The library still denies (fail closed), but a consumer should surface it as a server fault (5xx plus an alert and a metric labelled by reason), never as 403 or 404, so a broken resolver does not hide among ordinary access denials. It does not depend on the tenant or on the caller's tenant scopes (every tenant fails the same way), so it is not an oracle about them. As for the other reasons, never return the reason name or text to a client.
- **Client-key mapping and eligibility** are unchanged: `parse_client_keys_lenient` / `parse_client_keys_strict`, and
  `ClientSlugResolver.from_client_keys(..., is_eligible=...)`. `scopes_satisfy` (every required scope covered, optional deny
  prefixes such as `patient/`) is also exported.

### Changes in 5.0.0 (breaking against 4.0.0 and 4.0.1)

5.0.0 intentionally changes the 4.0.0/4.0.1 contract (owner decision, 2026-12-03; see ADR 0002, decisions 12 and 13). It is released as a major
version (5.0.0) because it breaks the 4.0.0/4.0.1 signatures; a service that already pinned 4.0.0 or 4.0.1 must change its calls before moving to 5.0.0.

| 4.0.0 / 4.0.1 | 5.0.0 |
| --- | --- |
| `check_access(..., allow_all_tenants=..., admin_scopes=...)` | `check_access(scopes, tenant, resource, action, clients)`; passing either removed parameter raises `TypeError` |
| `allowed_tenants(..., allow_all_tenants=..., admin_scopes=...)` | `allowed_tenants(scopes, resource, action, clients)` |
| `admin_scopes` made a holder an administrator, allowed for any resource and tenant | removed. `admin/` scopes gate admin routes only: use `has_admin_scopes` on the route and `validate_admin_scopes` at startup |
| `allow_all_tenants=False` made `access/*.*` select nothing (machine tokens stayed tenant-less) | removed. `access/*.*`, `.read` and `.write` always select every eligible client for the suffix's action(s), as in fhir-server. A service whose machine tokens carry `access/*.*` plus a covering `user/` scope now allows them for every known tenant |
| `TenantSelection(all_tenants, keys, unrestricted)` | `TenantSelection(all_tenants, keys, reason)` (`reason` is new in 5.0.0, see "Failure behaviour"); there is no administrator shape and no "apply no filter" shape. A `TenantSelection` is now **falsy when it holds no tenant** (earlier text said it was always truthy), so `if selection:` is false for every denial |
| a slug matched a client name case-insensitively (ASCII) and could contain a `.` | the slug matches the client name exactly, with no case folding, and neither a slug nor a resource name may contain a `.` (first-dot rule, as in fhir-server); `access/Alpha.read` no longer selects a client named `alpha`, and a client or resource whose name has a dot cannot be selected by slug |
| `AccessDenialReason` (four members) | the same four (`PATIENT_SCOPE`, `UNKNOWN_TENANT`, `TENANT_NOT_SELECTED`, `MISSING_SCOPE`; none was removed) plus the additive `RESOLVER_ERROR` (see "Failure behaviour"). `TenantSelection` gains the optional field `reason` (`None` except `RESOLVER_ERROR`) |
| `validate_admin_scopes`, `AdminScopesConfigurationError`, `has_admin_scopes` | kept; they now describe a route gate, not an administrator. The refusal of an admin set with an `access/` entry or only generic scopes is kept |

#### Release notes for 5.0.0

- **Version.** The number is 5.0.0, a major release (owner decision after the PR #86 review, rule 12; first cut as 4.0.2), because it removes
  parameters and changes results of calls that were valid in 4.0.0 and 4.0.1. A consumer whose requirement caps at `<5` or pins 4.0.x is not
  affected until it raises that bound. A consumer whose requirement is open (`oidcauthlib>=4.0.0`, `>=4.0.1` or `>=3.2.0`) picks 5.0.0
  up on its next relock and must change its calls first, so cap such floors (`<5`) in the consumer PRs until they are migrated.
- **Removed:** the `admin_scopes` and `allow_all_tenants` parameters of `check_access` and `allowed_tenants`; `TenantSelection.unrestricted`.
  There is deliberately no compatibility shim: a call that still passes either parameter fails on the call path with
  `TypeError: ... got an unexpected keyword argument 'admin_scopes'` (or `'allow_all_tenants'`). Ignoring `allow_all_tenants=False` would
  silently widen access, so the call must fail until the caller is migrated.
- **Added:** `AccessDenialReason.RESOLVER_ERROR` and `TenantSelection.reason` (a failing client resolver, see "Handling `RESOLVER_ERROR`").
- **Changed:** `TenantSelection` is falsy when it holds no tenant (it was always truthy); the slug matches the client name exactly with no case
  folding; a `.` in a slug or in a resource name selects nothing or denies `MISSING_SCOPE`; `access/*.*`, `.read` and `.write` always select every
  eligible client; `admin/` scopes no longer affect `check_access` or `allowed_tenants`.
- **Differences that remain from fhir-server** are listed in `docs/authorization-decision-table.md` (section e) and ADR 0002, and checked against
  fhir-server's own parser by `docs/fhir-server-parity.md`.

### Removed in 4.0.0 and migration

| Removed (3.x) | Use instead (5.0.0) |
| --- | --- |
| `resolve_admin_access(scopes, admin_scopes, reader_scopes, clients, allow_all_tenants)` | `check_access(scopes, tenant, resource, action, clients)` for a point check; `allowed_tenants(...)` for a tenant filter |
| `AdminAccess`, `AdminAccess.allowed_client_keys` | `AccessDecision`; `TenantSelection.keys` / `.all_tenants` |
| `AdminTier.ADMIN` | nothing in `check_access`: admin routes use `has_admin_scopes` on an `admin/` scope set; tenant data access uses `user/` plus `access/` scopes (a wildcard `access/*.*` selects every client) |
| `AdminTier.READER` | `user/<resource>.read` plus `access/<slug>.*` |
| `DenialReason` (`NOT_A_READER`, `NO_ACCESS_SCOPE`, `UNMAPPED_ACCESS_SCOPE`) | `AccessDenialReason` (`MISSING_SCOPE`, `TENANT_NOT_SELECTED`, `UNKNOWN_TENANT`, `PATIENT_SCOPE`) |
| `has_admin_scopes(scopes, required_scopes)` | **unchanged and kept** (exact all-of match, no wildcard, no `system/` alias); it is the admin route gate. Do not replace it with `scopes_satisfy`, which widens (wildcards and the `system/` alias satisfy a concrete scope) and has no `patient/` deny unless `deny_scope_prefixes=["patient/"]` is passed |
| `has_reader_scopes` (module `scopes`) | `scopes_satisfy`, or `scope_covers` from `oidcauthlib.authorization.scopes` |
| `validate_reader_configuration`, `ReaderConfigurationError` | `oidcauthlib.authorization.access.validate_admin_scopes` (raises `AdminScopesConfigurationError`) for the admin route-gate scope set, called once at startup; reader scope configuration is gone; validate the client mapping with `parse_client_keys_strict`. An admin set that has a blank, padded or non-string entry, any `access/` entry, or only generic OIDC scopes (`openid`, `profile`, ...) is refused (3.x refused these at startup, because every service token carries `access/*.*` and every token carries `openid`) |
| consumers' own claim parsers | `scopes_from_claims` |
| `allow_all_tenants` (3.x default `True`; 4.0.0/4.0.1 required keyword) | removed in 5.0.0: the wildcard always selects every client |

Kept: `ClientSlugResolver`, `slug_from_access_scope`, `parse_client_keys_lenient`,
`parse_client_keys_strict`, `ClientKeysFormatError`, `has_admin_scopes`, `validate_admin_scopes`, `has_patient_scope`, `scopes_satisfy`.

### Import paths changed (4.0.0, breaking)

The `__init__.py` files of `oidcauthlib/authorization` and `oidcauthlib/cache_gate` are intentionally empty (project convention), so there is no package-level import for either package any more.
This is part of the 4.0.0 breaking change: every consumer migration PR must update its imports to the submodule path. For `oidcauthlib.cache_gate` this affects `baileyai` (`VersionGate`, `baileyai/services/release_cache_gate_service.py`) and `baileyai-skills-service` (`VersionGate`, `container/container_factory.py`, `mcp_servers/skills_initialization.py`, `mcp_servers/tool_catalog/registry_loader.py` and two test files), even though neither uses a removed authorization name; emptying `cache_gate/__init__.py` was an explicit owner instruction (2026-12-02), accepted as part of the major release, and it belongs in the EA clean-break question (X2).

| Name | Old import (3.x) | New import (4.0.0) |
| --- | --- | --- |
| `ClientSlugResolver`, `slug_from_access_scope` | `from oidcauthlib.authorization import ...` | `from oidcauthlib.authorization.client_slugs import ...` |
| `parse_client_keys_lenient`, `parse_client_keys_strict`, `ClientKeysFormatError` | `from oidcauthlib.authorization import ...` | `from oidcauthlib.authorization.client_keys import ...` |
| `has_patient_scope`, `has_admin_scopes`, `scopes_satisfy` (and `scope_covers`) | `from oidcauthlib.authorization import ...` (`scope_covers`: `.scopes`) | `from oidcauthlib.authorization.scopes import ...` |
| `VersionGate` (`oidcauthlib.cache_gate`) | `from oidcauthlib.cache_gate import VersionGate` | `from oidcauthlib.cache_gate.version_gate import VersionGate` |
| `AdvisoryLock` (`oidcauthlib.cache_gate`) | `from oidcauthlib.cache_gate import AdvisoryLock` | `from oidcauthlib.cache_gate.advisory_lock import AdvisoryLock` |
| `check_access`, `allowed_tenants`, `AccessDecision`, `AccessDenialReason`, `TenantSelection` (new) | n/a | `from oidcauthlib.authorization.access import ...` |
| `AccessAction`, `ANY_ACTION` (new) | n/a | `from oidcauthlib.authorization.actions import ...` |
| `scopes_from_claims` (new) | n/a | `from oidcauthlib.authorization.claims import scopes_from_claims` |
| `tenant_selector_from_access_scope` (new) | n/a | `from oidcauthlib.authorization.client_slugs import ...` |

### Owner decisions recorded for these releases

2026-12-02 (4.0.0):

- Closed action set (`read`, `write`); unknown actions deny; additions are additive later.
- `access/<slug>.*` selects for any action (matches fhir-server). Accepted risk: see the security risks below.
- No Tech Design Review will be filed (owner's reasoning: the model follows the FHIR server's). EA's agreement to skipping the TDR
  is not recorded (org policy requires EA approval for an exception).
- One 4.0.0 PR (no split). X2 (EA: clean break versus expand-contract) remains open as EA's call, and no EA review of the removal is recorded.
- Jira ticket: BAI-2233 (filed 2026-12-03) tracks this work; earlier commits used BAI-2168 (the merged 3.5.0 ticket) and are not rewritten.

2026-12-03 (5.0.0, after reviewing each deliberate difference from fhir-server; ADR 0002 decisions 12 and 13):

1. **Admin follows fhir-server:** `admin/` scopes gate admin routes only and give no tenant or data bypass. `admin_scopes` removed. (Supersedes the 2026-12-02 decision 6 and the administrator-write exception.)
2. **Tenant is the client key:** accepted as is.
3. **Wildcard matches fhir-server:** `access/*.*`, `.read`, `.write` always select every eligible client for the suffix's action(s). `allow_all_tenants` removed. The known-tenant check is kept under a wildcard (fail closed).
4. **Claims parsing:** accepted as is (space-only split of strings, list items whole, both `scope` and `scp`).
5. **`patient/` deny first:** accepted as is.

5.0.0 intentionally changes the 4.0.0/4.0.1 contract. The reason: the review found the administrator bypass and the `allow_all_tenants` switch were
differences from fhir-server that the owner did not want to keep, and no consumer had adopted 4.0.x in production, so correcting the contract
now costs little in the field. It is released as a major version because the change is breaking.

### Security risks (review before adopting 5.0.0)

1. **Admin scopes grant no data access.** An administrator who must see tenant data needs the ordinary `user/` and `access/` scopes. A service
   that relied on 4.0.0/4.0.1 `admin_scopes` to read every tenant must grant its admins those scopes in the identity provider (list the holders first), or the admins lose that access.
2. **Machine tokens.** Service and client-credentials tokens carry `access/*.*`. In 5.0.0 the wildcard always selects every client, so a machine token
   holding `access/*.*` plus a covering `user/` scope (`user/*.*`, `user/<resource>.write`) is allowed for every known tenant (as in fhir-server).
   This reverses the 4.0.0/4.0.1 `allow_all_tenants=False` setup that kept those tokens tenant-less. Review which machine tokens hold which `user/` scopes before adopting.
   Each consumer must, before adopting 5.0.0: (a) list every token that holds `access/*.*`, `access/*.read` or `access/*.write` together with
   `user/*.*`, `user/*.write` or `user/<resource>.write`, and regrant a token that serves one tenant `access/<slug>.*` instead of the wildcard; (b) build the
   `ClientSlugResolver` with `is_eligible` so `clients.all_keys` (what the wildcard selects) holds only the tenants that service may serve, since the
   wildcard selects exactly that set; (c) for a query filter use `allowed_tenants(...).keys` and still scope to the service's own clients;
   (d) keep its own ownership checks on write routes (a tenant scope is not a patient-ownership check); (e) never gate an admin route with
   `check_access`, use `has_admin_scopes`.
3. **Claim-parsing narrowing.** Space-only parsing fails closed: an identity provider that separates scopes with commas or tabs loses those
   scopes. Check each issuer's claim format before adopting.
4. **`scopes_satisfy` widens `has_admin_scopes`.** `has_admin_scopes` is kept; a consumer that swaps it for `scopes_satisfy` accepts `user/*.*` (and `system/*.*`) for a concrete
   admin scope and loses the patient deny unless it passes `deny_scope_prefixes=["patient/"]`. Keep `has_admin_scopes`, or compare with `in` for exact matching.
5. **Claim parser change in `OidcUserInfoManager`.** List items of `scope` and `scp` are no longer split on spaces (see above): narrowing, fail closed.
6. **`access/<slug>.*` selects for both actions: accepted risk (owner decision, 2026-12-02).** A live reader holding `access/<slug>.*` plus a write-covering
   resource scope (`user/*.*`, `user/<resource>.write`) gains tenant-scoped write after migration. The holder audit must include those holders.
7. **`.write` tenant selection** (accepted by the owner on 2026-12-03, recorded on BAI-2233; the FHIR server already selects an `access/<code>` by the requested action in `getAccessCodesFromScopes`). It does not replace
   patient-ownership checks such as `FhirWriteAuthorizationChecker`.
8. **Known-tenant check under a wildcard.** The library denies `UNKNOWN_TENANT` for a tenant that is not a client even when the caller holds `access/*.*`. fhir-server does not ask whether a tenant exists under `*`; a consumer that relied on writing to a tenant outside the client list will be denied.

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

**Release note: Major release (4.0.0).** The administrator and tenant-reader tier objects (`resolve_admin_access`, `AdminAccess`, `AdminTier`) are removed and replaced by a
resource-and-action check that keeps a dedicated exact `admin_scopes` set. See the migration table and the risks below before you upgrade.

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

decision = check_access(
    scopes=scopes, tenant="key-1", resource="chat", action="read", clients=clients, allow_all_tenants=False
)
# decision.allowed is True and decision.reason is None
selection = allowed_tenants(scopes=scopes, resource="chat", action="read", clients=clients, allow_all_tenants=False)
# selection.all_tenants is False and selection.keys == frozenset({"key-1"})
```

- **Order in `check_access`:** (1) any `patient/` scope denies `PATIENT_SCOPE`, even with admin or wildcard scopes; (2) an `action`
  that is not exactly `read` or `write` denies `MISSING_SCOPE`, even for an administrator or a wildcard holder; (3) an administrator
  (`admin_scopes`, below) is allowed; (4) no held scope covers `user/<resource>.<action>` (`system/` is interchangeable with `user/`;
  `user/*.*`, `user/*.read`, `user/chat.*` cover `user/chat.read`; see `scope_covers`) denies `MISSING_SCOPE`; (5) a tenant that is
  not a client in the resolver denies `UNKNOWN_TENANT`; (6) a tenant no `access/` scope selects for the action denies
  `TENANT_NOT_SELECTED`; (7) otherwise allowed. `AccessDecision.reason` is `None` if and only if `allowed` (enforced on construction).
- **`tenant` is the exact client key** (the values of the client-key mapping): case-sensitive, never trimmed. Under a wildcard
  grant the tenant must still be one of `clients.all_keys`, otherwise `UNKNOWN_TENANT`.
- **`resource` is one concrete name.** A wildcard, blank, padded or non-printing name denies `MISSING_SCOPE`, so a caller passing `*`
  is never allowed by a held `user/*.*`.
- **`action` is a closed set (owner decision, 2026-12-02): `AccessAction.READ` (`"read"`) and `AccessAction.WRITE` (`"write"`).** A string is
  accepted only if it equals `read` or `write` exactly (case-sensitive, no trimming, no wildcard). Anything else (`delete`, `*`, `Read`,
  padded, `None`, a non-string) denies `MISSING_SCOPE` (`allowed_tenants`: an empty selection), never raises, even for an administrator.
  Additions to the set would be additive later; consumers that switch on `AccessAction` need a default branch. `*` is only the
  suffix wildcard of an `access/` scope (`ANY_ACTION` in `actions.py`), never a request action.
- **`allow_all_tenants` is a required keyword with no default** (it was also required before 3.5.0). When `True`,
  `access/*.*` selects every client; when `False` the wildcard tenant scope is ignored. Only the value `True` enables it. Every current
  consumer passes `False`.
- **Tenant selectors (new grant semantics, unreviewed, see ADR 0002 and design item X1):** `access/<slug>.*` selects its client for both
  actions (owner decision, 2026-12-02; this matches fhir-server); `access/<slug>.read` only for `read`; `access/<slug>.write` only for
  `write`. The wildcard slug (`access/*.*`, `access/*.read`,
  `access/*.write`) follows the same rule for every client, gated by `allow_all_tenants`. Slug rules are unchanged: ASCII-lowercase
  match to the client name, exact case-sensitive prefix and suffix, no padding or non-printing characters, an ambiguous slug
  selects nothing. `slug_from_access_scope` keeps its contract (`.*` and `.read` only); the suffix-aware reader is
  `oidcauthlib.authorization.client_slugs.tenant_selector_from_access_scope`.
- **Administrator: either a dedicated exact scope set or wildcard scopes.** Pass `admin_scopes=("admin/*.*",)` (default: empty, no
  administrator) to `check_access` and `allowed_tenants`. When the list is non-empty, has no blank, padded or non-string entry, and
  every entry is held **exactly** (`has_admin_scopes`: no wildcard, no `system/` alias; `admin/*.read` does not satisfy `admin/*.*`), the caller
  is an administrator: after the `patient/` deny (which still wins), `check_access` allows any resource, action and non-blank tenant, and
  does **not** check the tenant against `clients.all_keys` (the 3.5.0 administrator was unrestricted, so a mistyped tenant key is allowed
  for an administrator). An empty list or one with a blank entry admits nobody as administrator and the ordinary rules continue.
  Alternatively an administrator can hold wildcard scopes (`user/*.*` plus `access/*.*`) in a service that passes `allow_all_tenants=True`.
  **Recommended per service:** `admin_scopes=("admin/*.*",)` with `allow_all_tenants=False`. Machine tokens that carry `access/*.*` plus
  `user/*.*` stay single-tenant (denied for every tenant), and existing administrators keep working with no change in the identity provider.
  The exact set is also the only form fhir-server and fhir-server-ui understand (they gate on `admin/` scopes). A route that names no
  tenant uses `has_admin_scopes` (kept, unchanged).
- **`allowed_tenants`** returns a `TenantSelection` with one of four shapes. Administrator: `unrestricted=True`, `all_tenants=True`,
  `keys=clients.all_keys` (apply no tenant filter at all, including to records with no tenant tag, as the 3.5.0 administrator did).
  Wildcard grant: `unrestricted=False`, `all_tenants=True`, `keys=clients.all_keys`. Named tenants: `all_tenants=False` and exactly those
  `keys`. Denied: `all_tenants=False` and no keys. `keys` never stands empty for "all", so a denial cannot be read as all tenants
  (`unrestricted` implies `all_tenants`, enforced on construction). For every tenant in `clients.all_keys`, `check_access(...).allowed`
  equals membership in `keys` (an exhaustive agreement test over every scope combination and several resolvers, not a randomized property
  test); an administrator is also allowed outside `clients.all_keys`, by design. `keys` is kept out of `repr`.
- **`scopes_from_claims(claims=...)`** reads the `scope` and `scp` claims, each a string or a list. A string is split on the
  space character only (RFC 6749): `a,b` is one scope, tabs and newlines do not separate. A list item is one scope, taken
  whole and never split. Blank and non-string items are dropped; duplicates are removed. The `patient/` deny still looks inside
  whitespace- and comma-separated pieces, so a hidden `patient/` scope denies. `OidcUserInfoManager.build_scopes` now uses this same parser for `scope`, `scp` and every configured scope claim, so there is one
  parser on both paths. **Behavior change (narrowing, fail closed):** a list item such as `Support user/chat.read` in `scope` or `scp` used to
  grant `user/chat.read` (items were split on spaces); it is now one scope that nothing matches. An identity provider that sends several
  scopes inside one list item loses them; send them as separate items or as one space-separated string.
  Resource scopes in SMART v2 letter form (`user/chat.rs`, `user/*.cruds`) never cover `user/chat.read` (fail closed), as the `access/` letter suffixes select nothing.
- **Failure behaviour:** a bare `str` or `bytes` passed as `scopes` raises `TypeError` (as in `scopes_satisfy`). Every other
  bad input (a non-string entry, a non-iterable, a bad tenant, a broken resolver) denies and never raises; non-string scope entries are counted in
  one `logging` warning without values.
- **Denial reasons are metric labels, never response text.** `UNKNOWN_TENANT` and `TENANT_NOT_SELECTED` together reveal whether a
  tenant exists, so do not return them in a response body. Branch on `AccessDenialReason` with a default case; members may be added.
- **Client-key mapping and eligibility** are unchanged: `parse_client_keys_lenient` / `parse_client_keys_strict`, and
  `ClientSlugResolver.from_client_keys(..., is_eligible=...)`. `scopes_satisfy` (every required scope covered, optional deny
  prefixes such as `patient/`) is also exported.

### Removed in 4.0.0 and migration

| Removed (3.x) | Use instead (4.0.0) |
| --- | --- |
| `resolve_admin_access(scopes, admin_scopes, reader_scopes, clients, allow_all_tenants)` | `check_access(scopes, tenant, resource, action, clients, allow_all_tenants, admin_scopes=...)` for a point check; `allowed_tenants(...)` for a tenant filter |
| `AdminAccess`, `AdminAccess.allowed_client_keys` | `AccessDecision`; `TenantSelection.keys` / `.all_tenants` / `.unrestricted` |
| `AdminTier.ADMIN` | the `admin_scopes` parameter of `check_access` / `allowed_tenants` (exact set, recommended), or wildcard scopes `user/*.*` plus `access/*.*` with `allow_all_tenants=True` |
| `AdminTier.READER` | `user/<resource>.read` plus `access/<slug>.*` |
| `DenialReason` (`NOT_A_READER`, `NO_ACCESS_SCOPE`, `UNMAPPED_ACCESS_SCOPE`) | `AccessDenialReason` (`MISSING_SCOPE`, `TENANT_NOT_SELECTED`, `UNKNOWN_TENANT`, `PATIENT_SCOPE`) |
| `has_admin_scopes(scopes, required_scopes)` | **unchanged and kept** (exact all-of match, no wildcard, no `system/` alias); use it for admin routes that name no tenant. Do not replace it with `scopes_satisfy`, which widens (wildcards and the `system/` alias satisfy a concrete scope) and has no `patient/` deny unless `deny_scope_prefixes=["patient/"]` is passed |
| `has_reader_scopes` (module `scopes`) | `scopes_satisfy`, or `scope_covers` from `oidcauthlib.authorization.scopes` |
| `validate_reader_configuration`, `ReaderConfigurationError` | `oidcauthlib.authorization.access.validate_admin_scopes` (raises `AdminScopesConfigurationError`) for the admin scope set, called once at startup; reader scope configuration is gone; validate the client mapping with `parse_client_keys_strict`. `check_access` and `allowed_tenants` apply the same rules on every call and never raise: an admin set that has a blank, padded or non-string entry, any `access/` entry, or only generic OIDC scopes (`openid`, `profile`, ...) admits nobody as administrator (3.x refused these at startup, because every service token carries `access/*.*` and every token carries `openid`) |
| consumers' own claim parsers | `scopes_from_claims` |
| `allow_all_tenants` default (3.5.0: `True`) | required keyword; **every consumer pins `False` today, keep passing `False`** |

Every consumer (baileyai, baileyai-skills-service, mcp-fhir-agent, code-mapping-service) pins `allow_all_tenants=False` today. Pass it
explicitly at each call site. Kept: `ClientSlugResolver`, `slug_from_access_scope`, `parse_client_keys_lenient`,
`parse_client_keys_strict`, `ClientKeysFormatError`, `has_admin_scopes`, `has_patient_scope`, `scopes_satisfy`.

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

### Owner decisions recorded for this release (2026-12-02)

- Closed action set (`read`, `write`); unknown actions deny; additions are additive later.
- `access/<slug>.*` selects for any action (matches fhir-server). Accepted risk: see the security risks below.
- Admin form: the library is neutral. Each service decides what is administrator versus tenant-scoped access from its `user/` and `access/`
  scopes and records the choice in its migration PR. `admin_scopes=("admin/*.*",)` with `allow_all_tenants=False` is guidance, not a rule.
  mcp-fhir-agent's consumer-side `access/*.*` bypasses (reads and writes) are that service's decision in its own migration PR (X3 is delegated).
- No Tech Design Review will be filed (owner's reasoning: the model follows the FHIR server's). Accurately: the library follows the FHIR
  server's scope model, with these deliberate differences: an exact `admin_scopes` tier, the tenant identified by client key,
  `allow_all_tenants` required with no default, space-only claim parsing, and the `patient/` deny first. EA's agreement to skipping the TDR
  is not recorded (org policy requires EA approval for an exception).
- One 4.0.0 PR (no split). X2 (EA: clean break versus expand-contract) remains open as EA's call, and no EA review of the removal is recorded.
- Jira ticket: BAI-2233 (filed 2026-12-03) tracks this work; earlier commits used BAI-2168 (the merged 3.5.0 ticket) and are not rewritten.

### Security risks (review before adopting 4.0.0)

1. **Administrator model.** Administrators are either the configured exact `admin_scopes` set or wildcard holders. With the recommended setup
   (`admin_scopes=("admin/*.*",)`, `allow_all_tenants=False`) no identity-provider regrant is needed: administrators who hold `admin/*.*` keep working. The
   wildcard-admin-versus-machine-token risk applies only to a service that chooses to rely on wildcards for administrators (anyone holding
   `user/*.*` plus `access/*.*` is then an administrator with `allow_all_tenants=True`); list the holders before doing that.
   An administrator is not checked against `clients.all_keys`: a mistyped tenant key is allowed for an administrator.
2. **Machine tokens.** Service and client-credentials tokens carry `access/*.*`. With `allow_all_tenants=True` they would reach every tenant,
   which is why the keyword is required; with `False` they select no tenant, even with `user/*.*` and `user/*.write`, and with `admin_scopes` set
   they are not administrators unless they hold the whole exact set.
3. **Claim-parsing narrowing.** Space-only parsing fails closed: an identity provider that separates scopes with commas or tabs loses those
   scopes. Check each issuer's claim format before adopting.
4. **`scopes_satisfy` widens `has_admin_scopes`.** `has_admin_scopes` is kept; a consumer that swaps it for `scopes_satisfy` accepts `user/*.*` (and `system/*.*`) for a concrete
   admin scope and loses the patient deny unless it passes `deny_scope_prefixes=["patient/"]`. Keep `has_admin_scopes`, or compare with `in` for exact matching.
5. **Claim parser change in `OidcUserInfoManager`.** List items of `scope` and `scp` are no longer split on spaces (see above): narrowing, fail closed.
6. **`access/<slug>.*` selects for both actions: accepted risk (owner decision, 2026-12-02).** A live reader holding `access/<slug>.*` plus a write-covering
   resource scope (`user/*.*`, `user/<resource>.write`) gains tenant-scoped write after migration. The holder audit must include those holders.
7. **`.write` tenant selection** (accepted by the owner on 2026-12-03, recorded on BAI-2233, with the justification that the FHIR server already implements this behavior: `getAccessCodesFromScopes` selects an `access/<code>` by the requested action) is new grant semantics (not in the FHIR server's library behaviour here) and is unreviewed. It does not replace
   patient-ownership checks such as `FhirWriteAuthorizationChecker`.
8. **Administrators are allowed for any non-blank tenant key (owner decision, 2026-12-02).** An administrator is not checked against the client list, for writes as well as reads, so a mistyped tenant key is allowed. Every consumer with a write route must validate the tenant itself before writing, and `TenantSelection.unrestricted` must not drive a write filter or target.

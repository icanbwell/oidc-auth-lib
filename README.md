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
- **Cache** key is `oidc-userinfo-scopes:<issuer>:<client_id>:<sub>|v2` with each segment percent-encoded
  (so values containing `:` cannot collide, and two providers never share an entry); only the
  userinfo-derived scopes are stored, never the userinfo response. The token's own scopes are re-derived on every call. A token without
  `sub` or without an issuer, or an empty scope list, is not cached. Changes to a user's entitlements are visible after at most
  `cache_ttl_seconds`.
- **Failures:** the cache never fails a lookup. A write failure is logged and swallowed; a read failure or a
  malformed entry is logged and treated as a miss, and the refetched scopes overwrite the bad entry. A
  userinfo HTTP error, a missing provider or a mismatched subject is raised, so each service decides whether
  to fail closed or degrade.

## Per-tenant access checks (`oidcauthlib.authorization`)

**Release note: Major release (4.0.0).** The administrator and tenant-reader tier API is removed and replaced by a
resource-and-action check. See the migration table and the risks below before you upgrade.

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
from oidcauthlib.authorization import (
    ClientSlugResolver,
    allowed_tenants,
    check_access,
    parse_client_keys_lenient,
    scopes_from_claims,
)

clients = ClientSlugResolver.from_client_keys(clients=parse_client_keys_lenient(raw="One=key-1,Two=key-2"))
scopes = scopes_from_claims(claims={"scope": "user/chat.read access/one.*"})  # merge with userinfo scopes

decision = check_access(
    scopes=scopes, tenant="key-1", resource="chat", action="read", clients=clients, allow_all_tenants=False
)
# decision.allowed is True and decision.reason is None
selection = allowed_tenants(scopes=scopes, resource="chat", action="read", clients=clients, allow_all_tenants=False)
# selection.all_tenants is False and selection.keys == frozenset({"key-1"})
```

- **Order in `check_access`:** (1) any `patient/` scope denies `PATIENT_SCOPE`, even with wildcard scopes; (2) no held
  scope covers `user/<resource>.<action>` (`system/` is interchangeable with `user/`; `user/*.*`, `user/*.read`,
  `user/chat.*` cover `user/chat.read`; see `scope_covers`) denies `MISSING_SCOPE`; (3) a tenant that is not a client in the
  resolver denies `UNKNOWN_TENANT`; (4) a tenant no `access/` scope selects for the action denies `TENANT_NOT_SELECTED`;
  (5) otherwise allowed. `AccessDecision.reason` is `None` if and only if `allowed` (enforced on construction).
- **`tenant` is the exact client key** (the values of the client-key mapping): case-sensitive, never trimmed. Under a wildcard
  grant the tenant must still be one of `clients.all_keys`, otherwise `UNKNOWN_TENANT`.
- **`resource` and `action` are one concrete name each.** A wildcard, blank, padded or non-printing name denies
  `MISSING_SCOPE`, so a caller passing `*` is never allowed by a held `user/*.*`.
- **`allow_all_tenants` is a required keyword with no default** (it was also required before 3.5.0). When `True`,
  `access/*.*` selects every client; when `False` the wildcard tenant scope is ignored. Only the value `True` enables it. Every current
  consumer passes `False`.
- **Tenant selectors (new grant semantics, unreviewed, see ADR 0002 and design item X1):** `access/<slug>.*` selects its client for any
  action; `access/<slug>.read` only for the action `read`; `access/<slug>.write` only for the action `write`. An action
  other than `read` and `write` is selected by `.*` scopes only. The wildcard slug (`access/*.*`, `access/*.read`,
  `access/*.write`) follows the same rule for every client, gated by `allow_all_tenants`. Slug rules are unchanged: ASCII-lowercase
  match to the client name, exact case-sensitive prefix and suffix, no padding or non-printing characters, an ambiguous slug
  selects nothing. `slug_from_access_scope` keeps its contract (`.*` and `.read` only); the suffix-aware reader is
  `oidcauthlib.authorization.client_slugs.tenant_selector_from_access_scope`.
- **No administrator tier.** An administrator is whoever holds scopes that cover the resource and action (typically
  `user/*.*`) plus `access/*.*`, and only in a service that passes `allow_all_tenants=True`. A route that names no tenant
  can use `scopes_satisfy` against the wildcard scopes.
- **`allowed_tenants`** returns a `TenantSelection`: `all_tenants=True` (every client in the resolver; `keys` is empty) or the exact
  `keys` set (empty means none). For every tenant, `check_access(...).allowed` equals membership in the selection (an exhaustive
  agreement test over every scope combination and several resolvers, not a randomized property test). `keys` is kept out of `repr`.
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
| `resolve_admin_access(scopes, admin_scopes, reader_scopes, clients, allow_all_tenants)` | `check_access(scopes, tenant, resource, action, clients, allow_all_tenants)` for a point check; `allowed_tenants(...)` for a tenant filter |
| `AdminAccess`, `AdminAccess.allowed_client_keys` | `AccessDecision`; `TenantSelection.keys` / `.all_tenants` |
| `AdminTier.ADMIN` / `AdminTier.READER` | wildcard scopes: `user/*.*` plus `access/*.*` (admin), `user/<resource>.read` plus `access/<slug>.*` (reader) |
| `DenialReason` (`NOT_A_READER`, `NO_ACCESS_SCOPE`, `UNMAPPED_ACCESS_SCOPE`) | `AccessDenialReason` (`MISSING_SCOPE`, `TENANT_NOT_SELECTED`, `UNKNOWN_TENANT`, `PATIENT_SCOPE`) |
| `has_admin_scopes(scopes, required_scopes)` | `scopes_satisfy(held_scopes, required_scopes, deny_scope_prefixes=["patient/"])`. **This widens:** wildcards and the `system/` alias satisfy a concrete required scope (`user/*.*` satisfies `user/admin.all`, which `has_admin_scopes` refused); a required scope that is itself a wildcard stays exact; and you must pass `deny_scope_prefixes=["patient/"]` because the default has no patient deny. If you want exact matching, compare with `in` on the held scopes instead. |
| `has_reader_scopes` (module `scopes`) | `scopes_satisfy`, or `scope_covers` from `oidcauthlib.authorization.scopes` |
| `validate_reader_configuration`, `ReaderConfigurationError` | none: no admin or reader scope configuration remains; validate the client mapping with `parse_client_keys_strict` |
| consumers' own claim parsers | `scopes_from_claims` |
| `allow_all_tenants` default (3.5.0: `True`) | required keyword; **every consumer pins `False` today, keep passing `False`** |

Every consumer (baileyai, baileyai-skills-service, mcp-fhir-agent, code-mapping-service) pins `allow_all_tenants=False` today. Pass it
explicitly at each call site. Kept: `ClientSlugResolver`, `slug_from_access_scope`, `parse_client_keys_lenient`,
`parse_client_keys_strict`, `ClientKeysFormatError`, `has_patient_scope`, `scopes_satisfy`.

### Security risks (review before adopting 4.0.0)

1. **Admin widening.** Admin used to be an exact configured scope set. Now anyone holding `user/*.*` plus `access/*.*` is an administrator (in a service
   that passes `allow_all_tenants=True`). List the holders in the identity provider before adoption.
2. **Machine tokens.** Service and client-credentials tokens carry `access/*.*`. With `allow_all_tenants=True` they would reach every tenant,
   which is why the keyword is required; with `False` they select no tenant.
3. **Claim-parsing narrowing.** Space-only parsing fails closed: an identity provider that separates scopes with commas or tabs loses those
   scopes. Check each issuer's claim format before adopting.
4. **`scopes_satisfy` widens `has_admin_scopes`.** Consumers that replace `has_admin_scopes` with it accept `user/*.*` (and `system/*.*`) for a concrete admin scope
   and lose the patient deny unless they pass `deny_scope_prefixes=["patient/"]`. Use an `in` check for exact matching.
5. **Claim parser change in `OidcUserInfoManager`.** List items of `scope` and `scp` are no longer split on spaces (see above): narrowing, fail closed.
6. **`.write` tenant selection** is new grant semantics (not in the FHIR server's library behaviour here) and is unreviewed. It does not replace
   patient-ownership checks such as `FhirWriteAuthorizationChecker`.

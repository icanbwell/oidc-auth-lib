# Authorization decision table

The reference for what `check_access` and `allowed_tenants` (`oidcauthlib.authorization.access`) decide, for every
combination of scopes, tenant, resource and action. It describes the 5.0.0 contract (ADR 0002, decisions 12 and 13).
All scopes and client keys here are synthetic.

The tables below marked as generated are rendered from the same table the tests use
(`tests/authorization/decision_matrix.py`), and a test fails when this file differs from what that table renders.
To regenerate after changing the table, from the repository root:

```
python -m tests.authorization.decision_matrix
```

## (a) Decision order

`check_access(scopes, tenant, resource, action, clients)` applies these rules in order. The first rule that denies
decides the reason. It never raises on bad input (it fails closed), except that a bare `str` or `bytes` as `scopes`
raises `TypeError`.

| step | rule | denial reason |
| --- | --- | --- |
| 1 | any held scope, or any whitespace- or comma-separated piece of one, starts with `patient/` (trimmed, case-insensitive) | `patient_scope` |
| 2 | `action` is not exactly `read` or `write` (case-sensitive, no trimming; the action set is closed) | `missing_scope` |
| 3 | no held `user/` or `system/` scope covers `user/<resource>.<action>` (`user` and `system` are interchangeable; `*` is allowed as resource and as action in the held scope) | `missing_scope` |
| 4 | `tenant` is not exactly a client key in `clients.all_keys` (no trimming, no case folding; applies under a wildcard grant too). If the resolver raises or is not a resolver, the result is `resolver_error` instead (still a denial, logged by exception type only) | `unknown_tenant` (`resolver_error` for a failing resolver) |
| 5 | no `access/` scope selects the tenant for this action (see below) | `tenant_not_selected` |
| 6 | otherwise | allowed |

Tenant selection (step 5), per action, as in fhir-server's `getAccessCodesFromScopes`:

| held `access/` scope | selects | for the action |
| --- | --- | --- |
| `access/<slug>.*` | the one client whose name equals `<slug>` exactly (the name is stripped; no case folding; no `.` in either) | `read` and `write` |
| `access/<slug>.read` | the same client | `read` only |
| `access/<slug>.write` | the same client | `write` only |
| `access/*.*` | every client in `clients.all_keys` | `read` and `write` |
| `access/*.read` | every client in `clients.all_keys` | `read` only |
| `access/*.write` | every client in `clients.all_keys` | `write` only |
| ambiguous slug (two client names equal after stripping), unknown slug, a slug in another case, a slug containing a `.`, padded or malformed scope, other suffix | nothing | none |

There is no administrator step and no switch for the wildcard. `admin/` scopes have no effect on either function
(section d). `allowed_tenants(scopes, resource, action, clients)` returns the same selection as a
`TenantSelection(all_tenants, keys, reason)`: the wildcard gives `all_tenants=True` and `keys=clients.all_keys`, named
tenants give `all_tenants=False` and exactly their keys, and a denial gives `all_tenants=False` and no keys. `reason` is
`None` except for a resolver that raises or is not a resolver: then the selection is an empty denial whose `reason` is
`resolver_error` (an empty selection with `reason=None` is a denial too, never an allow; only `all_tenants` or a key
selects a tenant, and the object is falsy when it holds none). For every combination, the tenant is in the selection exactly when `check_access` allows it.

`resolver_error` means the library's own client resolver failed, not that the caller lacks access. It is still a
denial (fail closed), but a consumer should surface it as a server fault (5xx plus an alert and a metric), never as
403 or 404, so a broken resolver does not hide among ordinary access denials. It does not depend on the tenant or on
the caller's tenant scopes, so it is not an oracle about them, and no reason name or text is ever returned to a client.

## (b) The matrix

Dimensions of the combination matrix:

<!-- generated:dimensions -->
The tests enumerate every combination (3 patient x 3 action x 9 coverage x 4 tenant x 13 selector x 2 admin = 8424 combinations).

| dimension | values |
| --- | --- |
| `patient/ scope` | `none, patient/x.read, hidden in a comma-joined string` |
| `action` | `read, write, unknown (delete)` |
| `resource coverage` | `none, user/chat.read, user/chat.write, user/chat.*, system/chat.read, system/chat.write, system/chat.*, user/*.* (wildcard resource), user/other.* (a different resource)` |
| `tenant` | `'key-alpha', 'key-ghost', '', ' key-alpha '` |
| `tenant selector` | `none, access/alpha.read, access/alpha.write, access/alpha.*, access/*.read, access/*.write, access/*.*, access/beta.* (a different slug), access/dup.* (ambiguous slug), access/Alpha.read (other case, no match), access/foo.bar.* (dotted slug, no match),  access/alpha.* (padded), access/alpha (no suffix, malformed)` |
| `admin/ scope` | `no, yes (admin/*.*)` |
<!-- /generated:dimensions -->

The result of a combination is read off the tables below in decision order. The first table that gives a denial
decides; `continue` means go to the next table. The `admin/` dimension is not in any table because it has no effect
(a test crosses it with every other dimension). Resource and action in the tests are `chat` and the action shown.

Step 1, the `patient/` scope:

<!-- generated:patient -->
| patient/ scope held | result |
| --- | --- |
| `none` | `continue` |
| `patient/x.read` | `patient_scope` |
| `hidden in a comma-joined string` | `patient_scope` |
<!-- /generated:patient -->

Steps 2 and 3, the action and the resource coverage (an action other than `read` or `write` is denied whatever is held;
coverage is checked for `read` and `write`):

<!-- generated:coverage -->
| action | resource coverage held | result |
| --- | --- | --- |
| `read` | `none` | `missing_scope` |
| `read` | `user/chat.read` | `continue` |
| `read` | `user/chat.write` | `missing_scope` |
| `read` | `user/chat.*` | `continue` |
| `read` | `system/chat.read` | `continue` |
| `read` | `system/chat.write` | `missing_scope` |
| `read` | `system/chat.*` | `continue` |
| `read` | `user/*.* (wildcard resource)` | `continue` |
| `read` | `user/other.* (a different resource)` | `missing_scope` |
| `write` | `none` | `missing_scope` |
| `write` | `user/chat.read` | `missing_scope` |
| `write` | `user/chat.write` | `continue` |
| `write` | `user/chat.*` | `continue` |
| `write` | `system/chat.read` | `missing_scope` |
| `write` | `system/chat.write` | `continue` |
| `write` | `system/chat.*` | `continue` |
| `write` | `user/*.* (wildcard resource)` | `continue` |
| `write` | `user/other.* (a different resource)` | `missing_scope` |
| `unknown (delete)` | `none` | `missing_scope` |
| `unknown (delete)` | `user/chat.read` | `missing_scope` |
| `unknown (delete)` | `user/chat.write` | `missing_scope` |
| `unknown (delete)` | `user/chat.*` | `missing_scope` |
| `unknown (delete)` | `system/chat.read` | `missing_scope` |
| `unknown (delete)` | `system/chat.write` | `missing_scope` |
| `unknown (delete)` | `system/chat.*` | `missing_scope` |
| `unknown (delete)` | `user/*.* (wildcard resource)` | `missing_scope` |
| `unknown (delete)` | `user/other.* (a different resource)` | `missing_scope` |
<!-- /generated:coverage -->

Step 4, the tenant argument (the client key is `key-alpha`; `key-ghost` is not a client):

<!-- generated:tenant -->
| tenant argument | result |
| --- | --- |
| `known key` | `continue` |
| `unknown key` | `unknown_tenant` |
| `blank` | `unknown_tenant` |
| `padded known key` | `unknown_tenant` |
<!-- /generated:tenant -->

Steps 5 and 6, the tenant selector for the known client `key-alpha` (client name `Alpha`), once steps 1 to 4
continue. `access/beta.*` selects `key-beta`, and `dup` is ambiguous between two clients named `Dup` and `dup`, so
neither selects `key-alpha`:

<!-- generated:selector -->
| tenant selector held | action | result |
| --- | --- | --- |
| `none` | `read` | `tenant_not_selected` |
| `none` | `write` | `tenant_not_selected` |
| `access/alpha.read` | `read` | `allow` |
| `access/alpha.read` | `write` | `tenant_not_selected` |
| `access/alpha.write` | `read` | `tenant_not_selected` |
| `access/alpha.write` | `write` | `allow` |
| `access/alpha.*` | `read` | `allow` |
| `access/alpha.*` | `write` | `allow` |
| `access/*.read` | `read` | `allow` |
| `access/*.read` | `write` | `tenant_not_selected` |
| `access/*.write` | `read` | `tenant_not_selected` |
| `access/*.write` | `write` | `allow` |
| `access/*.*` | `read` | `allow` |
| `access/*.*` | `write` | `allow` |
| `access/beta.* (a different slug)` | `read` | `tenant_not_selected` |
| `access/beta.* (a different slug)` | `write` | `tenant_not_selected` |
| `access/dup.* (ambiguous slug)` | `read` | `tenant_not_selected` |
| `access/dup.* (ambiguous slug)` | `write` | `tenant_not_selected` |
| `access/Alpha.read (other case, no match)` | `read` | `tenant_not_selected` |
| `access/Alpha.read (other case, no match)` | `write` | `tenant_not_selected` |
| `access/foo.bar.* (dotted slug, no match)` | `read` | `tenant_not_selected` |
| `access/foo.bar.* (dotted slug, no match)` | `write` | `tenant_not_selected` |
| ` access/alpha.* (padded)` | `read` | `tenant_not_selected` |
| ` access/alpha.* (padded)` | `write` | `tenant_not_selected` |
| `access/alpha (no suffix, malformed)` | `read` | `tenant_not_selected` |
| `access/alpha (no suffix, malformed)` | `write` | `tenant_not_selected` |
<!-- /generated:selector -->

## (c) Claims parsing

`scopes_from_claims` reads the `scope` and `scp` claims, in that order, without duplicates. A string claim is split on
the space character only, empty pieces are dropped. A list item is one scope, taken whole. An identity provider that
separates scopes with commas, tabs or newlines loses those scopes (fail closed), but the `patient/` deny in step 1
still looks inside such a string.

<!-- generated:claims -->
| case | claims | scopes |
| --- | --- | --- |
| `scope string, space separated` | `{'scope': 'openid user/chat.read'}` | `('openid', 'user/chat.read')` |
| `scope string, double and trailing spaces` | `{'scope': 'openid  user/chat.read '}` | `('openid', 'user/chat.read')` |
| `scope string, comma separated stays one scope` | `{'scope': 'openid,user/chat.read'}` | `('openid,user/chat.read',)` |
| `scope string, tab separated stays one scope` | `{'scope': 'openid\tuser/chat.read'}` | `('openid\tuser/chat.read',)` |
| `scope string, newline separated stays one scope` | `{'scope': 'openid\nuser/chat.read'}` | `('openid\nuser/chat.read',)` |
| `scope list` | `{'scope': ['openid', 'user/chat.read']}` | `('openid', 'user/chat.read')` |
| `scp string` | `{'scp': 'openid user/chat.read'}` | `('openid', 'user/chat.read')` |
| `scp list` | `{'scp': ['openid', 'user/chat.read']}` | `('openid', 'user/chat.read')` |
| `scope and scp merged, in order` | `{'scope': 'a b', 'scp': ['c']}` | `('a', 'b', 'c')` |
| `list item with a space is taken whole` | `{'scope': ['Support user/chat.read']}` | `('Support user/chat.read',)` |
| `list item padded is kept as is` | `{'scope': [' user/chat.read ']}` | `(' user/chat.read ',)` |
| `blank list items dropped` | `{'scope': ['', '  ', 'openid']}` | `('openid',)` |
| `non-string list items dropped` | `{'scope': [None, 5, b'x', 'openid']}` | `('openid',)` |
| `duplicates across and within claims removed` | `{'scope': 'a a', 'scp': ['a', 'b']}` | `('a', 'b')` |
| `patient/ hidden in a string is kept for the deny` | `{'scope': 'openid,patient/x.read'}` | `('openid,patient/x.read',)` |
| `claim of another type ignored` | `{'scope': 5, 'scp': {'x': 1}}` | `()` |
| `no scope claims` | `{'sub': 'synthetic'}` | `()` |
| `claims None` | `None` | `()` |
| `claims not a mapping` | `['scope']` | `()` |
<!-- /generated:claims -->

## (d) Admin route gate

`admin/` scopes gate admin routes only. A service passes its admin scope set as `required_scopes` to
`has_admin_scopes(scopes, required_scopes)` (an exact all-of match; no wildcard, no `system/` alias, no
case folding; a `patient/` scope, an empty set or a blank entry denies). `check_access` and `allowed_tenants` ignore
`admin/` scopes entirely: an administrator has no tenant, resource or data bypass.

<!-- generated:admin-gate -->
| case | held | required | has_admin_scopes |
| --- | --- | --- | --- |
| `every required scope held` | `['admin/read', 'admin/write', 'openid']` | `['admin/read', 'admin/write']` | `True` |
| `one required scope missing (all-of)` | `['admin/read']` | `['admin/read', 'admin/write']` | `False` |
| `wildcard held does not satisfy (exact match)` | `['admin/*.*']` | `['admin/read']` | `False` |
| `system/ alias does not apply` | `['system/read']` | `['user/read']` | `False` |
| `case differs` | `['Admin/read']` | `['admin/read']` | `False` |
| `a patient/ scope denies` | `['admin/read', 'patient/x.read']` | `['admin/read']` | `False` |
| `a hidden patient/ scope denies` | `['admin/read', 'openid,patient/x.read']` | `['admin/read']` | `False` |
| `empty required set admits nobody` | `['admin/read']` | `[]` | `False` |
| `blank required entry admits nobody` | `['admin/read', '']` | `['admin/read', '']` | `False` |
<!-- /generated:admin-gate -->

`validate_admin_scopes(admin_scopes)` is called once at startup and raises `AdminScopesConfigurationError` for a set
that would let ordinary machine tokens through the gate (every service token carries `access/*.*`, every token carries
`openid`):

<!-- generated:admin-validation -->
| admin scope set | validate_admin_scopes |
| --- | --- |
| `('admin/read', 'admin/write')` | `accepted` |
| `('openid', 'admin/read')` | `accepted` |
| `()` | `accepted` |
| `('access/*.*',)` | `AdminScopesConfigurationError` |
| `('admin/*.*', 'access/alpha.read')` | `AdminScopesConfigurationError` |
| `('openid', 'profile')` | `AdminScopesConfigurationError` |
| `('',)` | `AdminScopesConfigurationError` |
| `(' admin/read',)` | `AdminScopesConfigurationError` |
| `('admin/read', None)` | `AdminScopesConfigurationError` |
| `'admin/read'` | `AdminScopesConfigurationError` |
| `5` | `AdminScopesConfigurationError` |
<!-- /generated:admin-validation -->

## (e) Differences from fhir-server

The model is fhir-server's (`src/operations/security/scopesManager.js`, `getAccessCodesFromScopes(action, user, scope)`
and `parseScopes`, which is `scope.split(' ')`). Five differences were reviewed deliberately by the owner on
2026-12-03; the complete list of what still differs follows the table. Decisions 12 and 13 of ADR 0002 record the outcome.

| # | topic | fhir-server | oidc-auth-lib 5.0.0 | decision (2026-12-03) |
| --- | --- | --- | --- | --- |
| 1 | `admin/` scopes | gate admin routes only; no data or tenant bypass | the same: `has_admin_scopes` is the route gate; `check_access` and `allowed_tenants` have no admin step | follow fhir-server. `admin_scopes` parameter and `TenantSelection.unrestricted` removed |
| 2 | tenant | the `access/<code>` security tag on the resource | the exact client key; `access/<slug>` selects through `ClientSlugResolver` | accepted as is |
| 3 | wildcard `access/*.*`, `.read`, `.write` | `getAccessCodesFromScopes` returns `*` when the scope's CRUDS letters satisfy the action, and `*` means every code | selects every client in `clients.all_keys` for the suffix's action(s), always. `allow_all_tenants` removed. The tenant must still be a known client key (fail closed) | match fhir-server; keep the known-tenant check |
| 4 | claims | `parseScopes` is `scope.split(' ')` on the `scope` string | the same for strings (space only); a list item is taken whole; both `scope` and `scp` are read | accepted as is |
| 5 | `patient/` | handled by the patient context of the scope model | any `patient/` scope denies first, before action, coverage and tenant, including inside malformed strings | accepted as is |

Difference 3, the known-tenant check: fhir-server compares the resource's own access tags with the codes, so under `*`
it does not ask whether a tenant exists. This library keeps step 4 so a mistyped or unknown tenant key is denied
(`unknown_tenant`) even under a wildcard grant. The owner's default was to keep it; it can be relaxed later without
breaking callers who already pass a known key.

### Every remaining difference from fhir-server

| # | topic | fhir-server | oidc-auth-lib 5.0.0 |
| --- | --- | --- | --- |
| a | SMART v2 CRUDS letter suffixes on `access/` scopes (`access/alpha.rs`, `.cruds`, `.cud`) | honoured when `enableSmartV2CrudsScopes` is on (a letter suffix selects the code for the actions it satisfies) | select nothing, always (fail closed); only `.*`, `.read` and `.write` select. Checked by the parity fixture |
| b | an ambiguous slug | not applicable: the `access/<code>` tag is matched as is | two client names equal after stripping make the slug select nothing (logged by slug only); the wildcard still selects both |
| c | the tenant under a wildcard | `*` selects every code and never asks whether a tenant exists | the tenant must still be a known client key (`unknown_tenant`, fail closed); stricter, see difference 3 |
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

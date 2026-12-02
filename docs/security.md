# Scope security

How `oidc-auth-lib` turns a caller's OAuth scopes into an authorization decision, and which checks protect that
decision. It follows the scope model of the
[FHIR server security guide](https://github.com/icanbwell/fhir-server/blob/main/readme/security.md) (section 5), so
one token behaves the same at both gates. The design record, with options considered and deliberate differences from
the FHIR server, is [ADR 0001](../adrs/0001-authorization-tiers-from-scopes.md).

## 1. High level sequence

1. A service verifies the access token (signature, issuer, audience). This library does not do that for you here;
   `oidcauthlib.authorization` is pure and trusts the scopes it is given.
2. `OidcUserInfoManager.get_scopes_async` merges the token's scopes with the scopes on the provider's userinfo
   response (section 2).
3. The service calls `resolve_admin_access(...)` with the merged scopes (section 3) and enforces the returned
   `AdminAccess`: `admin` (unrestricted), `reader` (limited to `allowed_client_keys`) or denied.
4. At startup the service calls `validate_reader_configuration(...)` so an unsafe configuration fails before it
   serves a request (section 5).

## 2. Where scopes come from (`oidcauthlib/auth/userinfo/oidc_userinfo_manager.py`)

`build_scopes(claims=...)` reads, in order: the `scope` and `scp` claims, any configured `scope_claims`, then any
configured `group_claims`. It de-duplicates, then applies `scope_remove_prefixes`.

| Claim | How a value becomes scopes |
| --- | --- |
| `scope`, `scp`, `scope_claims` | Split on the **space character only** (RFC 6749 section 3.3). `a,b` is one scope. Tabs and newlines are not separators. Empty pieces are dropped. A list claim is split item by item. |
| `group_claims`, list | **Each non-blank item is one scope**, trimmed, never split. A group named `Support user/chat.read` is one scope that nothing matches. |
| `group_claims`, one string | Split on the space character, like `scope`. A single group sent as a bare string with a space in its name is still split, so configure the provider to send groups as a list. |
| any other type | Ignored. |

`scope_remove_prefixes` strips the first matching prefix from each whitespace- or comma-separated piece of a scope
and keeps the separators. A scope with a separator therefore stays one scope (`Ops fhir/prod/admin` becomes
`Ops admin`) and is never turned into a grant.

Userinfo scopes are cached per issuer, client id and user id (key version `CACHE_VERSION`, now 2). A cached entry
outlives an entitlement change by up to `cache_ttl_seconds`. The token's own scopes are never cached.

## 3. The tier decision (`resolve_admin_access`)

Rules run in this order; the first match wins.

1. **`patient/` deny.** Any scope, or any whitespace- or comma-separated piece of one, that starts with `patient/`
   (trimmed, case-insensitive) denies with `PATIENT_SCOPE`. This wins over every other scope.
2. **Administrator.** Every configured administrator scope is held, matched exactly: tier `admin`,
   `allowed_client_keys=None` (unrestricted).
3. **Reader.** Every configured reader scope is covered by a held scope (section 3.1), and at least one `access/`
   scope selects a client (section 3.2): tier `reader`, limited to those clients' keys.
4. **Otherwise denied**, with a `DenialReason`: `NOT_A_READER`, `NO_ACCESS_SCOPE` or `UNMAPPED_ACCESS_SCOPE`.

Invariants enforced by `AdminAccess` on construction: only `admin` carries `allowed_client_keys=None`; a denied
caller carries an empty set, so a denial can never be read as "all tenants"; a reader has a non-empty key set.
`allowed_client_keys` is kept out of `repr` so tenant keys do not reach logs.

Fail-closed rules:

- An empty requirement list, or one with a blank, non-printing or non-string entry, admits nobody.
- Non-string held scopes are ignored (and counted in one warning).
- A bare `str` or `bytes` passed as the scopes raises `TypeError` in `scopes_satisfy`, and grants nothing in
  `resolve_admin_access`.

### 3.1 Covering a reader scope (`scope_covers`)

A held scope covers a required one when they are equal, or when both have the shape `context/resource.action`, the
contexts are equal, and the held resource and action each equal the required one or are `*`. So `user/*.*`,
`user/*.read` and `user/chat.*` cover `user/chat.read`; `user/*.write`, `*/*.*` and `User/*.*` do not.

- `user/` and `system/` are interchangeable, both directions. Nothing else is aliased.
- `*` is never accepted as a context. No trimming and no case folding.
- A required wildcard is covered only by an equal scope.
- The resource and action split at the last `.`, so a dotted resource fails closed.
- Administrator scopes get none of this: exact match only.

### 3.2 Selecting tenants (`slug_from_access_scope`, `ClientSlugResolver`)

An `access/<slug>.*` or `access/<slug>.read` scope selects the client whose name (stripped, ASCII letters
lowercased) equals the slug. `.write`, SMART v2 letter suffixes, a missing suffix and an empty slug select nothing.
The prefix and suffix match case-sensitively; a padded scope, or a slug with whitespace or a non-printing character,
selects nothing.

- Two client names that lowercase alike make the slug ambiguous: it selects nothing.
- `access/*.*` and `access/*.read` select every client in the resolver when `allow_all_tenants=True` (the default).
  Pass `False` to ignore the wildcard. The wildcard includes clients whose own slug is ambiguous.
- `access/*.*` alone never grants the reader tier; a reader scope is also required.

## 4. General scope checks (`scopes_satisfy`)

For routes gated on a scope other than the tiers. True when every required scope is covered by a held scope
(section 3.1) and no held scope, or piece of one, starts with a deny prefix (for example `patient/`). The deny wins
over coverage. An empty, blank or non-string requirement or deny prefix returns False.

## 5. Startup validation (`validate_reader_configuration`)

Raises `ReaderConfigurationError` (message names the rule, never a client name or key) when:

- a scope in either list is blank, non-printing or padded;
- every administrator scope is generic (`openid`, `profile`, ...) or an `access/` scope;
- reader scopes are set and the client-key mapping fails the strict parser, is empty, or has a name containing `*`;
- a reader scope overlaps an administrator scope (judged after the `user/`-`system/` alias), starts with `access/`
  or `patient/`, is generic, or contains `*` (an exact `system/chat.read` is accepted);
- an administrator scope starts with `access/`.

The service must build its `ClientSlugResolver` from the same raw setting it validated. The package cannot enforce
that.

## 6. Residual risks

- Wildcard readers: anyone holding a broad `user/` or `system/` wildcard plus `access/<slug>.*` is a reader of that
  tenant; anyone holding a reader scope plus `access/*.*` reads every tenant unless the service passes
  `allow_all_tenants=False`.
- Cached userinfo scopes outlive an entitlement change by up to the cache TTL.
- A group claim sent as one string is split on spaces (section 2).
- Safety depends on the service calling `validate_reader_configuration` at startup.

## 7. Tests

| Concern | Tests |
| --- | --- |
| Scope parsing, group claims, prefix stripping | `tests/auth/userinfo/test_oidc_userinfo_manager.py` |
| `patient/` deny, exact and covering matches | `tests/authorization/test_scopes.py` |
| Tier decision table | `tests/authorization/test_admin_access.py`, `test_admin_access_decision_table.py` |
| Every scope combination against an independent oracle, monotonicity, deny always wins | `tests/authorization/test_security_invariants.py` |
| Slug parsing, ambiguity, wildcard | `tests/authorization/test_client_slugs.py` |
| Startup validation, client-key parsers | `tests/authorization/test_reader_configuration.py`, `test_client_keys.py`, `test_wiring.py` |
| Tenant isolation | `tests/authorization/test_cross_tenant_isolation.py` |
| No keys or names in logs or reprs | `tests/authorization/test_no_sensitive_values_in_output.py` |
| Public API shape | `test_public_contract.py`, `test_public_exports.py`, `test_purity.py` |

Most of these tests need no services. The shared `tests/conftest.py` autouse fixture connects to MongoDB, so run them
through `make tests` (or pass `--noconftest` to run just the pure suites).

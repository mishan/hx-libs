# Delegation

Status: draft. Sections are added as they are built: §2, §3 and §4 so
far, §4 without revocation and replay.
They are built from the [v1 design](design-v1.md).

hl-delegation lets a person give an agent narrow, short-lived, revocable
authority over hl-identity: grants signed by the person, requests signed by
the agent, and a verifier that checks both before acting. This document
specifies its objects; hl-identity's specifications (in hxd-ng's `docs/`)
cover the identities, devices and certificates it builds on.

## 2. Objects

Each object is a canonical CBOR map in hl-identity's codec, with `v` = 1
and a `sig` (64 bytes) over the map without `sig`, under the object's
domain, verified strictly as hl-identity verifies its own. Bounds are
checked on the raw bytes before decoding. A map with any key not in its
table, text or not, is refused: a new field means a new `v`, which an
older verifier refuses.

### 2.1 Grant

A principal's word that an agent may act within some scopes, for some
audiences, for a while. Signed under `hl-delegation/grant/v1` by the
principal's identity key, the only domain that key signs grants in; at
most 4096 bytes.

| field | type | meaning |
|---|---|---|
| `issuer` | bstr 32 | the principal's identity public key |
| `agent` | bstr 32 | the agent's public key |
| `aud` | array of 1 to 4 tstr | audience ids, each 1 to 128 bytes of `A-Z`, `a-z`, `0-9`, `.`, `-` |
| `scopes` | array of 1 to 8 tstr | each a scope (§3) |
| `nbf`, `exp` | uint | Unix seconds; `nbf < exp`, and `exp - nbf` at most 604800 (seven days) |
| `v`, `sig` | | as above |

`aud` and `scopes` are sorted by their raw UTF-8 bytes, not by CBOR's
length-first order, with no entry twice. A scope's grammar bounds it to
354 bytes (32 + 1 + 64 + 1 + 256), so no separate bound is checked. A
grant whose `agent` equals its `issuer` is refused. `agent` is checked
only as 32 bytes here, not as a valid key: a request must be verified
(`verify_domain`) under exactly its own `agent` bytes, and those same
bytes compared with the grant's.

A grant is refused for the first check it fails, in this order: size;
canonical form, `v` and the shape of `sig`; unknown keys; each field in
the table's order, its type, then its count, entries and order, then the
window; `agent` equal to `issuer`; the signature by `issuer`. Whether
the issuer is trusted, and whether the grant is in force now, are the
verifier's later steps.

A grant is named by SHA-256 of its exact bytes, `sig` included. The
signer refuses whatever a reader would refuse; it never sorts or trims
what it was given. `vectors/grant-vectors.json` holds valid grants and
refused ones, each with the check it fails.

### 2.2 Request

An agent's ask to perform one concrete action under a grant it carries.
Signed under `hl-delegation/request/v1` by the agent's key
(`hl_identity::AgentKey`, which signs in no other domain); at most 5120
bytes. That one domain is a guarantee of the type, not of the key: like
every key type, `AgentKey` hands out its `seed()`, and whoever holds the
seed can sign anything with it.

| field | type | meaning |
|---|---|---|
| `agent` | bstr 32 | the agent's public key |
| `aud` | tstr | the verifier's audience id, in the grammar of a grant's `aud` entries |
| `action` | tstr | one concrete action (§3) |
| `body` | bstr 32 | SHA-256 of the payload |
| `time` | uint | Unix seconds when signed |
| `id` | bstr 16 | random, for replay detection |
| `grant` | bstr | the grant's exact bytes |
| `v`, `sig` | | as above |

A request is refused for the first check it fails, in this order: size;
canonical form, `v` and the shape of `sig`; unknown keys; each field in
the table's order, its type and then its grammar; the signature by
`agent`. The grant inside is not read until §4's step 4.
`vectors/request-vectors.json` holds requests with the configuration
each is checked under, and the step that decides it.

## 3. Scopes

A scope says what a grant allows: `service:action:resource`. A request
names one concrete action in the same form, with no wildcards.

### 3.1 Grammar

The first two `:` split the three parts; the resource may contain `:`.

- `service`: 1 to 32 of `a-z`, `0-9`, `-`. In a grant, also `*`.
- `action`: dot-separated parts, each one or more of `a-z`, `0-9`, `-`,
  at most 64 characters in all. In a grant, also `*`. A part is never a
  pattern: `pr.*` is not an action.
- `resource`: 1 to 256 bytes of printable ASCII (`0x21` to `0x7e`) other
  than `*`, as `/`-separated segments none of which is empty, `.` or
  `..`: so no leading, trailing or doubled `/`. In a grant, also `*`, or
  a prefix pattern `p/*` (`acme/*`), where `p` is a resource as above, at
  most 256 bytes with the `/*`. `/*` alone is not a pattern.

The segment rules keep one path to one spelling: otherwise `acme/*`
would cover `acme/../x` by its bytes while a service that resolves
paths acts on `x`.

A service publishes its actions and the canonical form of its resources.
Its adapter refuses a request whose resource is not canonical before any
scope is matched against it.

### 3.2 Covering

A grant scope **covers** an action when:

- its service is `*` or equal to the action's;
- its action is `*` or equal to the action's;
- its resource is `*`, or equal to the action's, or a prefix pattern
  `p/*` where the action's resource starts with `p/` and is longer than
  it.

So `acme/*` covers `acme/repo` and `acme/a/b`, but not `acme` or
`acme-evil/repo`. Comparison is exact bytes: no case folding, no
normalization.

### 3.3 Containment

A grant scope **contains** another when every action the other covers, it
covers too. It is decided segment by segment:

- a service or action segment: the outer one is `*`, or both are equal;
- a resource: the outer one is `*`; or both are equal literals; or the
  outer one is `p/*` and the inner one is a literal that starts with `p/`
  and is longer than it, or a pattern `q/*` where `q/` starts with `p/`.

Anything else is not contained. Containment is decided by these rules
alone, so it is sound by construction. A narrower grant must show, for
each of its scopes, a scope of its parent that contains it.

## 4. Checking a request

`check(request, payload, expected_action, config, now)` runs steps 1 to 8
below and reports the first that fails, as `Refused { step, why }`;
vectors pin the step, not the wording of `why`. A config is an audience
id and roots, each a principal's identity key with the scopes it may
grant. The audience id is `<name>.<fingerprint>`: the operator's key
fingerprint as hl-identity displays it (52 lowercase Crockford base32
characters), after a name, the whole in the request `aud` grammar, so
two deployments never share one. A config with any other audience id,
a root listed twice, or a scope that doesn't parse is refused when it
is built.

1. The request, as §2.2.
2. Its `aud` is the verifier's; `body` is SHA-256 of the payload;
   `action` equals the one the service's adapter derived from it.
3. `now - 600 <= time <= now + 120`, saturating.
4. The grant, as §2.1.
5. Its `issuer` is a root; its `agent` is the request's; its `aud`
   holds the verifier's.
6. `nbf <= now + 120` and `now < exp`, saturating.
7. Each grant scope is contained (§3.3) by a scope of that same root.
8. A grant scope covers (§3.2) the action.

What passes is `Checked`: the principal, agent, action, grant name, and
the request's `id` and `time`. It is not an allow. `verify` is `check`
followed by the revocation lists and the seen store (steps 9 and 10),
and only it answers Allowed.

# hl-delegation v1: grants, requests and their verification (design)

The plan [delegation.md](delegation.md) is built from, one slice at a
time; delegation.md is the specification of what has landed.

Driving use: a build queue takes work orders another person's agent
writes. Each must say who authorized it and fall inside what they were
allowed to ask for.

## 1. Parties, keys and roots
- **Principal**: a person, known by an hl-identity identity key. Signs grants.
- **Agent**: a program acting for a principal, with its own plain Ed25519
  key. Signs requests; never grants.
- **Verifier**: the service about to act. Configured with:
  - an **audience id**: `<name>.<operator fingerprint>`, the fingerprint
    as hl-identity displays it (52 Crockford base32 characters), so two
    deployments never share one. One database serves one audience; it
    records its audience and refuses another. Split databases for one
    audience are unsupported;
  - **roots**: entries {principal identity key, scopes}. A key listed
    twice is a config error. Roots are config: narrowing one takes
    effect at once.
- v1 chains are one grant long: a root principal grants its agent
  directly. Deeper chains are a later `v`.
- Grants are not bearer tokens: a chain is useless without the agent key.
- Known tradeoffs (threat model entry in delegation.md): the principal's
  identity key must be at hand to grant, where hl-identity keeps it for
  rare lifecycle work. To stop a principal, remove or narrow its root, or
  revoke its key; revoking a grant by hash doesn't stop its issuer from
  signing another.

hl-identity gains `IdentityKey::seal_delegation_grant(unsigned map)`,
which signs the map under `hl-delegation/grant/v1` only and returns it
sealed with its `sig`; no other domain reaches the identity key through
it (identity keys never sign requests). It also gains `AgentKey`, a
plain Ed25519 key whose one signing method,
`seal_delegation_request(unsigned map)`, signs under
`hl-delegation/request/v1` only, so every domain a key reaches is fixed
by hl-identity and hl-delegation signs nothing itself. It also makes
its signed-map envelope public (`hl_identity::SignedMap`: `open`, `get`,
`keys`, `verify`), so hl-delegation copies neither.

## 2. Objects
Canonical CBOR maps (hl-identity's codec), `v` = 1, `sig` (bstr 64) over
the map without `sig`, domain-separated, verified with hl-identity's
`verify_domain` (strict). A grant or request with **any key not in its
table is refused**; a new field means a new `v`, which old verifiers
refuse. Bounds are checked on the raw bytes before decoding.

### 2.1 Grant (`hl-delegation/grant/v1`, at most 4096 bytes)
| field | type | meaning |
|---|---|---|
| `issuer` | bstr 32 | the principal's identity public key |
| `agent` | bstr 32 | the agent's public key |
| `aud` | array of 1 to 4 tstr | audience ids (the request's `aud` grammar), sorted by raw UTF-8 bytes, no duplicates |
| `scopes` | array of 1 to 8 tstr | each a scope, at most 354 bytes; sorted by raw UTF-8 bytes, no duplicates |
| `nbf`, `exp` | uint | Unix seconds; `nbf < exp`, `exp - nbf <= 604800` (7 days) |
| `v`, `sig` | | as above |
A grant whose `agent` equals its `issuer` is refused. A grant is named by
SHA-256 of its exact bytes, `sig` included.

### 2.2 Request (`hl-delegation/request/v1`, at most 5120 bytes)
| field | type | meaning |
|---|---|---|
| `agent` | bstr 32 | the agent's public key |
| `aud` | tstr, 1 to 128 bytes of `[A-Za-z0-9.-]` | the verifier's audience id |
| `action` | tstr | one concrete `service:action:resource`, at most 354 bytes |
| `body` | bstr 32 | SHA-256 of the payload |
| `time` | uint | Unix seconds when signed |
| `id` | bstr 16 | random |
| `grant` | bstr | the grant's exact bytes |
| `v`, `sig` | | as above |

## 3. Scopes and actions
As delegation.md section 3, plus: a literal resource, and the `p` of a
prefix pattern `p/*`, has no empty segment, no `.` or `..` segment and
no leading or trailing `/`; `/*` alone (empty `p`) is refused. Both
`Scope::parse` and `Action::parse` enforce it. The service's
**adapter** derives the canonical Action from the payload; the
request's `action` must equal it.

## 4. Verification
Vectors pin the step only, not the wording of `why`.
`verify(request, payload, expected_action, config, revoked, now, seen:
&mut impl SeenStore) -> Allowed { principal, agent, action, grant_hash }
| Refused { step, why }`. The first failing check, in this order, is
reported. Steps 1-8 are `check(request, payload, expected_action,
config, now) -> Result<Checked, Refused>` (slice 2), whose `Checked`
only `check` makes; `verify` (slice 3) is `check` plus steps 9-10 and
the only path to Allowed, so nothing is allowed before revocation and
replay are checked. `Config::new` refuses an audience id not of the
§1 form, a duplicate root, and a root scope that doesn't parse. A request `aud` outside its grammar is a
field type, refused at step 1.
1. Request: size; canonical form; `v`; no unknown keys; field types;
   `action` parses as a concrete action; signature by `agent`.
2. `aud` equals the verifier's; `body == SHA-256(payload)`; `action`
   equals `expected_action`.
3. `now - 600 <= time <= now + 120` (saturating arithmetic).
4. Grant (from `grant`): size; canonical form; `v`; no unknown keys;
   field types; every scope parses; each field's bounds and order as in
   2.1, `nbf < exp` and `exp - nbf <= 604800` among them; `agent` is not
   `issuer`; signature by `issuer`. delegation.md §2.1 orders these more
   finely (`sig`'s shape before unknown keys, scopes parsed before the
   types of `nbf` and `exp`) without changing what is refused.
5. `issuer` is a root key; grant `agent` equals request `agent`; the
   verifier's audience is in the grant's `aud`.
6. `nbf <= now + 120` and `now < exp` (saturating).
7. Every grant scope is contained by a scope of that root.
8. A grant scope covers `action`.
9. Not revoked: neither the grant hash nor the issuer's or agent's key
   is listed (entries carry no time).
10. `seen.insert_if_absent(agent, id, time, now)`: false -> Refused
    (replay); an error -> Refused. Only after this is the answer Allowed.
A failure at any step leaves the seen store unchanged, unless the store
itself failed while writing (section 6).

## 5. Files
What programs change is in a database; what a person writes, or is written
once, is a file.

- **The config,** TOML: `audience`, and `[[root]]` entries with `key` (hex)
  and `scopes`. Unknown keys, a duplicate root, a scope or audience that
  doesn't parse, and an empty file are errors. A person writes it and
  programs only read it. Cut short, it either fails to parse or names fewer
  roots, so it can only allow less.
- **The database,** SQLite, one file on a local disk: the revoked grant
  hashes and key fingerprints, with when and an optional note; the seen
  requests and `pruned_through` (section 6); the audience it serves; a
  schema version. `hldel init` creates it, never over a file already
  there, and nothing else does.
- **Keys,** one file each: the seed in hex, as `hlid` writes them, created
  0600 and never written over. One that others can read is refused.

A config, database, payload or request that is missing, unreadable,
damaged, of another audience or of another schema version refuses every
request. The database is opened without permission to create it, and
checked (`quick_check`) before each decision.

- Restoring an old copy of the database brings back revoked grants and
  forgets recent requests, and nothing can detect it. After a restore,
  revoke again what is missing, and allow nothing until 1020 s after the
  copy was replaced.
- What v1 gives: revocation by an operator's `hldel revoke`. A registrar's
  freeze or rotation doesn't reach the verifier until an operator lists
  the key, and until then a thief holding the principal's key can mint
  new grants: the gap is the operator's reaction time, not the grant
  lifetime. A stolen agent key is stopped by listing the agent key,
  which also covers any renewal grants signed ahead with later `nbf`.

## 6. Seen store
A trait; tests use an in-memory one, and the CLI's is the database.
Pruning happens at insert, by the
verifier's clock: an entry goes once `now > time + 1020` (the 600 s
window, the 120 s skew, 300 s margin; saturating). The store keeps
`pruned_through`, the newest request `time` of any entry it has removed
(none at first), which never goes down. An insert, in this order:
1. finds (agent, id) already held: false;
2. has `time <= pruned_through`: an error, whatever `now` reads;
3. works out what goes at `now` and the `pruned_through` that leaves,
   and has `time` at or below it: an error;
4. prunes, raises `pruned_through` and records the entry: true.

Every verifier for an audience uses the same store. Inserts, from any
process and for any requests, take effect one at a time, each on the
state the last one left. Before the answer is true, the entry, what it
dropped and `pruned_through` are all durable; after a crash at any point,
no entry is missing unless `pruned_through` covers its `time`. False
changes nothing, `pruned_through` included, nor does an error found
before writing. If a write fails and can't be undone, the answer is an
error and the store holds its old state or the whole new one, never a
drop without its mark; the request may then be refused as a replay.

A replay of a pruned request carries its original `time`, so it is refused
however the clock moves. A valid request's `time` is at least `now - 600`,
and what was pruned was older than `now - 1020`, so a clock stepped back by
up to 420 s after a prune refuses no valid request.

A clock that jumps far ahead and is then corrected can refuse valid
requests: any whose `time` is not after the mark, so those signed before
then must be signed again. Newly signed ones pass once the clock is past
the mark. If inserts dropped only requests from before the jump, that is
soon; if a request recorded at the false time was itself pruned, it is
when the clock passes that false time. Deleting the store to
recover is unsafe: requests still in their window can be replayed, as can
ones signed at the false time once the clock reaches it.

**In SQLite:** one `BEGIN IMMEDIATE` transaction reads the revocations, runs
`verify` and records the entry, so once `hldel revoke` returns, no later
allow uses what it revoked. `check` runs first, outside it, so requests
that fail steps 1-8 never wait for or hold the lock. The journal is a
rollback journal with `synchronous=EXTRA`: with less, a power cut just
after a commit can undo it. `allowed` is printed only after the commit
returns. A verifier waits 5 s for the lock, then refuses. Any database
error is a refusal.

**A limit per agent:** past 1,000 requests still held for one agent, an
insert is an error and changes nothing. Entries are never evicted to make
room, which would allow a replay. So one agent's flood is bounded and
refuses only that agent.

The CLI reads the payload once, hashes those bytes, and prints the hash
in its `allowed` line; the caller acts only on bytes with that hash.

## 7. Invariants and generic checks
- I1 Reference oracle: a reference checker written from this document
  alone (it may use hl-identity's codec, not hl-delegation's types),
  deciding containment by enumerating, for each pair of scopes it
  compares, a universe built from that pair: each literal; each `p`,
  `p` with either of two segments added, and `p` plus a character (a
  sibling sharing `p`'s first bytes); and two names neither scope
  uses. The generator draws scopes from a shared pool of nested
  prefixes, so pairs are related. A generator of requests, grants and
  configs with independent fields; `check` must agree on every case,
  with at least 20% allowed and 20% refused per run.
- I2 Per-check refusal: from a request shown Allowed in the same test,
  each check (listed one by one, about 30) broken alone is refused at
  its step.
- I3 Field tamper: change one request field, re-encode, keep its old
  `sig`; change one grant field, re-encode, keep the grant's old `sig`
  and re-sign the request with the agent key so the grant's own check is
  reached: refused for every field. Also an added unknown key, and a
  valid signature by the wrong key.
- I4 Confusion: a grant never verifies as a request or as any
  hl-identity object, and the reverse; `seal_delegation_grant` has no
  way to sign an hl-identity domain.
- I5 Monotone: for one request, `now` and seen-store state, and a config
  that loads, removing a root, removing a scope from a root, narrowing a
  root's scope, or adding any revocation entry never turns Refused into
  Allowed. Nor does removing an audience from a grant that passes step 4,
  with grant and request re-signed and otherwise unchanged, if a revocation
  of the old grant's hash is carried to the new one: the new grant has
  another name, so a revocation by hash doesn't follow it, though one by key
  does. The limits matter: a malformed grant can become well formed, as when
  a fifth audience is removed; and across a sequence a narrower verifier
  records and prunes less, so a later request can meet a different store.
  Any `now` with `now >= exp` or `now + 120 < nbf` is Refused. (Moving `now`
  in general isn't monotone: step 3's window can refuse at one `now` and
  pass at an earlier one.) Removing a scope from the grant is not monotone:
  step 7 refuses a grant with any scope its root doesn't contain, so a
  narrower grant can be Allowed.
- I6 A refusal changes nothing, and an allow records: the seen store is
  unchanged after any Refused, but for a write that failed (section 6);
  after Allowed the entry is there and the same request is refused; a
  seen-store error is Refused.
- I7 No hidden order: the answer doesn't depend on the order of roots,
  a root's scopes, or revocation entries.
- I8 Replay (slice 4): N separate `hldel verify` processes on one database
  and one request allow exactly one; killed at any point, a verifier
  leaves a database in which a request it allowed is refused.
- I9 Fail closed (slice 4): every input file x {missing, unreadable,
  empty, truncated at every length, damaged, not a regular file}, a
  duplicate root, and a database of another audience or schema refuse
  every request, and none is created or changed.
- I10 Seen edges (slice 4): replay at `time + 600`, at the prune edge,
  and after the clock steps back past a prune is refused.
- Fail-first: a written list of mutations (each check removed or
  loosened) and the invariant expected to catch each.

## 8. CLI `hldel`
Its own crate, so hl-delegation's users don't build SQLite.

- `hldel keygen-agent PATH`
- `hldel grant --identity KEY --agent FP|HEX --aud ID... --scope S...
  [--days N] -o FILE`
- `hldel request --agent KEY --grant FILE --aud ID --action A --payload
  FILE`, to stdout
- `hldel init --config FILE --db FILE`
- `hldel verify --config FILE --db FILE --payload FILE --action A
  < request`
- `hldel revoke --db FILE (--grant HEX | --key FP)... [--note TEXT]`, all or
  none, and `hldel revoked --db FILE` to list them. Nothing un-revokes in
  v1: sign a new grant, or use a new key.

`verify` prints one line on stdout: `allowed principal=<fp> agent=<fp>
action=<a> grant=<hex> body=<hex>` (exit 0; `body` is the SHA-256 of the
payload bytes it verified), or `refused step=<n> reason=<word>` (exit 1),
each word one of a fixed set. An error prints nothing there and exits 2. What
else there is to say, a file's name or SQLite's message, goes to stderr with
control characters escaped, and none of it should reach the requester. A
caller allows only on exit 0 with an `allowed` line.

## 9. Why no Quint model
`verify` is a pure function of its parameters plus one atomic insert;
I1 covers the logic against an independent reference, and I8 the
concurrency. Revisit for deeper chains, registrar-fed revocation with
caches, or any stateful caveat.

## 10. Diagrams
```mermaid
flowchart LR
  cfg[(verifier config: audience, roots)] -.-> v([verifier])
  p([principal, listed as a root]) -->|grant: agent, aud, scopes, 7 days| a([agent])
  a -->|request: aud, action, payload hash, id, grant| v
  ad([service adapter]) -->|action derived from the payload| v
  o([operator]) -->|hldel revoke| s[(database: revoked, seen)]
  v -->|read revoked, insert agent + id| s
```
```mermaid
sequenceDiagram
  participant A as agent
  participant V as verifier
  participant S as seen store
  A->>V: request + payload
  V->>V: 1-3 request, audience, action, time
  V->>V: 4-8 grant, root, window, containment, covering
  V->>S: begin
  V->>S: 9 revocation
  V->>S: 10 insert (agent, id) if absent, commit
  V-->>A: allowed (principal) or refused (step)
```

## 11. Slices (each updates delegation.md for what it lands)
0. hl-identity: `seal_delegation_grant`, and the signed-map envelope
   made public; tests.
1. Scope/Action segment rules; Grant sign/parse, unknown-key refusal,
   bounds, vectors, I3 and I4 for grants.
2. One PR, two commits: first the reference checker and generator
   (test-only, written from this document by a builder who hasn't seen
   the code, reviewed first), then Request and steps 1-8 with I1-I3 and
   vectors; the reference must fail against a deliberately wrong stub
   before the real code lands.
3. Revocation types, SeenStore trait (in-memory), steps 9-10, I5-I7.
4. The `hldel` crate, in two PRs: the config and the database, held to the
   conformance test, I10 and what I9 says of files; then the CLI, I8 and
   I9 whole.
5. (outside this repository) the build queue's adapter with its
   canonical-form test, and the queue calling `hldel verify`.

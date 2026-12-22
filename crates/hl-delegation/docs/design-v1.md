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
    effect for every verify started afterwards.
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
  programs only read it, and one that its group or others can write is
  refused. Cut short, it either fails to parse or names fewer roots, so it
  can only allow less.
- **The database,** SQLite, one file on a local disk: the revoked grant
  hashes and key fingerprints, with when and an optional note; the seen
  requests and `pruned_through` (section 6); the audience it serves; a
  schema version. `hldel init` creates it, never over a file already
  there, and nothing else does. Whoever can write it or its directory can
  allow anything, so both are the verifier's user's alone, 0600 and 0700.
- **Keys,** one file each: the seed in hex, as `hlid` writes them, created
  0600 and never written over. One that others can read is refused.

A config, database or payload that is missing, unreadable, too large (a
payload over 64 MiB), damaged, of another audience or of another schema
version is an error, and no request is allowed. A request is different: any
bytes read to the end get a decision, so an empty, damaged or oversized one
is refused at step 1. `hldel` checks the owner and modes of the database,
its directory and key files each time it opens them.

**Using SQLite without its traps.** Each of these was seen to allow a request
twice, or to report what was not on disk:
- The path is resolved to an absolute one before SQLite sees it (it would
  read `file:c.db?nolock=1` as options), and opened read-write without
  permission to create. `init` makes the file itself, 0600 and new.
- `hldel` looks at the database file with `stat` only. Opening and closing
  it, even to read, drops SQLite's locks. The config, payload and request
  are read and closed first.
- It refuses a file that isn't regular or has more than one link: a second
  name has a journal of its own. So has a file mounted by itself, which on
  Linux it refuses: a container is given the directory, never the file.
- `journal_mode` must read `delete` and is never converted: a WAL file left
  behind loses allows. `synchronous` is `EXTRA`. Each pragma is read back,
  since SQLite accepts an unknown value in silence.
- SQLite ignores a failure to open the directory for its last sync, so
  `hldel` opens it before the transaction and syncs it after the commit;
  `revoke` and `fence` do so even when they changed nothing, since an
  earlier run may have died between the two, and `revoked` before it lists.
- After a commit it compares the path's file with the one it opened, in case
  that was replaced meanwhile.
- One limit is known. SQLite also ignores a failure to sync the directory
  when it creates the journal. If that fails, the power is then cut during a
  prune, and the clock is later stepped back, expired entries could be gone
  without the mark to cover them.
- Every table has a rowid and a primary key, so each key is stored twice,
  and an index on `time`; `pruned_through` and the audience are stored
  twice too, and a missing one is an error, not "none".
  `integrity_check`, first thing in the transaction, compares the copies,
  and the schema's text is compared with the expected. Together they find
  any one damaged byte that would hide an entry, but not a deliberate edit
  or an old copy.
- `time` is 8 bytes, big-endian: SQLite's integers are signed.
- On macOS `fullfsync` is on, without which its syncs aren't.

**A new or restored database** has forgotten recent requests. So `init`
sets the mark, `pruned_through`, to `now + 120`, and after a restore the
operator runs `hldel fence`, which raises it to that and never lowers it.
Every request allowed before is then refused for good, and new ones for
about two minutes, provided the clock is right and never ran ahead. So both
print the clock and the mark in UTC, and the guide says:
- Check the clock against another source first. If it was slow, correct it
  and fence again before any verifier starts.
- If the clock ever ran ahead while requests were allowed, give `--until` a
  time 120 s past the latest it showed.
- A mark set far ahead refuses everything until then. The way out is a new
  audience id, which no old request or grant names, with a new database.
- A snapshot rolled back is a restore. `fence` can't bring back revocations
  made since the copy; enter those again.
- Copy with `.backup`, not `cp`, and `chmod 600` the copy. Restore with every
  `hldel` command stopped, not only verifiers: replace the file, delete any
  `-journal`, `-wal` and `-shm`, revoke, fence.
- An `init` that failed or was killed can leave a file `verify` refuses:
  delete it and run `init` again.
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

**In SQLite.** `check` runs first, outside any transaction, only to turn bad
requests away without waiting for the lock. Then `BEGIN IMMEDIATE`; the
clock is read again, once the lock is held; the revocations are loaded;
and `verify` runs whole with that `now`. The store's value for this
decision holds the open transaction: `insert_if_absent` commits it, syncs
the directory and only then returns true, and every other answer rolls
back, so there is never an `Allowed` that isn't on disk. A verify that
starts after `hldel revoke` returned can't use what it revoked. SQLite
waits up to 5 s for the lock, and again to commit; then it is an error,
nothing is recorded, and the same request may be sent again.

**A limit per agent.** An insert, in order: held is false; at or before the
mark is an error; and if 1,000 of the agent's requests would remain after
pruning, an error that changes nothing. Entries are never evicted to make
room, which would allow a replay. That allows an agent about one request a
second, and one that fills it while the clock is ahead stays refused until
that time passes. It bounds one agent's rows, not the number of agents or
the time others wait for the lock. `integrity_check` takes about 1 ms at
1,000 rows and 10 ms at 10,000, which is the size this is meant for; the
service limits how many agents it serves and how many verifies run at once.

**Kinds of error.** The store keeps why as a type, never as text to match:
at the mark, at the limit, or a failure. The first two are decisions; a
failure is not. The conformance test drives a wrapper that begins a
transaction for each insert, on a database made without a mark; a second
insert on a spent store value is an error; the limit has its own test. The
`SeenStore` contract and delegation.md section 5 gain: a store may also
refuse, as an error that changes nothing, when it is full.

The CLI reads the payload once, hashes those bytes, and prints the hash
in its `allowed` line; the caller derives the action from, and acts on,
only bytes with that hash.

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
  empty, truncated at every length, damaged, not a regular file (the
  request, on stdin, may be a pipe)}, a
  duplicate root, and a database of another audience or schema refuse
  every request, and none is created, or changed but by SQLite's own
  recovery (a rolled-back journal, a WAL file folded in).
- I10 Seen edges (slice 4): replay at `time + 600`, at the prune edge,
  and after the clock steps back past a prune is refused.
- Fail-first: a written list of mutations (each check removed or
  loosened) and the invariant expected to catch each.

## 8. CLI `hldel`
Its own crate, so hl-delegation's users don't build SQLite.

- `hldel keygen-agent PATH`: prints the public key and its fingerprint
- `hldel grant --identity-key FILE --agent HEX --aud ID... --scope S...
  [--days 1-7] --out FILE`: `HEX` is the agent's public key; prints the
  grant's hash and when it expires; 7 days unless told less
- `hldel request --agent-key FILE --grant-file FILE --aud ID --action A
  --payload FILE`, to stdout
- `hldel init --config FILE --db FILE [--until TIME]`
- `hldel verify --config FILE --db FILE --payload FILE --action A
  < request`
- `hldel revoke --db FILE (--grant-hash HEX | --key FP)... [--note TEXT]`,
  all or none; prints the audience and, for each, whether it was new
- `hldel revoked --db FILE`: reads all, closes the database, then prints
  one line each, the note last
- `hldel fence --db FILE [--until TIME]`: prints the audience

Every command exits 0 when it did what was asked and 2 when it didn't; only
`verify` uses 1. An option is given once, but for those marked `...`, which
take one value each time. An output file is never written over. A note is at
most 200 bytes of printable UTF-8, with no control characters. Nothing
un-revokes in v1: sign a new grant, or use a new key. To stop a principal
for a while, take its root out of the config instead.

`verify` prints exactly one line on stdout, or none:
- `allowed principal=<fp> agent=<fp> grant=<hex> body=<hex> action=<a>`,
  exit 0. `body` is the SHA-256 of the payload bytes it verified. `action`
  is last, since an action may itself hold `body=`.
- `refused step=<n> reason=<word>`, exit 1, for a decision. Each `Why` has
  its word, in a table in delegation.md: `replay`, for one, and at step 10
  also `mark` and `limit`.
- Nothing, exit 2, for anything that stopped it deciding: a file, SQLite, the
  schema, the database's audience, a clock before 1970, its arguments.

The line is written whole and flushed, and both are checked before exit 0. If
that fails after the commit, it exits 2, perhaps with part of the line out,
and the request is spent. What else there is to say goes to stderr, each line
starting `hldel: ` with control characters escaped, and none of it should
reach the requester. A caller allows only on exit 0 with exactly one whole
line that starts `allowed `, and both derives the action from and acts only
on bytes whose hash is `body`. After an exit 2 it may send the same request
again. `replay` means allowed once before, not acted on: then, as for `mark`,
the agent signs a new one.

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

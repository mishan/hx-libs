# Delegation

Status: draft. Sections are added as they are built: §2 to §7 so far.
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

## 4. Verifying a request

`verify(request, payload, expected_action, config, revoked, now, seen)`
runs the steps below and reports the first that fails, as
`Refused { step, why }`; vectors pin the step, not the wording of `why`,
and cover steps 1 to 8. A config is an audience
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

9. Not revoked: `revoked` lists neither the grant's name, nor the
   fingerprint of its issuer's key or of the agent's.
10. The seen store (§5) had no request with this `agent` and `id`, and
    has now recorded it. A replay and a store that fails are both
    refused, for different reasons.

What passes is `Allowed`: the principal, agent, action and grant name.
Only `verify` makes one. A request that was allowed is refused from then
on. A refusal at any step leaves the seen store unchanged, unless the
store itself failed while writing (§5).

`check` is steps 1 to 8 alone, for a caller with neither list nor store
at hand. What it passes is `Checked`, which is not an allow, and which
`verify` does not accept: it runs those steps itself.

### 4.1 A word for each reason

A program that answers in one line, as `hldel` does, names the step and
the reason by these words. Step 10's `mark` and `limit` are §5's two
errors that are decisions; a store that fails decides nothing, so it has
no word.

| step | word | refused because |
|---|---|---|
| 1 | `request` | it is malformed, or not signed by its agent |
| 2 | `audience` | it is for another verifier |
| 2 | `body` | the payload is not the one signed for |
| 2 | `action` | the action is not the one derived from the payload |
| 3 | `time` | it was signed too long ago, or too far ahead |
| 4 | `grant` | the grant is malformed, or not signed by its issuer |
| 5 | `not-a-root` | the grant's issuer is not a root |
| 5 | `agent` | the grant is for another agent |
| 5 | `grant-audience` | the grant is not for this verifier |
| 6 | `window` | the grant is not in force now |
| 7 | `containment` | the grant reaches past its root's scopes |
| 8 | `covering` | no scope of the grant covers the action |
| 9 | `grant-revoked` | the grant is revoked |
| 9 | `principal-revoked` | the principal's key is revoked |
| 9 | `agent-revoked` | the agent's key is revoked |
| 10 | `replay` | it was already allowed |
| 10 | `mark` | it is too old for the store to know whether it was allowed |
| 10 | `limit` | its agent has too many requests held |

## 5. The seen store

One store serves one audience, and every verifier for that audience uses it.
It holds the `agent`, `id` and `time` of each request allowed, and
`pruned_through`, the newest `time` of any it has since dropped. An entry is
due to go once `now > time + 1020` (saturating): the 600 s window, the 120 s
skew and a margin of 300 s.

`insert_if_absent(agent, id, time, now)` answers:

- false, if that `agent` and `id` are held, even if due to go;
- else an error, if `time` is at or before `pruned_through`, counting
  what this insert would itself drop: whether such a request was seen is
  no longer known;
- else true, having dropped what is due, raised `pruned_through` to the
  newest of it, and recorded the request.

A store may also refuse, as an error that changes nothing, when it is
full. It never drops an entry early to make room, which would allow a
replay.

Inserts, from any process and for any requests, take effect one at a
time, each on the state the last one left. Before the answer is true, the
entry, what it dropped and `pruned_through` are all durable; after a crash
at any point, no entry is missing unless `pruned_through` covers its
`time`. False changes nothing, nor does an error found before writing. If
a write fails and can't be undone, the answer is an error and the store
holds its old state or the whole new one, never a drop without its mark;
the request may then be refused as a replay. `pruned_through` never goes
down.

A replay carries its request's own `time`, so once the entry is dropped
the replay is an error whatever the clock reads. A valid request is at
most 600 s old, so a clock stepped back by up to 420 s after entries were
dropped refuses none.

A clock that jumps far ahead and is then corrected can refuse valid
requests: any whose `time` is not after `pruned_through`. How soon a newly
signed one passes depends on what was inserted meanwhile:

- if inserts dropped only requests from before the jump, once the clock
  passes the newest of those, which is soon;
- if a request recorded at the false time was itself dropped, once the
  clock passes that false time.

Requests signed before then stay refused, so they must be signed again.

Deleting the store to recover is unsafe: requests still in their window
can be replayed, as can ones signed at the false time once the clock
reaches it.

`MemoryStore` keeps this in memory, so it is durable only as long as its
process: a verifier restarted with an empty one allows replays of recent
requests. It is for tests.

## 6. `hldel`'s config and database

The `hldel` crate keeps a verifier's state in two files.

The config is TOML, at most 1 MiB, written by a person:

```toml
audience = "builds.<operator fingerprint>"

[[root]]
key = "<the principal's public key, 64 hex digits>"
scopes = ["queue:build.run:acme/*"]
```

Any other key, a missing one, a root listed twice, or an audience or scope
that doesn't parse is an error, and so is a config that its group or others
can write. With no `[[root]]` every request is refused.

The database is one SQLite file on a local disk, 0600, in a directory that
is 0700, both owned by the user the verifier runs as. Whoever can write that
directory's parent can put another in its place, so only that user or root
should. For a container, mount the directory, never the file: a file mounted
by itself is refused on Linux.

The database holds the audience it serves, `pruned_through`, the requests
seen and what is revoked: grants by name and keys by fingerprint, each with
when and an optional note. Making it, or fencing it after a restore, sets
`pruned_through` to at least 120 s past the clock, so what was allowed
before is refused for good. It holds at most 1,000 requests of any one
agent, and is full for that agent until some are due to go.

A decision runs steps 1 to 8 once without the lock, only to turn bad
requests away, then takes the lock, reads the clock again, loads what is
revoked and runs every step. The lock is held until the commit; the
directory is synced after it, before the answer. A file that is missing,
damaged, another audience's or open to other users is an error, which is not
a refusal: nothing was decided.
[The design](design-v1.md) §5 says what is checked, and why.

## 7. Using `hldel`

`hldel --help` lists the commands. Each exits 0 when it did what was asked
and 2 when it didn't, with why on stderr; only `verify` exits 1, for a
request it refused. Files it makes are new: it never writes over one.

### 7.1 The agent and the principal

```sh
hldel keygen-agent agent.key
hldel grant --identity-key identity.key --agent <public> \
    --aud builds.<operator fingerprint> --scope 'queue:build.run:acme/*' \
    --days 3 --out grant
hldel request --agent-key agent.key --grant-file grant \
    --aud builds.<operator fingerprint> --action queue:build.run:acme/app \
    --payload order > request
```

The agent's owner makes its key and gives the principal the `public` value
printed. The principal signs the grant with an identity key as `hlid`
writes them, and gives the grant back. It runs for 7 days unless told
less, and can't be used without the agent's key. Note its hash, which is
what revokes it. Several `--aud` or `--scope` are given in byte order, as
`LC_ALL=C sort` puts them, since a grant holds exactly what was typed.

A key file must be its user's alone: `chmod 600`, and owned by whoever
runs the command. If `keygen-agent` exits 2 but left a file, delete it and
run it again: nothing else prints a key's public half.

### 7.2 The verifier

Make a directory of mode 0700, owned by the verifier's user, and as that
user:

```sh
hldel init --config config.toml --db state/db
hldel verify --config config.toml --db state/db --payload order \
    --action queue:build.run:acme/app < request
```

A config made under umask 002 is its group's to write, and is refused
until `chmod g-w`. `init` prints the clock it went by and the mark: every
request signed up to the mark is refused, so a new database allows nothing
for about two minutes. An `init` that failed or was killed can leave a file
that `verify` refuses: delete it and run `init` again.

`--action` is what the service derived from the payload, never what the
requester said it was. `verify` prints one line, or none:

- `allowed principal=<fp> agent=<fp> grant=<hex> body=<hex> action=<a>`,
  exit 0;
- `refused step=<n> reason=<word>`, exit 1, with a word of §4.1;
- nothing, or part of a line, exit 2: it could not decide, or could not
  say so.

**Before acting, a caller checks all of these:**

1. the exit status is 0;
2. stdout is exactly one whole line, newline included, that starts
   `allowed `;
3. the bytes it derived `--action` from, and the bytes it is about to act
   on, both have the SHA-256 that `body` gives. Take `body` as the fifth
   word of the line: `action` comes last because it may hold `body=` too.

The simplest way to keep the third is to read the payload once, into a file
the requester can't write, and to derive, verify and act from that. A file
the requester can still change may be one thing when the action is derived
from it and another when `verify` reads it.

Nothing on stderr is a decision, and none of it should reach the
requester. After an exit 2 the same request may be sent again. If the
answer to that is `replay`, it was allowed once and perhaps not acted on:
the agent signs a new request, as it does for `mark`.

Every command refuses to start with stdout closed, and `verify` with stdin
closed. They know that by finding /dev/null open both to read and to write,
so a caller that opens it so itself, as Python's `subprocess.DEVNULL` does,
is refused too; `> /dev/null` is not.

### 7.3 Revoking

```sh
hldel revoke --db state/db --grant-hash <hex> --note 'laptop lost'
hldel revoke --db state/db --key <fingerprint>
hldel revoked --db state/db
```

`--key` takes the fingerprint of an agent's or a principal's key, and both
options may be repeated. A verify that starts after `revoke` exits 0 can't
use what it revoked. After an exit 2 they may be revoked or not: run it
again until it exits 0. Nothing here knows which grants and keys exist, so
`revoke` can't tell a mistyped one from a right one, and says so.

Revoking a grant doesn't stop its issuer from signing another, and nothing
un-revokes. To stop an agent, revoke its key. To stop a principal, revoke
their key or, for a while, take their root out of the config. A key that a
registrar has frozen or rotated is good here until it is revoked here.

### 7.4 Copies and restores

Copy the database with SQLite's `.backup`, not `cp`, and `chmod 600` the
copy, which is otherwise refused. A restored copy, a rolled back snapshot
among them, has forgotten what was allowed and revoked since it was made:

1. Stop every `hldel` command, not only verifiers.
2. Replace the file, and delete any `-journal`, `-wal` and `-shm` beside it.
3. Revoke again what was revoked since the copy.
4. Check the clock against another source and correct it, then run
   `hldel fence --db state/db`. Only then start a verifier.

`fence` raises the mark to two minutes past the clock and prints both. If
the clock was found slow afterwards, correct it and fence again before any
verifier starts. If it ever ran ahead while requests were allowed, give
`--until` a time 120 s past the latest it showed, such as
`2027-01-31T00:00:00Z`. The mark never goes down, so one set far ahead by
mistake refuses everything until then; the way out is a new audience id
with a new database.

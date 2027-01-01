# mls.js

A minimal, dependency-free sketch of Messaging Layer Security ([RFC 9420](https://datatracker.ietf.org/doc/html/rfc9420)) on WebCrypto. One file, works with `require()` or `<script>`.

> **Not reviewed by anyone independent. Do not protect real data with it.**

Ciphersuite `0x0001` only (X25519, AES-128-GCM, SHA-256, Ed25519).

## Use

```js
const enc = new TextEncoder();
const key = crypto.getRandomValues(new Uint8Array(32)); // keep yours somewhere safe
const alice = await mls.createKeyPackage('alice', key);
const bob = await mls.createKeyPackage('bob', key); // on a real device, Bob has his own key

let a = await mls.createGroup('my room', alice, key);
const step = await a.commit({ add: [bob.keyPackage] });
await a.destroy();
a = step.group; // only once your server has accepted step.commit

const b = await mls.joinGroup(step.welcome, bob, key);
a.safetyCode() === b.safetyCode(); // true

const got = await b.process(await a.encrypt(enc.encode('hi'))); // got.data
```

| Call | Does |
|---|---|
| `group.commit({ add, remove })` | Changes members or refreshes keys. Returns `{ group, commit, welcome }` |
| `group.propose(change)` | Proposes an `add`, `remove`, `update`, `psk`, `resumption` or `extensions` change for a commit |
| `group.process(bytes)` | Handles a message from someone else. **Use the returned `group`** |
| `group.encrypt(bytes)` | Makes an application message |
| `group.members()` | Lists leaf index, identity and signature key |
| `group.safetyCode()` | Short code to compare. Safe to show |
| `group.exportSecret(label)` | Key for your own use. Never show it |
| `group.destroy()` | Wipes a retired group (best effort) |

## Rules

- `secrets` from `createKeyPackage` is encrypted under your storage key. Delete it once you have joined.
- Your app must verify identities and decide who may add or remove whom.
- Pass `approve(change)` to `process()` and `commit()` to do that. It gets
  `{ committer, proposals, added, removed, changed }` and must return `true`. Without it, `process()`
  refuses identity or signature key changes, and `commit()` leaves out other members' proposals.
- Your server must accept only one commit per epoch.
- Proposals and commits are encrypted by default. Pass `{ publicMessage: true }` to `commit()`, or as
  the second argument of `propose()`, to send them readable by your server.

## Test

```sh
git clone https://github.com/mlswg/mls-implementations
VECTORS=mls-implementations/test-vectors node --test test.js
```

Passing on 2026-12-31 with Node 22 and test vectors at commit `66e31c5`. `demo.html` (two tabs) was run in Chrome 159.

## To do

**Next**
- [x] `group.save()` and `load(bytes)`, including used message counters, so keys are never reused
- [ ] Long-term signing identity (each key package currently makes a new one)

**Protocol gaps**
- [ ] External commits and external senders
- [x] Sending standalone proposals
- [ ] ReInit and branching follow-through
- [ ] Messages arriving late from a previous epoch
- [ ] Full checks of member capabilities, lifetimes and required extensions when joining
- [ ] More ciphersuites

**Trust**
- [ ] Live interop with another implementation
- [ ] Run the test vectors in browsers (Firefox and Safari are untested)
- [ ] Wider fuzzing: group operations, not only decoders
- [ ] Review secret wiping
- [ ] Independent security review

## Saving state

`createIdentity(name)` makes a long-term signing identity; pass it to `createKeyPackage(identity, key)`.
`identity.save(key)` / `loadIdentity(blob, key)` and `group.save(key)` / `loadGroup(blob, key)`
encrypt under your 32-byte key.

Call `await group.saveTo(key, write)` (again after every load) so state is stored before
`encrypt()`, `process()` or `commit()` returns. `write` must write to a temporary file, flush,
then rename. After your server accepts your own commit, call `await step.group.flush()`. To survive
a crash before that, also store `step.group.save(key)` separately. If `process()` fails to write,
reload the last saved state and process the message again.

Not handled: rollback detection (backups, snapshots, copied or swapped files), two processes using
one state, and secrets in memory, which JavaScript cannot reliably wipe.

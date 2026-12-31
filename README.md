# mls.js

A minimal, dependency-free sketch of Messaging Layer Security ([RFC 9420](https://datatracker.ietf.org/doc/html/rfc9420)) on WebCrypto. One file, works with `require()` or `<script>`.

> **Not reviewed by anyone independent. Do not protect real data with it.**

Ciphersuite `0x0001` only (X25519, AES-128-GCM, SHA-256, Ed25519).

## Use

```js
const enc = new TextEncoder();
const alice = await mls.createKeyPackage('alice');
const bob = await mls.createKeyPackage('bob');

let a = await mls.createGroup('my room', alice);
const step = await a.commit({ add: [bob.keyPackage] });
await a.destroy();
a = step.group; // only once your server has accepted step.commit

const b = await mls.joinGroup(step.welcome, bob);
a.safetyCode() === b.safetyCode(); // true

const got = await b.process(await a.encrypt(enc.encode('hi'))); // got.data
```

| Call | Does |
|---|---|
| `group.commit({ add, remove })` | Changes members or refreshes keys. Returns `{ group, commit, welcome }` |
| `group.process(bytes)` | Handles a message from someone else. **Use the returned `group`** |
| `group.encrypt(bytes)` | Makes an application message |
| `group.members()` | Lists leaf index, identity and signature key |
| `group.safetyCode()` | Short code to compare. Safe to show |
| `group.exportSecret(label)` | Key for your own use. Never show it |
| `group.destroy()` | Wipes a retired group (best effort) |

## Rules

- `secrets` from `createKeyPackage` is private and **not encrypted**.
- Your app must verify identities and decide who may add or remove whom.
- Pass `approve(change)` to `process()` and `commit()` to do that. It gets
  `{ committer, proposals, added, removed, changed }` and must return `true`. Without it, `process()`
  refuses identity or signature key changes, and `commit()` leaves out other members' proposals.
- Your server must accept only one commit per epoch.

## Test

```sh
git clone https://github.com/mlswg/mls-implementations
node test/vectors.js mls-implementations/test-vectors
node test/hostile.js mls-implementations/test-vectors
```

Passing on 2026-12-31 with Node 22 and test vectors at commit `66e31c5`. `demo.html` (two tabs) was run in Chrome 159.

## To do

**Next**
- [ ] `group.save()` and `load(bytes)`, including used message counters, so keys are never reused
- [ ] Long-term signing identity (each key package currently makes a new one)

**Protocol gaps**
- [ ] External commits and external senders
- [ ] Sending standalone proposals (receiving works)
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

# RFC 9420 validation checklist

The main receive, send and join requirements of [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html) mapped to `mls.js`. It is a working list, not an exhaustive audit of every MUST.

Statuses come from reading the code (with the approve-on-removal patch applied), **not** from a test per row.

- ✅ done
- ⚠️ partial
- ❌ missing
- 👤 your application's job
- ➖ feature not supported, so such messages cannot be used

## Encoding and framing (§2, §5, §6)

| § | Requirement | Status | Where / notes |
|---|---|---|---|
| 2.1 | Lengths use minimal encoding; prefix `11` is rejected | ✅ | `Reader.varint` |
| 2.1.1 | Optional marker is 0 or 1 | ✅ | `optional` |
| 6 | Application data is only accepted as PrivateMessage | ✅ | `_openPublic` |
| 6.1 | Member signatures are verified | ✅ | `_checkSignature` |
| 6.2 | Membership tag is checked | ✅ | `_openPublic` |
| 6.3.1 | Padding is all zero | ✅ | `_openPrivate` |
| 6.3.1 | Fresh random reuse guard per message | ✅ | `_protect` |
| 6.3.1 | Ratchet position survives restarts | ⚠️ | only if the app uses `saveTo` or `save` |
| 6.3.1 | Content fits the AEAD limits | ❌ | no size accounting |
| 6.3.2 | Sender leaf is not blank | ✅ | `_senderKey` |

## Credentials, KeyPackages and LeafNodes (§5.3, §7.2, §7.3, §10)

| § | Requirement | Status | Where / notes |
|---|---|---|---|
| 5.3 | X.509 certificate key matches the signature key | ❌ | certificates are parsed, never inspected |
| 5.3.1 | Every new credential is validated | 👤 | `approve` on commits; check `members()` after joining |
| 7.3 | LeafNode signature is valid | ✅ | `checkKeyPackage`, `applyProposals`, `mergeUpdatePath`, `validateTree` |
| 7.3 | Leaf extensions are listed in its capabilities | ✅ | `checkLeaf` |
| 7.3 | Members support the group's requirements and credential types | ✅ | `checkCapabilities`, on commits and joining |
| 7.3 | Commit path leaf has acceptable capabilities | ✅ | `checkLeaf`, `checkCapabilities` |
| 7.2 | A maximum LeafNode lifetime is enforced | ❌ | only `notBefore` and `notAfter` are checked |
| 10 | KeyPackage signature, version and ciphersuite | ✅ | `checkKeyPackage` |
| 10 | `init_key` differs from `encryption_key` | ✅ | `checkKeyPackage` |
| 10 | `KeyPackage.extensions` are listed in capabilities | ❌ | only leaf extensions are checked |

## Ratchet tree and update paths (§7, §12.4.3)

| § | Requirement | Status | Where / notes |
|---|---|---|---|
| 7.1 | `unmerged_leaves` are sorted | ✅ | `validateTree` |
| 7.6 | Each path node has one ciphertext per resolution member | ⚠️ | `processUpdatePath` checks only the receiver's level |
| 7.9 | Parent hashes are valid, on join and on commit | ✅ | `validateTree`, `mergeUpdatePath` |
| 12.4.3.3 | No trailing blank nodes | ✅ | `decodeRatchetTree` |

## Proposals and commits (§12)

| § | Requirement | Status | Where / notes |
|---|---|---|---|
| 12.1.3 | Remove names a non-blank leaf | ✅ | `checkMember` |
| 12.1.4 | PSK nonce has the right length | ✅ | `applyProposals` |
| 12.1.8 | External proposals | ➖ | rejected |
| 12.2 | No Update or Remove of the committer | ✅ | `applyProposals` |
| 12.2 | One Update or Remove per leaf; ReInit alone | ✅ | `applyProposals` |
| 12.4 | Path is present when required | ✅ | `_applyCommit` |
| 12.4 | Pending proposals are committed before sending data | ✅ | `encrypt` |
| 12.4.2 | Confirmation tag is valid | ✅ | `_applyCommit` (a removed member cannot check it) |
| 12.4.2 | Group stops sending after a ReInit | ✅ | `_checkOpen`; creating the new group is still missing |
| 12.4.3.2 | External commits | ➖ | rejected |

## Joining (§11, §12.4.3, §13)

| § | Requirement | Status | Where / notes |
|---|---|---|---|
| 12.4.3 | GroupInfo signature, tree hash and confirmation tag | ✅ | `joinGroup` |
| 12.4.3 | `group_id` is unique among your groups | 👤 | `mls.js` does not track your groups |
| 13.4 | Joiner supports every GroupContext extension | ✅ | `checkCapabilities` in `joinGroup` |
| 13.4 | No duplicate extension types in any list | ⚠️ | leaf and GroupContextExtensions proposals only |

## Keys and state (§9, §14)

| § | Requirement | Status | Where / notes |
|---|---|---|---|
| 9.1 | A key and nonce are never reused to encrypt | ⚠️ | holds in memory; stale or copied state can break it |
| 9.2 | Consumed secrets are deleted | ⚠️ | best effort; JavaScript cannot guarantee wiping |
| 14 | Conflicting commits are resolved | 👤 | server accepts one commit per epoch |

## Suggested order

1. Check `KeyPackage.extensions` against capabilities.
2. Reject duplicate extension types in every list.
3. Check the ciphertext count at every level of an update path.
4. For each row you fix, add a test that fails without the fix.

// Usage: node test/hostile.js <path to mls-implementations/test-vectors>
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const mls = require('../mls.js');
const KEY = new Uint8Array(32).fill(7); // storage key for tests
const m = mls.internal;
const load = f => JSON.parse(fs.readFileSync(path.join(process.argv[2], f + '.json')));
const h = s => new Uint8Array(Buffer.from(s, 'hex'));

// seeded, so a failure can be reproduced
let seed = 1;
const random = n => (seed = (seed * 48271) % 2147483647) % n;
function mutate(bytes) {
  const b = Array.from(bytes), at = random(b.length + 1);
  switch (random(5)) {
    case 0: b[at % b.length] ^= 1 << random(8); break;
    case 1: b.length = at; break;
    case 2: b.splice(at, 0, random(256)); break;
    case 3: b.splice(at, 1 + random(40)); break;
    default: b.splice(at, 4, 0xbf, 0xff, 0xff, 0xff); // claim an enormous length
  }
  return Uint8Array.from(b);
}

async function fuzzDecoders() {
  const names = { mls_welcome: 'MLSMessage', mls_key_package: 'MLSMessage', ratchet_tree: 'RatchetTree',
    commit: 'Commit', public_message_commit: 'MLSMessage', private_message: 'MLSMessage',
    group_secrets: 'GroupSecrets' };
  let rejected = 0, total = 0;
  for (const v of load('messages').slice(0, 20))
    for (const [field, name] of Object.entries(names))
      for (let i = 0; i < 300; i++) {
        const input = mutate(h(v[field])), c = m.codecs[name];
        total++;
        let value;
        try { value = m.decode(c, input); }
        catch (e) { assert(e.constructor === Error || e.constructor === RangeError, e); rejected++; continue; }
        // anything accepted must have exactly one encoding
        assert.deepStrictEqual(c.write(value), input, field);
      }
  console.log('ok decoders:', total, 'mutated inputs,', rejected, 'rejected, the rest re-encode exactly');
}

// a three person group built from real key packages
async function makeGroup(names) {
  const people = [];
  for (const name of names) {
    const made = await mls.createKeyPackage(name, KEY);
    const kp = await mls.readKeyPackage(made.keyPackage);
    const { encryptionPriv, signaturePriv } = await m.openSecrets(made.secrets, KEY);
    people.push({ kp, encryptionPriv, signaturePriv });
  }
  let tree = [{ nodeType: 1, leafNode: people[0].kp.leafNode }];
  for (const p of people.slice(1)) tree = m.addLeaf(tree, p.kp.leafNode).tree;
  return { people, tree };
}

async function commitRules() {
  const { people, tree } = await makeGroup(['alice', 'bob', 'carol']);
  const dave = (await makeGroup(['dave'])).people[0].kp;
  const groupId = h('01');
  const add = kp => ({ sender: 0, proposal: { proposalType: 1, keyPackage: kp } });
  const remove = removed => ({ sender: 0, proposal: { proposalType: 3, removed } });
  const psk = { sender: 0, proposal: { proposalType: 4,
    psk: { pskType: 1, pskId: h('aa'), pskNonce: new Uint8Array(32) } } };
  const reinit = { sender: 0, proposal: { proposalType: 5, groupId, version: 1, cipherSuite: 1, extensions: [] } };
  const run = items => m.applyProposals({ tree, items, committer: 0, groupId });

  const good = await run([add(dave), remove(2)]);
  assert.deepStrictEqual(good.addedLeaves, [2]);
  assert(good.pathRequired);
  assert.strictEqual((await run([add(dave)])).pathRequired, false);
  assert.strictEqual(tree.filter(Boolean).length, 3, 'input tree untouched');

  const badSignature = { ...dave, signature: dave.signature.map(x => x ^ 1) };
  const cases = [
    [[remove(0)], /removes itself/], [[remove(1), remove(1)], /two proposals/], [[remove(7)], /no member/],
    [[add(dave), add(dave)], /same client/], [[add(people[1].kp)], /same client/],
    [[add(badSignature)], /bad signature/], [[psk, psk], /duplicate PSK/], [[reinit, add(dave)], /alone/],
    [[{ sender: 0, proposal: { proposalType: 6, kemOutput: h('00') } }], /not allowed/],
    [[{ sender: 0, proposal: { proposalType: 2, leafNode: people[0].kp.leafNode } }], /committer sent/],
    [[{ sender: 1, proposal: { proposalType: 2, leafNode: people[1].kp.leafNode } }], /wrong leaf node source/],
  ];
  for (const [items, why] of cases) await assert.rejects(run(items), why);
  console.log('ok commit rules:', cases.length, 'bad commits rejected');
}

async function updatePaths() {
  const { people, tree } = await makeGroup(['alice', 'bob', 'carol']);
  const groupContext = { groupId: h('01'), epoch: 0, confirmedTranscriptHash: h(''), extensions: [] };
  // nobody has refreshed yet, so each member only knows their own leaf key
  const made = await m.createUpdatePath({ tree, sender: 0, signaturePriv: people[0].signaturePriv, groupContext });
  const good = made.updatePath;
  const clone = () => m.decode(m.codecs.UpdatePath, m.codecs.UpdatePath.write(good));
  const process = (updatePath, key = people[1].encryptionPriv) => m.processUpdatePath({ tree, sender: 0,
    receiver: 1, updatePath, privateKeys: new Map([[2, key]]), groupContext });
  // positive control: the untouched path works with the right key
  assert.deepStrictEqual((await process(clone())).commitSecret, made.commitSecret);
  const edits = [
    [p => p.nodes.pop(), /wrong length/],
    [p => { p.leafNode.signature[0] ^= 1; }, /bad leaf signature/],
    [p => { p.leafNode.parentHash[0] ^= 1; }, /bad leaf signature/],
    [p => { p.nodes[0].encryptionKey = tree[2].leafNode.encryptionKey; }, /reused public key/],
    [p => { p.nodes[0].encryptionKey[0] ^= 1; }, /parent hash/],
    [p => { p.nodes[0].encryptedPathSecret = []; }, /ciphertext count/],
    [p => { p.nodes[0].encryptedPathSecret[0].ciphertext[0] ^= 1; }, { name: 'OperationError' }],
  ];
  for (const [edit, why] of edits) {
    const bad = clone();
    edit(bad);
    await assert.rejects(process(bad), why);
  }
  await assert.rejects(process(clone(), people[2].encryptionPriv), { name: 'OperationError' });
  console.log('ok update paths:', edits.length + 1, 'bad paths rejected for the expected reason');
}

(async () => { await fuzzDecoders(); await commitRules(); await updatePaths(); })()
  .catch(e => { console.error(e); process.exit(1); });

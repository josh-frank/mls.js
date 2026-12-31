// Usage: node test/regressions.js
'use strict';
const assert = require('assert');
const mls = require('../mls.js');

async function pair() {
  const a = await mls.createKeyPackage('alice'), b = await mls.createKeyPackage('bob');
  const start = await mls.createGroup('g', a);
  const step = await start.commit({ add: [b.keyPackage] });
  return { alice: step.group, bob: await mls.joinGroup(step.welcome, b) };
}

async function destroyKeepsNewEpoch() {
  let { alice, bob } = await pair();
  const step = await alice.commit(), old = alice;
  alice = step.group;
  bob = (await bob.process(step.commit)).group;
  await old.destroy();
  for (const [epoch, psk] of bob.resumption) assert.deepStrictEqual(alice.resumption.get(epoch), psk);
  const next = await alice.commit(); // the surviving group still works
  assert((await bob.process(next.commit)).group);
  console.log('ok destroy() leaves the next epoch intact');
}

async function badProposalsAreLeftOut() {
  const bad = [
    { proposalType: 3, removed: 99 },
    { proposalType: 4, psk: { pskType: 1, pskId: new Uint8Array(1), pskNonce: new Uint8Array(32) } },
  ];
  for (const proposal of bad) {
    let { alice, bob } = await pair();
    const content = bob._content(2, { proposal });
    const message = await bob._protect(content, await bob._sign(content));
    alice = (await alice.process(message)).group;
    const step = await alice.commit();
    bob = (await bob.process(step.commit)).group;
    assert.strictEqual(step.group.safetyCode(), bob.safetyCode());
    await step.group.encrypt(new Uint8Array(1));
  }
  console.log('ok bad proposals do not block commit()');
}

async function approveHook() {
  const [ak, bk, mk, ek] = await Promise.all(['alice', 'bob', 'mallory', 'eve'].map(n => mls.createKeyPackage(n)));
  const s = await (await mls.createGroup('g', ak)).commit({ add: [bk.keyPackage, mk.keyPackage] });
  const a = s.group, b = await mls.joinGroup(s.welcome, bk), m = await mls.joinGroup(s.welcome, mk);

  const kp = await mls.internal.decode(mls.internal.codecs.MLSMessage, ek.keyPackage).keyPackage;
  const content = m._content(2, { proposal: { proposalType: 1, keyPackage: kp } });
  const proposal = await m._protect(content, await m._sign(content));
  const seen = await a.process(proposal);
  assert.strictEqual(seen.sender, m.leafIndex);
  assert.strictEqual((await a.commit()).welcome, null); // not approved by default
  assert.ok((await a.commit({ approve: c => c.added.length === 1 })).welcome);

  // Mallory renames herself to alice
  const x = m.leafIndex * 2, leaf = m.tree[x].leafNode;
  m.proposals.clear();
  m.tree[x] = { nodeType: 1, leafNode: { ...leaf,
    credential: { credentialType: 1, identity: new TextEncoder().encode('alice') } } };
  const evil = (await m.commit()).commit;
  let asked;
  await assert.rejects(b.process(evil, { approve: c => { asked = c; return false; } }), /rejected by application/);
  assert.strictEqual(asked.changed.length, 1);
  assert.strictEqual(asked.committer, m.leafIndex);
  const fresh = await mls.joinGroup(s.welcome, bk); // a's handshake state is separate from b's
  await assert.rejects(fresh.process(evil), /rejected by application/);
}

(async () => { await destroyKeepsNewEpoch(); await badProposalsAreLeftOut(); await approveHook();
  console.log('ok approve() gates proposals and identity changes'); })()
  .catch(e => { console.error(e.message); process.exit(1); });

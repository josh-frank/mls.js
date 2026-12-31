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

(async () => { await destroyKeepsNewEpoch(); await badProposalsAreLeftOut(); })()
  .catch(e => { console.error(e.message); process.exit(1); });

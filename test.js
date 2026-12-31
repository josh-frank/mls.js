// Usage: node --test test.js
// Official vectors too: VECTORS=<path to mls-implementations/test-vectors> node --test test.js
// Tests marked `todo` are open issues: they are reported, but don't fail the run.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const mls = require('./mls.js');
const m = mls.internal;

/* ---------- helpers ---------- */
async function pair() {
  const a = await mls.createKeyPackage('alice'), b = await mls.createKeyPackage('bob');
  const start = await mls.createGroup('g', a);
  const step = await start.commit({ add: [b.keyPackage] });
  return { alice: step.group, bob: await mls.joinGroup(step.welcome, b), bobKeys: b };
}
// sends a proposal from one member to another; returns the receiver's new group
async function propose(from, to, proposal) {
  const content = from._content(2, { proposal });
  const message = await from._protect(content, await from._sign(content));
  return (await to.process(message)).group;
}
// commit, then check that the other member follows and agrees
async function commitAndFollow(committer, follower) {
  const step = await committer.commit();
  const next = (await follower.process(step.commit)).group;
  assert.strictEqual(step.group.safetyCode(), next.safetyCode());
  return step.group;
}
// a weak key can get into the tree and only break the commit after
const commitTwice = async group => (await group.commit()).group.commit();
// signatures cover everything before the trailing signature field
const sign = async (priv, label, codec, value) =>
  m.signWithLabel(priv, label, codec.write({ ...value, signature: new Uint8Array(0) }).slice(0, -1));
const WEAK = new Uint8Array(32); // a low-order X25519 point

// a correctly signed key package with one weak public key
async function weakKeyPackage(field) {
  const made = await mls.createKeyPackage('mallory');
  const { signaturePriv } = m.decode(m.codecs.KeyPackageSecrets, made.secrets);
  const msg = m.decode(m.codecs.MLSMessage, made.keyPackage), kp = msg.keyPackage;
  if (field === 'initKey') kp.initKey = WEAK;
  else kp.leafNode.encryptionKey = WEAK;
  kp.leafNode.signature = await sign(signaturePriv, 'LeafNodeTBS', m.codecs.LeafNode, kp.leafNode);
  kp.signature = await sign(signaturePriv, 'KeyPackageTBS', m.codecs.KeyPackage, kp);
  return m.codecs.MLSMessage.write(msg);
}

/* ---------- fixed by mls-fixes.patch ---------- */
test('destroy() leaves the next epoch intact', async () => {
  let { alice, bob } = await pair();
  const step = await alice.commit(), old = alice;
  alice = step.group;
  bob = (await bob.process(step.commit)).group;
  await old.destroy();
  for (const [epoch, psk] of bob.resumption) assert.deepStrictEqual(alice.resumption.get(epoch), psk);
  await commitAndFollow(alice, bob);
});

const badProposals = {
  'Remove of a missing leaf': { proposalType: 3, removed: 99 },
  'unknown PSK': { proposalType: 4,
    psk: { pskType: 1, pskId: new Uint8Array(1), pskNonce: new Uint8Array(32) } },
};
for (const [name, proposal] of Object.entries(badProposals))
  test('commit() leaves out a bad proposal: ' + name, async () => {
    const { alice, bob } = await pair();
    const next = await commitAndFollow(await propose(bob, alice, proposal), bob);
    await next.encrypt(new Uint8Array(1));
  });

/* ---------- fixed by mls-low-order.patch ---------- */
for (const field of ['initKey', 'encryptionKey'])
  test('a key package with a weak ' + field + ' is rejected on receipt', async () => {
      await assert.rejects(mls.readKeyPackage(await weakKeyPackage(field)), /invalid/);
    });

for (const field of ['initKey', 'encryptionKey'])
  test('a pending Add with a weak ' + field + ' does not block commit()', async () => {
      const { alice, bob } = await pair();
      const { keyPackage } = m.decode(m.codecs.MLSMessage, await weakKeyPackage(field));
      await commitTwice(await propose(bob, alice, { proposalType: 1, keyPackage }));
    });

test('a pending Update with a weak key does not block commit()', async () => {
  const { alice, bob, bobKeys } = await pair();
  const { signaturePriv } = m.decode(m.codecs.KeyPackageSecrets, bobKeys.secrets);
  const { notBefore, notAfter, signature, ...old } = bob.tree[2].leafNode;
  const leafNode = { ...old, encryptionKey: WEAK, leafNodeSource: 2 };
  // an Update signature also covers the group id and leaf index
  leafNode.signature = await m.signWithLabel(signaturePriv, 'LeafNodeTBS', m.concat(
    m.codecs.LeafNode.write({ ...leafNode, signature: new Uint8Array(0) }).slice(0, -1),
    m.vec(bob.context.groupId), m.u32(1)));
  await commitTwice(await propose(bob, alice, { proposalType: 2, leafNode }));
});

const P = 'ff'.repeat(30) + '7f'; // tail of the encodings near the field prime
const LOW_ORDER = ['00'.repeat(32), '01' + '00'.repeat(31),
  'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
  'ec' + P, 'ed' + P, 'ee' + P].map(h => new Uint8Array(Buffer.from(h, 'hex')));

test('every low-order point is rejected in an UpdatePath', async () => {
  const { alice, bob } = await pair();
  const step = await alice.commit();
  const path = await m.createUpdatePath({ tree: alice.tree, sender: 0,
    signaturePriv: alice.signaturePriv, groupContext: alice.context });
  assert(step.group && await m.mergeUpdatePath(bob.tree, 0, path.updatePath, bob.context.groupId));
  for (const point of LOW_ORDER) {
    const nodes = [{ ...path.updatePath.nodes[0], encryptionKey: point }];
    await assert.rejects(m.mergeUpdatePath(bob.tree, 0, { ...path.updatePath, nodes },
      bob.context.groupId), /X25519|reused/);
  }
});

test('a weak key in a received ratchet tree is rejected', async () => {
  const msg = m.decode(m.codecs.MLSMessage, await weakKeyPackage('encryptionKey'));
  const tree = [{ nodeType: 1, leafNode: msg.keyPackage.leafNode }];
  await assert.rejects(m.validateTree(tree, new Uint8Array(1)), /X25519/);
});

/* ---------- open: suggested API ---------- */
test('the application can refuse a commit', { todo: 'process() has no approve option' }, async () => {
  const { alice, bob } = await pair();
  const step = await alice.commit();
  await assert.rejects(bob.process(step.commit, { approve: () => false }));
});

/* ---------- the existing suites ---------- */
// they require('../mls.js'), so run each as if it lived in test/
for (const file of ['vectors.js', 'hostile.js'])
  test(file, { skip: !process.env.VECTORS && 'set VECTORS to run' }, () => {
    const source = [file, path.join('test', file)].map(f => path.join(__dirname, f)).find(fs.existsSync);
    const as = path.join(__dirname, 'test', file);
    const script = `const Module = require('module'), fs = require('fs');
      process.argv = [process.argv[0], ${JSON.stringify(as)}, process.env.VECTORS];
      const mod = new Module(process.argv[1]);
      mod.paths = [];
      mod.filename = process.argv[1];
      mod._compile(fs.readFileSync(${JSON.stringify(source)}, 'utf8'), process.argv[1]);`;
    const run = spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', timeout: 240000 });
    assert.strictEqual(run.status, 0, run.stderr);
  });

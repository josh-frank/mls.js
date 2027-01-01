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
const KEY = new Uint8Array(32).fill(7); // storage key
async function pair() {
  const a = await mls.createKeyPackage('alice', KEY), b = await mls.createKeyPackage('bob', KEY);
  const start = await mls.createGroup('g', a, KEY);
  const step = await start.commit({ add: [b.keyPackage] });
  return { alice: step.group, bob: await mls.joinGroup(step.welcome, b, KEY), bobKeys: b };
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
  const made = await mls.createKeyPackage('mallory', KEY);
  const { signaturePriv } = await m.openSecrets(made.secrets, KEY);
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
  const { signaturePriv } = await m.openSecrets(bobKeys.secrets, KEY);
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

/* ---------- the approve() hook ---------- */
test('the application can refuse a commit', async () => {
  const { alice, bob } = await pair();
  const step = await alice.commit();
  await assert.rejects(bob.process(step.commit, { approve: () => false }));
});

// alice, bob and mallory in one group; welcome lets a test join bob again from the same epoch
async function trio() {
  const [a, b, c] = await Promise.all(['alice', 'bob', 'mallory'].map(n => mls.createKeyPackage(n, KEY)));
  const step = await (await mls.createGroup('g', a, KEY)).commit({ add: [b.keyPackage, c.keyPackage] });
  return { alice: step.group, bob: await mls.joinGroup(step.welcome, b, KEY),
    mallory: await mls.joinGroup(step.welcome, c, KEY), welcome: step.welcome, bobKeys: b };
}

test("commit() includes another member's proposal only if approved", async () => {
  const { alice, mallory } = await trio();
  const eve = await mls.createKeyPackage('eve', KEY);
  const { keyPackage } = m.decode(m.codecs.MLSMessage, eve.keyPackage);
  const content = mallory._content(2, { proposal: { proposalType: 1, keyPackage } });
  const seen = await alice.process(await mallory._protect(content, await mallory._sign(content)));
  assert.strictEqual(seen.sender, mallory.leafIndex);
  assert.strictEqual((await alice.commit()).welcome, null);
  assert.ok((await alice.commit({ approve: c => c.added.length === 1 })).welcome);
});

test('an identity change is refused unless approved', async () => {
  const { bob, mallory, welcome, bobKeys } = await trio();
  const x = mallory.leafIndex * 2, leaf = mallory.tree[x].leafNode;
  mallory.tree[x] = { nodeType: 1, leafNode: { ...leaf,
    credential: { credentialType: 1, identity: new TextEncoder().encode('alice') } } };
  const { commit } = await mallory.commit();
  let asked;
  await assert.rejects(bob.process(commit, { approve: c => { asked = c; return false; } }),
    /rejected by application/);
  assert.strictEqual(asked.changed.length, 1);
  assert.strictEqual(asked.committer, mallory.leafIndex);
  // bob's message key is used up, so try the default on a fresh join
  await assert.rejects((await mls.joinGroup(welcome, bobKeys, KEY)).process(commit), /rejected by application/);
});

/* ---------- identity and persistence ---------- */
const OTHER_KEY = new Uint8Array(32).fill(8);
const text = s => new TextEncoder().encode(s);

test('an identity keeps its signature key across key packages and reloads', async () => {
  const alice = await mls.createIdentity('alice');
  const again = await mls.loadIdentity(await alice.save(KEY), KEY);
  const [one, two] = await Promise.all([alice, again].map(async who =>
    m.decode(m.codecs.MLSMessage, (await mls.createKeyPackage(who, KEY)).keyPackage).keyPackage));
  assert.deepStrictEqual(one.leafNode.signatureKey, two.leafNode.signatureKey);
  assert.notDeepStrictEqual(one.initKey, two.initKey);
  assert.notDeepStrictEqual(one.leafNode.encryptionKey, two.leafNode.encryptionKey);
});

test('saving needs the right 32-byte key', async () => {
  const { alice } = await pair();
  await assert.rejects(alice.save(), /32 bytes/);
  await assert.rejects(alice.save(new Uint8Array(16)), /32 bytes/);
  const blob = await alice.save(KEY);
  await assert.rejects(mls.loadGroup(blob, OTHER_KEY), /wrong storage key/);
  await assert.rejects(mls.loadIdentity(blob, KEY), /not a saved identity/);
});

test('a restored group carries on, including skipped messages', async () => {
  const { alice, bob } = await pair();
  const first = await alice.encrypt(text('1')), second = await alice.encrypt(text('2'));
  await bob.process(second);
  const a = await mls.loadGroup(await alice.save(KEY), KEY);
  const b = await mls.loadGroup(await bob.save(KEY), KEY);
  assert.deepStrictEqual((await b.process(first)).data, text('1'));
  await assert.rejects(b.process(second), /already used/);
  assert.deepStrictEqual((await b.process(await a.encrypt(text('3')))).data, text('3'));
  await commitAndFollow(a, b);
});

test('a pending proposal survives a restore', async () => {
  const { alice, bob } = await pair();
  await propose(bob, alice, { proposalType: 3, removed: 99 });
  assert.strictEqual((await mls.loadGroup(await alice.save(KEY), KEY)).proposals.size, 1);
});

test('state is written before encrypt() returns, and a failed write releases nothing', async () => {
  const { alice, bob } = await pair();
  let stored, full = false;
  await alice.saveTo(KEY, async blob => { if (full) throw new Error('disk full'); stored = blob; });
  await bob.process(await alice.encrypt(text('1')));
  // restart from what was written: it must not reuse a generation
  const restored = await mls.loadGroup(stored, KEY);
  assert.deepStrictEqual((await bob.process(await restored.encrypt(text('2')))).data, text('2'));
  full = true;
  await assert.rejects(alice.encrypt(text('3')), /disk full/);
  full = false;
  await alice.encrypt(text('4'));
});

test('slow writes cannot overtake each other', async () => {
  const { alice } = await pair();
  let stored, delay = 30;
  await alice.saveTo(KEY, async blob => {
    await new Promise(r => setTimeout(r, delay = Math.max(0, delay - 10)));
    stored = blob;
  });
  await Promise.all([1, 2, 3].map(() => alice.encrypt(text('x'))));
  assert.strictEqual((await mls.loadGroup(stored, KEY)).sent.application, 3);
});

test('an old epoch cannot overwrite a newer one', async () => {
  const { alice } = await pair();
  let stored;
  await alice.saveTo(KEY, async blob => { stored = blob; });
  const { group } = await alice.commit();
  assert.strictEqual((await mls.loadGroup(stored, KEY)).epoch, alice.epoch);
  await group.flush();
  await assert.rejects(alice.encrypt(text('late')), /newer epoch/);
  assert.strictEqual((await mls.loadGroup(stored, KEY)).epoch, group.epoch);
});

test('key package secrets need the storage key', async () => {
  await assert.rejects(mls.createKeyPackage('alice'), /32 bytes/);
  const me = await mls.createKeyPackage('alice', KEY);
  await assert.rejects(mls.createGroup('g', me), /32 bytes/);
  await assert.rejects(mls.createGroup('g', me, OTHER_KEY), /wrong storage key/);
  const { signaturePriv } = await m.openSecrets(me.secrets, KEY);
  assert.strictEqual(Buffer.from(me.secrets).indexOf(Buffer.from(signaturePriv)), -1);
});

/* ---------- leaf checks ---------- */
const badLeaves = {
  'no protocol version': leaf => ({ capabilities: { ...leaf.capabilities, versions: [] } }),
  'no ciphersuite': leaf => ({ capabilities: { ...leaf.capabilities, cipherSuites: [] } }),
  'an unlisted extension': () => ({ extensions: [{ extensionType: 10, extensionData: new Uint8Array(0) }] }),
  // encodes as an empty list, but gets past the sender's own checks
  'no support for the credential in use': leaf => ({ capabilities:
    { ...leaf.capabilities, credentials: Object.assign([], { includes: () => true }) } }),
};
for (const [name, change] of Object.entries(badLeaves))
  test('a commit path leaf with ' + name + ' is refused', async () => {
    const { bob, mallory } = await trio();
    const x = mallory.leafIndex * 2, leaf = mallory.tree[x].leafNode;
    mallory.tree[x] = { nodeType: 1, leafNode: { ...leaf, ...change(leaf) } };
    const { commit } = await mallory.commit();
    await assert.rejects(bob.process(commit), /invalid (leaf node|group)/);
  });

test('a new member refuses a tree with a bad leaf', async () => {
  const { alice } = await pair();
  const leaf = alice.tree[0].leafNode;
  alice.tree[0] = { nodeType: 1, leafNode: { ...leaf, capabilities: { ...leaf.capabilities, versions: [] } } };
  const carol = await mls.createKeyPackage('carol', KEY);
  const { welcome } = await alice.commit({ add: [carol.keyPackage] });
  await assert.rejects(mls.joinGroup(welcome, carol, KEY), /invalid leaf node/);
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

test('approve() can reject our own removal', async () => {
  const { alice, bob } = await pair();
  const remove = async () => (await alice.commit({ remove: [bob.leafIndex] })).commit;
  await assert.rejects(bob.process(await remove(), { approve: () => false }), /rejected by application/);
  assert.deepStrictEqual(await bob.process(await remove(), { approve: () => true }),
    { group: null, removed: true });
});

// a copy of the library that skips the member check when sending, to play a faulty peer
function faultyPeer(...alsoSkip) {
  const source = fs.readFileSync(path.join(__dirname, 'mls.js'), 'utf8');
  const call = 'checkCapabilities(out, newExtensions);';
  assert(source.includes(call));
  const module = { exports: {} };
  new Function('module', [call, ...alsoSkip].reduce((code, line) => code.replace(line, ''), source))(module);
  return module.exports;
}

test('joining a group with an unsupported extension is refused', async () => {
  const peer = faultyPeer();
  const a = await mls.createKeyPackage('alice', KEY), b = await mls.createKeyPackage('bob', KEY);
  const group = await peer.createGroup('g', a, KEY);
  group.context.extensions = [{ extensionType: 0xff00, extensionData: new Uint8Array(0) }];
  const { welcome } = await group.commit({ add: [b.keyPackage] });
  await assert.rejects(mls.joinGroup(welcome, b, KEY), /unsupported extension/);
});

test('a commit path leaf with bad capabilities is refused', async () => {
  const peer = faultyPeer();
  const a = await mls.createKeyPackage('alice', KEY), b = await mls.createKeyPackage('bob', KEY);
  const start = await peer.createGroup('g', a, KEY);
  const added = await start.commit({ add: [b.keyPackage] });
  const bob = await mls.joinGroup(added.welcome, b, KEY);
  added.group.tree[0].leafNode.capabilities.credentials = [];
  const { commit } = await added.group.commit();
  await assert.rejects(bob.process(commit), /capabilities do not match/);
});

test('nothing can be sent after a ReInit commit', async () => {
  const [a, b, c] = await Promise.all(['alice', 'bob', 'carol'].map(n => mls.createKeyPackage(n, KEY)));
  const start = await mls.createGroup('g', a, KEY);
  const added = await start.commit({ add: [b.keyPackage, c.keyPackage] });
  const alice = added.group;
  const bob = await mls.joinGroup(added.welcome, b, KEY), carol = await mls.joinGroup(added.welcome, c, KEY);
  const content = alice._content(2, { proposal: { proposalType: 5, groupId: new Uint8Array([1]),
    version: 1, cipherSuite: 1, extensions: [] } });
  const proposal = await alice._protect(content, await alice._sign(content));
  await bob.process(proposal);
  await carol.process(proposal);
  const step = await bob.commit({ approve: () => true });
  const received = (await carol.process(step.commit)).group;
  for (const group of [step.group, received, await mls.loadGroup(await received.save(KEY), KEY)]) {
    await assert.rejects(group.encrypt(new Uint8Array(1)), /reinitialized/);
    await assert.rejects(group.commit(), /reinitialized/);
  }
});

test('bad KeyPackage extensions are refused', async () => {
  const { keyPackage, secrets } = await mls.createKeyPackage('alice', KEY);
  const { signaturePriv } = await m.openSecrets(secrets, KEY);
  const unlisted = { extensionType: 0xff00, extensionData: new Uint8Array(0) };
  const repeated = { extensionType: 1, extensionData: new Uint8Array(0) };
  for (const extensions of [[unlisted], [repeated, repeated]]) {
    const message = m.decode(m.codecs.MLSMessage, keyPackage);
    message.keyPackage.extensions = extensions;
    message.keyPackage.signature = await sign(signaturePriv, 'KeyPackageTBS', m.codecs.KeyPackage, message.keyPackage);
    await assert.rejects(mls.readKeyPackage(m.codecs.MLSMessage.write(message)), /key package extensions/);
  }
});

test('joining a group with a repeated extension is refused', async () => {
  const peer = faultyPeer("if (new Set(extensionTypes).size !== extensionTypes.length) fail('duplicate group extension');");
  const a = await mls.createKeyPackage('alice', KEY), b = await mls.createKeyPackage('bob', KEY);
  const group = await peer.createGroup('g', a, KEY);
  const repeated = { extensionType: 1, extensionData: new Uint8Array(0) };
  group.context.extensions = [repeated, repeated];
  const { welcome } = await group.commit({ add: [b.keyPackage] });
  await assert.rejects(mls.joinGroup(welcome, b, KEY), /duplicate extension/);
});

test('a wrong ciphertext count at another level is refused', async () => {
  const [a, b, c] = await Promise.all(['alice', 'bob', 'carol'].map(n => mls.createKeyPackage(n, KEY)));
  const keys = await m.openSecrets(a.secrets, KEY), mine = await m.openSecrets(b.secrets, KEY);
  let tree = [{ nodeType: 1, leafNode: keys.kp.leafNode }];
  for (const p of [b, c]) tree = m.addLeaf(tree, (await mls.readKeyPackage(p.keyPackage)).leafNode).tree;
  const groupContext = { groupId: new Uint8Array([1]), epoch: 0, confirmedTranscriptHash: new Uint8Array(0),
    extensions: [] };
  const { updatePath } = await m.createUpdatePath({ tree, sender: 0, signaturePriv: keys.signaturePriv, groupContext });
  updatePath.nodes[1].encryptedPathSecret = []; // bob only reads nodes[0]
  await assert.rejects(m.processUpdatePath({ tree, sender: 0, receiver: 1, updatePath,
    privateKeys: new Map([[2, mine.encryptionPriv]]), groupContext }), /ciphertext count/);
});

test('authenticated data reaches the receiver', async () => {
  const { alice, bob } = await pair();
  const authenticatedData = new Uint8Array([1, 2, 3]);
  const got = await bob.process(await alice.encrypt(new Uint8Array([4]), { authenticatedData }));
  assert.deepStrictEqual(got.authenticatedData, authenticatedData);
});

async function threeMembers() {
  const [a, b, c] = await Promise.all(['alice', 'bob', 'carol'].map(n => mls.createKeyPackage(n, KEY)));
  const start = await mls.createGroup('g', a, KEY);
  const added = await start.commit({ add: [b.keyPackage, c.keyPackage] });
  return { alice: added.group, bob: await mls.joinGroup(added.welcome, b, KEY),
    carol: await mls.joinGroup(added.welcome, c, KEY) };
}
// alice proposes, bob commits, alice and carol follow
async function proposeAndCommit({ alice, bob, carol }, change, options = {}) {
  const proposal = await alice.propose(change);
  await bob.process(proposal);
  await carol.process(proposal);
  const step = await bob.commit({ ...options, approve: () => true });
  const next = { bob: step.group, alice: (await alice.process(step.commit, options)).group,
    carol: (await carol.process(step.commit, options)).group, welcome: step.welcome };
  if (next.alice) assert.strictEqual(next.alice.safetyCode(), next.bob.safetyCode());
  if (next.carol) assert.strictEqual(next.carol.safetyCode(), next.bob.safetyCode());
  return next;
}

test('proposed add and remove can be committed by another member', async () => {
  const dave = await mls.createKeyPackage('dave', KEY);
  const added = await proposeAndCommit(await threeMembers(), { add: dave.keyPackage });
  const joined = await mls.joinGroup(added.welcome, dave, KEY);
  assert.strictEqual(joined.safetyCode(), added.alice.safetyCode());
  const removed = await proposeAndCommit(added, { remove: 2 });
  assert.strictEqual(removed.carol, null);
});

test('an update switches to the new key, also after save and load', async () => {
  const group = await threeMembers();
  const proposal = await group.alice.propose({ update: true });
  await group.bob.process(proposal);
  const alice = await mls.loadGroup(await group.alice.save(KEY), KEY);
  const step = await group.bob.commit({ approve: () => true });
  const next = (await alice.process(step.commit)).group;
  assert.strictEqual(next.safetyCode(), step.group.safetyCode());
  // later commits are encrypted to the new key
  await commitAndFollow(step.group, next);
});

test('PSK, resumption and extension proposals can be committed', async () => {
  const psks = [{ id: new Uint8Array([9]), secret: new Uint8Array(32).fill(3) }];
  let group = await proposeAndCommit(await threeMembers(), { psk: psks[0].id }, { psks });
  group = await proposeAndCommit(group, { resumption: group.alice.epoch });
  await proposeAndCommit(group, { extensions: [] });
});

test('our own proposal goes into our commit without asking', async () => {
  const { alice, bob, carol } = await threeMembers();
  const proposal = await alice.propose({ remove: carol.leafIndex });
  await bob.process(proposal);
  const step = await alice.commit();
  assert.strictEqual(step.group.members().length, 2);
  assert.strictEqual((await bob.process(step.commit)).group.safetyCode(), step.group.safetyCode());
});

test('proposals nobody could commit are not sent', async () => {
  const { alice } = await pair();
  await assert.rejects(alice.propose({ remove: 7 }), /no member/);
  await assert.rejects(alice.propose({ update: true, remove: 1 }), /one change/);
  assert.strictEqual(alice.proposals.size, 0);
});

test('proposals and commits can be sent as PublicMessage', async () => {
  const { alice, bob, carol } = await threeMembers();
  const proposal = await alice.propose({ update: true }, { publicMessage: true });
  await bob.process(proposal);
  await carol.process(proposal);
  const step = await bob.commit({ publicMessage: true, approve: () => true });
  for (const message of [proposal, step.commit])
    assert.strictEqual(m.decode(m.codecs.MLSMessage, message).wireFormat, 1);
  for (const member of [alice, carol])
    assert.strictEqual((await member.process(step.commit)).group.safetyCode(), step.group.safetyCode());
});

test('a PublicMessage with a wrong membership tag is refused', async () => {
  const { alice, bob } = await pair();
  const { commit } = await alice.commit({ publicMessage: true });
  const bad = commit.slice();
  bad[bad.length - 1] ^= 1;
  await assert.rejects(bob.process(bad), /bad membership tag/);
  assert((await bob.process(commit)).group);
});


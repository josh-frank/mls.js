// Usage: node test/vectors.js <path to mls-implementations/test-vectors>
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const mls = require('../mls.js');
const KEY = new Uint8Array(32).fill(7); // storage key for tests
const m = mls.internal;
const dir = process.argv[2];
const load = f => JSON.parse(fs.readFileSync(path.join(dir, f + '.json')));
const h = s => new Uint8Array(Buffer.from(s, 'hex'));
const eq = (a, b, what) => assert.strictEqual(Buffer.from(a).toString('hex'), b, what);
const suite1 = f => load(f).filter(v => v.cipher_suite === 1);

const tests = {
  async 'tree-math'() {
    for (const v of load('tree-math')) {
      assert.strictEqual(m.tree.width(v.n_leaves), v.n_nodes);
      assert.strictEqual(m.tree.root(v.n_leaves), v.root);
      for (let i = 0; i < v.n_nodes; i++) {
        assert.strictEqual(m.tree.left(i), v.left[i]);
        assert.strictEqual(m.tree.right(i), v.right[i]);
        assert.strictEqual(m.tree.parent(i, v.n_leaves), v.parent[i]);
        assert.strictEqual(m.tree.sibling(i, v.n_leaves), v.sibling[i]);
      }
    }
  },
  async 'deserialization'() {
    for (const v of load('deserialization')) {
      const r = new m.Reader(h(v.vlbytes_header));
      assert.strictEqual(r.varint(), v.length); r.end();
      eq(m.varint(v.length), v.vlbytes_header);
    }
  },
  async 'messages'() {
    const names = { mls_welcome: 'MLSMessage', mls_group_info: 'MLSMessage', mls_key_package: 'MLSMessage',
      ratchet_tree: 'RatchetTree', group_secrets: 'GroupSecrets', add_proposal: 'Add', update_proposal: 'Update',
      remove_proposal: 'Remove', pre_shared_key_proposal: 'PreSharedKey', re_init_proposal: 'ReInit',
      external_init_proposal: 'ExternalInit', group_context_extensions_proposal: 'GroupContextExtensions',
      commit: 'Commit', public_message_application: 'MLSMessage', public_message_proposal: 'MLSMessage',
      public_message_commit: 'MLSMessage', private_message: 'MLSMessage' };
    for (const v of load('messages')) {
      assert.deepStrictEqual(Object.keys(v).sort(), Object.keys(names).sort());
      for (const [field, name] of Object.entries(names)) {
        const c = m.codecs[name];
        eq(c.write(m.decode(c, h(v[field]))), v[field], field);
        assert.throws(() => m.decode(c, h(v[field]).slice(0, -1)), undefined, 'truncated ' + field);
      }
    }
  },
  async 'key packages'() {
    for (const v of suite1('welcome')) // signatures made by other implementations
      await mls.readKeyPackage(h(v.key_package), { now: Number(m.decode(m.codecs.MLSMessage,
        h(v.key_package)).keyPackage.leafNode.notBefore) + 1 });
    const { keyPackage, secrets } = await mls.createKeyPackage('alice', KEY);
    const kp = await mls.readKeyPackage(keyPackage);
    assert.strictEqual(Buffer.from(kp.leafNode.credential.identity).toString(), 'alice');
    assert(secrets.length > keyPackage.length);
    const bad = keyPackage.slice(); bad[bad.length - 1] ^= 1;
    await assert.rejects(mls.readKeyPackage(bad), /bad signature/);
    await assert.rejects(mls.readKeyPackage(keyPackage, { now: 1 }), /lifetime/);
  },
  async 'tree-operations'() {
    for (const v of suite1('tree-operations')) {
      const before = m.decodeRatchetTree(h(v.tree_before));
      eq(await m.treeHash(before), v.tree_hash_before, 'hash before');
      const p = m.decode(m.codecs.Proposal, h(v.proposal));
      const after = p.proposalType === 1 ? m.addLeaf(before, p.keyPackage.leafNode).tree
        : p.proposalType === 2 ? m.updateLeaf(before, v.proposal_sender, p.leafNode)
        : m.removeLeaf(before, p.removed);
      eq(m.encodeRatchetTree(after), v.tree_after, 'tree after');
      eq(await m.treeHash(after), v.tree_hash_after, 'hash after');
    }
  },
  async 'tree-validation'() {
    for (const v of suite1('tree-validation')) {
      const t = m.decodeRatchetTree(h(v.tree));
      eq(m.encodeRatchetTree(t), v.tree);
      for (let i = 0; i < t.length; i++) {
        assert.deepStrictEqual(m.resolution(t, i), v.resolutions[i]);
        eq(await m.treeHash(t, i), v.tree_hashes[i], 'tree hash ' + i);
      }
      await m.validateTree(t, h(v.group_id));
      const i = t.findIndex((node, x) => node && x % 2);
      if (i >= 0) {
        const bad = t.slice(), p = bad[i].parentNode, key = p.encryptionKey.slice();
        key[0] ^= 1;
        bad[i] = { nodeType: 2, parentNode: { ...p, encryptionKey: key } };
        await assert.rejects(m.validateTree(bad, h(v.group_id)), /parent hash/);
      }
    }
  },
  async 'treekem'() {
    for (const v of suite1('treekem')) {
      const t = m.decodeRatchetTree(h(v.ratchet_tree)), groupId = h(v.group_id);
      const groupContext = { groupId, epoch: v.epoch, extensions: [],
        confirmedTranscriptHash: h(v.confirmed_transcript_hash) };
      await m.validateTree(t, groupId);
      const members = new Map();
      for (const leaf of v.leaves_private) {
        const keys = new Map([[leaf.index * 2, h(leaf.encryption_priv)]]);
        for (const s of leaf.path_secrets) keys.set(s.node, (await m.nodeKeys(h(s.path_secret))).priv);
        for (const [x, priv] of keys)
          eq(await m.x25519PublicKey(priv), Buffer.from(x % 2 ? t[x].parentNode.encryptionKey
            : t[x].leafNode.encryptionKey).toString('hex'), 'private state');
        members.set(leaf.index, { keys, signaturePriv: h(leaf.signature_priv) });
      }
      for (const u of v.update_paths) {
        const updatePath = m.decode(m.codecs.UpdatePath, h(u.update_path));
        const process = (receiver, path) => m.processUpdatePath({ tree: t, sender: u.sender, receiver,
          updatePath: path, privateKeys: members.get(receiver).keys, groupContext });
        const others = [...members.keys()].filter(j => j !== u.sender);
        for (const j of others) {
          const got = await process(j, updatePath);
          eq(got.pathSecret, u.path_secrets[j], 'path secret');
          eq(got.commitSecret, u.commit_secret, 'commit secret');
          eq(await m.treeHash(got.tree), u.tree_hash_after, 'tree hash after');
        }
        // and the other direction: we create, everyone else processes
        const mine = await m.createUpdatePath({ tree: t, sender: u.sender,
          signaturePriv: members.get(u.sender).signaturePriv, groupContext });
        await m.validateTree(mine.tree, groupId);
        for (const j of others) {
          const got = await process(j, mine.updatePath);
          assert.deepStrictEqual(got.commitSecret, mine.commitSecret);
        }
      }
    }
  },
  async 'psk_secret'() {
    for (const v of suite1('psk_secret'))
      eq(await m.pskSecretFrom(v.psks.map(p => ({ secret: h(p.psk),
        id: { pskType: 1, pskId: h(p.psk_id), pskNonce: h(p.psk_nonce) } }))), v.psk_secret);
  },
  ...Object.fromEntries(['passive-client-welcome', 'passive-client-handling-commit', 'passive-client-random']
    .map(file => [file, async () => {
      let cases = 0, epochs = 0;
      for (const v of suite1(file)) {
        const secrets = await m.sealSecrets({ initPriv: h(v.init_priv), encryptionPriv: h(v.encryption_priv),
          signaturePriv: h(v.signature_priv), keyPackage: h(v.key_package) }, KEY);
        const psks = v.external_psks.map(p => ({ id: h(p.psk_id), secret: h(p.psk) }));
        let group = await mls.joinGroup(h(v.welcome), { secrets }, KEY,
          { ratchetTree: v.ratchet_tree && h(v.ratchet_tree), psks });
        eq(group.secrets.epochAuthenticator, v.initial_epoch_authenticator, file + ' join ' + cases);
        for (const e of v.epochs) {
          for (const p of e.proposals) await group.process(h(p));
          ({ group } = await group.process(h(e.commit), { psks }));
          eq(group.secrets.epochAuthenticator, e.epoch_authenticator, file + ' ' + cases + ' epoch');
          epochs++;
        }
        cases++;
      }
      assert(cases, 'no vectors');
      console.log('  ', cases, 'groups joined,', epochs, 'commits followed');
    }])),
  async 'group round trip'() {
    const people = {};
    for (const n of ['alice', 'bob', 'carol']) people[n] = await mls.createKeyPackage(n, KEY);
    let alice = await mls.createGroup('room', people.alice, KEY);
    let step = await alice.commit({ add: [people.bob.keyPackage] });
    alice = step.group;
    let bob = await mls.joinGroup(step.welcome, people.bob, KEY);
    assert.strictEqual(alice.safetyCode(), bob.safetyCode());
    const text = b => Buffer.from(b).toString();
    const [one, two] = await Promise.all([alice.encrypt(Buffer.from('one')), alice.encrypt(Buffer.from('two'))]);
    assert.strictEqual(text((await bob.process(two)).data), 'two'); // out of order
    assert.strictEqual(text((await bob.process(one)).data), 'one');
    await assert.rejects(bob.process(one), /already used/);

    step = await bob.commit({ add: [people.carol.keyPackage] }); // the newcomer commits
    bob = step.group;
    ({ group: alice } = await alice.process(step.commit));
    let carol = await mls.joinGroup(step.welcome, people.carol, KEY);
    assert.strictEqual(carol.safetyCode(), alice.safetyCode());
    assert.strictEqual(carol.safetyCode(), bob.safetyCode());
    assert.deepStrictEqual(await alice.exportSecret('files'), await carol.exportSecret('files'));

    step = await carol.commit({ remove: [1] });
    carol = step.group;
    ({ group: alice } = await alice.process(step.commit));
    assert.strictEqual((await bob.process(step.commit)).removed, true);
    await assert.rejects(bob.process(await carol.encrypt(Buffer.from('secret'))), /another epoch/);
    assert.strictEqual(text((await alice.process(await carol.encrypt(Buffer.from('hi')))).data), 'hi');
    assert.strictEqual(alice.safetyCode(), carol.safetyCode());
    step = await alice.commit(); // a plain key refresh
    ({ group: carol } = await carol.process(step.commit));
    assert.strictEqual(step.group.safetyCode(), carol.safetyCode());
  },
  async 'crypto-basics'() {
    for (const v of suite1('crypto-basics')) {
      let t = v.ref_hash; eq(await m.refHash(t.label, h(t.value)), t.out, 'ref_hash');
      t = v.expand_with_label;
      eq(await m.expandWithLabel(h(t.secret), t.label, h(t.context), t.length), t.out, 'expand');
      t = v.derive_secret; eq(await m.deriveSecret(h(t.secret), t.label), t.out, 'derive_secret');
      t = v.derive_tree_secret;
      eq(await m.deriveTreeSecret(h(t.secret), t.label, t.generation, t.length), t.out, 'tree_secret');
      t = v.sign_with_label;
      assert(await m.verifyWithLabel(h(t.pub), t.label, h(t.content), h(t.signature)), 'verify');
      const sig = await m.signWithLabel(h(t.priv), t.label, h(t.content));
      assert(await m.verifyWithLabel(h(t.pub), t.label, h(t.content), sig), 'sign');
      t = v.encrypt_with_label;
      eq(await m.decryptWithLabel(h(t.priv), t.label, h(t.context), h(t.kem_output), h(t.ciphertext)), t.plaintext, 'decrypt');
      const s = await m.encryptWithLabel(h(t.pub), t.label, h(t.context), h(t.plaintext));
      eq(await m.decryptWithLabel(h(t.priv), t.label, h(t.context), s.kemOutput, s.ciphertext), t.plaintext, 'seal');
    }
  },
  async 'key-schedule'() {
    for (const v of suite1('key-schedule')) {
      let initSecret = h(v.initial_init_secret), epoch = 0;
      for (const e of v.epochs) {
        const groupContext = m.encodeGroupContext({ groupId: h(v.group_id), epoch: epoch++,
          treeHash: h(e.tree_hash), confirmedTranscriptHash: h(e.confirmed_transcript_hash) });
        eq(groupContext, e.group_context, 'group_context');
        const k = await m.keySchedule({ initSecret, commitSecret: h(e.commit_secret),
          pskSecret: h(e.psk_secret), groupContext });
        for (const [name, value] of Object.entries(k))
          eq(value, e[name.replace(/[A-Z]/g, c => '_' + c.toLowerCase())], name);
        eq((await m.deriveKeyPair(k.externalSecret)).pub, e.external_pub, 'external_pub');
        const x = e.exporter; // the label is used as a literal string
        eq(await m.exportSecret(k.exporterSecret, x.label, h(x.context), x.length), x.secret, 'exporter');
        initSecret = k.initSecret;
      }
    }
  },
  async 'secret-tree'() {
    for (const v of suite1('secret-tree')) {
      const sd = v.sender_data;
      const s = await m.senderDataKey(h(sd.sender_data_secret), h(sd.ciphertext));
      eq(s.key, sd.key); eq(s.nonce, sd.nonce);
      const secrets = new m.SecretTree(h(v.encryption_secret), v.leaves.length);
      for (let leaf = 0; leaf < v.leaves.length; leaf++)
        for (const type of ['handshake', 'application']) // newest first, to exercise skipped keys
          for (const g of [...v.leaves[leaf]].reverse()) {
            const check = (key, nonce) => { eq(key, g[type + '_key']); eq(nonce, g[type + '_nonce']); };
            await assert.rejects(secrets.use(leaf, type, g.generation, () => { throw new Error('forged'); }), /forged/);
            await secrets.use(leaf, type, g.generation, check);
            await assert.rejects(secrets.use(leaf, type, g.generation, check), /already used/);
          }
      await assert.rejects(secrets.use(0, 'application', 1e6, () => {}), /too far/);
      await secrets.wipe();
      await assert.rejects(secrets.use(0, 'application', 50, () => {}));
    }
  },
};

(async () => {
  assert(suite1('welcome').length, 'no welcome vectors');
  for (const [name, run] of Object.entries(tests)) {
    if (['crypto-basics', 'key-schedule', 'secret-tree', 'tree-operations', 'tree-validation', 'treekem'].includes(name)) assert(suite1(name).length, 'no vectors: ' + name);
    await run();
    console.log('ok', name);
  }
})().catch(e => { console.error(e); process.exit(1); });

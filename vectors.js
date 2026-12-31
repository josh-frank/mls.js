// Usage: node test/vectors.js <path to mls-implementations/test-vectors>
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { internal: m } = require('../mls.js');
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
      for (let leaf = 0; leaf < v.leaves.length; leaf++)
        for (const g of v.leaves[leaf])
          for (const type of ['handshake', 'application']) {
            const k = await m.messageKey(h(v.encryption_secret), v.leaves.length, leaf, type, g.generation);
            eq(k.key, g[type + '_key']); eq(k.nonce, g[type + '_nonce']);
          }
    }
  },
};

(async () => {
  for (const [name, run] of Object.entries(tests)) {
    if (name !== 'tree-math' && name !== 'deserialization') assert(suite1(name).length, 'no vectors: ' + name);
    await run();
    console.log('ok', name);
  }
})().catch(e => { console.error(e); process.exit(1); });

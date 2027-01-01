/* mls.js - a minimal, dependency-free MLS (RFC 9420) sketch on WebCrypto.
 * Ciphersuite 0x0001 only. UNREVIEWED AND INCOMPLETE: do not protect real data with it.
 * Loads with require() or a plain <script> tag (global `mls`). */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.mls = factory();
})(typeof self !== 'undefined' ? self : this, function () {
'use strict';

const crypto = globalThis.crypto, subtle = crypto.subtle;
const SUITE = 0x0001; // MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
const NH = 32, NK = 16, NN = 12;

/* ---------- bytes and wire encoding (RFC 9420 section 2.1) ---------- */
const enc = new TextEncoder();
const utf8 = s => enc.encode(s);
const empty = new Uint8Array(0);

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}
function uint(value, size) {
  if (!Number.isSafeInteger(value) || value < 0 || value >= 2 ** (8 * size))
    throw new RangeError('integer out of range');
  const out = new Uint8Array(size);
  for (let i = size - 1; i >= 0; i--) { out[i] = value % 256; value = Math.floor(value / 256); }
  return out;
}
const u8 = v => uint(v, 1), u16 = v => uint(v, 2), u32 = v => uint(v, 4);
function u64(v) {
  v = BigInt(v);
  if (v < 0n || v >> 64n) throw new RangeError('integer out of range');
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v);
  return out;
}
function varint(n) {
  if (!Number.isSafeInteger(n) || n < 0 || n >= 2 ** 30) throw new RangeError('bad length');
  if (n < 0x40) return u8(n);
  if (n < 0x4000) return u16(n + 0x4000);
  return u32(n + 0x80000000);
}
const vec = bytes => concat(varint(bytes.length), bytes); // opaque<V>

const equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

class Reader {
  constructor(bytes) { this.b = bytes; this.i = 0; }
  take(n) {
    if (this.i + n > this.b.length) throw new Error('truncated input');
    return this.b.subarray(this.i, this.i += n);
  }
  uint(size) { return this.take(size).reduce((v, x) => v * 256 + x, 0); }
  varint() {
    const first = this.uint(1), prefix = first >> 6;
    if (prefix === 3) throw new Error('invalid length prefix');
    let v = first & 0x3f;
    for (let i = 1; i < 1 << prefix; i++) v = v * 256 + this.uint(1);
    if ((prefix === 1 && v < 0x40) || (prefix === 2 && v < 0x4000))
      throw new Error('non-minimal length');
    return v;
  }
  vec() { return this.take(this.varint()); }
  end() { if (this.i !== this.b.length) throw new Error('trailing bytes'); }
}

/* ---------- primitives ---------- */
/* Best effort only: this zeroes our own buffers. JavaScript engines and WebCrypto may keep
 * copies we cannot reach. */
const wipe = (...buffers) => { for (const b of buffers) if (b) b.fill(0); };
const hash = async data => new Uint8Array(await subtle.digest('SHA-256', data));

async function hmac(key, data) {
  const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, data));
}
// HKDF is split by hand: WebCrypto only offers Extract+Expand as one step.
const extract = (salt, ikm) => hmac(salt.length ? salt : new Uint8Array(NH), ikm);
async function expand(prk, info, length) {
  if (length > 255 * NH) throw new RangeError('expand too long');
  const out = new Uint8Array(length);
  let t = empty;
  for (let i = 1, at = 0; at < length; i++, at += NH) {
    const input = concat(t, info, u8(i)), previous = t;
    t = await hmac(prk, input);
    wipe(input, previous);
    out.set(t.subarray(0, length - at), at);
  }
  wipe(t);
  return out;
}

async function aead(mode, key, nonce, aad, data) {
  const k = await subtle.importKey('raw', key, 'AES-GCM', false, [mode]);
  return new Uint8Array(await subtle[mode]({ name: 'AES-GCM', iv: nonce, additionalData: aad }, k, data));
}

// WebCrypto takes raw public keys, but raw private keys need a PKCS#8 wrapper.
const fromHex = h => Uint8Array.from(h.match(/../g) || [], x => parseInt(x, 16));
const PKCS8_X25519 = fromHex('302e020100300506032b656e04220420');
const PKCS8_ED25519 = fromHex('302e020100300506032b657004220420');
async function privateKey(prefix, raw, name, usages, extractable = false) {
  if (raw.length !== 32) throw new Error('private key must be 32 bytes');
  const wrapped = concat(prefix, raw);
  try { return await subtle.importKey('pkcs8', wrapped, { name }, extractable, usages); }
  finally { wipe(wrapped); }
}

async function x25519PublicKey(priv) {
  const k = await privateKey(PKCS8_X25519, priv, 'X25519', ['deriveBits'], true);
  const { x } = await subtle.exportKey('jwk', k);
  return Uint8Array.from(atob(x.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
}
async function dh(priv, pub) {
  const sk = await privateKey(PKCS8_X25519, priv, 'X25519', ['deriveBits']);
  const pk = await subtle.importKey('raw', pub, { name: 'X25519' }, false, []);
  const out = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pk }, sk, 256));
  // RFC 9180 7.1.4: reject the all-zero output (not every engine does it for us)
  if (out.every(b => b === 0)) throw new Error('invalid X25519 public key');
  return out;
}

/* Throws on a low-order public key, which would give an all-zero shared secret with anyone.
 * Any clamped scalar is a multiple of the cofactor, so a fixed one is enough to tell. */
const PROBE = new Uint8Array(32).fill(1);
async function checkPublicKey(pub) {
  try { await dh(PROBE, pub); }
  catch (e) { throw new Error('invalid X25519 public key'); }
}

/* ---------- HPKE, base mode only (RFC 9180) ---------- */
const KEM_ID = concat(utf8('KEM'), u16(0x0020));
const HPKE_ID = concat(utf8('HPKE'), u16(0x0020), u16(0x0001), u16(0x0001));
const labeledExtract = (id, salt, label, ikm) => extract(salt, concat(utf8('HPKE-v1'), id, utf8(label), ikm));
const labeledExpand = (id, prk, label, info, len) =>
  expand(prk, concat(u16(len), utf8('HPKE-v1'), id, utf8(label), info), len);

async function deriveKeyPair(ikm) {
  const prk = await labeledExtract(KEM_ID, empty, 'dkp_prk', ikm);
  const priv = await labeledExpand(KEM_ID, prk, 'sk', empty, 32);
  wipe(prk);
  return { priv, pub: await x25519PublicKey(priv) };
}
async function kemSecret(dhOut, kemContext) {
  const prk = await labeledExtract(KEM_ID, empty, 'eae_prk', dhOut);
  const shared = await labeledExpand(KEM_ID, prk, 'shared_secret', kemContext, NH);
  wipe(prk, dhOut);
  return shared;
}
async function hpkeContext(shared, info) {
  const ctx = concat(u8(0),
    await labeledExtract(HPKE_ID, empty, 'psk_id_hash', empty),
    await labeledExtract(HPKE_ID, empty, 'info_hash', info));
  const secret = await labeledExtract(HPKE_ID, shared, 'secret', empty);
  const out = {
    key: await labeledExpand(HPKE_ID, secret, 'key', ctx, NK),
    nonce: await labeledExpand(HPKE_ID, secret, 'base_nonce', ctx, NN),
  };
  wipe(secret, shared);
  return out;
}
async function hpkeSeal(pub, info, aad, plaintext) {
  const eph = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const kemOutput = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const pk = await subtle.importKey('raw', pub, { name: 'X25519' }, false, []);
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pk }, eph.privateKey, 256));
  if (shared.every(b => b === 0)) throw new Error('invalid X25519 public key');
  const { key, nonce } = await hpkeContext(await kemSecret(shared, concat(kemOutput, pub)), info);
  const ciphertext = await aead('encrypt', key, nonce, aad, plaintext);
  wipe(key, nonce);
  return { kemOutput, ciphertext };
}
async function hpkeOpen(priv, kemOutput, info, aad, ciphertext) {
  const pub = await x25519PublicKey(priv);
  const shared = await kemSecret(await dh(priv, kemOutput), concat(kemOutput, pub));
  const { key, nonce } = await hpkeContext(shared, info);
  try { return await aead('decrypt', key, nonce, aad, ciphertext); }
  finally { wipe(key, nonce); }
}

/* ---------- MLS labelled operations (RFC 9420 section 5) ---------- */
const label = l => vec(utf8('MLS 1.0 ' + l));
const expandWithLabel = (secret, l, context, len) =>
  expand(secret, concat(u16(len), label(l), vec(context)), len);
const deriveSecret = (secret, l) => expandWithLabel(secret, l, empty, NH);
const deriveTreeSecret = (secret, l, generation, len) => expandWithLabel(secret, l, u32(generation), len);
const refHash = (l, value) => hash(concat(vec(utf8(l)), vec(value)));

async function signWithLabel(priv, l, content) {
  const k = await privateKey(PKCS8_ED25519, priv, 'Ed25519', ['sign']);
  return new Uint8Array(await subtle.sign('Ed25519', k, concat(label(l), vec(content))));
}
async function verifyWithLabel(pub, l, content, signature) {
  const k = await subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify']);
  return subtle.verify('Ed25519', k, signature, concat(label(l), vec(content)));
}
const encryptContext = (l, context) => concat(label(l), vec(context));
const encryptWithLabel = (pub, l, context, plaintext) =>
  hpkeSeal(pub, encryptContext(l, context), empty, plaintext);
const decryptWithLabel = (priv, l, context, kemOutput, ciphertext) =>
  hpkeOpen(priv, kemOutput, encryptContext(l, context), empty, ciphertext);

/* ---------- array-based tree math (appendix C) ---------- */
const level = x => { let k = 0; while (Math.floor(x / 2 ** k) % 2 === 1) k++; return k; };
const tree = {
  width: n => n === 0 ? 0 : 2 * (n - 1) + 1,
  root(n) { const w = tree.width(n); let p = 1; while (p * 2 <= w) p *= 2; return p - 1; },
  left(x) { const k = level(x); return k ? x - 2 ** (k - 1) : null; },
  right(x) { const k = level(x); return k ? x + 2 ** (k - 1) : null; },
  parent(x, n) {
    if (x === tree.root(n)) return null;
    const step = 2 ** level(x);
    return Math.floor(x / (step * 2)) % 2 ? x - step : x + step;
  },
  sibling(x, n) {
    const p = tree.parent(x, n);
    if (p === null) return null;
    return x < p ? tree.right(p) : tree.left(p);
  },
};

/* ---------- key schedule (section 8) ---------- */
function encodeGroupContext(g) {
  return concat(u16(1), u16(SUITE), vec(g.groupId), u64(g.epoch),
    vec(g.treeHash), vec(g.confirmedTranscriptHash), vec(g.extensions || empty));
}
async function keySchedule({ initSecret, commitSecret, pskSecret, groupContext }) {
  const prk = await extract(initSecret, commitSecret);
  const joinerSecret = await expandWithLabel(prk, 'joiner', groupContext, NH);
  const member = await extract(joinerSecret, pskSecret || new Uint8Array(NH));
  const epochSecret = await expandWithLabel(member, 'epoch', groupContext, NH);
  const welcomeSecret = await deriveSecret(member, 'welcome');
  const rest = await epochSecrets(epochSecret);
  wipe(prk, member, epochSecret);
  return { joinerSecret, welcomeSecret, ...rest };
}
async function epochSecrets(epochSecret) {
  const names = {
    initSecret: 'init', senderDataSecret: 'sender data', encryptionSecret: 'encryption',
    exporterSecret: 'exporter', externalSecret: 'external', confirmationKey: 'confirm',
    membershipKey: 'membership', resumptionPsk: 'resumption', epochAuthenticator: 'authentication',
  };
  const out = {};
  for (const [name, l] of Object.entries(names)) out[name] = await deriveSecret(epochSecret, l);
  return out;
}
const exportSecret = async (exporterSecret, l, context, len) =>
  expandWithLabel(await deriveSecret(exporterSecret, l), 'exported', await hash(context), len);

/* ---------- secret tree (section 9) ----------
 * Holds one epoch's message keys. A secret is wiped once its successors exist, and each
 * key can be used successfully only once. */
const MAX_SKIP = 1000; // how far ahead, or how many out-of-order keys, per sender
class SecretTree {
  constructor(encryptionSecret, nLeaves) {
    this.n = nLeaves;
    this.nodes = new Map([[tree.root(nLeaves), encryptionSecret.slice()]]);
    this.ratchets = new Map();
    this.queue = Promise.resolve();
  }
  /* Calls fn(key, nonce). The key is consumed only if fn succeeds, so a forged message
   * cannot burn it. Calls run one at a time. */
  use(leaf, type, generation, fn) {
    const run = this.queue.then(() => this._use(leaf, type, generation, fn));
    this.queue = run.then(() => {}, () => {});
    return run;
  }
  wipe() {
    const run = this.queue.then(() => {
      for (const s of this.nodes.values()) wipe(s);
      for (const r of this.ratchets.values()) wipe(r.secret, ...[...r.skipped.values()].flatMap(k => [k.key, k.nonce]));
      this.nodes.clear(); this.ratchets.clear(); this.n = 0;
    });
    this.queue = run;
    return run;
  }
  async _leafRatchets(leaf) {
    const target = leaf * 2;
    let node = [...this.nodes.keys()].find(x => covers(x, target));
    if (node === undefined) throw new Error('secret already deleted');
    while (node !== target) {
      const secret = this.nodes.get(node), l = tree.left(node), r = tree.right(node);
      const left = await expandWithLabel(secret, 'tree', utf8('left'), NH);
      const right = await expandWithLabel(secret, 'tree', utf8('right'), NH);
      this.nodes.set(l, left).set(r, right).delete(node);
      wipe(secret);
      node = target < node ? l : r;
    }
    const secret = this.nodes.get(target);
    for (const type of ['handshake', 'application'])
      this.ratchets.set(leaf + type, { secret: await expandWithLabel(secret, type, empty, NH),
        next: 0, skipped: new Map() });
    this.nodes.delete(target);
    wipe(secret);
  }
  async _use(leaf, type, generation, fn) {
    if (!Number.isInteger(leaf) || leaf < 0 || leaf >= this.n) throw new RangeError('no such leaf');
    if (type !== 'handshake' && type !== 'application') throw new Error('bad ratchet type');
    if (!Number.isInteger(generation) || generation < 0 || generation >= 2 ** 32)
      throw new RangeError('bad generation');
    if (!this.ratchets.has(leaf + type)) await this._leafRatchets(leaf);
    const ratchet = this.ratchets.get(leaf + type);
    if (generation < ratchet.next) {
      const old = ratchet.skipped.get(generation);
      if (!old) throw new Error('message key already used or expired');
      const result = await fn(old.key, old.nonce);
      ratchet.skipped.delete(generation);
      wipe(old.key, old.nonce);
      return result;
    }
    if (generation - ratchet.next > MAX_SKIP) throw new Error('generation too far ahead');
    // work on a copy; commit only if fn succeeds
    const fresh = [];
    let secret = ratchet.secret.slice();
    for (let g = ratchet.next; g <= generation; g++) {
      fresh.push([g, { key: await deriveTreeSecret(secret, 'key', g, NK),
        nonce: await deriveTreeSecret(secret, 'nonce', g, NN) }]);
      const previous = secret;
      secret = await deriveTreeSecret(secret, 'secret', g, NH);
      wipe(previous);
    }
    const [, wanted] = fresh.pop();
    let result;
    try { result = await fn(wanted.key, wanted.nonce); }
    catch (e) {
      wipe(secret, wanted.key, wanted.nonce, ...fresh.flatMap(([, k]) => [k.key, k.nonce]));
      throw e;
    }
    wipe(ratchet.secret, wanted.key, wanted.nonce);
    ratchet.secret = secret;
    ratchet.next = generation + 1;
    for (const [g, k] of fresh) ratchet.skipped.set(g, k);
    for (const [g, k] of ratchet.skipped) { // oldest first
      if (ratchet.skipped.size <= MAX_SKIP) break;
      wipe(k.key, k.nonce);
      ratchet.skipped.delete(g);
    }
    return result;
  }
}
async function senderDataKey(senderDataSecret, ciphertext) {
  const sample = ciphertext.subarray(0, NH);
  return {
    key: await expandWithLabel(senderDataSecret, 'key', sample, NK),
    nonce: await expandWithLabel(senderDataSecret, 'nonce', sample, NN),
  };
}

/* ---------- message structs ----------
 * A codec is { write(value) -> bytes, read(Reader) -> value }. Decoded bytes are copies. */
const codec = (write, read) => ({ write, read });
const int = size => codec(v => uint(v, size), r => r.uint(size));
const U8 = int(1), U16 = int(2), U32 = int(4);
const U64 = codec(u64, r => r.take(8).reduce((v, x) => (v << 8n) | BigInt(x), 0n)); // BigInt
const BYTES = codec(vec, r => new Uint8Array(r.vec()));
const list = item => codec(
  values => vec(concat(...values.map(item.write))),
  r => {
    const inner = new Reader(r.vec()), out = [];
    while (inner.i < inner.b.length) out.push(item.read(inner));
    return out;
  });
const optional = item => codec(
  v => v == null ? u8(0) : concat(u8(1), item.write(v)),
  r => {
    const present = r.uint(1);
    if (present > 1) throw new Error('bad optional marker');
    return present ? item.read(r) : null;
  });
// fields are [name, codec] pairs, in wire order
const struct = (...fields) => codec(
  v => concat(...fields.map(([name, c]) => c.write(v[name]))),
  r => {
    const out = {};
    for (const [name, c] of fields) out[name] = c.read(r);
    return out;
  });
// a tag followed by fields that depend on it; the tag lands in out[key]
const select = (key, tag, cases) => {
  const pick = t => {
    if (!Object.prototype.hasOwnProperty.call(cases, t)) throw new Error('unsupported ' + key + ': ' + t);
    return cases[t];
  };
  return codec(
    v => concat(tag.write(v[key]), pick(v[key]).write(v)),
    r => { const t = tag.read(r); return { [key]: t, ...pick(t).read(r) }; });
};
const join = (...parts) => codec(
  v => concat(...parts.map(p => p.write(v))),
  r => Object.assign({}, ...parts.map(p => p.read(r))));

const Extension = struct(['extensionType', U16], ['extensionData', BYTES]);
const Extensions = list(Extension);
const Credential = select('credentialType', U16, {
  1: struct(['identity', BYTES]),                                  // basic
  2: struct(['certificates', list(BYTES)]),                        // x509
});
const Capabilities = struct(['versions', list(U16)], ['cipherSuites', list(U16)],
  ['extensions', list(U16)], ['proposals', list(U16)], ['credentials', list(U16)]);
const leafFields = [['encryptionKey', BYTES], ['signatureKey', BYTES], ['credential', Credential],
  ['capabilities', Capabilities]];
const LeafSource = select('leafNodeSource', U8, {
  1: struct(['notBefore', U64], ['notAfter', U64]),                // key_package
  2: struct(),                                                     // update
  3: struct(['parentHash', BYTES]),                                // commit
});
const LeafNodeContent = join(struct(...leafFields), LeafSource, struct(['extensions', Extensions]));
const LeafNode = join(LeafNodeContent, struct(['signature', BYTES]));

const keyPackageFields = [['version', U16], ['cipherSuite', U16], ['initKey', BYTES],
  ['leafNode', LeafNode], ['extensions', Extensions]];
const KeyPackageContent = struct(...keyPackageFields);
const KeyPackage = struct(...keyPackageFields, ['signature', BYTES]);

const ParentNode = struct(['encryptionKey', BYTES], ['parentHash', BYTES], ['unmergedLeaves', list(U32)]);
const Node = select('nodeType', U8, {
  1: struct(['leafNode', LeafNode]),
  2: struct(['parentNode', ParentNode]),
});
const RatchetTree = list(optional(Node));

const PreSharedKeyID = join(
  select('pskType', U8, {
    1: struct(['pskId', BYTES]),
    2: struct(['usage', U8], ['pskGroupId', BYTES], ['pskEpoch', U64]),
  }),
  struct(['pskNonce', BYTES]));

const Add = struct(['keyPackage', KeyPackage]);
const Update = struct(['leafNode', LeafNode]);
const Remove = struct(['removed', U32]);
const PreSharedKey = struct(['psk', PreSharedKeyID]);
const ReInit = struct(['groupId', BYTES], ['version', U16], ['cipherSuite', U16], ['extensions', Extensions]);
const ExternalInit = struct(['kemOutput', BYTES]);
const GroupContextExtensions = struct(['extensions', Extensions]);
const Proposal = select('proposalType', U16, {
  1: Add, 2: Update, 3: Remove, 4: PreSharedKey, 5: ReInit, 6: ExternalInit, 7: GroupContextExtensions,
});
const ProposalOrRef = select('type', U8, {
  1: struct(['proposal', Proposal]),
  2: struct(['reference', BYTES]),
});
const HPKECiphertext = struct(['kemOutput', BYTES], ['ciphertext', BYTES]);
const UpdatePathNode = struct(['encryptionKey', BYTES], ['encryptedPathSecret', list(HPKECiphertext)]);
const UpdatePath = struct(['leafNode', LeafNode], ['nodes', list(UpdatePathNode)]);
const Commit = struct(['proposals', list(ProposalOrRef)], ['path', optional(UpdatePath)]);

const GroupContext = struct(['version', U16], ['cipherSuite', U16], ['groupId', BYTES], ['epoch', U64],
  ['treeHash', BYTES], ['confirmedTranscriptHash', BYTES], ['extensions', Extensions]);
const groupInfoFields = [['groupContext', GroupContext], ['extensions', Extensions],
  ['confirmationTag', BYTES], ['signer', U32]];
const GroupInfoContent = struct(...groupInfoFields);
const GroupInfo = struct(...groupInfoFields, ['signature', BYTES]);
const GroupSecrets = struct(['joinerSecret', BYTES],
  ['pathSecret', optional(struct(['pathSecret', BYTES]))], ['psks', list(PreSharedKeyID)]);
const EncryptedGroupSecrets = struct(['newMember', BYTES], ['encryptedGroupSecrets', HPKECiphertext]);
const Welcome = struct(['cipherSuite', U16], ['secrets', list(EncryptedGroupSecrets)],
  ['encryptedGroupInfo', BYTES]);

const Sender = select('senderType', U8, {
  1: struct(['leafIndex', U32]),
  2: struct(['senderIndex', U32]),
  3: struct(),                                                     // new_member_proposal
  4: struct(),                                                     // new_member_commit
});
const FramedContent = join(
  struct(['groupId', BYTES], ['epoch', U64], ['sender', Sender], ['authenticatedData', BYTES]),
  select('contentType', U8, {
    1: struct(['applicationData', BYTES]),
    2: struct(['proposal', Proposal]),
    3: struct(['commit', Commit]),
  }));
// which trailing fields exist depends on the content, so this one is written by hand
const PublicMessage = codec(
  m => concat(FramedContent.write(m.content), vec(m.signature),
    m.content.contentType === 3 ? vec(m.confirmationTag) : empty,
    m.content.sender.senderType === 1 ? vec(m.membershipTag) : empty),
  r => {
    const content = FramedContent.read(r), m = { content, signature: BYTES.read(r) };
    if (content.contentType === 3) m.confirmationTag = BYTES.read(r);
    if (content.sender.senderType === 1) m.membershipTag = BYTES.read(r);
    return m;
  });
const PrivateMessage = struct(['groupId', BYTES], ['epoch', U64], ['contentType', U8],
  ['authenticatedData', BYTES], ['encryptedSenderData', BYTES], ['ciphertext', BYTES]);
const MLSMessage = join(
  struct(['version', U16]),
  select('wireFormat', U16, {
    1: struct(['publicMessage', PublicMessage]),
    2: struct(['privateMessage', PrivateMessage]),
    3: struct(['welcome', Welcome]),
    4: struct(['groupInfo', GroupInfo]),
    5: struct(['keyPackage', KeyPackage]),
  }));

const codecs = {
  Proposal, UpdatePath, MLSMessage, KeyPackage, LeafNode, RatchetTree, GroupSecrets, Add, Update, Remove, PreSharedKey,
  ReInit, ExternalInit, GroupContextExtensions, Commit, GroupContext, GroupInfo, Welcome,
};
function decode(c, bytes) {
  const r = new Reader(bytes), value = c.read(r);
  r.end();
  return value;
}

/* ---------- key packages (section 10) ---------- */
async function generateKeys(name, usages) {
  const pair = await subtle.generateKey({ name }, true, usages);
  const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey));
  const priv = pkcs8.slice(-32);
  wipe(pkcs8);
  return { pub: new Uint8Array(await subtle.exportKey('raw', pair.publicKey)), priv };
}
const SECRETS_FORMAT = 1;
const KeyPackageSecrets = struct(['format', U8], ['initPriv', BYTES], ['encryptionPriv', BYTES],
  ['signaturePriv', BYTES], ['keyPackage', BYTES]);

/* ---------- storage: everything written out is encrypted under the caller's 32-byte key ---------- */
const toBase64 = bytes => btoa(Array.from(bytes, b => String.fromCharCode(b)).join(''));
const fromBase64 = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
// JSON that keeps bytes, bigints, Maps and undefined; no object in our state has a '$' key
const pack = value => {
  if (value === undefined) return { $u: 0 };
  if (typeof value === 'bigint') return { $n: value.toString() };
  if (value === null || typeof value !== 'object') return value;
  if (value instanceof Uint8Array) return { $b: toBase64(value) };
  if (value instanceof Map) return { $m: [...value].map(pack) };
  if (Array.isArray(value)) return Array.from(value, pack); // Array.from visits holes too
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, pack(v)]));
};
const unpack = value => {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(unpack);
  if ('$u' in value) return undefined;
  if ('$n' in value) return BigInt(value.$n);
  if ('$b' in value) return fromBase64(value.$b);
  if ('$m' in value) return new Map(value.$m.map(unpack));
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, unpack(v)]));
};
function checkStorageKey(key) {
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new TypeError('storage key must be 32 bytes');
}
// the kind is authenticated, so one sort of blob can't be loaded as another
async function sealBytes(kind, key, plain) {
  checkStorageKey(key);
  const nonce = crypto.getRandomValues(new Uint8Array(NN));
  const sealed = await aead('encrypt', key, nonce, utf8('mls.js v1 ' + kind), plain);
  wipe(plain);
  return concat(nonce, sealed);
}
async function seal(kind, key, text) { return sealBytes(kind, key, utf8(text)); }
async function unsealBytes(kind, key, blob) {
  checkStorageKey(key);
  let plain;
  try { plain = await aead('decrypt', key, blob.slice(0, NN), utf8('mls.js v1 ' + kind), blob.slice(NN)); }
  catch (e) { throw new Error('wrong storage key, or not a saved ' + kind); }
  return plain;
}
async function unseal(kind, key, blob) {
  const plain = await unsealBytes(kind, key, blob);
  const value = unpack(JSON.parse(new TextDecoder().decode(plain)));
  wipe(plain);
  return value;
}

/* ---------- long-term identity ---------- */
class Identity {
  constructor({ identity, signatureKey, signaturePriv }) {
    Object.assign(this, { identity, signatureKey, signaturePriv });
  }
  async save(key) {
    checkStorageKey(key);
    return seal('identity', key, JSON.stringify(pack({ ...this })));
  }
}
async function createIdentity(name) {
  if (typeof name === 'string') name = utf8(name);
  if (!(name instanceof Uint8Array)) throw new TypeError('identity must be a string or bytes');
  const { pub, priv } = await generateKeys('Ed25519', ['sign', 'verify']);
  return new Identity({ identity: name.slice(), signatureKey: pub, signaturePriv: priv });
}
const loadIdentity = async (blob, key) => new Identity(await unseal('identity', key, blob));

// consumes (wipes) the private keys it is given
async function sealSecrets(fields, storageKey) {
  const plain = KeyPackageSecrets.write({ format: SECRETS_FORMAT, ...fields });
  const sealed = await sealBytes('key package secrets', storageKey, plain);
  wipe(plain);
  return sealed;
}

/* who: an Identity, or a string or bytes for a throwaway one. Resolves to two blobs:
 *   keyPackage - public; give it to whoever will add you. Use it once.
 *   secrets    - private keys, encrypted under storageKey; keep until you have joined. */
async function createKeyPackage(who, storageKey, { lifetimeSeconds = 90 * 86400 } = {}) {
  checkStorageKey(storageKey);
  const { identity, signatureKey, signaturePriv } =
    who instanceof Identity ? who : await createIdentity(who);
  const signature = { pub: signatureKey, priv: signaturePriv };
  const encryption = await generateKeys('X25519', ['deriveBits']);
  const init = await generateKeys('X25519', ['deriveBits']);
  const now = Math.floor(Date.now() / 1000);
  const leafNode = {
    encryptionKey: encryption.pub, signatureKey: signature.pub,
    credential: { credentialType: 1, identity },
    capabilities: { versions: [1], cipherSuites: [SUITE], extensions: [], proposals: [], credentials: [1] },
    leafNodeSource: 1, notBefore: BigInt(now - 3600), notAfter: BigInt(now + lifetimeSeconds),
    extensions: [],
  };
  leafNode.signature = await signWithLabel(signature.priv, 'LeafNodeTBS', LeafNodeContent.write(leafNode));
  const kp = { version: 1, cipherSuite: SUITE, initKey: init.pub, leafNode, extensions: [] };
  kp.signature = await signWithLabel(signature.priv, 'KeyPackageTBS', KeyPackageContent.write(kp));
  const keyPackage = MLSMessage.write({ version: 1, wireFormat: 5, keyPackage: kp });
  const secrets = await sealSecrets({ initPriv: init.priv, encryptionPriv: encryption.priv,
    signaturePriv: signature.priv, keyPackage }, storageKey);
  return { keyPackage, secrets };
}

/* Checks a received key package and returns it decoded. It does NOT tell you that
 * the identity is who it claims to be: that is your application's job. */
async function readKeyPackage(bytes, { now = Math.floor(Date.now() / 1000) } = {}) {
  const msg = decode(MLSMessage, bytes);
  const fail = why => { throw new Error('invalid key package: ' + why); };
  if (msg.version !== 1 || msg.wireFormat !== 5) fail('not an MLS 1.0 key package');
  return checkKeyPackage(msg.keyPackage, now);
}
// at most one extension of each type in any list (13.4)
const repeatsType = extensions => new Set(extensions.map(e => e.extensionType)).size !== extensions.length;

// what a leaf must satisfy on its own, however it reaches the tree (7.3)
function checkLeaf(leaf) {
  const fail = why => { throw new Error('invalid leaf node: ' + why); };
  const caps = leaf.capabilities;
  if (!caps.versions.includes(1) || !caps.cipherSuites.includes(SUITE) ||
      !caps.credentials.includes(leaf.credential.credentialType)) fail('capabilities do not match');
  const extTypes = leaf.extensions.map(e => e.extensionType);
  if (new Set(extTypes).size !== extTypes.length ||
      extTypes.some(t => t > 5 && !caps.extensions.includes(t))) fail('bad leaf extensions');
}

// what the leaves must satisfy together and with the group's extensions
function checkCapabilities(t, extensions) {
  const fail = why => { throw new Error('invalid group: ' + why); };
  const members = t.filter((node, x) => node && x % 2 === 0).map(node => node.leafNode);
  const required = extensions.find(e => e.extensionType === 3);
  const need = required ? decode(RequiredCapabilities, required.extensionData)
    : { extensions: [], proposals: [], credentials: [] };
  const credentials = new Set([...need.credentials, ...members.map(m => m.credential.credentialType)]);
  const wantedExtensions = [...need.extensions, ...extensions.map(e => e.extensionType)].filter(x => x > 5);
  for (const { capabilities } of members) {
    if (![...credentials].every(c => capabilities.credentials.includes(c))) fail('unsupported credential type');
    if (!wantedExtensions.every(x => capabilities.extensions.includes(x))) fail('unsupported extension');
    if (!need.proposals.every(p => p <= 7 || capabilities.proposals.includes(p))) fail('unsupported proposal type');
  }
}

async function checkKeyPackage(kp, now) {
  const fail = why => { throw new Error('invalid key package: ' + why); };
  const leaf = kp.leafNode, caps = leaf.capabilities;
  if (kp.version !== 1 || kp.cipherSuite !== SUITE) fail('unsupported version or ciphersuite');
  if (leaf.leafNodeSource !== 1) fail('wrong leaf node source');
  if (BigInt(now) < leaf.notBefore || BigInt(now) > leaf.notAfter) fail('outside its lifetime');
  if (kp.initKey.length !== 32 || leaf.encryptionKey.length !== 32) fail('bad public key length');
  if (equal(kp.initKey, leaf.encryptionKey)) fail('init key reuses encryption key');
  await checkPublicKey(kp.initKey);
  await checkPublicKey(leaf.encryptionKey);
  checkLeaf(leaf);
  if (repeatsType(kp.extensions) ||
      kp.extensions.some(e => e.extensionType > 5 && !caps.extensions.includes(e.extensionType)))
    fail('bad key package extensions');
  if (!await verifyWithLabel(leaf.signatureKey, 'LeafNodeTBS', LeafNodeContent.write(leaf), leaf.signature))
    fail('bad leaf signature');
  if (!await verifyWithLabel(leaf.signatureKey, 'KeyPackageTBS', KeyPackageContent.write(kp), kp.signature))
    fail('bad signature');
  return kp;
}

/* ---------- ratchet tree (sections 4 and 7) ----------
 * In memory: an array of 2^d*2-1 slots, each null (blank) or a Node. Leaf i sits at index 2i.
 * Nothing here mutates its input. */
const leafCount = t => (t.length + 1) / 2;
const isLeafIndex = x => x % 2 === 0;
const publicKeyOf = node => node.nodeType === 1 ? node.leafNode.encryptionKey : node.parentNode.encryptionKey;
const parentHashOf = node => node.nodeType === 2 ? node.parentNode.parentHash
  : node.leafNode.leafNodeSource === 3 ? node.leafNode.parentHash : null;
const covers = (x, y) => Math.abs(x - y) < 2 ** level(x); // is y in the subtree of x?

function directPath(x, n) {
  const out = [];
  for (let p = tree.parent(x, n); p !== null; p = tree.parent(p, n)) out.push(p);
  return out;
}
function resolution(t, x) {
  const node = t[x];
  if (node) return node.nodeType === 2 ? [x, ...node.parentNode.unmergedLeaves.map(i => i * 2)] : [x];
  if (isLeafIndex(x)) return [];
  return [...resolution(t, tree.left(x)), ...resolution(t, tree.right(x))];
}
// direct path of a leaf, minus nodes whose other child has nobody under it
function filteredDirectPath(t, leaf) {
  const out = [];
  let child = leaf * 2;
  for (const node of directPath(child, leafCount(t))) {
    const copath = child < node ? tree.right(node) : tree.left(node);
    if (resolution(t, copath).length) out.push({ node, copath });
    child = node;
  }
  return out;
}

async function treeHash(t, x = tree.root(leafCount(t)), exclude = new Set()) {
  let node = t[x];
  if (isLeafIndex(x)) {
    if (exclude.has(x / 2)) node = null;
    return hash(concat(u8(1), u32(x / 2), optional(LeafNode).write(node && node.leafNode)));
  }
  let parent = node && node.parentNode;
  if (parent && exclude.size)
    parent = { ...parent, unmergedLeaves: parent.unmergedLeaves.filter(i => !exclude.has(i)) };
  return hash(concat(u8(2), optional(ParentNode).write(parent),
    vec(await treeHash(t, tree.left(x), exclude)), vec(await treeHash(t, tree.right(x), exclude))));
}
// the parent_hash that a child of p must carry, where `sibling` is p's other child
async function parentHash(t, p, sibling) {
  const { encryptionKey, parentHash: above, unmergedLeaves } = t[p].parentNode;
  return hash(concat(vec(encryptionKey), vec(above),
    vec(await treeHash(t, sibling, new Set(unmergedLeaves)))));
}

function encodeRatchetTree(t) {
  let end = t.length;
  while (end && !t[end - 1]) end--;
  return RatchetTree.write(t.slice(0, end));
}
function decodeRatchetTree(bytes) {
  const nodes = decode(RatchetTree, bytes);
  if (!nodes.length || !nodes[nodes.length - 1]) throw new Error('invalid tree: empty or trailing blank');
  let width = 1;
  while (width < nodes.length) width = width * 2 + 1;
  while (nodes.length < width) nodes.push(null);
  nodes.forEach((node, x) => {
    if (node && node.nodeType !== (isLeafIndex(x) ? 1 : 2)) throw new Error('invalid tree: node in wrong place');
  });
  return nodes;
}

const leafTBS = (leafNode, groupId, leafIndex) => leafNode.leafNodeSource === 1
  ? LeafNodeContent.write(leafNode)
  : concat(LeafNodeContent.write(leafNode), vec(groupId), u32(leafIndex));

/* Structural checks a new member runs on a tree (12.4.3.1). The caller still has to check
 * the tree hash against GroupInfo, and capabilities, lifetimes and credentials. */
async function validateTree(t, groupId) {
  const fail = why => { throw new Error('invalid tree: ' + why); };
  const n = leafCount(t), encryptionKeys = new Set(), signatureKeys = new Set();
  const unique = (set, key) => {
    const s = key.join();
    if (set.has(s)) fail('duplicate key');
    set.add(s);
  };
  for (let x = 0; x < t.length; x++) {
    const node = t[x];
    if (!node) continue;
    unique(encryptionKeys, publicKeyOf(node));
    await checkPublicKey(publicKeyOf(node));
    if (node.nodeType === 1) {
      const leaf = node.leafNode;
      checkLeaf(leaf);
      unique(signatureKeys, leaf.signatureKey);
      if (!await verifyWithLabel(leaf.signatureKey, 'LeafNodeTBS', leafTBS(leaf, groupId, x / 2), leaf.signature))
        fail('bad leaf signature at leaf ' + x / 2);
      continue;
    }
    const unmerged = node.parentNode.unmergedLeaves;
    unmerged.forEach((leaf, i) => {
      if ((i && unmerged[i - 1] >= leaf) || !covers(x, leaf * 2) || !t[leaf * 2]) fail('bad unmerged leaf');
      for (const between of directPath(leaf * 2, n)) {
        if (between === x) break;
        if (t[between] && !t[between].parentNode.unmergedLeaves.includes(leaf)) fail('unmerged leaf skipped');
      }
    });
    // parent hash validity (7.9.2): some node below must chain up to this one
    let chained = false;
    for (const [child, sibling] of [[tree.left(x), tree.right(x)], [tree.right(x), tree.left(x)]]) {
      const expected = await parentHash(t, x, sibling);
      const res = resolution(t, child);
      for (const d of res) {
        const actual = parentHashOf(t[d]);
        const rest = res.filter(y => y !== d);
        const added = unmerged.map(i => i * 2).filter(y => covers(child, y));
        if (actual && equal(actual, expected) && rest.length === added.length &&
            rest.every(y => added.includes(y))) chained = true;
      }
    }
    if (!chained) fail('parent hash mismatch at node ' + x);
  }
}

/* ---------- tree changes made by proposals (section 7) ---------- */
function blankPath(t, leaf) {
  for (const x of directPath(leaf * 2, leafCount(t))) t[x] = null;
}
function checkMember(t, leaf) {
  if (!Number.isInteger(leaf) || leaf < 0 || leaf * 2 >= t.length || !t[leaf * 2])
    throw new Error('no member at leaf ' + leaf);
}
function addLeaf(t, leafNode) {
  let out = t.slice(), index = 0;
  while (index * 2 < out.length && out[index * 2]) index++;
  if (index * 2 >= out.length) out = out.concat(new Array(out.length + 1).fill(null)); // double it
  for (const x of directPath(index * 2, leafCount(out))) {
    if (!out[x]) continue;
    const p = out[x].parentNode;
    out[x] = { nodeType: 2, parentNode: { ...p, unmergedLeaves: [...p.unmergedLeaves, index].sort((a, b) => a - b) } };
  }
  out[index * 2] = { nodeType: 1, leafNode };
  return { tree: out, index };
}
function updateLeaf(t, leaf, leafNode) {
  checkMember(t, leaf);
  const out = t.slice();
  blankPath(out, leaf);
  out[leaf * 2] = { nodeType: 1, leafNode };
  return out;
}
function removeLeaf(t, leaf) {
  checkMember(t, leaf);
  let out = t.slice();
  blankPath(out, leaf);
  out[leaf * 2] = null;
  // shrink while the whole right half has no members
  while (out.length > 1 && out.slice((out.length + 1) / 2).every((node, i) => i % 2 || !node))
    out = out.slice(0, (out.length - 1) / 2);
  return out;
}

/* ---------- TreeKEM (sections 7.4 to 7.6) ----------
 * `privateKeys` is a Map from node index to X25519 private key: what one member knows. */
async function nodeKeys(pathSecret) {
  const nodeSecret = await deriveSecret(pathSecret, 'node');
  try { return await deriveKeyPair(nodeSecret); } finally { wipe(nodeSecret); }
}

// writes the new public keys and parent hashes into a copy of the tree
async function applyPath(t, sender, publicKeys) {
  const path = filteredDirectPath(t, sender), out = t.slice();
  blankPath(out, sender);
  let above = empty; // the root's parent_hash
  for (let i = path.length - 1; i >= 0; i--) {
    out[path[i].node] = { nodeType: 2,
      parentNode: { encryptionKey: publicKeys[i], parentHash: above, unmergedLeaves: [] } };
    above = await parentHash(out, path[i].node, path[i].copath);
  }
  return { tree: out, path, leafParentHash: above };
}
function checkFresh(t, keys) {
  const seen = new Set(t.filter(Boolean).map(node => publicKeyOf(node).join()));
  for (const key of keys) {
    if (seen.has(key.join())) throw new Error('invalid update path: reused public key');
    seen.add(key.join());
  }
}
async function contextFor(groupContext, newTree) {
  return GroupContext.write({ version: 1, cipherSuite: SUITE, extensions: [], ...groupContext,
    treeHash: await treeHash(newTree) });
}

/* groupContext: { groupId, epoch, confirmedTranscriptHash, extensions }.
 * addedLeaves: leaves added by this same commit; they learn secrets from Welcome instead. */
async function createUpdatePath({ tree: t, sender, signaturePriv, groupContext, addedLeaves = [] }) {
  checkMember(t, sender);
  const path = filteredDirectPath(t, sender), secrets = [], keys = [];
  let secret = crypto.getRandomValues(new Uint8Array(NH));
  for (let i = 0; i < path.length; i++) {
    secrets.push(secret);
    keys.push(await nodeKeys(secret));
    secret = await deriveSecret(secret, 'path');
  }
  // after the loop `secret` is one step past the last path secret
  const commitSecret = secret;
  const applied = await applyPath(t, sender, keys.map(k => k.pub));
  const leafKeys = await generateKeys('X25519', ['deriveBits']);
  const { notBefore, notAfter, signature, ...old } = t[sender * 2].leafNode;
  const leafNode = { ...old, encryptionKey: leafKeys.pub, leafNodeSource: 3, parentHash: applied.leafParentHash };
  leafNode.signature = await signWithLabel(signaturePriv, 'LeafNodeTBS', leafTBS(leafNode, groupContext.groupId, sender));
  applied.tree[sender * 2] = { nodeType: 1, leafNode };

  const context = await contextFor(groupContext, applied.tree);
  const added = new Set(addedLeaves.map(i => i * 2));
  const nodes = [];
  for (let i = 0; i < path.length; i++) {
    const encryptedPathSecret = [];
    for (const x of resolution(t, path[i].copath).filter(x => !added.has(x)))
      encryptedPathSecret.push(await encryptWithLabel(publicKeyOf(t[x]), 'UpdatePathNode', context, secrets[i]));
    nodes.push({ encryptionKey: keys[i].pub, encryptedPathSecret });
  }
  const privateKeys = new Map([[sender * 2, leafKeys.priv], ...path.map((p, i) => [p.node, keys[i].priv])]);
  return { updatePath: { leafNode, nodes }, tree: applied.tree, privateKeys, commitSecret,
    pathSecrets: new Map(path.map((p, i) => [p.node, secrets[i]])) };
}

// verifies a received UpdatePath and merges its public half
async function mergeUpdatePath(t, sender, updatePath, groupId) {
  const fail = why => { throw new Error('invalid update path: ' + why); };
  checkMember(t, sender);
  const { leafNode, nodes } = updatePath;
  if (nodes.length !== filteredDirectPath(t, sender).length) fail('wrong length');
  if (leafNode.leafNodeSource !== 3) fail('wrong leaf node source');
  checkLeaf(leafNode);
  if (!await verifyWithLabel(leafNode.signatureKey, 'LeafNodeTBS', leafTBS(leafNode, groupId, sender), leafNode.signature))
    fail('bad leaf signature');
  const newKeys = [leafNode.encryptionKey, ...nodes.map(node => node.encryptionKey)];
  if (newKeys.some(k => k.length !== 32)) fail('bad public key length');
  checkFresh(t, newKeys);
  for (const key of newKeys) await checkPublicKey(key);
  if (t.some((node, x) => node && x % 2 === 0 && x !== sender * 2 &&
      equal(node.leafNode.signatureKey, leafNode.signatureKey))) fail('signature key in use');
  const applied = await applyPath(t, sender, nodes.map(node => node.encryptionKey));
  if (!equal(applied.leafParentHash, leafNode.parentHash)) fail('parent hash mismatch');
  applied.tree[sender * 2] = { nodeType: 1, leafNode };
  return applied;
}

async function processUpdatePath({ tree: t, sender, receiver, updatePath, privateKeys,
  groupContext, addedLeaves = [] }) {
  checkMember(t, receiver);
  if (receiver === sender) throw new Error('cannot process your own update path');
  const { tree: newTree, path } = await mergeUpdatePath(t, sender, updatePath, groupContext.groupId);
  // the lowest node on the sender's path that is also above us
  const at = path.findIndex(p => covers(p.node, receiver * 2));
  if (at < 0) throw new Error('receiver is not under the update path');
  const added = new Set(addedLeaves.map(i => i * 2));
  const recipients = path.map(p => resolution(t, p.copath).filter(x => !added.has(x)));
  if (recipients.some((r, i) => updatePath.nodes[i].encryptedPathSecret.length !== r.length))
    throw new Error('invalid update path: wrong ciphertext count');
  const targets = recipients[at], ciphertexts = updatePath.nodes[at].encryptedPathSecret;
  const mine = targets.findIndex(x => privateKeys.has(x));
  if (mine < 0) throw new Error('no private key for this update path');
  const pathSecret = await decryptWithLabel(privateKeys.get(targets[mine]), 'UpdatePathNode',
    await contextFor(groupContext, newTree), ciphertexts[mine].kemOutput, ciphertexts[mine].ciphertext);

  // forget keys for nodes the commit replaced, then learn the new ones
  const replaced = new Set(directPath(sender * 2, leafCount(t)));
  const known = new Map([...privateKeys].filter(([x]) => !replaced.has(x)));
  let secret = pathSecret;
  for (let i = at; i < path.length; i++) {
    const pair = await nodeKeys(secret);
    if (!equal(pair.pub, updatePath.nodes[i].encryptionKey))
      throw new Error('invalid update path: public key does not match path secret');
    known.set(path[i].node, pair.priv);
    const previous = secret;
    secret = await deriveSecret(secret, 'path');
    if (previous !== pathSecret) wipe(previous);
  }
  return { tree: newTree, privateKeys: known, pathSecret, commitSecret: secret };
}

/* ---------- which proposals a commit may carry (sections 12.1 to 12.4) ----------
 * items: [{ proposal, sender }], sender being a member's leaf index; by-reference proposals
 * already resolved. External commits and external senders are not supported yet: rejected.
 * The application must still approve credentials and decide who may remove whom. */
const RequiredCapabilities = struct(['extensions', list(U16)], ['proposals', list(U16)],
  ['credentials', list(U16)]);

async function applyProposals({ tree: t, items, committer, groupId, extensions = [],
  now = Math.floor(Date.now() / 1000) }) {
  const fail = why => { throw new Error('invalid commit: ' + why); };
  checkMember(t, committer);
  const touched = new Set(), psks = new Set(), of = type => items.filter(i => i.proposal.proposalType === type);
  for (const { proposal, sender } of items) {
    checkMember(t, sender);
    switch (proposal.proposalType) {
      case 1: await checkKeyPackage(proposal.keyPackage, now); break;
      case 2: {
        const leaf = proposal.leafNode;
        if (sender === committer) fail('committer sent an Update');
        if (leaf.leafNodeSource !== 2) fail('Update has wrong leaf node source');
        checkLeaf(leaf);
        if (leaf.encryptionKey.length !== 32 || equal(leaf.encryptionKey, t[sender * 2].leafNode.encryptionKey))
          fail('Update must bring a new encryption key');
        await checkPublicKey(leaf.encryptionKey);
        if (!await verifyWithLabel(leaf.signatureKey, 'LeafNodeTBS', leafTBS(leaf, groupId, sender), leaf.signature))
          fail('bad Update signature');
        break;
      }
      case 3:
        checkMember(t, proposal.removed);
        if (proposal.removed === committer) fail('committer removes itself');
        break;
      case 4: {
        const psk = proposal.psk;
        if (psk.pskNonce.length !== NH) fail('bad PSK nonce');
        if (psk.pskType === 2 && psk.usage !== 1) fail('wrong resumption PSK usage');
        const id = PreSharedKeyID.write({ ...psk, pskNonce: empty }).join();
        if (psks.has(id)) fail('duplicate PSK');
        psks.add(id);
        break;
      }
      case 5:
        if (items.length !== 1) fail('ReInit must be alone');
        if (proposal.version < 1) fail('ReInit lowers the version');
        break;
      case 7: break;
      default: fail('proposal type not allowed here');
    }
    if (proposal.proposalType === 2 || proposal.proposalType === 3) {
      const leaf = proposal.proposalType === 2 ? sender : proposal.removed;
      if (touched.has(leaf)) fail('two proposals for one member');
      touched.add(leaf);
    }
  }
  if (of(7).length > 1) fail('two GroupContextExtensions');
  const newExtensions = of(7).length ? of(7)[0].proposal.extensions : extensions;
  const extensionTypes = newExtensions.map(e => e.extensionType);
  if (new Set(extensionTypes).size !== extensionTypes.length) fail('duplicate group extension');

  // apply in the required order: updates, removes, adds
  let out = t;
  for (const { proposal, sender } of of(2)) out = updateLeaf(out, sender, proposal.leafNode);
  for (const { proposal } of of(3)) out = removeLeaf(out, proposal.removed);
  const addedLeaves = [];
  for (const { proposal } of of(1)) {
    const added = addLeaf(out, proposal.keyPackage.leafNode);
    out = added.tree;
    addedLeaves.push(added.index);
  }

  // the resulting group must still be coherent
  const members = out.filter((node, x) => node && x % 2 === 0).map(node => node.leafNode);
  const signatureKeys = new Set(members.map(m => m.signatureKey.join()));
  if (signatureKeys.size !== members.length) fail('same client twice');
  const encryptionKeys = out.filter(Boolean).map(node => publicKeyOf(node).join());
  if (new Set(encryptionKeys).size !== encryptionKeys.length) fail('duplicate encryption key');
  checkCapabilities(out, newExtensions);

  return { tree: out, addedLeaves, extensions: newExtensions, psks: of(4).map(i => i.proposal.psk),
    reinit: of(5).length ? of(5)[0].proposal : null,
    pathRequired: !items.length || items.some(i => [2, 3, 6, 7].includes(i.proposal.proposalType)) };
}

/* ---------- groups ---------- */
const sameBytes = (a, b) => { // no early exit, for MACs
  let diff = a.length ^ b.length;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
};
const zeros = () => new Uint8Array(NH);
const refOfKeyPackage = kp => refHash('MLS 1.0 KeyPackage Reference', KeyPackage.write(kp));

// psks: [{ id: PreSharedKeyID, secret }] in the order the proposals were committed (8.4)
async function pskSecretFrom(psks) {
  let out = zeros();
  for (let i = 0; i < psks.length; i++) {
    const extracted = await extract(zeros(), psks[i].secret);
    const input = await expandWithLabel(extracted, 'derived psk',
      concat(PreSharedKeyID.write(psks[i].id), u16(i), u16(psks.length)), NH);
    out = await extract(input, out);
    wipe(extracted, input);
  }
  return out;
}
async function findPsks(ids, external, group) {
  return ids.map(id => {
    let secret;
    if (id.pskType === 1) {
      const found = external.find(p => equal(p.id, id.pskId));
      secret = found && found.secret;
    } else if (group && equal(group.context.groupId, id.pskGroupId)) {
      secret = group.resumption.get(id.pskEpoch.toString());
    }
    if (!secret) throw new Error('unknown pre-shared key');
    return { id, secret };
  });
}

const framedTBS = (wireFormat, content, context) => concat(u16(1), u16(wireFormat),
  FramedContent.write(content),
  content.sender.senderType === 1 ? GroupContext.write(context) : empty);
const authData = (content, signature, confirmationTag) =>
  concat(vec(signature), content.contentType === 3 ? vec(confirmationTag) : empty);
const transcriptHash = (interim, wireFormat, content, signature) =>
  hash(concat(interim, u16(wireFormat), FramedContent.write(content), vec(signature)));
const interimHash = (confirmed, tag) => hash(concat(confirmed, vec(tag)));
const senderAAD = m => concat(vec(m.groupId), u64(m.epoch), u8(m.contentType));
const contentAAD = m => concat(senderAAD(m), vec(m.authenticatedData));
const guarded = (nonce, guard) => nonce.map((b, i) => i < 4 ? b ^ guard[i] : b);
const lowestCommon = (a, b, n) => directPath(a * 2, n).find(x => covers(x, b * 2));
// keep only private keys whose public half is still where it was
const survivingKeys = (keys, before, after) => new Map([...keys].filter(([x]) =>
  before[x] && after[x] && equal(publicKeyOf(before[x]), publicKeyOf(after[x]))));

/* What a commit or proposal would do to the membership, for the application's approve() hook.
 * Leaf indexes are not identities: a removed member's slot can be reused by an added one. */
function describeChange(before, after, items, addedLeaves, committer) {
  const member = (t, leafIndex) => {
    const { credential, signatureKey } = t[leafIndex * 2].leafNode;
    return { leafIndex, identity: credential.identity && credential.identity.slice(),
      signatureKey: signatureKey.slice() };
  };
  const same = (a, b) => equal(a.signatureKey, b.signatureKey) &&
    equal(Credential.write(a.credential), Credential.write(b.credential));
  const gone = items.filter(i => i.proposal.proposalType === 3).map(i => i.proposal.removed);
  const changed = [];
  for (let x = 0; x < before.length; x += 2) {
    if (!before[x] || !after[x] || gone.includes(x / 2) || same(before[x].leafNode, after[x].leafNode)) continue;
    changed.push({ before: member(before, x / 2), after: member(after, x / 2) });
  }
  return { committer, changed,
    added: addedLeaves.map(i => member(after, i)),
    removed: gone.map(i => member(before, i)),
    proposals: items.map(i => ({ proposedBy: i.sender, proposalType: i.proposal.proposalType })) };
}
// used when the application gives no approve(): nobody may change who they are
const keepsIdentities = change => change.changed.length === 0;

/* One member's view of one epoch. A commit gives you a NEW Group; adopt it once your
 * server has accepted the commit, then destroy() the old one. */
class Group {
  constructor(state) {
    Object.assign(this, { proposals: new Map(), sent: { handshake: 0, application: 0 } }, state);
    // own copies, so destroy() on one epoch can't wipe another's keys
    const copy = map => new Map([...map].map(([k, v]) => [k, v.slice()]));
    this.resumption = copy(this.resumption);
    this.privateKeys = copy(this.privateKeys);
    this.secretTree = this.secretTree || new SecretTree(this.secrets.encryptionSecret, leafCount(this.tree));
    this.secrets.encryptionSecret.fill(0); // the secret tree has its own copy
  }
  get epoch() { return this.context.epoch; }

  /* A snapshot of everything needed to carry on. It waits for encrypts and decrypts in progress. */
  async save(key) {
    checkStorageKey(key);
    const run = this.secretTree.queue.then(() => {
      if (this.destroyed) throw new Error('group was destroyed');
      const { sink, secretTree: { n, nodes, ratchets }, destroyed, ...state } = this;
      return JSON.stringify(pack({ ...state, secretTree: { n, nodes, ratchets } }));
    });
    this.secretTree.queue = run.then(() => {}, () => {});
    return seal('group', key, await run);
  }

  /* From now on, state is passed to write(blob) before encrypt(), process() and commit() return.
   * write must resolve only once the blob is durably stored. */
  async saveTo(key, write) {
    checkStorageKey(key);
    this.sink = { key: key.slice(), write, queue: Promise.resolve(), epoch: this.epoch };
    await this.flush();
  }

  // one write at a time, and never an older epoch over a newer one
  async flush() {
    const { sink } = this;
    if (!sink) return;
    const run = sink.queue.then(async () => {
      if (this.epoch < sink.epoch) throw new Error('a newer epoch has already been saved');
      await sink.write(await this.save(sink.key));
      sink.epoch = this.epoch;
    });
    sink.queue = run.then(() => {}, () => {});
    return run;
  }
  members() {
    return this.tree.flatMap((node, x) => node && x % 2 === 0 ? [{ leafIndex: x / 2,
      identity: node.leafNode.credential.identity && node.leafNode.credential.identity.slice(),
      signatureKey: node.leafNode.signatureKey.slice() }] : []);
  }
  // equal for everyone in the same epoch. Safe to show and compare; it is not a key.
  safetyCode() {
    return Array.from(this.secrets.epochAuthenticator.subarray(0, 8),
      b => b.toString(16).padStart(2, '0')).join('').match(/..../g).join(' ');
  }
  // a secret key for your own purposes. Never display or send it.
  exportSecret(label, context = empty, length = 32) {
    return exportSecret(this.secrets.exporterSecret, label, context, length);
  }

  _content(contentType, body) {
    return { groupId: this.context.groupId, epoch: this.context.epoch,
      sender: { senderType: 1, leafIndex: this.leafIndex }, authenticatedData: empty, contentType, ...body };
  }
  // the signature covers the wire format: 1 is PublicMessage, 2 is PrivateMessage
  _sign(content, wireFormat = 2) {
    return signWithLabel(this.signaturePriv, 'FramedContentTBS', framedTBS(wireFormat, content, this.context));
  }
  _membershipTag(content, signature, confirmationTag) {
    return hmac(this.secrets.membershipKey, concat(framedTBS(1, content, this.context),
      authData(content, signature, confirmationTag)));
  }
  // handshake messages only. Not encrypted, so your server can read them (6.2)
  async _expose(content, signature, confirmationTag) {
    const membershipTag = await this._membershipTag(content, signature, confirmationTag);
    return MLSMessage.write({ version: 1, wireFormat: 1,
      publicMessage: { content, signature, confirmationTag, membershipTag } });
  }
  async _protect(content, signature, confirmationTag) {
    const type = content.contentType === 1 ? 'application' : 'handshake';
    const generation = this.sent[type]++; // claimed before any await, so never reused
    const header = { groupId: content.groupId, epoch: content.epoch, contentType: content.contentType,
      authenticatedData: content.authenticatedData };
    const body = content.contentType === 1 ? vec(content.applicationData)
      : content.contentType === 2 ? Proposal.write(content.proposal) : Commit.write(content.commit);
    const guard = crypto.getRandomValues(new Uint8Array(4));
    const ciphertext = await this.secretTree.use(this.leafIndex, type, generation, (key, nonce) =>
      aead('encrypt', key, guarded(nonce, guard), contentAAD(header),
        concat(body, authData(content, signature, confirmationTag))));
    const sd = await senderDataKey(this.secrets.senderDataSecret, ciphertext);
    const encryptedSenderData = await aead('encrypt', sd.key, sd.nonce, senderAAD(header),
      concat(u32(this.leafIndex), u32(generation), guard));
    return MLSMessage.write({ version: 1, wireFormat: 2,
      privateMessage: { ...header, encryptedSenderData, ciphertext } });
  }

  _checkOpen() {
    if (this.reinit) throw new Error('group is being reinitialized: nothing more can be sent');
  }

  // authenticatedData is sent in the clear, but can't be changed without detection
  async encrypt(data, { authenticatedData = empty } = {}) {
    this._checkOpen();
    if (this.proposals.size) throw new Error('commit or receive a commit for pending proposals first');
    const content = this._content(1, { applicationData: data });
    content.authenticatedData = authenticatedData.slice();
    const message = await this._protect(content, await this._sign(content));
    await this.flush(); // the key is recorded as used before the ciphertext gets out
    return message;
  }

  _checkHeader(message) {
    if (!equal(message.groupId, this.context.groupId)) throw new Error('message is for another group');
    if (message.epoch !== this.context.epoch) throw new Error('message is for another epoch');
  }
  _senderKey(leaf) {
    checkMember(this.tree, leaf);
    return this.tree[leaf * 2].leafNode.signatureKey;
  }
  async _checkSignature(wireFormat, content, signature) {
    const key = this._senderKey(content.sender.leafIndex);
    if (!await verifyWithLabel(key, 'FramedContentTBS', framedTBS(wireFormat, content, this.context), signature))
      throw new Error('bad message signature');
  }
  async _openPublic(m) {
    const { content } = m;
    this._checkHeader(content);
    if (content.sender.senderType !== 1) throw new Error('external senders are not supported');
    if (content.contentType === 1) throw new Error('application data must be encrypted');
    await this._checkSignature(1, content, m.signature);
    const tag = await this._membershipTag(content, m.signature, m.confirmationTag);
    if (!sameBytes(tag, m.membershipTag)) throw new Error('bad membership tag');
    return { wireFormat: 1, content, signature: m.signature, confirmationTag: m.confirmationTag };
  }
  async _openPrivate(m) {
    this._checkHeader(m);
    const sd = await senderDataKey(this.secrets.senderDataSecret, m.ciphertext);
    const data = new Reader(await aead('decrypt', sd.key, sd.nonce, senderAAD(m), m.encryptedSenderData));
    const leafIndex = data.uint(4), generation = data.uint(4), guard = data.take(4);
    data.end();
    if (leafIndex === this.leafIndex) throw new Error('this is your own message');
    this._senderKey(leafIndex);
    const type = m.contentType === 1 ? 'application' : 'handshake';
    return this.secretTree.use(leafIndex, type, generation, async (key, nonce) => {
      const r = new Reader(await aead('decrypt', key, guarded(nonce, guard), contentAAD(m), m.ciphertext));
      const content = { groupId: m.groupId, epoch: m.epoch, sender: { senderType: 1, leafIndex },
        authenticatedData: m.authenticatedData, contentType: m.contentType };
      if (m.contentType === 1) content.applicationData = BYTES.read(r);
      else if (m.contentType === 2) content.proposal = Proposal.read(r);
      else if (m.contentType === 3) content.commit = Commit.read(r);
      else throw new Error('unknown content type');
      const signature = BYTES.read(r);
      const confirmationTag = m.contentType === 3 ? BYTES.read(r) : undefined;
      if (r.take(r.b.length - r.i).some(b => b)) throw new Error('non-zero padding');
      await this._checkSignature(2, content, signature);
      return { wireFormat: 2, content, signature, confirmationTag };
    });
  }

  /* Proposes one change for someone else (or, except for an update, yourself) to commit.
   * Give exactly one of: add (key package blob), remove (leaf index), update (true, to refresh
   * your own leaf key), psk (external PSK id), resumption (an earlier epoch), extensions (the
   * group's new list). Resolves to the message to send to every other member.
   * publicMessage: true sends it unencrypted. */
  async propose(change, { publicMessage = false } = {}) {
    this._checkOpen();
    const kinds = Object.keys(change);
    if (kinds.length !== 1) throw new Error('propose one change at a time');
    const [kind] = kinds, value = change[kind];
    const psk = fields => ({ proposalType: 4,
      psk: { ...fields, pskNonce: crypto.getRandomValues(new Uint8Array(NH)) } });
    let proposal, priv;
    if (kind === 'add') proposal = { proposalType: 1, keyPackage: await readKeyPackage(value) };
    else if (kind === 'remove') proposal = { proposalType: 3, removed: value };
    else if (kind === 'update' && value === true) {
      const keys = await generateKeys('X25519', ['deriveBits']);
      const { signature, parentHash, notBefore, notAfter, ...old } = this.tree[this.leafIndex * 2].leafNode;
      const leafNode = { ...old, encryptionKey: keys.pub, leafNodeSource: 2 };
      leafNode.signature = await signWithLabel(this.signaturePriv, 'LeafNodeTBS',
        leafTBS(leafNode, this.context.groupId, this.leafIndex));
      proposal = { proposalType: 2, leafNode };
      priv = keys.priv;
    }
    else if (kind === 'psk') proposal = psk({ pskType: 1, pskId: value.slice() });
    else if (kind === 'resumption') {
      if (!this.resumption.has(String(value))) throw new Error('no resumption secret for that epoch');
      proposal = psk({ pskType: 2, usage: 1, pskGroupId: this.context.groupId, pskEpoch: BigInt(value) });
    }
    else if (kind === 'extensions') proposal = { proposalType: 7, extensions: value };
    else throw new Error('unknown kind of proposal: ' + kind);

    // don't send what nobody could commit: try it as another member would
    const other = this.members().map(x => x.leafIndex)
      .find(i => i !== this.leafIndex && !(kind === 'remove' && i === value));
    await applyProposals({ tree: this.tree, items: [{ proposal, sender: this.leafIndex }],
      committer: other === undefined ? this.leafIndex : other,
      groupId: this.context.groupId, extensions: this.context.extensions });

    const content = this._content(2, { proposal });
    const wireFormat = publicMessage ? 1 : 2;
    const signature = await this._sign(content, wireFormat);
    const message = publicMessage ? await this._expose(content, signature)
      : await this._protect(content, signature);
    // remember it: the commit will only refer to it
    await this._remember(wireFormat, content, signature, priv);
    await this.flush(); // an update's private key is stored before the proposal gets out
    return message;
  }

  async _remember(wireFormat, content, signature, priv) {
    const ref = await refHash('MLS 1.0 Proposal Reference', concat(u16(wireFormat),
      FramedContent.write(content), authData(content, signature)));
    this.proposals.set(ref.join(), { ref, sender: content.sender.leafIndex, proposal: content.proposal, priv });
  }

  /* Takes anything another member sent. Resolves to one of
   *   { group, data, authenticatedData, sender }  an application message
   *   { group }                a proposal or a commit: use the returned group from now on
   *   { group: null, removed: true }  that commit removed you */
  async process(bytes, options) {
    const result = await this._process(bytes, options);
    // a received commit is already part of the group's history, so save the new epoch
    if (result.group) await result.group.flush();
    return result;
  }

  async _process(bytes, { psks = [], approve = keepsIdentities } = {}) {
    const msg = decode(MLSMessage, bytes);
    if (msg.version !== 1 || msg.wireFormat > 2) throw new Error('not a group message');
    const opened = msg.wireFormat === 1 ? await this._openPublic(msg.publicMessage)
      : await this._openPrivate(msg.privateMessage);
    const { content } = opened, sender = content.sender.leafIndex;
    if (content.contentType === 1)
      return { group: this, data: content.applicationData, authenticatedData: content.authenticatedData.slice(), sender };
    if (sender === this.leafIndex) throw new Error('this is your own message');
    if (content.contentType === 2) {
      await this._remember(opened.wireFormat, content, opened.signature);
      return { group: this, sender, proposal: content.proposal };
    }
    return this._applyCommit(opened, psks, approve);
  }

  async _applyCommit({ wireFormat, content, signature, confirmationTag }, external, approve) {
    const sender = content.sender.leafIndex, { commit } = content;
    const items = commit.proposals.map(p => {
      if (p.type === 1) return { proposal: p.proposal, sender };
      const found = this.proposals.get(p.reference.join());
      if (!found) throw new Error('commit refers to a proposal we never received');
      return found;
    });
    const applied = await applyProposals({ tree: this.tree, items, committer: sender,
      groupId: this.context.groupId, extensions: this.context.extensions });
    if (applied.pathRequired && !commit.path) throw new Error('invalid commit: path required');
    if (items.some(i => i.proposal.proposalType === 3 && i.proposal.removed === this.leafIndex)) {
      // we can't check the confirmation tag without the new secrets, but the app still decides
      const change = describeChange(this.tree, applied.tree, items, applied.addedLeaves, sender);
      if (await approve(change) !== true) throw new Error('commit rejected by application');
      return { group: null, removed: true };
    }
    const epoch = this.context.epoch + 1n;
    let newTree = applied.tree, commitSecret = zeros();
    let privateKeys = survivingKeys(this.privateKeys, this.tree, applied.tree);
    // if the commit took up an update of ours, switch to its private key
    const update = items.find(i => i.priv && i.sender === this.leafIndex);
    if (update) privateKeys.set(this.leafIndex * 2, update.priv);
    if (commit.path) {
      const result = await processUpdatePath({ tree: applied.tree, sender, receiver: this.leafIndex,
        updatePath: commit.path, privateKeys, addedLeaves: applied.addedLeaves,
        groupContext: { ...this.context, epoch, extensions: applied.extensions } });
      ({ tree: newTree, privateKeys, commitSecret } = result);
      // the committer's new leaf wasn't there when the proposals were checked
      checkCapabilities(newTree, applied.extensions);
      wipe(result.pathSecret);
    }
    const psks = await findPsks(applied.psks, external, this);
    const context = { ...this.context, epoch, extensions: applied.extensions,
      treeHash: await treeHash(newTree),
      confirmedTranscriptHash: await transcriptHash(this.interim, wireFormat, content, signature) };
    const secrets = await keySchedule({ initSecret: this.secrets.initSecret, commitSecret,
      pskSecret: await pskSecretFrom(psks), groupContext: GroupContext.write(context) });
    if (!sameBytes(await hmac(secrets.confirmationKey, context.confirmedTranscriptHash), confirmationTag))
      throw new Error('bad confirmation tag');
    // asked only once the commit has passed every check, and before anything is adopted
    const change = describeChange(this.tree, newTree, items, applied.addedLeaves, sender);
    if (await approve(change) !== true) throw new Error('commit rejected by application');
    return { group: await this._next({ tree: newTree, context, secrets, privateKeys, confirmationTag,
      reinit: applied.reinit }) };
  }

  async _next({ tree: newTree, context, secrets, privateKeys, confirmationTag, reinit }) {
    const resumption = new Map(this.resumption).set(context.epoch.toString(), secrets.resumptionPsk.slice());
    for (const epoch of resumption.keys()) if (resumption.size > 5) resumption.delete(epoch);
    return new Group({ tree: newTree, context, secrets, privateKeys, resumption, leafIndex: this.leafIndex,
      sink: this.sink, reinit,
      signaturePriv: this.signaturePriv.slice(),
      interim: await interimHash(context.confirmedTranscriptHash, confirmationTag) });
  }

  /* Picks the pending proposals that can be committed together with our own (12.2). The rest
   * are left out, so one member's bad proposal can't stop everyone else from committing. */
  async _usablePending(inline, external, approve) {
    const check = async items => {
      const applied = await applyProposals({ tree: this.tree, items, committer: this.leafIndex,
        groupId: this.context.groupId, extensions: this.context.extensions });
      await findPsks(applied.psks, external, this);
      return applied;
    };
    await check(inline); // problems with what the caller asked for still throw
    // Removes win over anything else for a member; otherwise the newest proposal wins
    const newest = [...this.proposals.values()].reverse();
    const isRemove = i => i.proposal.proposalType === 3;
    const kept = [];
    for (const item of [...newest.filter(isRemove), ...newest.filter(i => !isRemove(i))]) {
      try { await check([...kept, item, ...inline]); }
      catch (e) { continue; /* invalid or conflicting: leave it out */ }
      if (item.sender === this.leafIndex) { kept.push(item); continue; }
      // someone else's proposal goes out under our name only if the application says so
      let alone;
      try { alone = await check([item]); }
      catch (e) { continue; }
      const change = describeChange(this.tree, alone.tree, [item], alone.addedLeaves, this.leafIndex);
      if (await approve(change) === true) kept.push(item);
    }
    return kept;
  }

  /* add: key package blobs. remove: leaf indexes (see members()).
   * Resolves to { group, commit, welcome }: send `commit` to current members, `welcome`
   * (null if nobody was added) to the new ones. */
  async commit({ add = [], remove = [], psks = [], approve = () => false,
    publicMessage = false } = {}) {
    this._checkOpen();
    const inline = [];
    for (const bytes of add)
      inline.push({ proposalType: 1, keyPackage: await readKeyPackage(bytes) });
    for (const removed of remove) inline.push({ proposalType: 3, removed });
    const own = inline.map(proposal => ({ proposal, sender: this.leafIndex }));
    const pending = await this._usablePending(own, psks, approve);
    const references = pending.map(i => ({ type: 2, reference: i.ref }));
    const items = [...pending, ...own];
    const applied = await applyProposals({ tree: this.tree, items, committer: this.leafIndex,
      groupId: this.context.groupId, extensions: this.context.extensions });
    const epoch = this.context.epoch + 1n;
    const path = await createUpdatePath({ tree: applied.tree, sender: this.leafIndex,
      signaturePriv: this.signaturePriv, addedLeaves: applied.addedLeaves,
      groupContext: { ...this.context, epoch, extensions: applied.extensions } });
    const content = this._content(3, { commit: {
      proposals: [...references, ...inline.map(proposal => ({ type: 1, proposal }))],
      path: path.updatePath } });
    const wireFormat = publicMessage ? 1 : 2;
    const signature = await this._sign(content, wireFormat);
    const context = { ...this.context, epoch, extensions: applied.extensions,
      treeHash: await treeHash(path.tree),
      confirmedTranscriptHash: await transcriptHash(this.interim, wireFormat, content, signature) };
    const pskSecret = await pskSecretFrom(await findPsks(applied.psks, psks, this));
    const secrets = await keySchedule({ initSecret: this.secrets.initSecret,
      commitSecret: path.commitSecret, pskSecret, groupContext: GroupContext.write(context) });
    const confirmationTag = await hmac(secrets.confirmationKey, context.confirmedTranscriptHash);
    const commit = publicMessage ? await this._expose(content, signature, confirmationTag)
      : await this._protect(content, signature, confirmationTag);

    let welcome = null;
    const added = items.filter(i => i.proposal.proposalType === 1);
    if (added.length) {
      const info = { groupContext: context, confirmationTag, signer: this.leafIndex,
        extensions: [{ extensionType: 2, extensionData: encodeRatchetTree(path.tree) }] };
      info.signature = await signWithLabel(this.signaturePriv, 'GroupInfoTBS', GroupInfoContent.write(info));
      const key = await expandWithLabel(secrets.welcomeSecret, 'key', empty, NK);
      const nonce = await expandWithLabel(secrets.welcomeSecret, 'nonce', empty, NN);
      const encryptedGroupInfo = await aead('encrypt', key, nonce, empty, GroupInfo.write(info));
      const entries = [];
      for (let i = 0; i < added.length; i++) {
        const kp = added[i].proposal.keyPackage;
        const node = lowestCommon(this.leafIndex, applied.addedLeaves[i], leafCount(path.tree));
        const groupSecrets = GroupSecrets.write({ joinerSecret: secrets.joinerSecret,
          pathSecret: { pathSecret: path.pathSecrets.get(node) }, psks: applied.psks });
        entries.push({ newMember: await refOfKeyPackage(kp), encryptedGroupSecrets:
          await encryptWithLabel(kp.initKey, 'Welcome', encryptedGroupInfo, groupSecrets) });
        wipe(groupSecrets);
      }
      welcome = MLSMessage.write({ version: 1, wireFormat: 3,
        welcome: { cipherSuite: SUITE, secrets: entries, encryptedGroupInfo } });
      wipe(key, nonce);
    }
    wipe(secrets.joinerSecret, secrets.welcomeSecret, path.commitSecret, ...path.pathSecrets.values());
    const group = await this._next({ tree: path.tree, context, secrets,
      privateKeys: path.privateKeys, confirmationTag, reinit: applied.reinit });
    await this.flush(); // still the old epoch: the server may reject this commit
    return { group, commit, welcome };
  }

  // wipes this epoch's secrets. The Group is unusable afterwards.
  async destroy() {
    this.destroyed = true;
    await this.secretTree.wipe();
    wipe(this.signaturePriv, ...Object.values(this.secrets),
      ...this.resumption.values(), ...this.privateKeys.values(),
      ...[...this.proposals.values()].map(p => p.priv));
  }
}

async function openSecrets(blob, storageKey) {
  const plain = await unsealBytes('key package secrets', storageKey, blob);
  const s = decode(KeyPackageSecrets, plain);
  wipe(plain); // the decoded fields are copies
  if (s.format !== SECRETS_FORMAT) throw new Error('unknown secrets format');
  return { ...s, kp: decode(MLSMessage, s.keyPackage).keyPackage };
}

async function loadGroup(blob, key) {
  const { secretTree, ...state } = await unseal('group', key, blob);
  return new Group({ ...state, secretTree:
    Object.assign(Object.create(SecretTree.prototype), secretTree, { queue: Promise.resolve() }) });
}

// me: what createKeyPackage() returned
async function createGroup(groupId, me, storageKey) {
  if (typeof groupId === 'string') groupId = utf8(groupId);
  const s = await openSecrets(me.secrets, storageKey);
  const t = [{ nodeType: 1, leafNode: s.kp.leafNode }];
  const context = { version: 1, cipherSuite: SUITE, groupId, epoch: 0n, treeHash: await treeHash(t),
    confirmedTranscriptHash: empty, extensions: [] };
  const epochSecret = crypto.getRandomValues(zeros());
  const secrets = await epochSecrets(epochSecret);
  wipe(epochSecret, s.initPriv);
  const tag = await hmac(secrets.confirmationKey, empty);
  return new Group({ tree: t, context, secrets, leafIndex: 0, signaturePriv: s.signaturePriv,
    privateKeys: new Map([[0, s.encryptionPriv]]), interim: await interimHash(empty, tag),
    resumption: new Map([['0', secrets.resumptionPsk.slice()]]) });
}

/* Join from a Welcome blob. Afterwards check members(): a valid Welcome proves who is in the
 * group only as far as you trust those identities. */
async function joinGroup(welcomeBytes, me, storageKey, { ratchetTree, psks = [] } = {}) {
  const msg = decode(MLSMessage, welcomeBytes);
  if (msg.version !== 1 || msg.wireFormat !== 3 || msg.welcome.cipherSuite !== SUITE)
    throw new Error('not a welcome we can use');
  const s = await openSecrets(me.secrets, storageKey), { welcome } = msg;
  const ref = await refOfKeyPackage(s.kp);
  const entry = welcome.secrets.find(e => equal(e.newMember, ref));
  if (!entry) throw new Error('this welcome is not for that key package');
  const { kemOutput, ciphertext } = entry.encryptedGroupSecrets;
  const gs = decode(GroupSecrets,
    await decryptWithLabel(s.initPriv, 'Welcome', welcome.encryptedGroupInfo, kemOutput, ciphertext));
  const pskSecret = await pskSecretFrom(await findPsks(gs.psks, psks));
  const prk = await extract(gs.joinerSecret, pskSecret);
  const welcomeSecret = await deriveSecret(prk, 'welcome');
  const info = decode(GroupInfo, await aead('decrypt',
    await expandWithLabel(welcomeSecret, 'key', empty, NK),
    await expandWithLabel(welcomeSecret, 'nonce', empty, NN), empty, welcome.encryptedGroupInfo));
  const context = info.groupContext;
  if (repeatsType(info.extensions) || repeatsType(context.extensions)) throw new Error('duplicate extension');
  if (context.version !== 1 || context.cipherSuite !== SUITE) throw new Error('unsupported group');

  const inGroupInfo = info.extensions.find(e => e.extensionType === 2);
  const treeBytes = inGroupInfo ? inGroupInfo.extensionData : ratchetTree;
  if (!treeBytes) throw new Error('no ratchet tree supplied');
  const t = decodeRatchetTree(treeBytes);
  checkMember(t, info.signer);
  if (!await verifyWithLabel(t[info.signer * 2].leafNode.signatureKey, 'GroupInfoTBS',
    GroupInfoContent.write(info), info.signature)) throw new Error('bad group info signature');
  if (!equal(await treeHash(t), context.treeHash)) throw new Error('tree does not match group');
  await validateTree(t, context.groupId);
  checkCapabilities(t, context.extensions);
  const mine = LeafNode.write(s.kp.leafNode);
  const at = t.findIndex((node, x) => node && x % 2 === 0 && equal(LeafNode.write(node.leafNode), mine));
  if (at < 0) throw new Error('we are not in the tree');
  const leafIndex = at / 2;
  if (leafIndex === info.signer) throw new Error('signer cannot be the new member');

  const privateKeys = new Map([[at, s.encryptionPriv]]);
  if (gs.pathSecret) {
    const path = filteredDirectPath(t, info.signer);
    let secret = gs.pathSecret.pathSecret;
    for (let i = path.findIndex(p => covers(p.node, at)); i >= 0 && i < path.length; i++) {
      const pair = await nodeKeys(secret);
      if (!equal(pair.pub, publicKeyOf(t[path[i].node]))) throw new Error('path secret does not match tree');
      privateKeys.set(path[i].node, pair.priv);
      secret = await deriveSecret(secret, 'path');
    }
  }
  const member = await expandWithLabel(prk, 'epoch', GroupContext.write(context), NH);
  const secrets = await epochSecrets(member);
  if (!sameBytes(await hmac(secrets.confirmationKey, context.confirmedTranscriptHash), info.confirmationTag))
    throw new Error('bad confirmation tag');
  wipe(prk, member, welcomeSecret, gs.joinerSecret, s.initPriv);
  return new Group({ tree: t, context, secrets, leafIndex, signaturePriv: s.signaturePriv, privateKeys,
    interim: await interimHash(context.confirmedTranscriptHash, info.confirmationTag),
    resumption: new Map([[context.epoch.toString(), secrets.resumptionPsk.slice()]]) });
}

return {
  createKeyPackage, readKeyPackage, createGroup, joinGroup, Group,
  createIdentity, loadIdentity, loadGroup, Identity,
  // exposed for tests while sketching
  internal: {
    codecs: { ...codecs, KeyPackageSecrets }, sealSecrets, openSecrets, decode, pskSecretFrom,
    resolution, treeHash, validateTree, encodeRatchetTree, decodeRatchetTree, addLeaf, updateLeaf,
    removeLeaf, nodeKeys, createUpdatePath, mergeUpdatePath, processUpdatePath,
    concat, vec, u16, u32, u64, Reader, varint, hash, refHash, expandWithLabel, deriveSecret,
    deriveTreeSecret, signWithLabel, verifyWithLabel, encryptWithLabel, decryptWithLabel,
    deriveKeyPair, x25519PublicKey, tree, encodeGroupContext, keySchedule, exportSecret,
    SecretTree, senderDataKey, applyProposals,
  },
};
});

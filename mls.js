/* mls.js - a minimal, dependency-free MLS (RFC 9420) sketch on WebCrypto.
 * Ciphersuite 0x0001 only. UNREVIEWED AND INCOMPLETE: do not protect real data with it.
 * Loads with require() or a plain <script> tag (global `mls`). */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.mls = factory();
})(typeof self !== 'undefined' ? self : this, function () {
'use strict';

const subtle = globalThis.crypto.subtle;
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
    t = await hmac(prk, concat(t, info, u8(i)));
    out.set(t.subarray(0, length - at), at);
  }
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
function privateKey(prefix, raw, name, usages, extractable = false) {
  if (raw.length !== 32) throw new Error('private key must be 32 bytes');
  return subtle.importKey('pkcs8', concat(prefix, raw), { name }, extractable, usages);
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

/* ---------- HPKE, base mode only (RFC 9180) ---------- */
const KEM_ID = concat(utf8('KEM'), u16(0x0020));
const HPKE_ID = concat(utf8('HPKE'), u16(0x0020), u16(0x0001), u16(0x0001));
const labeledExtract = (id, salt, label, ikm) => extract(salt, concat(utf8('HPKE-v1'), id, utf8(label), ikm));
const labeledExpand = (id, prk, label, info, len) =>
  expand(prk, concat(u16(len), utf8('HPKE-v1'), id, utf8(label), info), len);

async function deriveKeyPair(ikm) {
  const prk = await labeledExtract(KEM_ID, empty, 'dkp_prk', ikm);
  const priv = await labeledExpand(KEM_ID, prk, 'sk', empty, 32);
  return { priv, pub: await x25519PublicKey(priv) };
}
async function kemSecret(dhOut, kemContext) {
  const prk = await labeledExtract(KEM_ID, empty, 'eae_prk', dhOut);
  return labeledExpand(KEM_ID, prk, 'shared_secret', kemContext, NH);
}
async function hpkeContext(shared, info) {
  const ctx = concat(u8(0),
    await labeledExtract(HPKE_ID, empty, 'psk_id_hash', empty),
    await labeledExtract(HPKE_ID, empty, 'info_hash', info));
  const secret = await labeledExtract(HPKE_ID, shared, 'secret', empty);
  return {
    key: await labeledExpand(HPKE_ID, secret, 'key', ctx, NK),
    nonce: await labeledExpand(HPKE_ID, secret, 'base_nonce', ctx, NN),
  };
}
async function hpkeSeal(pub, info, aad, plaintext) {
  const eph = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const kemOutput = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const pk = await subtle.importKey('raw', pub, { name: 'X25519' }, false, []);
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pk }, eph.privateKey, 256));
  if (shared.every(b => b === 0)) throw new Error('invalid X25519 public key');
  const { key, nonce } = await hpkeContext(await kemSecret(shared, concat(kemOutput, pub)), info);
  return { kemOutput, ciphertext: await aead('encrypt', key, nonce, aad, plaintext) };
}
async function hpkeOpen(priv, kemOutput, info, aad, ciphertext) {
  const pub = await x25519PublicKey(priv);
  const shared = await kemSecret(await dh(priv, kemOutput), concat(kemOutput, pub));
  const { key, nonce } = await hpkeContext(shared, info);
  return aead('decrypt', key, nonce, aad, ciphertext);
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
  const joinerSecret = await expandWithLabel(
    await extract(initSecret, commitSecret), 'joiner', groupContext, NH);
  const member = await extract(joinerSecret, pskSecret || new Uint8Array(NH));
  const epochSecret = await expandWithLabel(member, 'epoch', groupContext, NH);
  const out = { joinerSecret, welcomeSecret: await deriveSecret(member, 'welcome') };
  const names = {
    initSecret: 'init', senderDataSecret: 'sender data', encryptionSecret: 'encryption',
    exporterSecret: 'exporter', externalSecret: 'external', confirmationKey: 'confirm',
    membershipKey: 'membership', resumptionPsk: 'resumption', epochAuthenticator: 'authentication',
  };
  for (const [name, l] of Object.entries(names)) out[name] = await deriveSecret(epochSecret, l);
  return out;
}
const exportSecret = async (exporterSecret, l, context, len) =>
  expandWithLabel(await deriveSecret(exporterSecret, l), 'exported', await hash(context), len);

/* ---------- secret tree (section 9) ----------
 * Stateless, so it matches the vectors but gives NO forward secrecy yet.
 * The real one must cache ratchet state and delete secrets as it consumes them. */
async function messageKey(encryptionSecret, nLeaves, leaf, type, generation) {
  if (leaf < 0 || leaf >= nLeaves) throw new RangeError('no such leaf');
  if (type !== 'handshake' && type !== 'application') throw new Error('bad ratchet type');
  const target = leaf * 2;
  let node = tree.root(nLeaves), secret = encryptionSecret;
  while (node !== target) {
    const goLeft = target < node;
    secret = await expandWithLabel(secret, 'tree', utf8(goLeft ? 'left' : 'right'), NH);
    node = goLeft ? tree.left(node) : tree.right(node);
  }
  secret = await expandWithLabel(secret, type, empty, NH);
  for (let g = 0; g < generation; g++) secret = await deriveTreeSecret(secret, 'secret', g, NH);
  return {
    key: await deriveTreeSecret(secret, 'key', generation, NK),
    nonce: await deriveTreeSecret(secret, 'nonce', generation, NN),
  };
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
const GroupInfo = struct(['groupContext', GroupContext], ['extensions', Extensions],
  ['confirmationTag', BYTES], ['signer', U32], ['signature', BYTES]);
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
  MLSMessage, KeyPackage, LeafNode, RatchetTree, GroupSecrets, Add, Update, Remove, PreSharedKey,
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
  return {
    pub: new Uint8Array(await subtle.exportKey('raw', pair.publicKey)),
    priv: new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey)).slice(-32),
  };
}
const SECRETS_FORMAT = 1;
const KeyPackageSecrets = struct(['format', U8], ['initPriv', BYTES], ['encryptionPriv', BYTES],
  ['signaturePriv', BYTES], ['keyPackage', BYTES]);

/* identity: string or bytes. Resolves to two blobs:
 *   keyPackage - public; give it to whoever will add you. Use it once.
 *   secrets    - PRIVATE; store it encrypted until you have joined. */
async function createKeyPackage(identity, { lifetimeSeconds = 90 * 86400 } = {}) {
  if (typeof identity === 'string') identity = utf8(identity);
  if (!(identity instanceof Uint8Array)) throw new TypeError('identity must be a string or bytes');
  const signature = await generateKeys('Ed25519', ['sign', 'verify']);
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
  const secrets = KeyPackageSecrets.write({ format: SECRETS_FORMAT, initPriv: init.priv,
    encryptionPriv: encryption.priv, signaturePriv: signature.priv, keyPackage });
  return { keyPackage, secrets };
}

/* Checks a received key package and returns it decoded. It does NOT tell you that
 * the identity is who it claims to be: that is your application's job. */
async function readKeyPackage(bytes, { now = Math.floor(Date.now() / 1000) } = {}) {
  const msg = decode(MLSMessage, bytes);
  const fail = why => { throw new Error('invalid key package: ' + why); };
  if (msg.version !== 1 || msg.wireFormat !== 5) fail('not an MLS 1.0 key package');
  const kp = msg.keyPackage, leaf = kp.leafNode;
  if (kp.version !== 1 || kp.cipherSuite !== SUITE) fail('unsupported version or ciphersuite');
  if (leaf.leafNodeSource !== 1) fail('wrong leaf node source');
  if (BigInt(now) < leaf.notBefore || BigInt(now) > leaf.notAfter) fail('outside its lifetime');
  if (equal(kp.initKey, leaf.encryptionKey)) fail('init key reuses encryption key');
  const caps = leaf.capabilities;
  if (!caps.versions.includes(1) || !caps.cipherSuites.includes(SUITE) ||
      !caps.credentials.includes(leaf.credential.credentialType)) fail('capabilities do not match');
  const extTypes = leaf.extensions.map(e => e.extensionType);
  if (new Set(extTypes).size !== extTypes.length ||
      extTypes.some(t => t > 5 && !caps.extensions.includes(t))) fail('bad leaf extensions');
  if (!await verifyWithLabel(leaf.signatureKey, 'LeafNodeTBS', LeafNodeContent.write(leaf), leaf.signature))
    fail('bad leaf signature');
  if (!await verifyWithLabel(leaf.signatureKey, 'KeyPackageTBS', KeyPackageContent.write(kp), kp.signature))
    fail('bad signature');
  return kp;
}

/* ---------- public API: the shape we are aiming for ---------- */
const todo = what => async () => { throw new Error('mls.js: ' + what + ' is not implemented yet'); };
const createGroup = todo('createGroup');             // (groupId, me) -> Group
const joinGroup = todo('joinGroup');                 // (welcome, me) -> Group
// Group (immutable; each call resolves to a NEW state):
//   commit({ add, remove, update }) -> { group, commit, welcome }
//   process(message)                -> { group, data? }
//   encrypt(bytes)                  -> { group, message }

return {
  createKeyPackage, readKeyPackage, createGroup, joinGroup,
  // exposed for tests while sketching
  internal: {
    codecs, decode,
    concat, vec, u16, u32, u64, Reader, varint, hash, refHash, expandWithLabel, deriveSecret,
    deriveTreeSecret, signWithLabel, verifyWithLabel, encryptWithLabel, decryptWithLabel,
    deriveKeyPair, x25519PublicKey, tree, encodeGroupContext, keySchedule, exportSecret,
    messageKey, senderDataKey,
  },
};
});

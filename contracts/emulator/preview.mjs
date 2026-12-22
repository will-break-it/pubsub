// An on-chain run of every contract action, on Cardano's preview network or,
// to rehearse it, on Lucid's ledger emulator.
//
//   NETWORK=emulator node preview.mjs           rehearse both phases offline
//   NETWORK=preview  node preview.mjs phase1    deploy, and every action that
//                                               needs no waiting
//   NETWORK=preview  node preview.mjs phase2    the actions that wait out the
//                                               notice: removals, claims, the
//                                               schedule's promotion
//   NETWORK=preview  node preview.mjs status    what the state file holds
//
// On preview the run reads the chain through Koios (KOIOS_URL, by default
// https://preview.koios.rest/api/v1; KOIOS_TOKEN if one is needed). The
// wallet's signing key is read from WALLET_SK (a file holding a bech32
// `ed25519_sk`), and the run's state, which holds its other keys, is kept in
// STATE. Keep both out of the repository: they hold secrets.
//
// The second phase can run once the notice has passed: the parameters'
// `min_notice` (132,000 slots, about 37 hours on preview, the least preview's
// ledger epochs allow) plus a pubsub epoch. `phase2` says how long is left.

import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { blake2b } from '@noble/hashes/blake2b';
import {
  CML, Constr, Data, Emulator, Koios, Lucid, SLOT_CONFIG_NETWORK, applyParamsToScript,
  credentialToRewardAddress, generateEmulatorAccountFromPrivateKey, validatorToAddress,
  validatorToScriptHash,
} from '@lucid-evolution/lucid';
import { serialiseData } from './plutus-encoding.mjs';

const here = new URL('.', import.meta.url).pathname;
const network = process.env.NETWORK ?? 'emulator';
const onPreview = network === 'preview';

// ---------------------------------------------------------------------
// Encoding

const hex = b => Buffer.from(b).toString('hex');
const bytes = h => Buffer.from(h, 'hex');
const text = s => Buffer.from(s).toString('hex');
const be = (n, v) => BigInt(v).toString(16).padStart(2 * n, '0');
const lp = h => be(4, h.length / 2) + h;
const b2b256 = h => hex(blake2b(bytes(h), { dkLen: 32 }));
const dataHash = d => b2b256(serialiseData(d));
const c = (tag, fields = []) => new Constr(tag, fields);
const some = x => c(0, [x]); // Aiken's Option: Some is constructor 0
const nothing = c(1);
const none = c(0); // pubsub's own "none" constructors (NoPqKey, NoRoot, ...)
const maybe = x => (x === undefined || x === null ? none : c(1, [x]));
const key = h => c(0, [h]); // VerificationKey(hash)
const addressData = keyHash => c(0, [key(keyHash), nothing]);

// ---------------------------------------------------------------------
// Keys and state

const statePath = process.env.STATE ?? (onPreview ? '/mnt/project-files/testnet/preview-state.json' : '/tmp/pubsub-emulator-state.json');
const fresh = !existsSync(statePath) || !onPreview;
const state = fresh ? { network, done: {} } : JSON.parse(readFileSync(statePath, 'utf8'));
const save = () => { if (onPreview || process.env.KEEP_STATE) writeFileSync(statePath, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 }); };
// Secrets of the run: the label prefix of its SLH-DSA keys and the seeds of
// its Ed25519 keys. A label without the prefix would be a public test key.
state.secret ??= hex(randomBytes(32));
const pqLabel = name => `${state.secret}/${name}`;

class Ed {
  constructor(name) {
    const seed = b2b256(state.secret + text(`ed25519/${name}`));
    this.sk = CML.PrivateKey.from_normal_bytes(bytes(seed));
    this.bech32 = this.sk.to_bech32();
    this.pub = hex(this.sk.to_public().to_raw_bytes());
    this.hash = this.sk.to_public().hash().to_hex();
  }
  sign(h) { return this.sk.sign(bytes(h)).to_hex(); }
}

const signer = request => {
  const p = spawnSync('python3', ['-I', here + 'signer.py'], {
    input: JSON.stringify(request), encoding: 'utf8', maxBuffer: 1 << 22, timeout: 1_800_000,
  });
  if (p.error) throw p.error;
  if (p.status !== 0) throw new Error(p.stderr);
  return JSON.parse(p.stdout);
};
state.pqKeys ??= {};
const pqKey = name => (state.pqKeys[name] ??= signer({ action: 'key', label: pqLabel(name) }).key);
const slhSign = (name, message) => signer({ action: 'sign', label: pqLabel(name), message, seed: Date.now() % 1_000_000 }).signature;

// ---------------------------------------------------------------------
// Provider and wallet

let emulator;
let walletKey;
if (onPreview) {
  const skPath = process.env.WALLET_SK ?? '/mnt/project-files/testnet/preview-wallet.sk';
  walletKey = readFileSync(skPath, 'utf8').trim();
} else {
  const account = generateEmulatorAccountFromPrivateKey({ lovelace: 2_000_000_000n });
  walletKey = account.privateKey;
  emulator = new Emulator([account]);
}
const provider = onPreview
  ? new Koios(process.env.KOIOS_URL ?? 'https://preview.koios.rest/api/v1', process.env.KOIOS_TOKEN)
  : emulator;
const lucid = await Lucid(provider, onPreview ? 'Preview' : 'Custom');
lucid.selectWallet.fromPrivateKey(walletKey);
const walletAddress = await lucid.wallet().address();
const walletHash = CML.Address.from_bech32(walletAddress).payment_cred().as_pub_key().to_hex();
const slotConfig = SLOT_CONFIG_NETWORK[onPreview ? 'Preview' : 'Custom'];
const clock = c(0, [BigInt(slotConfig.zeroTime), BigInt(slotConfig.zeroSlot), BigInt(slotConfig.slotLength)]);
const slotOf = ms => Math.floor((ms - slotConfig.zeroTime) / slotConfig.slotLength) + slotConfig.zeroSlot;
const timeOf = slot => (slot - slotConfig.zeroSlot) * slotConfig.slotLength + slotConfig.zeroTime;
const now = () => (onPreview ? Date.now() : emulator.now());
const wait = async () => { if (!onPreview) emulator.awaitBlock(1); };

// A second key holds the reference scripts, so that the wallet's coin
// selection never spends them; the last step sends them home.
const refsKey = new Ed('reference-scripts');
const refsAddress = CML.EnterpriseAddress.new(onPreview ? 0 : 0, CML.Credential.new_pub_key(CML.Ed25519KeyHash.from_hex(refsKey.hash))).to_address().to_bech32();

// ---------------------------------------------------------------------
// The deployment's constants. Preview's ledger epochs are 86,400 slots and
// its stabilisation window 25,920 (k = 432, f = 0.05).

const LEDGER_EPOCH = 86_400n;
const STABILISATION = 25_920n;
const CUTOFF = 19_440n; // three quarters of the window
const NOTICE = 132_000n; // >= a ledger epoch - 1 + the window + the cutoff
const T_EPOCH = 3_600n; // a pubsub epoch of an hour
const DEPOSIT = 10_000_000n; // the node deposit of this deployment
const ENTRY = 5_000_000n; // what each topic output holds
const parameterToken = text('pubsub/parameters');

// ---------------------------------------------------------------------
// Scripts

const blueprint = JSON.parse(readFileSync(process.env.BLUEPRINT ?? here + '../plutus.json'));
const code = name => blueprint.validators.find(v => v.title.startsWith(`${name}.${name}.`)).compiledCode;
const v3 = s => ({ type: 'PlutusV3', script: s });

function scripts(seed) {
  const P_code = applyParamsToScript(code('parameter'), [c(0, [seed.txHash, BigInt(seed.outputIndex)]), clock]);
  const P = validatorToScriptHash(v3(P_code));
  const T_code = applyParamsToScript(code('topic_registry'), [P, clock]);
  const T = validatorToScriptHash(v3(T_code));
  const N_code = applyParamsToScript(code('node_registry'), [P, clock, c(0)]); // OpenAdmission
  const N = validatorToScriptHash(v3(N_code));
  const V_code = applyParamsToScript(code('slhdsa_verifier'), [P, T, N]);
  const V = validatorToScriptHash(v3(V_code));
  return { P, T, N, V, code: { P: P_code, T: T_code, N: N_code, V: V_code } };
}

// ---------------------------------------------------------------------
// Datums and redeemers (lib/pubsub/types.ak)

const pq = name => c(0, [4n, pqKey(name)]);
const pqAuthority = (S, signing, recovery) => c(2, [pq(signing), c(1, [pq(recovery)]), none, S.V]);
const restricted = keys => c(1, [[...keys].sort().map(k => c(0, [0n, k])), 1n]);
const topicDatum = t => c(0, [t.id, t.authority, t.policy, 4n, t.state ?? none, t.pending ?? none, BigInt(t.seq)]);
const nodeDatum = n => c(0, [
  n.nodeKey.pub, key(walletHash), n.topics, [c(0, [c(0, [text(n.host)]), 3001n])],
  DEPOSIT, BigInt(n.epoch), n.state ?? none, n.proof, n.root ?? none, BigInt(n.seq),
]);
const rootData = (S, root, recovery) => c(1, [pq(root), c(1, [pq(recovery)]), S.V]);
const proofOf = (S, nodeKey, rootName) =>
  nodeKey.sign(lp(text('pubsub/register/v2')) + lp(S.P) + lp(nodeKey.pub) + lp(walletHash) + lp(rootName ? pqKey(rootName) : ''));
const parameters = (S, anchorSlot, { pending = none, authority = c(1, [key(walletHash)]), tEpoch = T_EPOCH, anchorEpoch = 0n } = {}) => c(0, [
  c(0, [S.N, S.T]), tEpoch, anchorEpoch, BigInt(anchorSlot), pending, authority,
  CUTOFF, NOTICE, DEPOSIT, 1n, c(1, [0n, 0n, LEDGER_EPOCH, STABILISATION]),
]);

const Topic = { SetPolicy: 0, MoveEnd: 1, RemoveTopic: 2, ProposeHandOver: 3, AcceptHandOver: 4, Recover: 5, ReclaimTopic: 6 };
const Node = { UpdateNode: 0, Retire: 1, Claim: 2, ReclaimNode: 3, RecoverRoot: 4 };
const redeemer = (action, notAfter) => Data.to(c(0, [action, BigInt(notAfter)]));
const event = (tag, S, id, seq, kind, notAfter, prev, next) =>
  lp(text(tag)) + S.P + id + be(8, seq) + be(1, kind) + be(8, notAfter) + prev + next;

// The schedule (lib/pubsub/schedule.ak), with the announced change if any.
const schedule = () => {
  const pending = state.params?.pending;
  return {
    anchorSlot: BigInt(state.anchorSlot), anchorEpoch: BigInt(state.anchorEpoch ?? 0), tEpoch: BigInt(state.params?.tEpoch ?? T_EPOCH),
    change: pending ? { tEpoch: BigInt(pending.tEpoch), from: BigInt(pending.from) } : null,
  };
};
const startSlot = e => {
  const p = schedule();
  const since = BigInt(e) - p.anchorEpoch;
  if (!p.change) return p.anchorSlot + since * p.tEpoch;
  const before = p.change.from - p.anchorEpoch;
  const atCurrent = since < before ? since : before;
  const atNew = since - before > 0n ? since - before : 0n;
  return p.anchorSlot + atCurrent * p.tEpoch + atNew * p.change.tEpoch;
};
const epochAt = slot => {
  const p = schedule();
  const since = BigInt(slot) - p.anchorSlot;
  if (since < 0n) return p.anchorEpoch;
  const atCurrent = since / p.tEpoch;
  if (p.change) {
    const before = p.change.from - p.anchorEpoch;
    if (atCurrent >= before) return p.anchorEpoch + before + (since - before * p.tEpoch) / p.change.tEpoch;
  }
  return p.anchorEpoch + atCurrent;
};
/** The first epoch announced with notice from `latest`. */
const noticeEpoch = latest => {
  let e = epochAt(BigInt(latest) + 1n + NOTICE);
  while (startSlot(e) < BigInt(latest) + 1n + NOTICE) e += 1n;
  return e;
};

// ---------------------------------------------------------------------
// Transactions

const log = (step, txHash, extra = '') => console.log(`${step.padEnd(52)} ${txHash}${extra ? '  ' + extra : ''}`);
const outRef = (txHash, outputIndex) => ({ txHash, outputIndex });
const utxo = async r => {
  const [u] = await lucid.utxosByOutRef([r]);
  if (!u) throw new Error(`no output ${r.txHash}#${r.outputIndex}`);
  return u;
};
let refUtxos;
const refs = async () => (refUtxos ??= await lucid.utxosByOutRef(state.refs.map(([txHash, outputIndex]) => outRef(txHash, outputIndex))));
const paramUtxo = async () => utxo(state.param);

/** Window of ten minutes from now; `notAfter` is its upper end in ms. */
const window = () => {
  const from = now() - 60_000;
  const to = now() + 600_000;
  return { from, to, notAfter: to, latest: slotOf(to) };
};

async function submit(step, build, { signers = [] } = {}) {
  if (state.done[step]) return state.done[step];
  const tx = await (await build(lucid.newTx())).complete({ setCollateral: 5_000_000n });
  let signed = tx.sign.withWallet();
  for (const k of signers) signed = signed.sign.withPrivateKey(k.bech32);
  const done = await signed.complete();
  const txHash = await done.submit();
  await lucid.awaitTx(txHash);
  await wait();
  state.done[step] = txHash;
  save();
  log(step, txHash);
  return txHash;
}

const S = () => state.scripts;
const topicAddress = () => validatorToAddress(lucid.config().network, v3(S().code.T));
const nodeAddress = () => validatorToAddress(lucid.config().network, v3(S().code.N));
const paramAddress = () => validatorToAddress(lucid.config().network, v3(S().code.P));
const verifierReward = () => credentialToRewardAddress(lucid.config().network, { type: 'Script', hash: S().V });
const inline = d => ({ kind: 'inline', value: Data.to(d) });

// ---------------------------------------------------------------------
// Phase 1

async function deploy() {
  // A faucet pays one output: split it, so that the seed, the collateral
  // and the funds of each transaction are separate outputs.
  await submit('wallet: split the funds', async tx => tx
    .pay.ToAddress(walletAddress, { lovelace: 10_000_000n })
    .pay.ToAddress(walletAddress, { lovelace: 20_000_000n })
    .pay.ToAddress(walletAddress, { lovelace: 150_000_000n }));
  if (!state.scripts) {
    const funds = (await lucid.wallet().getUtxos()).filter(u => u.assets.lovelace === 20_000_000n);
    const seed = funds.sort((a, b) => Number(b.assets.lovelace - a.assets.lovelace))[0];
    state.seed = outRef(seed.txHash, seed.outputIndex);
    state.scripts = scripts(state.seed);
    save();
  }
  const s = S();
  console.log(`deployment ${s.P}\ntopic registry ${s.T}\nnode registry ${s.N}\nverifier ${s.V}`);
  const refOut = (tx, scriptCode) => tx.pay.ToAddressWithData(refsAddress, undefined,
    { lovelace: BigInt(bytes(scriptCode).length + 400) * 4_310n }, v3(scriptCode));
  const seedUtxo = async () => utxo(state.seed);
  const notSeed = async () => (await lucid.wallet().getUtxos()).filter(u => !(u.txHash === state.seed.txHash && u.outputIndex === state.seed.outputIndex));

  // The reference scripts, one to a transaction (16 KiB each), from funds
  // other than the seed, which the parameter token's minting spends.
  const names = { T: 'topic registry', V: 'verifier', N: 'node registry', P: 'parameter' };
  for (const k of ['T', 'V', 'N', 'P']) {
    await submit(`reference script: ${names[k]}`, async tx => refOut(tx.collectFrom(await notSeed()), s.code[k]));
  }
  state.refs ??= ['T', 'V', 'N', 'P'].map(k => [state.done[`reference script: ${names[k]}`], 0]);
  save();
  const [refT, refV, refN, refP] = await refs();

  await submit('verifier: register its stake credential', async tx =>
    tx.readFrom([refV]).registerStake(verifierReward(), Data.void()));

  const tip = slotOf(now());
  state.anchorSlot ??= tip;
  state.anchorEpoch ??= 0;
  save();
  const txHash = await submit('parameters: mint the one-shot token', async tx => tx
    .collectFrom([await seedUtxo()])
    .readFrom([refP])
    .mintAssets({ [s.P + parameterToken]: 1n }, Data.void())
    .pay.ToContract(paramAddress(), inline(parameters(s, state.anchorSlot)), { lovelace: 5_000_000n, [s.P + parameterToken]: 1n }));
  state.param ??= outRef(txHash, 0);
  state.params ??= { pending: null, authority: 'wallet' };
  save();
  void refT; void refN;
}

/** The parameter datum for the run's view `v` of it. */
const parameterDatum = v => {
  const pending = v.params.pending ? c(1, [BigInt(v.params.pending.tEpoch), BigInt(v.params.pending.from)]) : none;
  const authority = v.params.authority === 'immutable' ? c(0) : c(1, [key(walletHash)]);
  return parameters(S(), v.anchorSlot, { pending, authority, tEpoch: BigInt(v.params.tEpoch ?? T_EPOCH), anchorEpoch: BigInt(v.anchorEpoch) });
};

/**
 * Spends the parameter output with `action(w)`; `update(v, w)` turns the
 * run's view of the parameters into the next one, which the continuing
 * output states.
 */
async function parameterAction(step, action, update) {
  if (state.done[step]) return;
  const [, , , refP] = await refs();
  const w = window();
  const before = await paramUtxo();
  const next = update(structuredClone({ params: state.params, anchorSlot: state.anchorSlot, anchorEpoch: state.anchorEpoch }), w);
  const txHash = await submit(step, async tx => tx
    .collectFrom([before], Data.to(action(w)))
    .readFrom([refP])
    .addSignerKey(walletHash)
    .validFrom(w.from).validTo(w.to)
    .pay.ToContract(paramAddress(), inline(parameterDatum(next)), { lovelace: 5_000_000n, [S().P + parameterToken]: 1n }));
  Object.assign(state, { params: next.params, anchorSlot: next.anchorSlot, anchorEpoch: next.anchorEpoch });
  state.param = outRef(txHash, 0);
  save();
}

/** Creates a topic under `authority` from a wallet output. */
async function createTopic(name, authority, policy) {
  const step = `topic ${name}: create`;
  if (state.done[step]) return;
  const [refT] = await refs();
  const fund = (await lucid.wallet().getUtxos()).sort((a, b) => Number(b.assets.lovelace - a.assets.lovelace))[0];
  const v2 = authority.index === 2;
  const id = v2
    ? b2b256(lp(text('pubsub/topic/v2')) + fund.txHash + be(4, fund.outputIndex) + dataHash(authority))
    : b2b256(lp(text('pubsub/topic/v1')) + fund.txHash + be(4, fund.outputIndex));
  const topic = { id, authority, policy, seq: 0 };
  // Only the one wallet output is spent, so it is the first input and the
  // identifier derives from it.
  const tx = await lucid.newTx()
    .collectFrom([fund])
    .readFrom([refT, await paramUtxo()])
    .mintAssets({ [S().T + id]: 1n }, Data.to(c(0)))
    .pay.ToContract(topicAddress(), inline(topicDatum(topic)), { lovelace: ENTRY, [S().T + id]: 1n })
    .complete({ coinSelection: false, setCollateral: 5_000_000n });
  const txHash = await (await tx.sign.withWallet().complete()).submit();
  await lucid.awaitTx(txHash); await wait();
  state.done[step] = txHash;
  state.topics ??= {};
  state.topics[name] = { id, authority: Data.to(authority), policy: Data.to(policy), seq: 0, ref: outRef(txHash, 0) };
  save();
  log(step, txHash);
}

const topicOf = name => {
  const t = state.topics[name];
  return { ...t, authority: Data.from(t.authority), policy: Data.from(t.policy), state: t.state ? Data.from(t.state) : none, pending: t.pending ? Data.from(t.pending) : none };
};

/**
 * Spends topic `name` with `action`, writing `change(topic)` as its next
 * state, or closing it to the wallet when `close`. `signWith` names the
 * SLH-DSA key of the event; without it the wallet key authorises.
 */
async function topicAction(name, step, action, kind, { change, close, signWith, extraSigners = [] } = {}) {
  const full = `topic ${name}: ${step}`;
  if (state.done[full]) return;
  const t = topicOf(name);
  const [refT, refV] = await refs();
  const w = window();
  const current = topicDatum(t);
  const refund = addressData(walletHash);
  const nextTopic = close ? null : { ...t, ...change(t), seq: t.seq + 1 };
  const next = close ? null : topicDatum(nextTopic);
  const red = close ? c(action, [refund]) : c(action);
  let signature;
  if (signWith) {
    const message = event('pubsub/topic-event/v1', S(), t.id, t.seq + 1, kind, w.notAfter, dataHash(current), dataHash(close ? refund : next));
    signature = slhSign(signWith, message);
  }
  const spent = await utxo(t.ref);
  const txHash = await submit(full, async tx => {
    tx = tx.collectFrom([spent], redeemer(red, w.notAfter))
      .readFrom([refT, await paramUtxo(), ...(signWith ? [refV] : [])])
      .validFrom(w.from).validTo(w.to);
    if (signWith) tx = tx.withdraw(verifierReward(), 0n, Data.to(signature));
    else tx = tx.addSignerKey(walletHash);
    for (const k of extraSigners) tx = tx.addSignerKey(k.hash);
    if (close) {
      return tx.mintAssets({ [S().T + t.id]: -1n }, Data.to(c(1)))
        .pay.ToAddress(walletAddress, { lovelace: spent.assets.lovelace });
    }
    return tx.pay.ToContract(topicAddress(), inline(next), { lovelace: ENTRY, [S().T + t.id]: 1n });
  }, { signers: extraSigners });
  if (close) { state.topics[name].closed = txHash; }
  else {
    state.topics[name] = {
      ...state.topics[name], seq: nextTopic.seq, ref: outRef(txHash, 0),
      authority: Data.to(nextTopic.authority), policy: Data.to(nextTopic.policy),
      state: Data.to(nextTopic.state ?? none), pending: Data.to(nextTopic.pending ?? none),
    };
  }
  save();
}

async function registerNode(name, nodeKey, rootName, recoveryName) {
  const step = `node ${name}: register`;
  if (state.done[step]) return;
  const [, , refN] = await refs();
  const s = S();
  const topic = topicOf('classical');
  const n = {
    nodeKey, host: `${name}.preview.invalid`, topics: [topic.id], epoch: epochAt(slotOf(now())), seq: 0,
    proof: proofOf(s, nodeKey, rootName), root: rootName ? rootData(s, rootName, recoveryName) : none,
  };
  const w = window();
  const txHash = await submit(step, async tx => tx
    .readFrom([refN, await paramUtxo(), await utxo(topic.ref)])
    .validFrom(w.from).validTo(w.to)
    .mintAssets({ [s.N + nodeKey.pub]: 1n }, Data.to(c(0)))
    .addSignerKey(walletHash)
    .pay.ToContract(nodeAddress(), inline(nodeDatum(n)), { lovelace: DEPOSIT, [s.N + nodeKey.pub]: 1n }));
  state.nodes ??= {};
  state.nodes[name] = { key: name, rootName: rootName ?? null, recoveryName: recoveryName ?? null, datum: Data.to(nodeDatum(n)), seq: 0, ref: outRef(txHash, 0) };
  save();
}

/** Spends node `name`: `rewrite(fields)` returns the next datum's fields. */
async function nodeAction(name, step, action, kind, { rewrite, close, signWith } = {}) {
  const full = `node ${name}: ${step}`;
  if (state.done[full]) return;
  const n = state.nodes[name];
  const [, refV, refN] = await refs();
  const w = window();
  const current = Data.from(n.datum);
  const refund = addressData(walletHash);
  const next = close ? null : (() => {
    const f = [...current.fields];
    rewrite(f, w);
    f[9] = BigInt(n.seq + 1);
    return c(0, f);
  })();
  const red = close ? c(action, [refund]) : c(action);
  let signature;
  if (signWith) {
    const message = event('pubsub/node-event/v1', S(), current.fields[0], n.seq + 1, kind, w.notAfter, dataHash(current), dataHash(close ? refund : next));
    signature = slhSign(signWith, message);
  }
  const spent = await utxo(n.ref);
  const txHash = await submit(full, async tx => {
    tx = tx.collectFrom([spent], redeemer(red, w.notAfter))
      .readFrom([refN, await paramUtxo(), ...(signWith ? [refV] : [])])
      .addSignerKey(walletHash)
      .validFrom(w.from).validTo(w.to);
    if (signWith) tx = tx.withdraw(verifierReward(), 0n, Data.to(signature));
    if (close) {
      return tx.mintAssets({ [S().N + current.fields[0]]: -1n }, Data.to(c(1)))
        .pay.ToAddress(walletAddress, { lovelace: spent.assets.lovelace });
    }
    return tx.pay.ToContract(nodeAddress(), inline(next), { lovelace: DEPOSIT, [S().N + current.fields[0]]: 1n });
  });
  if (close) n.closed = txHash;
  else { n.datum = Data.to(next); n.seq += 1; n.ref = outRef(txHash, 0); }
  save();
}

/** Pays `datum` to a registry without its token, then takes it back. */
async function stray(registry, datum, reclaim) {
  const pay = `${registry} registry: an output without a token, ${reclaim ? 'its datum an entry\'s' : datum === null ? 'no datum' : 'its datum no entry\'s'}`;
  const address = registry === 'topic' ? topicAddress() : nodeAddress();
  const txHash = await submit(pay, async tx => tx.pay.ToContract(address, datum === null ? undefined : inline(datum), { lovelace: 3_000_000n }));
  const [refT, , refN] = await refs();
  const w = window();
  await submit(`${registry} registry: ${reclaim ? 'its owner reclaims it' : 'anyone sweeps it'}`, async tx => {
    tx = tx.collectFrom([await utxo(outRef(txHash, 0))], redeemer(reclaim ?? c(0), w.notAfter))
      .readFrom([registry === 'topic' ? refT : refN, await paramUtxo()])
      .validFrom(w.from).validTo(w.to)
      .pay.ToAddress(walletAddress, { lovelace: 3_000_000n });
    return reclaim ? tx.addSignerKey(walletHash) : tx;
  });
}

async function phase1() {
  // Preview is far past its first ledger epoch; the emulator starts at slot
  // 0, where no anchor passes the parameter policy (its ledger epoch has to
  // start a stabilisation window and a cutoff margin after slot 0).
  if (!onPreview && emulator.slot < Number(LEDGER_EPOCH) + 1000) emulator.awaitSlot(Number(LEDGER_EPOCH) + 1000);
  await deploy();
  const s = S();
  const nodeKeys = { plain: new Ed('node/plain'), rooted: new Ed('node/rooted'), stray: new Ed('node/stray') };
  const publisher = new Ed('publisher').pub;

  // Parameters: announce a change of the epoch length, move it, cancel it,
  // and announce it again for phase 2 to promote.
  const pending = from => v => { v.params.pending = { tEpoch: '7200', from: String(from) }; return v; };
  await parameterAction('parameters: announce a new epoch length',
    w => c(0, [7_200n, noticeEpoch(w.latest)]), (v, w) => pending(noticeEpoch(w.latest))(v));
  await parameterAction('parameters: move the change later',
    w => c(1, [7_200n, noticeEpoch(w.latest) + 2n]), (v, w) => pending(noticeEpoch(w.latest) + 2n)(v));
  await parameterAction('parameters: cancel the change', () => c(2), v => { v.params.pending = null; return v; });
  await parameterAction('parameters: announce it again, for phase 2',
    w => c(0, [7_200n, noticeEpoch(w.latest)]), (v, w) => pending(noticeEpoch(w.latest))(v));

  // A classical topic: create, set its policy, announce its end.
  await createTopic('classical', key(walletHash), restricted([publisher]));
  await topicAction('classical', 'set policy', Topic.SetPolicy, 1, { change: t => ({ policy: restricted([publisher, new Ed('publisher-2').pub]) }) });
  await topicAction('classical', 'announce the end', Topic.MoveEnd, 2, { change: () => ({ state: c(1, [noticeEpoch(window().latest) + 1n]) }) });

  // A post-quantum topic: every kind of event.
  await createTopic('post-quantum', pqAuthority(s, 'topic-pq/signing', 'topic-pq/recovery'), restricted([publisher]));
  await topicAction('post-quantum', 'set policy (kind 1)', Topic.SetPolicy, 1, { signWith: 'topic-pq/signing', change: () => ({ policy: c(0) }) });
  const handedTo = pqAuthority(s, 'topic-pq/successor', 'topic-pq/successor-recovery');
  await topicAction('post-quantum', 'propose a hand-over (kind 4)', Topic.ProposeHandOver, 4, {
    signWith: 'topic-pq/recovery', change: () => ({ pending: c(1, [handedTo, BigInt(now() + 86_400_000)]) }),
  });
  await topicAction('post-quantum', 'accept the hand-over (kind 5)', Topic.AcceptHandOver, 5, {
    signWith: 'topic-pq/successor', change: () => ({ authority: handedTo, pending: none }),
  });
  await topicAction('post-quantum', 'recover (kind 6)', Topic.Recover, 6, {
    signWith: 'topic-pq/successor-recovery', change: () => ({ authority: pqAuthority(s, 'topic-pq/recovered', 'topic-pq/recovered-recovery') }),
  });
  await topicAction('post-quantum', 'announce the end (kind 2)', Topic.MoveEnd, 2, {
    signWith: 'topic-pq/recovered', change: () => ({ state: c(1, [noticeEpoch(window().latest) + 1n]) }),
  });

  // A classical topic becomes post-quantum.
  await createTopic('becomes-pq', key(walletHash), c(0));
  const pqOwner = pqAuthority(s, 'topic-becomes/signing', 'topic-becomes/recovery');
  await topicAction('becomes-pq', 'propose a post-quantum successor', Topic.ProposeHandOver, 4, { change: () => ({ pending: c(1, [pqOwner, BigInt(now() + 86_400_000)]) }) });
  await topicAction('becomes-pq', 'the successor accepts (kind 5)', Topic.AcceptHandOver, 5, { signWith: 'topic-becomes/signing', change: () => ({ authority: pqOwner, pending: none }) });

  // Outputs that are no entries: reclaimed by their owner, swept by anyone.
  const strayTopic = topicDatum({ id: '00'.repeat(32), authority: key(walletHash), policy: c(0), seq: 0 });
  await stray('topic', strayTopic, c(Topic.ReclaimTopic, [addressData(walletHash)]));
  await stray('topic', 42n, null);

  // Nodes: a classical one and one with a post-quantum root.
  await registerNode('plain', nodeKeys.plain);
  await nodeAction('plain', 'update its endpoints', Node.UpdateNode, 1, { rewrite: f => { f[3] = [c(0, [c(0, [text('plain2.preview.invalid')]), 3002n])]; } });
  await nodeAction('plain', 'retire', Node.Retire, 2, { rewrite: (f, w) => { f[6] = c(1, [claimableFrom(w.latest)]); } });

  await registerNode('rooted', nodeKeys.rooted, 'node-root', 'node-root-recovery');
  await nodeAction('rooted', 'update (kind 1)', Node.UpdateNode, 1, { signWith: 'node-root', rewrite: f => { f[3] = [c(0, [c(0, [text('rooted2.preview.invalid')]), 3002n])]; } });
  await nodeAction('rooted', 'recover the root (kind 5)', Node.RecoverRoot, 5, {
    signWith: 'node-root-recovery',
    rewrite: f => { f[8] = rootData(s, 'node-root-2', 'node-root-2-recovery'); f[7] = proofOf(s, nodeKeys.rooted, 'node-root-2'); },
  });
  await nodeAction('rooted', 'retire (kind 2)', Node.Retire, 2, { signWith: 'node-root-2', rewrite: (f, w) => { f[6] = c(1, [claimableFrom(w.latest)]); } });

  const strayNode = nodeDatum({ nodeKey: nodeKeys.stray, host: 'stray.preview.invalid', topics: [], epoch: 0, seq: 0, proof: '00'.repeat(64) });
  await stray('node', strayNode, c(Node.ReclaimNode, [addressData(walletHash)]));
  await stray('node', null, null);

  const ready = Math.max(...phase2Times());
  console.log(`\nphase 1 done. Phase 2 can run from ${new Date(ready).toISOString()}.`);
}

/** N4: max(e_wait + D, e_last + 1), for the last slot `latest`. */
function claimableFrom(latest) {
  const l = BigInt(latest);
  const eWait = startSlot(epochAt(l)) === l ? epochAt(l) : epochAt(l) + 1n;
  return [eWait + 1n, epochAt(l + NOTICE - 1n) + 1n].reduce((a, b) => (a > b ? a : b));
}

/** When each phase-2 action may first run (ms). */
function phase2Times() {
  const ends = ['classical', 'post-quantum'].map(n => Data.from(state.topics[n].state).fields[0]);
  const claims = ['plain', 'rooted'].map(n => Data.from(state.nodes[n].datum).fields[6].fields[0]);
  const promote = BigInt(state.params.pending?.from ?? 0);
  return [...ends, ...claims, promote].map(e => timeOf(Number(startSlot(e))) + 120_000);
}

// ---------------------------------------------------------------------
// Phase 2

async function phase2() {
  const ready = Math.max(...phase2Times());
  if (now() < ready) {
    if (onPreview) {
      console.log(`not yet: phase 2 can run from ${new Date(ready).toISOString()} (${((ready - now()) / 3_600_000).toFixed(1)} h)`);
      return;
    }
    emulator.awaitSlot(Math.ceil((ready - now()) / 1000) + 10);
  }
  await topicAction('classical', 'remove', Topic.RemoveTopic, 3, { close: true });
  await topicAction('post-quantum', 'remove (kind 3)', Topic.RemoveTopic, 3, { close: true, signWith: 'topic-pq/recovered' });
  await nodeAction('plain', 'claim the deposit', Node.Claim, 3, { close: true });
  await nodeAction('rooted', 'claim the deposit (kind 3)', Node.Claim, 3, { close: true, signWith: 'node-root-2' });

  // The schedule re-anchors at the announced change; then the authority is
  // given up, which ends the run's power over the deployment.
  await parameterAction('parameters: promote the change', () => c(3), v => {
    const { tEpoch, from } = v.params.pending;
    v.anchorSlot = String(startSlot(BigInt(from)));
    v.anchorEpoch = from;
    v.params = { ...v.params, pending: null, tEpoch };
    return v;
  });
  await parameterAction('parameters: give up the authority', () => c(4, [c(0)]), v => { v.params.authority = 'immutable'; return v; });

  // The reference scripts go back to the wallet.
  await submit('reference scripts: back to the wallet', async tx => tx.collectFrom(await refs()).addSignerKey(walletHash).pay.ToAddress(walletAddress, { lovelace: 1_000_000n }), { signers: [refsKey] });
  void refsKey;
  console.log('\nphase 2 done: every action has run.');
}

// ---------------------------------------------------------------------

const command = process.argv[2] ?? (onPreview ? 'status' : 'all');
console.log(`network ${network}, wallet ${walletAddress}`);
if (command === 'status') {
  console.log(JSON.stringify({ done: state.done, scripts: state.scripts && { P: state.scripts.P, T: state.scripts.T, N: state.scripts.N, V: state.scripts.V } }, null, 2));
} else {
  if (command === 'phase1' || command === 'all') await phase1();
  if (command === 'phase2' || command === 'all') await phase2();
  const balance = (await lucid.wallet().getUtxos()).reduce((s, u) => s + u.assets.lovelace, 0n);
  console.log(`wallet balance ${Number(balance) / 1e6} ADA, ${Object.keys(state.done).length} transactions`);
}

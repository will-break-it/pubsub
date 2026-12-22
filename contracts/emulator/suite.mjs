// Emulator suite and Plutus budget spike for the pubsub contracts
// (feature 019, PQ01 and PQ03.3).
//
// Builds real transactions with CML and submits them to Scalus's ledger
// emulator (phase-1 ledger rules and phase-2 Plutus evaluation) with mainnet's
// execution limits: 16.5 million memory units, 10 billion CPU steps, 16,384
// bytes. Every key here is a PUBLIC test fixture.
//
//   node suite.mjs            the whole suite
//   SPIKE_ONLY=1 node suite.mjs   the budget spike alone
//
// Results go to results/results.json.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { blake2b } from '@noble/hashes/blake2b';
import { CML, Constr, Data, applyParamsToScript, validatorToScriptHash } from '@lucid-evolution/lucid';
import { CardanoInfo, Emulator, Utxo } from 'scalus';
import { serialiseData } from './plutus-encoding.mjs';

const here = new URL('.', import.meta.url).pathname;
const resultDir = here + 'results';
mkdirSync(resultDir, { recursive: true });
const spikeOnly = process.env.SPIKE_ONLY === '1';
const skipSpike = process.env.SKIP_SPIKE === '1';

// ---------------------------------------------------------------------
// Encoding helpers

const hex = b => Buffer.from(b).toString('hex');
const bytes = h => Buffer.from(h, 'hex');
const text = s => Buffer.from(s).toString('hex');
const be = (n, v) => BigInt(v).toString(16).padStart(2 * n, '0');
const lp = h => be(4, h.length / 2) + h;
const b2b256 = h => hex(blake2b(bytes(h), { dkLen: 32 }));
const b2b224 = h => hex(blake2b(bytes(h), { dkLen: 28 }));
const dataHash = d => b2b256(serialiseData(d));
const c = (tag, fields = []) => new Constr(tag, fields);
const none = c(0);
const some = x => c(1, [x]);
const list = (Type, xs) => { const l = Type.new(); xs.forEach(x => l.add(x)); return l; };

// ---------------------------------------------------------------------
// Network: preview's slot clock with mainnet's execution limits

const zeroTime = 1666656000000;
const info = CardanoInfo.preview();
const slotTime = s => BigInt(zeroTime + s * 1000);
const clock = c(0, [BigInt(zeroTime), 0n, 1000n]);
const limits = { memory: 16_500_000n, steps: 10_000_000_000n, bytes: 16_384 };

// ---------------------------------------------------------------------
// Keys

const signer = request => {
  const p = spawnSync('python3', ['-I', here + 'signer.py'], {
    input: JSON.stringify(request), encoding: 'utf8', maxBuffer: 1 << 22, timeout: 1_800_000,
  });
  if (p.error) throw p.error;
  assert.equal(p.status, 0, p.stderr);
  return JSON.parse(p.stdout);
};
const pqKeyCache = new Map();
const pqKey = label => {
  if (!pqKeyCache.has(label)) pqKeyCache.set(label, signer({ action: 'key', label }).key);
  return pqKeyCache.get(label);
};

class Ed {
  constructor(seedByte) {
    this.sk = CML.PrivateKey.from_normal_bytes(bytes(seedByte.repeat(32)));
    this.pub = hex(this.sk.to_public().to_raw_bytes());
    this.hash = this.sk.to_public().hash().to_hex();
    this.address = CML.EnterpriseAddress.new(0, CML.Credential.new_pub_key(CML.Ed25519KeyHash.from_hex(this.hash))).to_address();
  }
  sign(h) { return this.sk.sign(bytes(h)).to_hex(); }
}
const funder = new Ed('11');
const team = [new Ed('21'), new Ed('22'), new Ed('23')];
const operator = new Ed('31');
const nodeKey = new Ed('41');
const cosigner = new Ed('51');

// ---------------------------------------------------------------------
// Scripts

const blueprint = JSON.parse(readFileSync(here + '../plutus.json'));
const code = name => blueprint.validators.find(v => v.title.startsWith(`${name}.${name}.`)).compiledCode;
const script = compiled => ({ type: 'PlutusV3', script: compiled });
const hashOf = compiled => validatorToScriptHash(script(compiled));
const scriptAddress = h => CML.EnterpriseAddress.new(0, CML.Credential.new_script(CML.ScriptHash.from_hex(h))).to_address();

const seedRef = { txHash: 'f1'.repeat(32), index: 0 };
const outRefData = r => c(0, [r.txHash, BigInt(r.index)]);
const opensAt = slotTime(1_000_000);
const admission = c(1, [team.map(k => k.hash), 2n, c(1, [opensAt])]);

const P_code = applyParamsToScript(code('parameter'), [outRefData(seedRef), clock]);
const P = hashOf(P_code);
const T_code = applyParamsToScript(code('topic_registry'), [P, clock]);
const T = hashOf(T_code);
const N_code = applyParamsToScript(code('node_registry'), [P, clock, admission]);
const N = hashOf(N_code);
const V_code = applyParamsToScript(code('slhdsa_verifier'), [P, T, N]);
const V = hashOf(V_code);
const scriptBytes = Object.fromEntries([['parameter', P_code], ['topic_registry', T_code], ['node_registry', N_code], ['slhdsa_verifier', V_code]]
  .map(([k, v]) => [k, CML.PlutusV3Script.from_cbor_hex(v).to_raw_bytes().length]));
const parameterToken = text('pubsub/parameters');

// ---------------------------------------------------------------------
// Ledger

const output = (address, coin, { assets = [], datum, scriptRef } = {}) => {
  let value = CML.Value.from_coin(coin);
  if (assets.length) {
    const ma = CML.MultiAsset.new();
    for (const [policy, name, qty] of assets) {
      const m = ma.get_assets(CML.ScriptHash.from_hex(policy)) ?? CML.MapAssetNameToCoin.new();
      m.insert(CML.AssetName.from_raw_bytes(bytes(name)), qty);
      ma.insert_assets(CML.ScriptHash.from_hex(policy), m);
    }
    value = CML.Value.new(coin, ma);
  }
  const out = CML.ConwayFormatTxOut.new(address, value);
  if (datum !== undefined) out.set_datum_option(CML.DatumOption.new_datum(CML.PlutusData.from_cbor_hex(Data.to(datum))));
  if (scriptRef) out.set_script_reference(CML.Script.new_plutus_v3(CML.PlutusV3Script.from_cbor_hex(scriptRef)));
  return CML.TransactionOutput.new_conway_format_tx_out(out);
};
const txIn = r => CML.TransactionInput.new(CML.TransactionHash.from_hex(r.txHash), BigInt(r.index));
const genesisUtxo = (r, out) => Utxo.fromCbor(CML.TransactionUnspentOutput.new(txIn(r), out).to_cbor_bytes());

const collateralRef = { txHash: 'c0'.repeat(32), index: 0 };
const fundRef = { txHash: 'f0'.repeat(32), index: 0 };
const refScripts = { txHash: 'e0'.repeat(32) };
const refOf = name => ({ txHash: refScripts.txHash, index: ['topic_registry', 'node_registry', 'slhdsa_verifier', 'parameter'].indexOf(name) });

function freshEmulator() {
  const utxos = [
    genesisUtxo(fundRef, output(funder.address, 100_000_000_000n)),
    genesisUtxo(seedRef, output(funder.address, 100_000_000n)),
    genesisUtxo(collateralRef, output(funder.address, 10_000_000n)),
    ...[T_code, N_code, V_code, P_code].map((s, i) => genesisUtxo({ txHash: refScripts.txHash, index: i }, output(funder.address, 60_000_000n, { scriptRef: s }))),
  ];
  return Emulator.create(info, {
    // In ledger epoch 2: the anchor's ledger epoch starts a stabilisation
    // window and a cutoff margin after the zero slot, as the parameter
    // policy requires.
    slot: 200_000, utxos,
    stakeRegistrations: [{ credentialType: 'script', credentialHash: V, rewards: 0n }],
    protocolParams: { maxTxExecutionMemory: limits.memory, maxTxExecutionSteps: limits.steps },
  });
}

const costModels = (emulator) => CML.CostModels.from_json(JSON.stringify({ '2': emulator.getProtocolParameters().costModels.PlutusV3 }));
const cmpRef = (a, b) => a.txHash < b.txHash ? -1 : a.txHash > b.txHash ? 1 : a.index - b.index;

/**
 * Builds a transaction. `inputs`: [{ ref, redeemer? }]; `mint`: [{ policy,
 * name, qty, redeemer }]; `withdrawals`: [{ script, redeemer }];
 * `outputs`: CML outputs; the change goes back to the funder. `budgets`
 * maps a redeemer key ("spend:i", "mint:i", "reward:i") to ex units.
 */
function buildTx(em, spec, budgets) {
  const inputs = [...spec.inputs].sort((a, b) => cmpRef(a.ref, b.ref));
  const resolved = em.getUtxos({ outRefs: inputs.map(i => ({ txHash: i.ref.txHash, outputIndex: i.ref.index })) });
  assert.equal(resolved.length, inputs.length, 'every input resolves');
  const inCoin = resolved.reduce((s, u) => s + u.value.coin, 0n);
  const fee = spec.fee ?? 4_000_000n;
  const outs = [...spec.outputs];
  const outCoin = outs.reduce((s, o) => s + o.amount().coin(), 0n);
  outs.push(output(funder.address, inCoin - outCoin - fee));
  const body = CML.TransactionBody.new(list(CML.TransactionInputList, inputs.map(i => txIn(i.ref))), list(CML.TransactionOutputList, outs), fee);
  body.set_validity_interval_start(BigInt(spec.lower));
  body.set_ttl(BigInt(spec.upper));
  // Every registry script reads the parameter output.
  const refs = [...(spec.refInputs ?? [])];
  if (currentParamRef && !refs.some(r => r.txHash === currentParamRef.txHash && r.index === currentParamRef.index)) refs.push(currentParamRef);
  if (refs.length) body.set_reference_inputs(list(CML.TransactionInputList, refs.map(txIn)));
  const redeemers = CML.MapRedeemerKeyToRedeemerVal.new();
  const units = key => budgets?.[key] ?? { memory: 8_000_000n, steps: 4_000_000_000n };
  const addRedeemer = (tag, index, data, key) => {
    const u = units(key);
    redeemers.insert(CML.RedeemerKey.new(tag, BigInt(index)), CML.RedeemerVal.new(CML.PlutusData.from_cbor_hex(Data.to(data)), CML.ExUnits.new(u.memory, u.steps)));
  };
  inputs.forEach((i, n) => { if (i.redeemer !== undefined) addRedeemer(CML.RedeemerTag.Spend, n, i.redeemer, `spend:${n}`); });
  if (spec.mint?.length) {
    const mint = CML.Mint.new();
    const policies = [...new Set(spec.mint.map(m => m.policy))].sort();
    for (const policy of policies) {
      const names = CML.MapAssetNameToNonZeroInt64.new();
      for (const m of spec.mint.filter(m => m.policy === policy)) names.insert(CML.AssetName.from_raw_bytes(bytes(m.name)), m.qty);
      mint.insert_assets(CML.ScriptHash.from_hex(policy), names);
    }
    body.set_mint(mint);
    policies.forEach((policy, n) => addRedeemer(CML.RedeemerTag.Mint, n, spec.mint.find(m => m.policy === policy).redeemer, `mint:${n}`));
  }
  if (spec.withdrawals?.length) {
    const w = CML.MapRewardAccountToCoin.new();
    spec.withdrawals.forEach(x => w.insert(CML.RewardAddress.new(0, CML.Credential.new_script(CML.ScriptHash.from_hex(x.script))), 0n));
    body.set_withdrawals(w);
    spec.withdrawals.forEach((x, n) => addRedeemer(CML.RedeemerTag.Reward, n, x.redeemer, `reward:${n}`));
  }
  const signers = [funder, ...(spec.signers ?? [])];
  const required = [...new Set((spec.signers ?? []).map(k => k.hash))];
  if (required.length) body.set_required_signers(list(CML.Ed25519KeyHashList, required.map(h => CML.Ed25519KeyHash.from_hex(h))));
  const witnesses = CML.TransactionWitnessSet.new();
  if (redeemers.len() > 0) {
    body.set_collateral_inputs(list(CML.TransactionInputList, [txIn(collateralRef)]));
    body.set_total_collateral(10_000_000n);
    const r = CML.Redeemers.new_map_redeemer_key_to_redeemer_val(redeemers);
    body.set_script_data_hash(CML.hash_script_data(r, costModels(em)));
    witnesses.set_redeemers(r);
  }
  const bodyHash = CML.hash_transaction(body);
  const unique = [...new Map(signers.map(k => [k.hash, k])).values()];
  witnesses.set_vkeywitnesses(list(CML.VkeywitnessList, unique.map(k => CML.make_vkey_witness(bodyHash, k.sk))));
  return CML.Transaction.new(body, witnesses, true);
}

const keyOf = (b) => `${b.tag === 'Spend' || b.tag === 0 ? 'spend' : b.tag === 'Mint' || b.tag === 1 ? 'mint' : b.tag === 'Reward' || b.tag === 3 ? 'reward' : String(b.tag).toLowerCase()}:${b.index}`;

/** Evaluates, rebuilds with the measured units, submits. */
function submit(em, spec) {
  let tx = buildTx(em, spec);
  let budget = [];
  const hasScripts = tx.witness_set().redeemers() !== undefined;
  if (hasScripts) {
    try {
      budget = em.evaluateTx(tx.to_cbor_bytes());
    } catch (e) {
      return { isSuccess: false, errorRule: 'ScriptFailure', error: e.message, logs: e.logs };
    }
    const budgets = Object.fromEntries(budget.map(b => [keyOf(b), { memory: BigInt(b.budget.memory), steps: BigInt(b.budget.steps) }]));
    tx = buildTx(em, spec, budgets);
  }
  const result = em.submitTx(tx.to_cbor_bytes());
  return {
    ...result, isSuccess: result.isSuccess, txHash: result.txHash, errorRule: result.errorRule, error: result.error,
    size: tx.to_cbor_bytes().length,
    budget: budget.map(b => ({ purpose: keyOf(b), memory: BigInt(b.budget.memory), steps: BigInt(b.budget.steps) })),
  };
}

const results = { accepted: [], refused: [], spike: [] };
const ok = (name, r) => {
  assert.equal(r.isSuccess, true, `${name}: ${r.errorRule}: ${r.error} ${JSON.stringify(r.logs ?? [])}`);
  results.accepted.push(name);
  console.log(`accepted  ${name}`);
  return r;
};
const refused = (name, r, rule = 'ScriptFailure') => {
  assert.equal(r.isSuccess, false, `${name}: unexpectedly accepted`);
  if (rule) assert.equal(r.errorRule, rule, `${name}: ${r.errorRule}: ${r.error}`);
  results.refused.push({ name, rule: r.errorRule });
  console.log(`refused   ${name} (${r.errorRule})`);
};

// ---------------------------------------------------------------------
// Datums

const pq = key => c(0, [4n, key]);
// Every post-quantum authority the validators write names a recovery key
// distinct from its signing key; `recovery: null` builds one without, which
// the creation guard refuses.
const pqAuthority = ({ signing, recovery = `${signing}-recovery`, cosign }) =>
  c(2, [pq(pqKey(signing)), recovery ? some(pq(pqKey(recovery))) : none, cosign ? some(cosign.hash) : none, V]);
const restricted = (entries, quorum = 1n) => c(1, [[...entries].sort((a, b) => a.key < b.key ? -1 : 1).map(e => c(0, [BigInt(e.alg), e.key])), quorum]);
const topicDatum = t => c(0, [t.id, t.authority, t.policy, t.retention ?? 4n, t.state ?? none, t.pending ?? none, BigInt(t.seq)]);
const topicRedeemer = (action, notAfter) => c(0, [action, notAfter]);
const SetPolicy = c(0);
const Create = c(0);
const tEpoch = 21_600n; // six hours of one-second slots
const parameters = (anchorSlot) => c(0, [
  c(0, [N, T]), tEpoch, 0n, BigInt(anchorSlot), none, c(1, [c(0, [team[0].hash])]),
  // Preview's ledger epochs (86,400 slots, a stabilisation window of
  // 25,920): the cutoff margin is at least three quarters of the window,
  // and the notice at least a ledger epoch, the window and the margin.
  19_440n, 132_000n, 50_000_000n, 1n, c(1, [0n, 0n, 86_400n, 25_920n]),
]);
const slhKeys = n => Array.from({ length: n }, (_, i) => ({ alg: 4, key: b2b256(be(4, i)) }));

function topicEvent({ id, seq, kind, notAfter, prev, next }) {
  return lp(text('pubsub/topic-event/v1')) + P + id + be(8, seq) + be(1, kind) + be(8, notAfter) + prev + next;
}

// ---------------------------------------------------------------------
// Flows

let currentParamRef = null;

function deploy(em) {
  currentParamRef = null;
  const r = ok('deployment: one-shot parameter token', submit(em, {
    inputs: [{ ref: seedRef }, { ref: fundRef }],
    refInputs: [refOf('parameter')],
    outputs: [output(scriptAddress(P), 5_000_000n, { assets: [[P, parameterToken, 1n]], datum: parameters(em.getSlot()) })],
    mint: [{ policy: P, name: parameterToken, qty: 1n, redeemer: c(0) }],
    lower: em.getSlot(), upper: em.getSlot() + 600,
  }));
  currentParamRef = { txHash: r.txHash, index: 0 };
  return { paramRef: currentParamRef, fund: { txHash: r.txHash, index: 1 } };
}

/** Creates a topic; returns its reference, identifier and datum. */
function createTopic(em, fund, authority, policy, { name = 'topic creation (version 2 identifier)', idOverride } = {}) {
  const id = idOverride ?? (authority.index === 2
    ? b2b256(lp(text('pubsub/topic/v2')) + fund.txHash + be(4, fund.index) + dataHash(authority))
    : b2b256(lp(text('pubsub/topic/v1')) + fund.txHash + be(4, fund.index)));
  const datum = topicDatum({ id, authority, policy, seq: 0 });
  const r = submit(em, {
    inputs: [{ ref: fund }],
    refInputs: [refOf('topic_registry')],
    outputs: [output(scriptAddress(T), 20_000_000n, { assets: [[T, id, 1n]], datum })],
    mint: [{ policy: T, name: id, qty: 1n, redeemer: Create }],
    lower: em.getSlot(), upper: em.getSlot() + 600,
  });
  return { r, ref: { txHash: r.txHash, index: 0 }, fund: { txHash: r.txHash, index: 1 }, id, datum, authority, policy, seq: 0 };
}

/** A set-policy spend of `topic` carrying a signed event. */
function setPolicySpec(em, topic, fund, newPolicy, { signWith, steps, cosign, tamper, notAfterSlot, extraOutputs = [], outputPolicy, noWithdrawal } = {}) {
  const lower = em.getSlot();
  const upper = lower + 600;
  const notAfter = slotTime(notAfterSlot ?? upper);
  const next = topicDatum({ id: topic.id, authority: topic.authority, policy: newPolicy, seq: topic.seq + 1 });
  const written = outputPolicy ? topicDatum({ id: topic.id, authority: topic.authority, policy: outputPolicy, seq: topic.seq + 1 }) : next;
  const message = topicEvent({ id: topic.id, seq: topic.seq + 1, kind: 1, notAfter, prev: dataHash(topic.datum), next: dataHash(next) });
  const signed = signer({ action: 'sign', label: signWith, message, ...(steps ?? {}) });
  let signature = signed.signature;
  if (tamper) signature = (signature.startsWith('00') ? '01' : '00') + signature.slice(2);
  return {
    spec: {
      inputs: [{ ref: topic.ref, redeemer: topicRedeemer(SetPolicy, notAfter) }, { ref: fund }],
      refInputs: [refOf('topic_registry'), refOf('slhdsa_verifier')],
      outputs: [output(scriptAddress(T), 20_000_000n, { assets: [[T, topic.id, 1n]], datum: written }), ...extraOutputs],
      withdrawals: noWithdrawal ? [] : [{ script: V, redeemer: signature }],
      signers: cosign ? [cosign] : [],
      lower, upper,
      fee: 6_000_000n,
    },
    next, steps: signed.steps,
  };
}

// ---------------------------------------------------------------------
// 1. Budget spike (PQ01): set policy with a 95th-percentile signature

// The 95th percentile of the verifier's WOTS+ chain steps over hedged
// signatures is 2,010 (Monte Carlo, 100,000 draws: mean 1,870, p99 2,055,
// largest seen 2,220). The signer re-signs until it lands at or above it.
const p95 = { min_steps: 2010, max_steps: 2030, seed: 95 };
const p50 = { min_steps: 1870, max_steps: 1880, seed: 50 };

for (const size of skipSpike ? [] : [16, 32, 64]) {
  for (const [label, steps] of [['p95', p95], ...(size === 16 ? [['p50', p50]] : [])]) {
    const em = freshEmulator();
    const { fund } = deploy(em);
    const authority = pqAuthority({ signing: 'authority' });
    const topic = createTopic(em, fund, authority, restricted(slhKeys(size - 1), 1n));
    ok(`topic creation, ${size - 1} members`, topic.r);
    const { spec, steps: chainSteps } = setPolicySpec(em, topic, topic.fund, restricted(slhKeys(size), 1n), { signWith: 'authority', steps });
    const r = ok(`set policy, ${size} members, ${label} signature (${chainSteps} chain steps)`, submit(em, spec));
    const memory = r.budget.reduce((s, b) => s + b.memory, 0n);
    const cpu = r.budget.reduce((s, b) => s + b.steps, 0n);
    const row = {
      members: size, signature: label, chainSteps,
      perScript: r.budget.map(b => ({ purpose: b.purpose === 'spend:0' ? 'topic registry (spend)' : b.purpose === 'reward:0' ? 'SLH-DSA verifier (withdraw-zero)' : b.purpose, memory: String(b.memory), steps: String(b.steps) })),
      memory: String(memory), steps: String(cpu), txBytes: r.size,
      memoryPct: Number(memory * 10000n / limits.memory) / 100,
      stepsPct: Number(cpu * 10000n / limits.steps) / 100,
      bytesPct: Math.round(r.size * 10000 / limits.bytes) / 100,
    };
    results.spike.push(row);
    console.log(JSON.stringify(row));
  }
}

if (!spikeOnly) {
  // -------------------------------------------------------------------
  // 2. Topic registry: refusals (PQ03.3)
  const em = freshEmulator();
  const { fund, paramRef } = deploy(em);
  const authority = pqAuthority({ signing: 'authority' });
  const topic = createTopic(em, fund, authority, restricted(slhKeys(3), 1n));
  ok('topic creation, version 2 identifier', topic.r);
  const four = restricted(slhKeys(4), 1n);
  const quick = { min_steps: 0, max_steps: 10_000, seed: 1 };

  refused('set policy without the verifier', submit(em, setPolicySpec(em, topic, topic.fund, four, { signWith: 'authority', steps: quick, noWithdrawal: true }).spec));
  refused('set policy signed by another key', submit(em, setPolicySpec(em, topic, topic.fund, four, { signWith: 'intruder', steps: quick }).spec));
  refused('set policy with a tampered signature', submit(em, setPolicySpec(em, topic, topic.fund, four, { signWith: 'authority', steps: quick, tamper: true }).spec));
  refused('expired event (upper bound after not_after)', submit(em, setPolicySpec(em, topic, topic.fund, four, { signWith: 'authority', steps: quick, notAfterSlot: em.getSlot() + 10 }).spec));
  refused('hostile wrapper: valid signature, other output datum', submit(em, setPolicySpec(em, topic, topic.fund, four, { signWith: 'authority', steps: quick, outputPolicy: restricted(slhKeys(5), 1n) }).spec));
  refused('second registry output', submit(em, setPolicySpec(em, topic, topic.fund, four, { signWith: 'authority', steps: quick, extraOutputs: [output(scriptAddress(T), 5_000_000n, { datum: topic.datum })] }).spec));
  refused('quorum topic with an Ed25519 member', submit(em, setPolicySpec(em, topic, topic.fund, restricted([...slhKeys(3), { alg: 0, key: 'ff'.repeat(32) }], 2n), { signWith: 'authority', steps: quick }).spec));
  ok('set policy, quorum 3 of 4 SLH-DSA members', submit(em, setPolicySpec(em, topic, topic.fund, restricted(slhKeys(4), 3n), { signWith: 'authority', steps: quick }).spec));

  // A topic with a classical co-signer.
  const em2 = freshEmulator();
  const d2 = deploy(em2);
  const coAuthority = pqAuthority({ signing: 'authority', cosign: cosigner });
  const coTopic = createTopic(em2, d2.fund, coAuthority, restricted(slhKeys(2), 1n));
  ok('topic creation with a co-signer', coTopic.r);
  refused('set policy without the co-signer', submit(em2, setPolicySpec(em2, coTopic, coTopic.fund, four, { signWith: 'authority', steps: quick }).spec));
  ok('set policy with the co-signer', submit(em2, setPolicySpec(em2, coTopic, coTopic.fund, four, { signWith: 'authority', steps: quick, cosign: cosigner }).spec));

  // Creation guard.
  const em3 = freshEmulator();
  const d3 = deploy(em3);
  refused('creation with a version 1 identifier for a post-quantum authority',
    createTopic(em3, d3.fund, authority, restricted(slhKeys(2), 1n), { idOverride: b2b256(lp(text('pubsub/topic/v1')) + d3.fund.txHash + be(4, d3.fund.index)) }).r);
  refused('creation of a post-quantum topic without a recovery key',
    createTopic(em3, d3.fund, pqAuthority({ signing: 'authority', recovery: null }), restricted(slhKeys(2), 1n)).r);
  refused('creation with an unsorted publisher list',
    createTopic(em3, d3.fund, authority, c(1, [[c(0, [4n, 'ff'.repeat(32)]), c(0, [4n, '00'.repeat(32)])], 1n])).r);
  const classical = createTopic(em3, d3.fund, c(0, [operator.hash]), restricted([{ alg: 0, key: nodeKey.pub }], 1n), { name: 'classical' });
  ok('topic creation, classical owner (version 1 identifier)', classical.r);

  // -------------------------------------------------------------------
  // 3. Node registry: the creation guard and admission
  const node = (topicIds, seq = 0) => c(0, [
    nodeKey.pub, c(0, [operator.hash]), topicIds, [c(0, [c(0, [text('node.example')]), 3001n])],
    50_000_000n, 0n, none,
    nodeKey.sign(lp(text('pubsub/register/v2')) + lp(P) + lp(nodeKey.pub) + lp(operator.hash) + lp('')),
    none, BigInt(seq),
  ]);
  const register = (admitters, { lowerSlot } = {}) => {
    if (lowerSlot) em3.setSlot(lowerSlot);
    return submit(em3, {
      inputs: [{ ref: classical.fund }],
      refInputs: [d3.paramRef, classical.ref, refOf('node_registry')],
      outputs: [output(scriptAddress(N), 50_000_000n, { assets: [[N, nodeKey.pub, 1n]], datum: node([classical.id]) })],
      mint: [{ policy: N, name: nodeKey.pub, qty: 1n, redeemer: Create }],
      signers: [operator, ...admitters],
      lower: em3.getSlot(), upper: em3.getSlot() + 600,
    });
  };
  refused('node registration with one admitter of two required', register([team[0]]));
  const reg = ok('node registration admitted by 2 of 3', register([team[0], team[2]]));
  results.registrationBudget = reg.budget.map(b => ({ purpose: b.purpose, memory: String(b.memory), steps: String(b.steps) }));

  // -------------------------------------------------------------------
  // 4. A classical topic becomes post-quantum: propose, then accept with
  //    the new signing key's kind-5 event.
  const pqTo = pqAuthority({ signing: 'handover-signing', recovery: 'handover-recovery' });
  let lower = em3.getSlot();
  const expires = slotTime(lower + 100_000);
  const proposed = topicDatum({ id: classical.id, authority: classical.authority, policy: classical.policy, pending: c(1, [pqTo, expires]), seq: 1 });
  const propose = ok('classical topic proposes a hand-over to a post-quantum authority', submit(em3, {
    inputs: [{ ref: classical.ref, redeemer: topicRedeemer(c(3), slotTime(lower + 600)) }, { ref: { txHash: reg.txHash, index: 1 } }],
    refInputs: [refOf('topic_registry')],
    outputs: [output(scriptAddress(T), 20_000_000n, { assets: [[T, classical.id, 1n]], datum: proposed })],
    signers: [operator],
    lower, upper: lower + 600,
  }));
  lower = em3.getSlot();
  const accepted = topicDatum({ id: classical.id, authority: pqTo, policy: classical.policy, seq: 2 });
  const acceptSpec = (label) => {
    const notAfter = slotTime(lower + 600);
    const message = topicEvent({ id: classical.id, seq: 2, kind: 5, notAfter, prev: dataHash(proposed), next: dataHash(accepted) });
    return {
      inputs: [{ ref: { txHash: propose.txHash, index: 0 }, redeemer: topicRedeemer(c(4), notAfter) }, { ref: { txHash: propose.txHash, index: 1 } }],
      refInputs: [refOf('topic_registry'), refOf('slhdsa_verifier')],
      outputs: [output(scriptAddress(T), 20_000_000n, { assets: [[T, classical.id, 1n]], datum: accepted })],
      withdrawals: [{ script: V, redeemer: signer({ action: 'sign', label, message }).signature }],
      lower, upper: lower + 600, fee: 6_000_000n,
    };
  };
  refused('hand-over accepted with a signature by another key', submit(em3, acceptSpec('handover-recovery')));
  ok('hand-over accepted by the new post-quantum signing key', submit(em3, acceptSpec('handover-signing')));
}

writeFileSync(resultDir + '/results.json', JSON.stringify({
  scope: 'Scalus ledger emulator (phase 1 and phase 2), preview slot clock, mainnet execution limits; no public testnet',
  scalus: '1.4.1', aiken: blueprint.preamble.compiler.version, protocolMajorVersion: info.protocolParams.protocolMajorVersion,
  limits: { memory: String(limits.memory), steps: String(limits.steps), bytes: limits.bytes },
  scriptBytes, deployment: P, topicRegistry: T, nodeRegistry: N, verifier: V,
  ...results,
}, null, 2) + '\n');
console.log('done');

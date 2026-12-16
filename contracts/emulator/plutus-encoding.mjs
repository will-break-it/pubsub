// Vendored from IOG cardano-pq-explorations, experiments/hash-sigs-plutus/offchain/plutus-encoding.mjs,
// commit 87cfed6 (Apache License 2.0). Constructors 0 to 6 only, byte strings of at most 64 bytes.
import { Constr, Data } from '@lucid-evolution/lucid';

// Encoding used by Plutus serialiseData: non-empty lists/constructor fields
// indefinite, maps definite. Lucid's default
// Data.to uses indefinite maps, while its canonical mode uses definite lists;
// neither mode alone matches serialiseData for this message.
// Bytestring encoding is delegated to Lucid's Data.to. The fixture uses only
// bytestrings of 32 bytes or fewer, so it does not test chunking of longer values.
export function serialiseData(data) {
  if (data instanceof Constr) {
    if (data.index < 0 || data.index > 6) throw new Error('unsupported fixture constructor');
    return (0xd879 + data.index).toString(16) + serialiseData(data.fields);
  }
  if (Array.isArray(data)) {
    return data.length ? '9f' + data.map(serialiseData).join('') + 'ff' : '80';
  }
  if (data instanceof Map) {
    const length = Data.to(BigInt(data.size), undefined, { canonical: true });
    const header = (parseInt(length.slice(0, 2), 16) + 0xa0).toString(16) + length.slice(2);
    return header + [...data].map(([k, v]) => serialiseData(k) + serialiseData(v)).join('');
  }
  return Data.to(data);
}

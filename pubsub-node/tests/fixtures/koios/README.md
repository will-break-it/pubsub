# Answers of a Koios indexer, written from its published shapes

These files are **not recorded from an instance**. They were written by
hand on 2026-12-06 from the shapes the interface publishes, as far as those
could be read: the machine they were written on has no route to a Koios
instance, and the interface's own documentation is served by those
instances. `docs/decisions/0054-chain-access-reader-rules-devnet-indexer.md`
("The indexer reader, as built") lists every endpoint and field the reader
relies on, with what each rests on. The first run against an instance has
to record these files again and compare.

One file holds the answer to one request, with every field the published
shape has and not only those the reader reads.

| File | Request | What it holds |
| --- | --- | --- |
| `tip.json` | `GET /tip` | A tip, with its height under `block_height` |
| `tip_before_1_3_2.json` | `GET /tip` | The same tip with its height under `block_no`, the name before version 1.3.2 |
| `genesis.json` | `GET /genesis` | The preview network's values |
| `blocks.json` | `GET /blocks?block_height=eq.3000010&select=hash,abs_slot,block_height&limit=1` | One block |
| `credential_txs.json` | `POST /credential_txs` | Three transactions at the two registries |
| `tx_info.json` | `POST /tx_info` | The content of the three |
| `tx_cbor.json` | `POST /tx_cbor` | The three transactions' own bytes |
| `epoch_params.json` | `GET /epoch_params?_epoch_no=811` | The parameters of one ledger epoch, with its nonce |
| `epoch_params_not_begun.json` | `GET /epoch_params?_epoch_no=812` | No row: a ledger epoch that has not begun |

The three transactions are made up. Their identifiers are the Blake2b-256
hashes of their bodies, as a ledger's are, so the bytes in `tx_cbor.json`
are the transactions `tx_info.json` describes.

- The first registers at the node registry: one input, an output with an
  inline datum and a token, change to a wallet, one required signer. Its
  sets are written under tag 258, as the Conway era writes them.
- The second spends the first's registry output and one more, and pays
  the topic registry an output with no datum (`inline_datum` and
  `asset_list` are `null`) and an address of the Byron era, which has no
  payment credential (`cred` is `null`). It has a collateral input and a
  reference input, which are not inputs. Its sets are plain arrays.
- The third failed its scripts: the flag beside its body is false. It is
  listed at the node registry and would pay it an output with a datum.

No hash, address, token or nonce in these files is one of a Cardano
network.

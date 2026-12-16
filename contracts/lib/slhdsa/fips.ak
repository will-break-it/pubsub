//// Vendored from IOG's cardano-pq-explorations, experiments/hash-sigs-plutus/
//// (Apache License 2.0), commit 87cfed6, unchanged apart from this note.
//// The ACVP vector tests the original mentions below are not vendored;
//// differential tests against ACVP are spec 019 task PQ09.2.
////
//// SLH-DSA-SHA2-128s verification using Plutus builtins. The Aiken tests
//// in slhdsa/vectors_reference.ak check both acceptance and rejection
//// against NIST ACVP samples for the internal and pure external interfaces.
////
//// Parameters (FIPS 205 Table 2, 128s): n = 16, h = 63, d = 7, h' = 9,
//// FORS k = 14 trees of height a = 12, WOTS+ lg_w = 4 (len = 35).
//// Signature: 7,856 B; public key: PK.seed || PK.root (16 B + 16 B).
////
//// Hashing (section 11.2.1, security category 1):
////   F/H/T_l  = Trunc_16(SHA-256(PK.seed || toByte(0,48) || ADRS^c || M))
////   H_msg    = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed ||
////              PK.root || M), 30)
//// where ADRS^c is the 22-byte compressed address: layer(1) || tree(8)
//// || type(1) || three 4-byte words. The 48 zero bytes pad PK.seed to a
//// full SHA-256 block.
////
//// Implementation notes (same optimization treatment as slhdsa.ak —
//// byte-identical to a naive transcription of Algorithms 8/10/17/20):
////   - the 64-B padded-seed block and each layer's ADRS prefix are
////     built once and shared; per hash call only the trailing address
////     bytes + payload are appended;
////   - WOTS chains unrolled into 15 shared-tail step functions behind
////     a 4-comparison dispatch; a digit of 15 short-circuits before its
////     per-chain prefix is built; digits read a byte at a time with the
////     checksum accumulated in the same pass (FIPS 205's base_2b +
////     shifted-checksum encoding yields exactly this digit stream);
////   - FORS trees processed in pairs (3 md bytes -> two 12-bit indices);
////     FORS/XMSS walks carry the node index, halving it per level (the
////     ADRS tree-index word of the parent).

use aiken/builtin.{
  append_bytearray, bytearray_to_integer, cons_bytearray, index_bytearray,
  integer_to_bytearray, length_of_bytearray, sha2_256, slice_bytearray,
}

const fors_pairs = 7

const fors_height = 12

const layers = 7

const tree_height = 9

/// 2^54 — the tree-index space (h minus one layer of leaves).
const two_pow_54 = 18014398509481984

/// toByte(0, 64 - n): pads PK.seed to one SHA-256 block.
const zeros48 =
  #"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"

const zeros8 = #"0000000000000000"

/// FIPS 205 slh_verify, pure variant (Algorithm 24): M' = toByte(0,1) ||
/// toByte(|ctx|,1) || ctx || msg. `ctx` at most 255 bytes.
pub fn verify(
  msg: ByteArray,
  ctx: ByteArray,
  sig: ByteArray,
  pk_seed: ByteArray,
  pk_root: ByteArray,
) -> Bool {
  let ctx_len = length_of_bytearray(ctx)
  and {
    ctx_len <= 255,
    verify_internal(
      cons_bytearray(0, cons_bytearray(ctx_len, append_bytearray(ctx, msg))),
      sig,
      pk_seed,
      pk_root,
    ),
  }
}

/// FIPS 205 slh_verify_internal (Algorithm 20).
pub fn verify_internal(
  msg: ByteArray,
  sig: ByteArray,
  pk_seed: ByteArray,
  pk_root: ByteArray,
) -> Bool {
  and {
    length_of_bytearray(sig) == 7856,
    {
      let pre64 = append_bytearray(pk_seed, zeros48)
      let r = slice_bytearray(0, 16, sig)
      // H_msg: MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed ||
      // PK.root || M), 30) — a single MGF1 block (counter 0).
      let inner =
        sha2_256(
          append_bytearray(
            r,
            append_bytearray(pk_seed, append_bytearray(pk_root, msg)),
          ),
        )
      let digest =
        slice_bytearray(
          0,
          30,
          sha2_256(
            append_bytearray(
              r,
              append_bytearray(pk_seed, append_bytearray(inner, #"00000000")),
            ),
          ),
        )
      let md = slice_bytearray(0, 21, digest)
      let idx_tree =
        bytearray_to_integer(True, slice_bytearray(21, 7, digest)) % two_pow_54
      let idx_leaf =
        bytearray_to_integer(True, slice_bytearray(28, 2, digest)) % 512
      let kp4 = integer_to_bytearray(True, 4, idx_leaf)
      // shared FORS prefix: pre64 || layer=00 || tree8
      let pre_0t =
        append_bytearray(
          pre64,
          cons_bytearray(0, integer_to_bytearray(True, 8, idx_tree)),
        )
      // FORS_TREE prefix through the top 3 (zero) bytes of the height word:
      // pre_0t || type=03 || kp4 || 000000
      let pre_f3 =
        append_bytearray(
          pre_0t,
          cons_bytearray(3, append_bytearray(kp4, #"000000")),
        )
      // FORS_ROOTS prefix: pre_0t || 04 || kp4 || 0^8
      let pre_roots =
        append_bytearray(
          pre_0t,
          cons_bytearray(4, append_bytearray(kp4, zeros8)),
        )
      let fors_pk = fors(md, sig, 0, #"", pre_f3, pre_roots)
      ht_walk(fors_pk, sig, 0, idx_tree * 512 + idx_leaf, pre64) == pk_root
    },
  }
}

// ---- FORS: k = 14 trees of height 12 over the 168 bits of md ----

/// Trees come in pairs: 3 bytes of md hold the two 12-bit leaf indices
/// of trees 2p and 2p+1 (base_2b(md, 12, 14)).
fn fors(
  md: ByteArray,
  sig: ByteArray,
  p: Int,
  acc: ByteArray,
  pre_f3: ByteArray,
  pre_roots: ByteArray,
) -> ByteArray {
  if p == fors_pairs {
    slice_bytearray(0, 16, sha2_256(append_bytearray(pre_roots, acc)))
  } else {
    let b0 = index_bytearray(md, 3 * p)
    let b1 = index_bytearray(md, 3 * p + 1)
    let b2 = index_bytearray(md, 3 * p + 2)
    let t = 2 * p
    let off = 16 + t * 208
    let r0 = fors_root(sig, off, t * 4096 + b0 * 16 + b1 / 16, pre_f3)
    let r1 =
      fors_root(sig, off + 208, ( t + 1 ) * 4096 + b1 % 16 * 256 + b2, pre_f3)
    fors(
      md,
      sig,
      p + 1,
      append_bytearray(acc, append_bytearray(r0, r1)),
      pre_f3,
      pre_roots,
    )
  }
}

/// Leaf = F over the revealed sk (tree index = the leaf's index in the
/// whole FORS forest), then the 12-level auth walk.
fn fors_root(
  sig: ByteArray,
  off: Int,
  gidx: Int,
  pre_f3: ByteArray,
) -> ByteArray {
  let leaf =
    slice_bytearray(
      0,
      16,
      sha2_256(
        append_bytearray(
          pre_f3,
          cons_bytearray(
            0,
            append_bytearray(
              integer_to_bytearray(True, 4, gidx),
              slice_bytearray(off, 16, sig),
            ),
          ),
        ),
      ),
    )
  fors_walk(leaf, gidx, off + 16, 0, sig, pre_f3)
}

fn fors_walk(
  node: ByteArray,
  gidx: Int,
  pos: Int,
  lvl: Int,
  sig: ByteArray,
  pre_f3: ByteArray,
) -> ByteArray {
  if lvl == fors_height {
    node
  } else {
    let sib = slice_bytearray(pos, 16, sig)
    let children =
      if gidx % 2 == 0 {
        append_bytearray(node, sib)
      } else {
        append_bytearray(sib, node)
      }
    let half = gidx / 2
    let parent =
      slice_bytearray(
        0,
        16,
        sha2_256(
          append_bytearray(
            pre_f3,
            cons_bytearray(
              lvl + 1,
              append_bytearray(integer_to_bytearray(True, 4, half), children),
            ),
          ),
        ),
      )
    fors_walk(parent, half, pos + 16, lvl + 1, sig, pre_f3)
  }
}

// ---- Hypertree: 7 XMSS layers (WOTS+ lg_w=4 over 16-B messages) ----

fn ht_walk(
  m: ByteArray,
  sig: ByteArray,
  layer: Int,
  idx: Int,
  pre64: ByteArray,
) -> ByteArray {
  if layer == layers {
    m
  } else {
    let leaf_idx = idx % 512
    let tree = idx / 512
    let kp4 = integer_to_bytearray(True, 4, leaf_idx)
    let base = 2928 + layer * 704
    // shared layer prefix: pre64 || layer || tree8
    let pre_lt =
      append_bytearray(
        pre64,
        cons_bytearray(layer, integer_to_bytearray(True, 8, tree)),
      )
    // WOTS_HASH prefix through the top 3 (zero) bytes of the chain word:
    // pre_lt || type=00 || kp4 || 000000
    let prew3 =
      append_bytearray(
        pre_lt,
        cons_bytearray(0, append_bytearray(kp4, #"000000")),
      )
    let wpk = wots_pk(m, sig, base, 0, prew3, 0, #"")
    // leaf = T_len under WOTS_PK: pre_lt || 01 || kp4 || 0^8
    let leaf =
      slice_bytearray(
        0,
        16,
        sha2_256(
          append_bytearray(
            pre_lt,
            cons_bytearray(
              1,
              append_bytearray(kp4, append_bytearray(zeros8, wpk)),
            ),
          ),
        ),
      )
    // TREE prefix: pre_lt || 02 || 0^4 (pad word) || 000000
    let pret3 = append_bytearray(pre_lt, cons_bytearray(2, #"00000000000000"))
    let root = xmss_walk(leaf, leaf_idx, base + 560, pret3, 0, sig)
    ht_walk(root, sig, layer + 1, tree, pre64)
  }
}

fn xmss_walk(
  node: ByteArray,
  idx: Int,
  pos: Int,
  pret3: ByteArray,
  lvl: Int,
  sig: ByteArray,
) -> ByteArray {
  if lvl == tree_height {
    node
  } else {
    let sib = slice_bytearray(pos, 16, sig)
    let children =
      if idx % 2 == 0 {
        append_bytearray(node, sib)
      } else {
        append_bytearray(sib, node)
      }
    let half = idx / 2
    let parent =
      slice_bytearray(
        0,
        16,
        sha2_256(
          append_bytearray(
            pret3,
            cons_bytearray(
              lvl + 1,
              append_bytearray(integer_to_bytearray(True, 4, half), children),
            ),
          ),
        ),
      )
    xmss_walk(parent, half, pos + 16, pret3, lvl + 1, sig)
  }
}

/// Recompute the 35 WOTS+ chain ends for 16-byte message `m`: one byte
/// of `m` per iteration (chains 2j and 2j+1), accumulating the nibble
/// sum for the checksum; the 3 checksum chains run once the 16 message
/// bytes are done. FIPS 205's csum-<<4-into-2-bytes encoding yields the
/// digits (csum / 256, csum / 16 % 16, csum % 16), csum = 480 - sum.
fn wots_pk(
  m: ByteArray,
  sig: ByteArray,
  pos: Int,
  j: Int,
  prew3: ByteArray,
  nsum: Int,
  acc: ByteArray,
) -> ByteArray {
  if j == 16 {
    let csum = 480 - nsum
    let e32 = chain(slice_bytearray(pos, 16, sig), prew3, 32, csum / 256)
    let e33 =
      chain(slice_bytearray(pos + 16, 16, sig), prew3, 33, csum / 16 % 16)
    let e34 = chain(slice_bytearray(pos + 32, 16, sig), prew3, 34, csum % 16)
    append_bytearray(acc, append_bytearray(e32, append_bytearray(e33, e34)))
  } else {
    let b = index_bytearray(m, j)
    let hi = b / 16
    let lo = b % 16
    let i = 2 * j
    let e0 = chain(slice_bytearray(pos, 16, sig), prew3, i, hi)
    let e1 = chain(slice_bytearray(pos + 16, 16, sig), prew3, i + 1, lo)
    wots_pk(
      m,
      sig,
      pos + 32,
      j + 1,
      prew3,
      nsum + hi + lo,
      append_bytearray(acc, append_bytearray(e0, e1)),
    )
  }
}

/// WOTS chain from digit `d` to the chain end (step 15), unrolled into
/// shared-tail step functions: chain from d runs steps d, d+1, .., 14.
/// A digit of 15 returns the input untouched — before the per-chain
/// prefix (chain-address low byte + top 3 zero bytes of the hash-address
/// word, fixed for all steps of chain i) is even built. The dispatch is
/// a 4-comparison binary search on d.
pub fn chain(x: ByteArray, prew3: ByteArray, i: Int, d: Int) -> ByteArray {
  if d == 15 {
    x
  } else {
    let pre = append_bytearray(prew3, cons_bytearray(i, #"000000"))
    if d < 8 {
      if d < 4 {
        if d < 2 {
          if d == 0 {
            c0(x, pre)
          } else {
            c1(x, pre)
          }
        } else if d == 2 {
          c2(x, pre)
        } else {
          c3(x, pre)
        }
      } else if d < 6 {
        if d == 4 {
          c4(x, pre)
        } else {
          c5(x, pre)
        }
      } else if d == 6 {
        c6(x, pre)
      } else {
        c7(x, pre)
      }
    } else if d < 12 {
      if d < 10 {
        if d == 8 {
          c8(x, pre)
        } else {
          c9(x, pre)
        }
      } else if d == 10 {
        c10(x, pre)
      } else {
        c11(x, pre)
      }
    } else if d < 14 {
      if d == 12 {
        c12(x, pre)
      } else {
        c13(x, pre)
      }
    } else {
      c14(x, pre)
    }
  }
}

fn c0(x: ByteArray, pre: ByteArray) -> ByteArray {
  c1(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(0, x))),
    ),
    pre,
  )
}

fn c1(x: ByteArray, pre: ByteArray) -> ByteArray {
  c2(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(1, x))),
    ),
    pre,
  )
}

fn c2(x: ByteArray, pre: ByteArray) -> ByteArray {
  c3(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(2, x))),
    ),
    pre,
  )
}

fn c3(x: ByteArray, pre: ByteArray) -> ByteArray {
  c4(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(3, x))),
    ),
    pre,
  )
}

fn c4(x: ByteArray, pre: ByteArray) -> ByteArray {
  c5(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(4, x))),
    ),
    pre,
  )
}

fn c5(x: ByteArray, pre: ByteArray) -> ByteArray {
  c6(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(5, x))),
    ),
    pre,
  )
}

fn c6(x: ByteArray, pre: ByteArray) -> ByteArray {
  c7(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(6, x))),
    ),
    pre,
  )
}

fn c7(x: ByteArray, pre: ByteArray) -> ByteArray {
  c8(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(7, x))),
    ),
    pre,
  )
}

fn c8(x: ByteArray, pre: ByteArray) -> ByteArray {
  c9(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(8, x))),
    ),
    pre,
  )
}

fn c9(x: ByteArray, pre: ByteArray) -> ByteArray {
  c10(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(9, x))),
    ),
    pre,
  )
}

fn c10(x: ByteArray, pre: ByteArray) -> ByteArray {
  c11(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(10, x))),
    ),
    pre,
  )
}

fn c11(x: ByteArray, pre: ByteArray) -> ByteArray {
  c12(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(11, x))),
    ),
    pre,
  )
}

fn c12(x: ByteArray, pre: ByteArray) -> ByteArray {
  c13(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(12, x))),
    ),
    pre,
  )
}

fn c13(x: ByteArray, pre: ByteArray) -> ByteArray {
  c14(
    slice_bytearray(
      0,
      16,
      sha2_256(append_bytearray(pre, cons_bytearray(13, x))),
    ),
    pre,
  )
}

fn c14(x: ByteArray, pre: ByteArray) -> ByteArray {
  slice_bytearray(0, 16, sha2_256(append_bytearray(pre, cons_bytearray(14, x))))
}

# Key recovery from known plaintext — a survey and two demos

This note reviews how an attacker derives a DES key from known
plaintext/ciphertext, and documents the two demonstration tools in `attack/`.
It is educational material about a deliberately broken cipher; none of it is
new or a practical threat beyond what has been public since the 1990s.

> **Scope.** The goal is: given `(P, C)` with `C = DES_K(P)`, find `K`.
> Everything below is standard, published cryptanalysis.

## The decisive question: one pair, or many?

| You have | Realistic? | Best approach | Cost |
|---|---|---|---|
| **1 known pair** | yes — a captured record | exhaustive key search | 2⁵⁵–2⁵⁶ |
| **~2⁴³ known pairs**, one key | almost never | linear cryptanalysis | 2⁴³ data, ~2⁴¹ work |
| **~2⁴⁷ chosen** pairs | no (needs chosen plaintext) | differential | 2⁴⁷ |
| **reduced-round DES, 1 pair** | teaching only | algebraic / SAT | seconds–minutes |

For a single pair of **full 16-round DES, no published attack beats exhaustive
search** — and that is enough, because 2⁵⁶ is cheap today. The statistical
attacks are the reason DES is called weak, but they need a quantity of
same-key traffic that essentially never exists.

## A. Exhaustive key search — the one that works

Try keys until `DES_K(P) = C`. The space is 2⁵⁶ (the 8 parity bits do not
count). One 64-bit pair pins the key down: a wrong key also matches with
probability 2⁻⁶⁴, so the expected number of spurious survivors is
2⁵⁶·2⁻⁶⁴ = 2⁻⁸. A second pair removes any doubt.

**Complementation halves it.** DES satisfies

    DES_K̄(P̄) = DES_K(P)̄        (bar = bitwise complement)

So from the ciphertext of `P̄` you can test `K` and `K̄` with a single
encryption, cutting the search to 2⁵⁵. The library's `test_complement()` in
`tests/test_kat.c` checks exactly this identity.

**Practical status.** [COPACOBANA](https://en.wikipedia.org/wiki/Custom_hardware_attack)
(2006, ~$10k of FPGAs) and the later `crack.sh` service recover DES keys in
days or less.

### Demo: `desattack`

Exhaustive search from a known pair, limited to a window of the keyspace (all
but the low *N* key bits are taken as known) so it finishes quickly. It is
multithreaded and can use the complementation speed-up.

```
# recover a key whose low 24 bits are unknown, self-contained
desattack --selftest --unknown-bits 24 --threads 8

# with the 2x complementation speed-up
desattack --selftest --unknown-bits 24 --complement

# a real pair (hex); --known supplies the bits outside the search window
desattack --plaintext 0123456789ABCDEF --ciphertext 85E813540F0AB405 \
          --known 133457799BBCDFF1 --unknown-bits 20
```

It prints the recovered key, the search rate, and what a full 2⁵⁶ search would
cost at that rate.

## B. Linear cryptanalysis — Matsui (the known-plaintext attack)

A **linear approximation** asserts that a XOR of chosen plaintext, ciphertext
and key bits is 0 with probability `½ + ε`:

    <α,P> ⊕ <β,C> = <γ,K>      with bias ε

where `<m,x>` is the parity of the bits of `x` selected by mask `m`. Such
relations are chained through the S-boxes; combining `n` of them gives bias
`ε = 2ⁿ⁻¹ ∏ εᵢ` (the **piling-up lemma**), and you need `N ≈ ε⁻²` known pairs.

The bias comes from the S-boxes, and **S5** is the most biased: one relation
holds with probability 12/64, i.e. bias |12/64 − ½| = 20/64 ≈ 0.31. Matsui's
trail over full DES has bias ≈ 2⁻²¹, so `N ≈ 2⁴³`. *Algorithm 1* recovers one
key-parity bit by majority vote; *Algorithm 2* also guesses last-round subkey
bits, recovering ~26 bits, with the rest brute-forced — **2⁴³ known plaintexts,
~2⁴¹–2⁴³ work, 85% success**
([Matsui, CRYPTO '94](https://link.springer.com/content/pdf/10.1007/3-540-48285-7_33.pdf);
analysis in [Junod's thesis](https://crypto.junod.info/lincrypt.pdf) and
[ePrint 2001/056](https://eprint.iacr.org/2001/056.pdf)). The best known-plaintext
attack today refines this to ~2⁴².⁸ pairs
([Bogdanov–Vejre, ePrint 2017/895](https://eprint.iacr.org/2017/895.pdf)); see the
[Wikipedia overview](https://en.wikipedia.org/wiki/Linear_cryptanalysis).

### Demo: `linattack`

```
linattack --lat                       # bias of each S-box; confirms S5 = 20/64
linattack --measure --rounds 2        # the approximation's bias is key-independent
linattack --recover --rounds 1        # Algorithm 1: success rate vs number of pairs
```

- `--lat` computes each S-box's linear approximation table and reports the
  largest bias. S5's 20/64 is the maximum — Matsui's starting point.
- `--measure` builds a one-S-box (S5) approximation of reduced-round DES and
  checks empirically that `<α,P> ⊕ <β,C> ⊕ <γ,K>` has the predicted,
  key-independent bias (a self-check on the mask derivation).
- `--recover` runs Algorithm 1 on 1- or 2-round DES: it recovers the key-bit
  parity `<γ,K>` by majority vote and prints the success rate climbing to 100%
  as the pairs grow. The large reduced-round bias means a few hundred pairs
  suffice; full DES needs ~2⁴³ because the 16-round bias is tiny.

The demo omits the initial and final permutations (`IP`, `IP⁻¹`): they are
fixed, key-independent bijections that only relabel bits, so leaving them out
keeps the masks readable without changing the cryptanalysis. It recovers one
key bit on 1–2 rounds to show the mechanism; turning that into a full 16-round
break is Matsui's contribution.

## C. Differential cryptanalysis — Biham–Shamir (chosen plaintext)

Works on pairs with a fixed input difference `ΔP`; a characteristic predicts
the output difference with some probability, and right pairs reveal last-round
key bits. Full DES needs about **2⁴⁷ chosen plaintexts**
([review](https://www.mdpi.com/2073-8994/18/1/8);
[Wikipedia](https://en.wikipedia.org/wiki/Differential_cryptanalysis)). It needs
*chosen* plaintext, so it is not a pure known-plaintext attack. Famously, DES's
S-boxes were tuned by IBM/NSA in the 1970s to resist exactly this, so DES is
stronger against it than against linear cryptanalysis.

## D. Davies–Murphy (known plaintext, statistical)

Exploits the non-uniform output distribution of adjacent S-box pairs that share
expansion bits. Pure known-plaintext, improved to ≈2⁵⁰ pairs — worse than
linear, but historically important.

## E. Algebraic / SAT solving (reduced rounds, single pair)

Write DES as a Boolean equation system and solve it. Courtois–Bard recover the
key from **6-round DES with a single known plaintext** on a PC, and reach ~8
rounds with hybrids
([Courtois–Bard](https://www.semanticscholar.org/paper/Algebraic-Cryptanalysis-of-the-Data-Encryption-Courtois-Bard/fbecdc722b69ec9d27c99ee7b10964e00e34df26);
[MiniSat/DES slides](https://members.loria.fr/PJSpaenlehauer/data/slides/slidesCaenDES.pdf)).
This is the only *exact* (non-statistical) method that works from one pair —
but it collapses well before 16 rounds.

## F. Triple DES

Meet-in-the-middle breaks the "more rounds = proportionally more security"
intuition:

- **Double-DES:** ~2⁵⁷ time, 2⁵⁶ memory — no real gain over single DES.
- **3-key 3DES:** ~2¹¹² work / 2⁵⁶ memory ⇒ effective ~112-bit key. Not
  brute-forceable; its practical weakness is the 64-bit block (Sweet32), not
  key recovery.
- **2-key 3DES:** van Oorschot–Wiener known-plaintext MITM, ~2^(120−t) work
  with 2ᵗ known pairs and O(2ᵗ) memory
  ([Eurocrypt '90](https://people.scs.carleton.ca/~paulv/papers/Euro90.pdf);
  later [Crypto '96](https://link.springer.com/content/pdf/10.1007/3-540-69710-1_16);
  survey [arXiv 1602.06229](https://arxiv.org/pdf/1602.06229)).

## Bottom line

- **Realistic key recovery = exhaustive search** (`desattack`). One pair of
  16-round DES ⇒ 2⁵⁵–2⁵⁶, feasible on commodity or FPGA hardware.
- **The statistical attacks are the "why"** (`linattack`), not a way to crack a
  captured pair — they need implausible amounts of same-key data.

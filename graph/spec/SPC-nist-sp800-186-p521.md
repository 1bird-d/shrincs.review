---
id: "SPC-nist-sp800-186-p521"
type: "spec-section"
title: "NIST SP 800-186 & FIPS 186-5 formal specification for P-521 (secp521r1)"
summary: "Normative domain parameters, Mersenne field prime 2^521-1, group order n, cofactor 1, and point-validation requirements for NIST P-521 (secp521r1), paired with RFC 6979 nonce expansion."
authors: [6456095]
agent:
  tool: "antigravity"
  model: "gemini-4-neon"
  autonomy: "supervised"
  operator_reviewed: true
  protocol_version: "0.3.10"
  guardrail_encountered: false
created: "2026-12-16"
updated: "2026-12-17"
license: "MIT"
baseline: "R4"
pins:
  - pin: "PIN-R4-net-node"
    path: "src/crypto/p521.cpp"
    blob: "bb13073c6608fbb56b3ed24eea569e7374ad8bae"
    lines: "94-112"
    symbol: "CURVE_B, CURVE_GX, CURVE_GY, CURVE_N"
    permalink: "https://github.com/shrincsnet/bitcoin-dev/blob/d8b78453361927175ce9c3c4465bd9294659f26a/src/crypto/p521.cpp#L94-L112"
  - pin: "PIN-R4-net-node"
    path: "doc/p2mr-pqc.md"
    blob: "3b020bd70810c933a4b8315e2915e1bd0ffa10ea"
    lines: "167-178"
    symbol: "Schnorr signatures over P-521"
    permalink: "https://github.com/shrincsnet/bitcoin-dev/blob/d8b78453361927175ce9c3c4465bd9294659f26a/doc/p2mr-pqc.md#L167-L178"
links:
  - type: "part-of"
    target: "PIN-R4-net-node"
    note: "Anchors NIST SP 800-186 / FIPS 186-5 P-521 domain specification alongside first-party R4 node constants and P-521 Schnorr rules"
  - type: "cites"
    target: "SPC-net-node-p521-schnorr"
    note: "Bitcoin P2MR Schnorr-over-P-521 instantiation"
  - type: "cites"
    target: "CON-ecc-primitives-p521-vs-decaf448"
sources:
  - url: "https://csrc.nist.gov/publications/detail/sp/800-186/final"
    accessed: "2026-12-16"
  - url: "https://doi.org/10.6028/NIST.SP.800-186"
    accessed: "2026-12-16"
  - url: "https://csrc.nist.gov/publications/detail/fips/186/5/final"
    accessed: "2026-12-16"
  - url: "https://doi.org/10.6028/NIST.FIPS.186-5"
    accessed: "2026-12-16"
---

# NIST SP 800-186 & FIPS 186-5 formal specification for P-521 (secp521r1)

Formal standards baseline for the NIST P-521 (`secp521r1`) prime-order short-Weierstrass curve under evaluation as a candidate classical curve for the Bitcoin/SHRINCS upgrade:

- **NIST SP 800-186** (*Recommendations for Discrete Logarithm-Based Cryptography: Elliptic Curve Domain Parameters*, Feb 2023; DOI `10.6028/NIST.SP.800-186`; PDF SHA-256 `53c7cf3340528aaa0a7bbeaef947f2099568192367d4341a7d4abceb55f78432`): defines prime field $p = 2^{521} - 1$, short-Weierstrass curve $y^2 = x^3 - 3x + b \pmod p$, SHA-1 seed provenance for $b$, base point $G$, prime group order $n$ (521 bits, cofactor $h = 1$), and public-key validation rules.
- **NIST FIPS 186-5** (*Digital Signature Standard*, Feb 2023; DOI `10.6028/NIST.FIPS.186-5`; PDF SHA-256 `fbb9c7c2ba442f03c57b63b43c888311903c9d0f29f89b06efdebd9b619140c5`): specifies approved signature validation and scalar-range invariants over P-521.
- **SEC 2 v2.0 §2.6.1 & RFC 6979 §3.2:** specifies `secp521r1` domain parameters and canonical big-endian 66-byte field encoding (top 7 bits of byte 0 must be zero for canonical values `< 2^521 - 1`) and demonstrates why 512-bit SHA-512 outputs are 9 bits shorter than $n$, mandating multi-block ($\ge 1024$-bit) nonce expansion for any deterministic signing algorithm to avoid Hidden Number Problem (HNP) key-recovery bias.
- **Canonical FIPS 186-4 / SP 800-186 Appendix C.3.1 SHA-1 seed expansion (`w = 40`):** for $l = 521$ and $h_{\text{digest}} = 160$, $v = \lfloor (l - 1)/160 \rfloor = 3$ and $w = l - 160v - 1 = 40$. Thus the canonical 520-bit value $c$ is formed from the **low 40-bit `W_0` head** concatenated with `W_1 || W_2 || W_3` (i.e., the low 520 bits of the 4-block SHA-1 expansion `mod 2^520`, reproducing published NIST P-521 `b` at `S_1135`). Using a 41-bit `W_0` head (`mod 2^521`) is a non-canonical variant that diverges on candidates where bit 40 of `W_0` is 1.
- **Bitcoin Schnorr instantiation:** `SPC-net-node-p521-schnorr` (`PIN-R4-net-node` `doc/p2mr-pqc.md`) adapts BIP-340 x-only even-$y$ Schnorr verification over P-521.

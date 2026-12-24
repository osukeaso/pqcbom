# Cryptographic signature catalogue and boundaries

The local scanner records exact matches of public cryptographic parameters, registered DER object identifiers, and narrowly defined immediate-load patterns. It does not recover keys, decrypt content, execute a binary, or infer that a matching primitive is reachable or actively used. A finding is an evidence item at a file offset. Review implementation and runtime context separately before making a migration decision.

## Classical curve constants

| Curves | Observable representations | Primary source |
|---|---|---|
| NIST P-192, P-224, P-256, P-384, P-521; secp256k1 | Full-width field prime `p`, group order `n`, generator coordinates `x`, `y`, each in big and little endian | [Standards for Efficient Cryptography 2 (SEC 2), version 2.0, §§2.2–2.6 and Annex A](https://www.secg.org/sec2-v2.pdf) |
| brainpoolP256r1, brainpoolP384r1 | Same representations. The `r1` and `t1` curves share the field prime and group order, so those findings name both forms; generator-coordinate findings name only `r1` | [RFC 5639, §§3.4, 3.6 and 4.1](https://www.rfc-editor.org/rfc/rfc5639.html) |
| Curve25519 and Ed25519 | Shared `p = 2^255 - 19`, shared group order, Montgomery base point `v`, Edwards generator `x`,`y`, `d` and `2*d mod p`. The shared prime and group order do not distinguish the Montgomery and Edwards forms. The small base point `u = 9` is omitted | [RFC 7748, §4.1](https://www.rfc-editor.org/rfc/rfc7748.html), [RFC 8032, §5.1](https://www.rfc-editor.org/rfc/rfc8032.html) |

Width is the specified full integer byte width. Leading zeroes in the 521-bit generator coordinate are retained. For each field prime, `R mod p` and `R² mod p` are calculated by modular doubling for `R` equal to the next 32- or 64-bit aligned power of two. Only sufficiently discriminating full-width residues (at least 12 nonzero bytes and six distinct byte values) enter the catalogue. Sparse residues and a modulus as an isolated machine word are deliberately excluded. The full integer is compared for both endiannesses. These are mathematical relations to the published prime, not code fingerprints copied from a particular implementation.

The Edwards25519 `d`, `2*d mod p`, and generator `x` also have exact low-to-high limb representations: five 51-bit limbs in 64-bit words, and ten alternating 26/25-bit limbs in 32-bit words. The shared 25519 group order has five 52-bit limbs in 64-bit words and nine 29-bit limbs in 32-bit words. Limb order remains low to high; the individual word encoding is matched in either byte order. This covers common field/scalar representations. It does not cover arbitrary radix, signed reduced forms, SIMD interleaving, or computed-on-demand values. All limb values are derived from the RFC integers by bit extraction.

## Post-quantum constants

| Algorithm family | Observable representation | Primary source |
|---|---|---|
| ML-KEM | `q=3329`, `zeta=17`, exact `zeta^BitRev7(i) mod q` for all `i=1..127` in a contiguous array | [FIPS 203, §4.3, Appendix A](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) |
| ML-DSA | `q=8380417`, `zeta=1753`, exact `zeta^BitRev8(i) mod q` for all `i=1..255` in a contiguous array | [FIPS 204, §7.5, Appendices A and B](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) |
| SLH-DSA | Registered pure and pre-hash OID references only. The hash-based construction has no corresponding ML-KEM/ML-DSA NTT table | [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf), [NIST CSOR algorithm registration](https://csrc.nist.gov/Projects/Computer-Security-Objects-Register/Algorithm-Registration) |

The table's first slot is excluded to avoid coupling a match to a specific unused-sentinel representation. The remaining 127 or 255 entries must all match. For ML-KEM the word widths are 16 and 32 bits, for ML-DSA 32 bits. The scanner builds standard residues and Montgomery-scaled residues (`zeta^BitRev(i) * R mod q` with `R` equal to the relevant word radix), both nonnegative and centered signed representatives. Every whole integer word is compared in one consistent little- or big-endian layout. A modulus alone, a short part of a table, or a single root of unity is insufficient. ML-KEM and ML-DSA NTT constants are shared by their respective parameter sizes, so a table match does not identify a specific size or cryptographic operation.

## DER OID references

The catalogue recognizes 120 registered byte sequences. Each requires a complete DER OBJECT IDENTIFIER tag (`0x06`), canonical short length, and all encoded OID arcs. No search is performed for naked arc bytes or ASCII OID strings. The evidence is an identifier reference, including when the complete TLV appears inside an executable's lookup table. The surrounding ASN.1 document is not validated as a certificate and the scanner does not infer its semantics.

- RSA and DSA, EC public key, RSA/SHA and ECDSA/SHA identifiers from [RFC 3279](https://www.rfc-editor.org/rfc/rfc3279.html), [RFC 4055](https://www.rfc-editor.org/rfc/rfc4055.html), [RFC 5758](https://www.rfc-editor.org/rfc/rfc5758.html), and the named curve assignments in SEC 2 Annex A and RFC 5639 §4.1.
- X25519, X448, Ed25519 and Ed448 from [RFC 8410 §3](https://www.rfc-editor.org/rfc/rfc8410.html).
- SHA-1, SHA-2, SHA-3, SHAKE128/256; AES 128/192/256 mode identifiers; NIST DSA/ECDSA/RSA signatures using SHA-3; ML-KEM arcs `2.16.840.1.101.3.4.4.1` through `.3`; ML-DSA/SLH-DSA pure and pre-hash signatures from the [NIST CSOR registered objects](https://csrc.nist.gov/Projects/Computer-Security-Objects-Register/Algorithm-Registration).
- ChaCha20-Poly1305 from [RFC 8103 §6](https://www.rfc-editor.org/rfc/rfc8103.html).

The OID catalogue's exact DER bytes use the OBJECT IDENTIFIER encoding rules of [ITU-T X.690](https://www.itu.int/rec/T-REC-X.690). Signature regions receive OID-only scans and their findings carry `signature_region=true`. File regions identified as executable payload or data retain `signature_region=false`. Equivalent public byte strings in a signature table cannot establish payload execution.

## Immediate-load candidates

Only executable code regions on the relevant architecture are considered.

- x86-64: four contiguous 10-byte `MOV r64, imm64` opcode sequences (`REX.W` `0x48/0x49` and `0xB8..0xBF`), with distinct destination registers. The four reconstructed 64-bit immediates must equal the full P-256 or shared 25519 prime in forward or reverse limb order. Source: [Intel 64 and IA-32 Architectures Software Developer Manuals, Volume 2, MOV](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html).
- AArch64: four contiguous register-construction sequences at four-byte instruction alignment, each starting with 64-bit `MOVZ` and followed by zero to three `MOVK` instructions for the same destination. Destination registers and updated 16-bit slots must be distinct where relevant. Register 31 is excluded. All four values must match one of the same full primes. Sources: [Arm Architecture Reference Manual, move-wide immediate](https://support.arm.com/documentation/ddi0487/mc/-Part-C-The-AArch64-Instruction-Set/-Chapter-C3-A64-Instruction-Set-Overview/-C3-5-Data-processing---immediate/-C3-5-4-Move--wide-immediate-?lang=en) and [A64 Instruction Set Architecture](https://support.arm.com/documentation/ddi0602/2026-03/Base-Instructions/MOV--wide-immediate---Move-wide-immediate-value--an-alias-of-MOVZ-?lang=en).

The bounded recognizer reports the entire matched instruction byte span as `instruction-candidate`, not a proven decoded basic block, register state, execution path or reconstructed stack object. It excludes stores between loads, computation by arithmetic, MOVN, vector loads, arbitrary reassignment, and immediate fragments that do not reconstruct the exact full value.

## Scope and resource controls

Each input slice must exactly match its parsed region length and have an in-range absolute offset. The static automaton checks complete patterns only. Findings contain the absolute file offset, byte length, section name, representable virtual address when available, evidence type, and signature-region flag. At 10,000 findings per region collection stops. Callers must flag a reached bound as incomplete rather than claim full coverage.

Packing, dynamic dependencies, optimized instructions, split tables, noncanonical field representations, custom cryptography and obfuscation can hide these public values. Separate import evidence records an observable symbol or library reference only. Ordinary binaries can contain matching constants in unrelated data or embedded documentation. Results do not establish cryptographic usage, migration compliance, NSA certification, or absence of a primitive.

//! Observable, public cryptographic values and identifier references.
//!
//! A match is evidence of bytes in the file, not proof of algorithm use. In
//! particular DER OIDs may describe certificates, protocol support or a table
//! of identifiers. See `signature_sources.md` for exact detection boundaries.

use crate::format::Region;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub const MAX_REGION_FINDINGS: usize = 10_000;

const CLASSICAL: &str = "classical-pkc";
const PQC: &str = "post-quantum";
const SYMMETRIC: &str = "symmetric";
const HASH: &str = "hash";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub algorithm: String,
    pub family: String,
    pub evidence: String,
    pub offset: usize,
    pub length: usize,
    pub section: String,
    pub virtual_address: Option<u64>,
    pub oid: Option<String>,
    pub confidence: String,
    pub signature_region: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Signature {
    algorithm: &'static str,
    family: &'static str,
    evidence: String,
    oid: Option<String>,
    confidence: &'static str,
}

struct PatternDb {
    automaton: AhoCorasick,
    metadata: Vec<Vec<Signature>>,
}

type Patterns = BTreeMap<Vec<u8>, Vec<Signature>>;

#[derive(Clone, Copy)]
struct Curve {
    name: &'static str,
    shared: &'static str,
    p: &'static str,
    n: &'static str,
    x: &'static str,
    y: &'static str,
}

// Standards for Efficient Cryptography 2 (SEC 2), version 2.0, §§2.2–2.6.
// Brainpool r1/t1 field primes and group orders are shared within each size.
const CURVES: &[Curve] = &[
    Curve {
        name: "P-192", shared: "P-192",
        p: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF",
        n: "FFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831",
        x: "188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012",
        y: "07192B95FFC8DA78631011ED6B24CDD573F977A11E794811",
    },
    Curve {
        name: "P-224", shared: "P-224",
        p: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001",
        n: "FFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D",
        x: "B70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21",
        y: "BD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34",
    },
    Curve {
        name: "P-256", shared: "P-256",
        p: "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
        n: "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
        x: "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296",
        y: "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
    },
    Curve {
        name: "P-384", shared: "P-384",
        p: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF",
        n: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
        x: "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7",
        y: "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F",
    },
    Curve {
        name: "P-521", shared: "P-521",
        p: concat!("01FF", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
        n: "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409",
        x: "00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66",
        y: "011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650",
    },
    Curve {
        name: "secp256k1", shared: "secp256k1",
        p: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F",
        n: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        x: "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798",
        y: "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8",
    },
    // RFC 5639 §§3.4 and 3.6.
    Curve {
        name: "brainpoolP256r1", shared: "brainpoolP256r1/t1",
        p: "A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377",
        n: "A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7",
        x: "8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262",
        y: "547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997",
    },
    Curve {
        name: "brainpoolP384r1", shared: "brainpoolP384r1/t1",
        p: "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53",
        n: "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565",
        x: "1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E",
        y: "8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315",
    },
];

const FIELD25519_P: &str = "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED";
const FIELD25519_N: &str = "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED";
const P256_P: &str = CURVES[2].p;

fn decode_hex(s: &str) -> Vec<u8> {
    let digits = s.as_bytes();
    assert_eq!(digits.len() % 2, 0, "constant must contain whole bytes");
    digits
        .chunks_exact(2)
        .map(|pair| {
            let digit = |c: u8| (c as char).to_digit(16).expect("checked-in hex digit") as u8;
            digit(pair[0]) * 16 + digit(pair[1])
        })
        .collect()
}

fn add_pattern(patterns: &mut Patterns, bytes: Vec<u8>, metadata: Signature) {
    let entries = patterns.entry(bytes).or_default();
    if !entries.contains(&metadata) {
        entries.push(metadata);
    }
}

fn add_constant(
    patterns: &mut Patterns,
    algorithm: &'static str,
    description: &str,
    bytes: Vec<u8>,
) {
    for little_endian in [false, true] {
        let mut value = bytes.clone();
        if little_endian {
            value.reverse();
            if value == bytes {
                continue;
            }
        }
        add_pattern(
            patterns,
            value,
            Signature {
                algorithm,
                family: CLASSICAL,
                evidence: format!(
                    "{description} ({})",
                    if little_endian { "LE" } else { "BE" }
                ),
                oid: None,
                confidence: "exact-constant",
            },
        );
    }
}

// Public constants can be stored as low-to-high, non-byte-aligned field limbs.
// Split the exact integer by the requested radix; this is a representation
// conversion, not an inference from a library's strings or symbols.
fn limbs_from_be(bytes: &[u8], widths: &[usize]) -> Vec<u64> {
    let mut offset = 0;
    widths
        .iter()
        .map(|&width| {
            let mut limb = 0u64;
            for bit in 0..width {
                let position = offset + bit;
                if let Some(index) = bytes.len().checked_sub(position / 8 + 1) {
                    limb |= u64::from((bytes[index] >> (position % 8)) & 1) << bit;
                }
            }
            offset += width;
            limb
        })
        .collect()
}

fn add_limb_form(
    patterns: &mut Patterns,
    algorithm: &'static str,
    description: &str,
    bytes: &[u8],
    widths: &[usize],
    word_bytes: usize,
    layout: &str,
) {
    let limbs = limbs_from_be(bytes, widths);
    for little_endian in [false, true] {
        let mut encoded = Vec::with_capacity(limbs.len() * word_bytes);
        for &limb in &limbs {
            if word_bytes == 4 {
                encoded.extend_from_slice(&if little_endian {
                    (limb as u32).to_le_bytes()
                } else {
                    (limb as u32).to_be_bytes()
                });
            } else {
                encoded.extend_from_slice(&if little_endian {
                    limb.to_le_bytes()
                } else {
                    limb.to_be_bytes()
                });
            }
        }
        add_pattern(
            patterns,
            encoded,
            Signature {
                algorithm,
                family: CLASSICAL,
                evidence: format!(
                    "{description} ({layout}, low-to-high limbs, {} words)",
                    if little_endian { "LE" } else { "BE" }
                ),
                oid: None,
                confidence: "exact-constant",
            },
        );
    }
}

// Compute 2^exponent mod p by bounded big-endian modular doubling. The extra
// byte keeps the carry without needing a platform-specific big integer library.
fn pow2_mod(p: &[u8], exponent: usize) -> Vec<u8> {
    let mut modulus = vec![0];
    modulus.extend_from_slice(p);
    let mut value = vec![0; modulus.len()];
    *value.last_mut().expect("nonempty modulus") = 1;
    for _ in 0..exponent {
        let mut carry = 0u16;
        for byte in value.iter_mut().rev() {
            carry += 2 * u16::from(*byte);
            *byte = carry as u8;
            carry >>= 8;
        }
        if value >= modulus {
            let mut borrow = 0i16;
            for (v, m) in value.iter_mut().zip(&modulus).rev() {
                let diff = i16::from(*v) - i16::from(*m) - borrow;
                *v = diff as u8;
                borrow = i16::from(diff < 0);
            }
        }
    }
    value.remove(0);
    value
}

fn dense_constant(value: &[u8]) -> bool {
    // Small or mostly zero Montgomery residues are deliberately not a match.
    // Retain only a substantial, nontrivial full-width value.
    let nonzero = value.iter().filter(|&&b| b != 0).count();
    let mut seen = [false; 256];
    for byte in value {
        seen[usize::from(*byte)] = true;
    }
    nonzero >= 12 && seen.iter().filter(|&&v| v).count() >= 6
}

fn add_montgomery(patterns: &mut Patterns, algorithm: &'static str, p: &[u8]) {
    let width_bits = p.len() * 8;
    let mut widths = [width_bits.div_ceil(32) * 32, width_bits.div_ceil(64) * 64];
    widths.sort_unstable();
    for (index, bits) in widths.into_iter().enumerate() {
        if index == 1 && bits == widths[0] {
            continue;
        }
        for power in [1, 2] {
            let value = pow2_mod(p, bits * power);
            if dense_constant(&value) {
                add_constant(
                    patterns,
                    algorithm,
                    &format!("Montgomery R^{power} mod p, R=2^{bits}"),
                    value,
                );
            }
        }
    }
}

// DER OBJECT IDENTIFIER tag and definite short length plus canonical base-128
// subidentifiers. All listed OIDs have fewer than 128 body bytes.
fn der_oid(oid: &str) -> Vec<u8> {
    let arcs: Vec<u64> = oid
        .split('.')
        .map(|n| n.parse().expect("checked-in OID arc"))
        .collect();
    assert!(arcs.len() >= 2 && arcs[0] <= 2);
    assert!(arcs[0] == 2 || arcs[1] < 40);
    let mut body = Vec::new();
    let mut append_arc = |mut n: u64| {
        let mut result = [0; 10];
        let mut position = result.len() - 1;
        result[position] = (n & 0x7f) as u8;
        n >>= 7;
        while n != 0 {
            position -= 1;
            result[position] = (n & 0x7f) as u8 | 0x80;
            n >>= 7;
        }
        body.extend_from_slice(&result[position..]);
    };
    append_arc(arcs[0] * 40 + arcs[1]);
    for a in &arcs[2..] {
        append_arc(*a);
    }
    assert!(body.len() < 128);
    let mut encoded = vec![0x06, body.len() as u8];
    encoded.extend(body);
    encoded
}

fn add_oid(patterns: &mut Patterns, algorithm: &'static str, family: &'static str, oid: &str) {
    add_pattern(
        patterns,
        der_oid(oid),
        Signature {
            algorithm,
            family,
            evidence: "DER OBJECT IDENTIFIER reference".into(),
            oid: Some(oid.into()),
            confidence: "identifier-reference",
        },
    );
}

const STANDARD_OIDS: &[(&str, &str, &str)] = &[
    ("RSA", CLASSICAL, "1.2.840.113549.1.1.1"),
    ("RSA-OAEP", CLASSICAL, "1.2.840.113549.1.1.7"),
    ("RSA-PSS", CLASSICAL, "1.2.840.113549.1.1.10"),
    ("RSA-SHA-1", CLASSICAL, "1.2.840.113549.1.1.5"),
    ("RSA-SHA-256", CLASSICAL, "1.2.840.113549.1.1.11"),
    ("RSA-SHA-384", CLASSICAL, "1.2.840.113549.1.1.12"),
    ("RSA-SHA-512", CLASSICAL, "1.2.840.113549.1.1.13"),
    ("RSA-SHA-224", CLASSICAL, "1.2.840.113549.1.1.14"),
    ("DSA", CLASSICAL, "1.2.840.10040.4.1"),
    ("DSA-SHA-1", CLASSICAL, "1.2.840.10040.4.3"),
    ("EC public key", CLASSICAL, "1.2.840.10045.2.1"),
    ("ECDSA-SHA-1", CLASSICAL, "1.2.840.10045.4.1"),
    ("ECDSA-SHA-224", CLASSICAL, "1.2.840.10045.4.3.1"),
    ("ECDSA-SHA-256", CLASSICAL, "1.2.840.10045.4.3.2"),
    ("ECDSA-SHA-384", CLASSICAL, "1.2.840.10045.4.3.3"),
    ("ECDSA-SHA-512", CLASSICAL, "1.2.840.10045.4.3.4"),
    ("P-192", CLASSICAL, "1.2.840.10045.3.1.1"),
    ("P-224", CLASSICAL, "1.3.132.0.33"),
    ("P-256", CLASSICAL, "1.2.840.10045.3.1.7"),
    ("P-384", CLASSICAL, "1.3.132.0.34"),
    ("P-521", CLASSICAL, "1.3.132.0.35"),
    ("secp256k1", CLASSICAL, "1.3.132.0.10"),
    ("brainpoolP256r1", CLASSICAL, "1.3.36.3.3.2.8.1.1.7"),
    ("brainpoolP256t1", CLASSICAL, "1.3.36.3.3.2.8.1.1.8"),
    ("brainpoolP384r1", CLASSICAL, "1.3.36.3.3.2.8.1.1.11"),
    ("brainpoolP384t1", CLASSICAL, "1.3.36.3.3.2.8.1.1.12"),
    ("X25519", CLASSICAL, "1.3.101.110"),
    ("X448", CLASSICAL, "1.3.101.111"),
    ("Ed25519", CLASSICAL, "1.3.101.112"),
    ("Ed448", CLASSICAL, "1.3.101.113"),
    ("SHA-1", HASH, "1.3.14.3.2.26"),
    ("ChaCha20-Poly1305", SYMMETRIC, "1.2.840.113549.1.9.16.3.18"),
];

fn add_registry_oids(patterns: &mut Patterns) {
    for &(algorithm, family, oid) in STANDARD_OIDS {
        add_oid(patterns, algorithm, family, oid);
    }
    // CSOR nistAlgorithms 2.16.840.1.101.3.4.
    const HASHES: &[&str] = &[
        "SHA-256",
        "SHA-384",
        "SHA-512",
        "SHA-224",
        "SHA-512/224",
        "SHA-512/256",
        "SHA3-224",
        "SHA3-256",
        "SHA3-384",
        "SHA3-512",
        "SHAKE128",
        "SHAKE256",
    ];
    for (i, &name) in HASHES.iter().enumerate() {
        add_oid(
            patterns,
            name,
            HASH,
            &format!("2.16.840.1.101.3.4.2.{}", i + 1),
        );
    }
    const AES: &[(usize, &[&str])] = &[
        (
            0,
            &[
                "AES-128-ECB",
                "AES-128-CBC",
                "AES-128-OFB",
                "AES-128-CFB",
                "AES-128-WRAP",
                "AES-128-GCM",
                "AES-128-CCM",
                "AES-128-WRAP-PAD",
                "AES-128-GMAC",
            ],
        ),
        (
            20,
            &[
                "AES-192-ECB",
                "AES-192-CBC",
                "AES-192-OFB",
                "AES-192-CFB",
                "AES-192-WRAP",
                "AES-192-GCM",
                "AES-192-CCM",
                "AES-192-WRAP-PAD",
                "AES-192-GMAC",
            ],
        ),
        (
            40,
            &[
                "AES-256-ECB",
                "AES-256-CBC",
                "AES-256-OFB",
                "AES-256-CFB",
                "AES-256-WRAP",
                "AES-256-GCM",
                "AES-256-CCM",
                "AES-256-WRAP-PAD",
                "AES-256-GMAC",
            ],
        ),
    ];
    for (base, names) in AES {
        for (index, &name) in names.iter().enumerate() {
            add_oid(
                patterns,
                name,
                SYMMETRIC,
                &format!("2.16.840.1.101.3.4.1.{}", base + index + 1),
            );
        }
    }
    const DSA_SIGS: &[&str] = &[
        "DSA-SHA-224",
        "DSA-SHA-256",
        "DSA-SHA-384",
        "DSA-SHA-512",
        "DSA-SHA3-224",
        "DSA-SHA3-256",
        "DSA-SHA3-384",
        "DSA-SHA3-512",
        "ECDSA-SHA3-224",
        "ECDSA-SHA3-256",
        "ECDSA-SHA3-384",
        "ECDSA-SHA3-512",
        "RSA-SHA3-224",
        "RSA-SHA3-256",
        "RSA-SHA3-384",
        "RSA-SHA3-512",
    ];
    for (i, &name) in DSA_SIGS.iter().enumerate() {
        add_oid(
            patterns,
            name,
            CLASSICAL,
            &format!("2.16.840.1.101.3.4.3.{}", i + 1),
        );
    }
    const KEMS: &[&str] = &["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];
    for (i, &name) in KEMS.iter().enumerate() {
        add_oid(
            patterns,
            name,
            PQC,
            &format!("2.16.840.1.101.3.4.4.{}", i + 1),
        );
    }
    const NIST_SIGS: &[&str] = &[
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHA2-192s",
        "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHA2-256s",
        "SLH-DSA-SHA2-256f",
        "SLH-DSA-SHAKE-128s",
        "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHAKE-256s",
        "SLH-DSA-SHAKE-256f",
        "HashML-DSA-44-SHA-512",
        "HashML-DSA-65-SHA-512",
        "HashML-DSA-87-SHA-512",
        "HashSLH-DSA-SHA2-128s-SHA-256",
        "HashSLH-DSA-SHA2-128f-SHA-256",
        "HashSLH-DSA-SHA2-192s-SHA-512",
        "HashSLH-DSA-SHA2-192f-SHA-512",
        "HashSLH-DSA-SHA2-256s-SHA-512",
        "HashSLH-DSA-SHA2-256f-SHA-512",
        "HashSLH-DSA-SHAKE-128s-SHAKE128",
        "HashSLH-DSA-SHAKE-128f-SHAKE128",
        "HashSLH-DSA-SHAKE-192s-SHAKE256",
        "HashSLH-DSA-SHAKE-192f-SHAKE256",
        "HashSLH-DSA-SHAKE-256s-SHAKE256",
        "HashSLH-DSA-SHAKE-256f-SHAKE256",
    ];
    for (i, &name) in NIST_SIGS.iter().enumerate() {
        add_oid(
            patterns,
            name,
            PQC,
            &format!("2.16.840.1.101.3.4.3.{}", i + 17),
        );
    }
}

fn modular_power(mut base: i64, mut exponent: u32, modulus: i64) -> i64 {
    let mut result = 1;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = result * base % modulus;
        }
        base = base * base % modulus;
        exponent >>= 1;
    }
    result
}

fn bit_reverse(value: u32, width: u32) -> u32 {
    value.reverse_bits() >> (32 - width)
}

fn zeta_tail(
    modulus: i64,
    primitive: i64,
    bits: u32,
    radix_bits: Option<u32>,
    centered: bool,
) -> Vec<i64> {
    let radix = radix_bits.map_or(1, |power| modular_power(2, power, modulus));
    (1..(1u32 << bits))
        .map(|index| {
            let value =
                modular_power(primitive, bit_reverse(index, bits), modulus) * radix % modulus;
            if centered && value > modulus / 2 {
                value - modulus
            } else {
                value
            }
        })
        .collect()
}

fn add_ntt_patterns(
    patterns: &mut Patterns,
    algorithm: &'static str,
    modulus: i64,
    primitive: i64,
    bits: u32,
    widths: &[usize],
) {
    for &width in widths {
        for radix_bits in [None, Some((width * 8) as u32)] {
            for centered in [false, true] {
                let values = zeta_tail(modulus, primitive, bits, radix_bits, centered);
                for little_endian in [false, true] {
                    let mut bytes = Vec::with_capacity(values.len() * width);
                    for &value in &values {
                        // The exact signed values fit i16 (ML-KEM) or i32 (both).
                        if width == 2 {
                            bytes.extend_from_slice(&if little_endian {
                                (value as i16).to_le_bytes()
                            } else {
                                (value as i16).to_be_bytes()
                            });
                        } else {
                            bytes.extend_from_slice(&if little_endian {
                                (value as i32).to_le_bytes()
                            } else {
                                (value as i32).to_be_bytes()
                            });
                        }
                    }
                    let representation = radix_bits.map_or("standard residue".into(), |r| {
                        format!("Montgomery residue R=2^{r}")
                    });
                    add_pattern(
                        patterns,
                        bytes,
                        Signature {
                            algorithm,
                            family: PQC,
                            evidence: format!(
                                "NTT zetas[1..{}], q={modulus}, {representation}, {} {}-bit {}",
                                values.len(),
                                if centered { "centered" } else { "nonnegative" },
                                width * 8,
                                if little_endian { "LE" } else { "BE" }
                            ),
                            oid: None,
                            confidence: "exact-constant",
                        },
                    );
                }
            }
        }
    }
}

fn pattern_db() -> &'static PatternDb {
    static DB: OnceLock<PatternDb> = OnceLock::new();
    DB.get_or_init(|| {
        let mut patterns = Patterns::new();
        for curve in CURVES {
            let p = decode_hex(curve.p);
            add_constant(&mut patterns, curve.shared, "field prime p", p.clone());
            add_constant(
                &mut patterns,
                curve.shared,
                "group order n",
                decode_hex(curve.n),
            );
            add_constant(
                &mut patterns,
                curve.name,
                "generator coordinate x",
                decode_hex(curve.x),
            );
            add_constant(
                &mut patterns,
                curve.name,
                "generator coordinate y",
                decode_hex(curve.y),
            );
            add_montgomery(&mut patterns, curve.shared, &p);
        }
        // RFC 7748 §4.1 / RFC 8032 §5.1. The prime and order are shared.
        let p25519 = decode_hex(FIELD25519_P);
        add_constant(
            &mut patterns,
            "Curve25519/Ed25519",
            "shared field prime p",
            p25519.clone(),
        );
        add_constant(
            &mut patterns,
            "Curve25519/Ed25519",
            "shared group order n",
            decode_hex(FIELD25519_N),
        );
        add_montgomery(&mut patterns, "Curve25519/Ed25519", &p25519);
        add_constant(
            &mut patterns,
            "Curve25519",
            "Montgomery base point v",
            decode_hex("20AE19A1B8A086B4E01EDD2C7748D14C923D4D7E6D7C61B229E9C5A27ECED3D9"),
        );
        let edwards_x =
            decode_hex("216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A");
        add_constant(
            &mut patterns,
            "Edwards25519",
            "generator coordinate x",
            edwards_x.clone(),
        );
        add_constant(
            &mut patterns,
            "Edwards25519",
            "generator coordinate y",
            decode_hex("6666666666666666666666666666666666666666666666666666666666666658"),
        );
        let edwards_d =
            decode_hex("52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3");
        // 2*d mod p, computed from RFC 7748's public d value.
        let edwards_d2 =
            decode_hex("2406D9DC56DFFCE7198E80F2EEF3D13000E0149A8283B156EBD69B9426B2F159");
        add_constant(
            &mut patterns,
            "Edwards25519",
            "curve coefficient d",
            edwards_d.clone(),
        );
        add_constant(
            &mut patterns,
            "Edwards25519",
            "2*d mod p",
            edwards_d2.clone(),
        );
        for (label, value) in [
            ("generator coordinate x", edwards_x),
            ("curve coefficient d", edwards_d),
            ("2*d mod p", edwards_d2),
        ] {
            add_limb_form(
                &mut patterns,
                "Edwards25519",
                label,
                &value,
                &[51; 5],
                8,
                "five 51-bit limbs",
            );
            add_limb_form(
                &mut patterns,
                "Edwards25519",
                label,
                &value,
                &[26, 25, 26, 25, 26, 25, 26, 25, 26, 25],
                4,
                "ten 26/25-bit limbs",
            );
        }
        let n25519 = decode_hex(FIELD25519_N);
        add_limb_form(
            &mut patterns,
            "Curve25519/Ed25519",
            "shared group order n",
            &n25519,
            &[52; 5],
            8,
            "five 52-bit limbs",
        );
        add_limb_form(
            &mut patterns,
            "Curve25519/Ed25519",
            "shared group order n",
            &n25519,
            &[29; 9],
            4,
            "nine 29-bit limbs",
        );

        add_registry_oids(&mut patterns);
        // FIPS 203 Appendix A (q=3329, zeta=17, BitRev7), FIPS 204 Appendix B
        // (q=8380417, zeta=1753, BitRev8). Slot zero is intentionally excluded;
        // some implementations leave it unused. No parameter size is inferred.
        add_ntt_patterns(&mut patterns, "ML-KEM", 3329, 17, 7, &[2, 4]);
        add_ntt_patterns(&mut patterns, "ML-DSA", 8_380_417, 1753, 8, &[4]);
        let (bytes, metadata): (Vec<_>, Vec<_>) = patterns.into_iter().unzip();
        let automaton = AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .build(bytes)
            .expect("bounded checked-in signatures");
        PatternDb {
            automaton,
            metadata,
        }
    })
}

fn finding(region: &Region, local_offset: usize, length: usize, signature: &Signature) -> Finding {
    Finding {
        algorithm: signature.algorithm.into(),
        family: signature.family.into(),
        evidence: signature.evidence.clone(),
        offset: region.offset + local_offset,
        length,
        section: region.name.clone(),
        virtual_address: region
            .virtual_address
            .and_then(|base| base.checked_add(local_offset as u64)),
        oid: signature.oid.clone(),
        confidence: signature.confidence.into(),
        signature_region: region.kind == "signature",
    }
}

fn architecture_for_region<'a>(region: &'a Region, architecture: &'a str) -> &'a str {
    if region.name.starts_with("slice[") {
        region.name.split('/').nth(1).unwrap_or(architecture)
    } else {
        architecture
    }
}

fn limb_algorithm(
    values: &[u64; 4],
    expected: &[(&'static str, Vec<u8>); 2],
) -> Option<(&'static str, &'static str)> {
    let mut little_endian = [0; 32];
    let mut reverse_limbs = [0; 32];
    for (index, value) in values.iter().enumerate() {
        little_endian[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        reverse_limbs[(3 - index) * 8..(4 - index) * 8].copy_from_slice(&value.to_le_bytes());
    }
    for (algorithm, bytes) in expected {
        if bytes.as_slice() == little_endian {
            return Some((algorithm, "low-to-high 64-bit limb order"));
        }
        if bytes.as_slice() == reverse_limbs {
            return Some((algorithm, "high-to-low 64-bit limb order"));
        }
    }
    None
}

fn immediate_x86(data: &[u8], start: usize) -> Option<[u64; 4]> {
    let bytes = data.get(start..start.checked_add(40)?)?;
    let mut values = [0; 4];
    let mut seen = 0u16;
    for (index, instruction) in bytes.chunks_exact(10).enumerate() {
        if !matches!(instruction[0], 0x48 | 0x49) || !(0xb8..=0xbf).contains(&instruction[1]) {
            return None;
        }
        let reg = (instruction[0] & 1) * 8 + (instruction[1] - 0xb8);
        // Four distinct general-purpose destination registers. Loading the same
        // register repeatedly is not enough to establish a simultaneous limb set.
        if seen & (1 << reg) != 0 {
            return None;
        }
        seen |= 1 << reg;
        values[index] = u64::from_le_bytes(instruction[2..].try_into().ok()?);
    }
    Some(values)
}

fn instruction_at(data: &[u8], position: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(position..position.checked_add(4)?)?
            .try_into()
            .ok()?,
    ))
}

fn immediate_aarch64(data: &[u8], start: usize) -> Option<([u64; 4], usize)> {
    let mut values = [0; 4];
    let mut position = start;
    let mut seen_registers = 0u32;
    for value in &mut values {
        let movz = instruction_at(data, position)?;
        // sf=1 and the exact MOVZ 64-bit opcode. MOVN and 32-bit writes are
        // intentionally outside this limited contiguous reconstruction.
        if movz & 0xff80_0000 != 0xd280_0000 {
            return None;
        }
        let register = movz & 31;
        if register == 31 || seen_registers & (1 << register) != 0 {
            return None;
        }
        seen_registers |= 1 << register;
        let mut slot = (movz >> 21) & 3;
        let mut used_slots = 1u8 << slot;
        *value = u64::from((movz >> 5) & 0xffff) << (slot * 16);
        position += 4;
        while let Some(movk) = instruction_at(data, position) {
            if movk & 0xff80_0000 != 0xf280_0000 || movk & 31 != register {
                break;
            }
            slot = (movk >> 21) & 3;
            if used_slots & (1 << slot) != 0 {
                return None;
            }
            used_slots |= 1 << slot;
            *value |= u64::from((movk >> 5) & 0xffff) << (slot * 16);
            position += 4;
        }
    }
    Some((values, position - start))
}

fn scan_immediates(data: &[u8], region: &Region, architecture: &str, results: &mut Vec<Finding>) {
    if region.kind != "code" || results.len() >= MAX_REGION_FINDINGS {
        return;
    }
    let arch = architecture_for_region(region, architecture).to_ascii_lowercase();
    let x86 = matches!(arch.as_str(), "x86_64" | "x86-64" | "amd64");
    let arm64 = matches!(arch.as_str(), "aarch64" | "arm64");
    if !x86 && !arm64 {
        return;
    }
    let expected = [
        ("P-256", decode_hex(P256_P).into_iter().rev().collect()),
        (
            "Curve25519/Ed25519",
            decode_hex(FIELD25519_P).into_iter().rev().collect(),
        ),
    ];
    let (alignment, stride) = if arm64 {
        // A64 instruction addresses are four-byte aligned. File offset is the
        // fallback when the object has no mapped virtual address.
        let base = region.virtual_address.unwrap_or(region.offset as u64);
        (((4 - base % 4) % 4) as usize, 4)
    } else {
        (0, 1)
    };
    for start in (alignment..data.len()).step_by(stride) {
        let candidate = if x86 {
            if !matches!(data[start], 0x48 | 0x49) {
                continue;
            }
            immediate_x86(data, start).map(|values| (values, 40))
        } else {
            immediate_aarch64(data, start)
        };
        let Some((values, length)) = candidate else {
            continue;
        };
        let Some((algorithm, order)) = limb_algorithm(&values, &expected) else {
            continue;
        };
        let signature = Signature {
            algorithm,
            family: CLASSICAL,
            evidence: format!(
                "field prime p in contiguous {} immediate-load candidate ({order})",
                if x86 { "MOVABS" } else { "MOVZ/MOVK" }
            ),
            oid: None,
            confidence: "instruction-candidate",
        };
        results.push(finding(region, start, length, &signature));
        if results.len() >= MAX_REGION_FINDINGS {
            break;
        }
    }
}

/// Scan exactly the region slice; `Region::offset` remains an absolute file
/// offset. Signature regions yield only explicit OID reference evidence, kept
/// separate from executable payload evidence. Output is sorted for reproducible
/// presentation and bounded for hostile files.
pub fn scan_region(data: &[u8], region: &Region, architecture: &str) -> Vec<Finding> {
    if data.len() != region.length
        || region.offset.checked_add(data.len()).is_none()
        || !matches!(region.kind.as_str(), "data" | "code" | "signature")
    {
        return Vec::new();
    }
    let database = pattern_db();
    let mut results = Vec::new();
    'matches: for hit in database.automaton.find_overlapping_iter(data) {
        for entry in &database.metadata[hit.pattern().as_usize()] {
            if region.kind == "signature" && entry.oid.is_none() {
                continue;
            }
            results.push(finding(region, hit.start(), hit.len(), entry));
            if results.len() >= MAX_REGION_FINDINGS {
                break 'matches;
            }
        }
    }
    scan_immediates(data, region, architecture, &mut results);
    results.sort_unstable_by(|a, b| {
        (a.offset, a.length, &a.algorithm, &a.evidence).cmp(&(
            b.offset,
            b.length,
            &b.algorithm,
            &b.evidence,
        ))
    });
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(data: &[u8], kind: &str) -> Region {
        Region {
            name: ".test".into(),
            offset: 0x100,
            length: data.len(),
            virtual_address: Some(0x1000),
            kind: kind.into(),
        }
    }

    fn scan(data: &[u8]) -> Vec<Finding> {
        scan_region(data, &region(data, "data"), "x86_64")
    }

    #[test]
    fn exact_curve_parameters_and_endianness() {
        for curve in CURVES {
            let p = decode_hex(curve.p);
            assert_eq!(p.len(), decode_hex(curve.n).len(), "{} n width", curve.name);
            assert_eq!(p.len(), decode_hex(curve.x).len(), "{} x width", curve.name);
            assert_eq!(p.len(), decode_hex(curve.y).len(), "{} y width", curve.name);
            for (mut value, name, description) in [
                (p.clone(), curve.shared, "field prime p"),
                (decode_hex(curve.n), curve.shared, "group order n"),
                (decode_hex(curve.x), curve.name, "generator coordinate x"),
                (decode_hex(curve.y), curve.name, "generator coordinate y"),
            ] {
                for end in ["BE", "LE"] {
                    let input = [&[0x23, 0x01][..], value.as_slice(), &[0x42]].concat();
                    let hits = scan(&input);
                    assert!(
                        hits.iter().any(|hit| hit.algorithm == name
                            && hit.evidence == format!("{description} ({end})")
                            && hit.offset == 0x102
                            && hit.virtual_address == Some(0x1002)),
                        "{name} {description} {end}"
                    );
                    value.reverse();
                }
            }
        }
    }

    #[test]
    fn independently_known_montgomery_residue() {
        // P-256 R^2 mod p with R=2^256, computed by independent integer modular exponentiation.
        let expected =
            decode_hex("00000004FFFFFFFDFFFFFFFFFFFFFFFEFFFFFFFBFFFFFFFF0000000000000003");
        assert_eq!(pow2_mod(&decode_hex(P256_P), 512), expected);
        assert!(scan(&expected)
            .iter()
            .any(|f| f.algorithm == "P-256" && f.evidence.contains("Montgomery R^2")));
    }

    #[test]
    fn exact_non_byte_aligned_edwards_limbs() {
        let d = decode_hex("52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3");
        let limbs = limbs_from_be(&d, &[51; 5]);
        assert_eq!(
            limbs,
            [
                929955233495203,
                466365720129213,
                1662059464998953,
                2033849074728123,
                1442794654840575
            ]
        );
        let bytes = limbs
            .iter()
            .flat_map(|limb| limb.to_le_bytes())
            .collect::<Vec<_>>();
        assert!(scan(&bytes).iter().any(
            |hit| hit.algorithm == "Edwards25519" && hit.evidence.contains("five 51-bit limbs")
        ));
        let n = decode_hex(FIELD25519_N);
        assert_eq!(
            limbs_from_be(&n, &[52; 5]),
            [
                671914833335277,
                3916664325105025,
                1367801,
                0,
                17592186044416
            ]
        );
    }

    #[test]
    fn fips_tables_and_reference_montgomery_values() {
        let kem = zeta_tail(3329, 17, 7, None, false);
        assert_eq!(&kem[..8], &[1729, 2580, 3289, 2642, 630, 1897, 848, 1062]);
        let dsa = zeta_tail(8_380_417, 1753, 8, None, false);
        assert_eq!(
            &dsa[..8],
            &[4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987, 7778734]
        );
        let kmont = zeta_tail(3329, 17, 7, Some(16), true);
        assert_eq!(
            &kmont[..8],
            &[-758, -359, -1517, 1493, 1422, 287, 202, -171]
        );
        let dmont = zeta_tail(8_380_417, 1753, 8, Some(32), true);
        assert_eq!(
            &dmont[..8],
            &[25847, -2608894, -518909, 237124, -777960, -876248, 466468, 1826347]
        );
        for (name, values, width) in [("ML-KEM", kmont, 2), ("ML-DSA", dmont, 4)] {
            for le in [false, true] {
                let mut bytes = vec![0xc0, 0x40];
                for &v in &values {
                    if width == 2 {
                        bytes.extend(if le {
                            (v as i16).to_le_bytes()
                        } else {
                            (v as i16).to_be_bytes()
                        });
                    } else {
                        bytes.extend(if le {
                            (v as i32).to_le_bytes()
                        } else {
                            (v as i32).to_be_bytes()
                        });
                    }
                }
                let evidence = scan(&bytes);
                assert!(evidence.iter().any(|hit| hit.algorithm == name
                    && hit.offset == 0x102
                    && hit.length == values.len() * width));
                bytes[2 + (values.len() * width) / 2] ^= 0x80;
                assert!(!scan(&bytes)
                    .iter()
                    .any(|hit| hit.algorithm == name && hit.evidence.starts_with("NTT")));
            }
        }
    }

    #[test]
    fn oid_registry_and_certificate_separation() {
        assert_eq!(der_oid("1.3.101.112"), vec![0x06, 0x03, 0x2b, 0x65, 0x70]);
        assert_eq!(
            der_oid("2.16.840.1.101.3.4.4.2"),
            vec![0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02]
        );
        let bytes = [
            decode_hex(P256_P),
            der_oid("2.16.840.1.101.3.4.4.2"),
            der_oid("2.16.840.1.101.3.4.3.31"),
        ]
        .concat();
        let payload = scan(&bytes);
        assert!(payload
            .iter()
            .any(|f| f.algorithm == "P-256" && f.oid.is_none()));
        let signed = scan_region(&bytes, &region(&bytes, "signature"), "x86_64");
        assert_eq!(signed.len(), 2);
        assert!(signed.iter().all(|f| f.signature_region && f.oid.is_some()));
        assert!(signed.iter().any(|f| f.algorithm == "SLH-DSA-SHAKE-256f"));
        assert!(signed.iter().any(|f| f.algorithm == "ML-KEM-768"));
        assert!(scan(&[0x06, 0x04, 0x2b, 0x65, 0x70]).is_empty()); // inconsistent DER length
    }

    #[test]
    fn x86_and_aarch64_limb_candidates() {
        let bytes = decode_hex(P256_P).into_iter().rev().collect::<Vec<_>>();
        let limbs = bytes
            .chunks_exact(8)
            .map(|x| u64::from_le_bytes(x.try_into().unwrap()))
            .collect::<Vec<_>>();
        let mut x86 = vec![0xcc, 0x90];
        for (index, v) in limbs.iter().enumerate() {
            x86.extend([0x48, 0xb8 + index as u8]);
            x86.extend(v.to_le_bytes());
        }
        let hits = scan_region(&x86, &region(&x86, "code"), "x86_64");
        assert!(hits
            .iter()
            .any(|hit| hit.confidence == "instruction-candidate"
                && hit.offset == 0x102
                && hit.length == 40
                && hit.algorithm == "P-256"));
        assert!(!scan_region(&x86, &region(&x86, "code"), "aarch64")
            .iter()
            .any(|hit| hit.confidence == "instruction-candidate"));
        let mut duplicate = x86.clone();
        duplicate[13] = 0xb8; // destination rax again
        assert!(
            !scan_region(&duplicate, &region(&duplicate, "code"), "x86_64")
                .iter()
                .any(|hit| hit.confidence == "instruction-candidate")
        );
        let mut arm = Vec::new();
        for (index, value) in limbs.iter().enumerate() {
            for slot in 0..4 {
                let op = if slot == 0 {
                    0xd280_0000u32
                } else {
                    0xf280_0000u32
                };
                let instruction = op
                    | (slot << 21)
                    | (((value >> (slot * 16)) as u32 & 0xffff) << 5)
                    | index as u32;
                arm.extend(instruction.to_le_bytes());
            }
        }
        let mut fat_region = region(&arm, "code");
        fat_region.name = "slice[1]/aarch64/__TEXT,__text".into();
        let hits = scan_region(&arm, &fat_region, "universal(x86_64,aarch64)");
        assert!(hits
            .iter()
            .any(|hit| hit.confidence == "instruction-candidate"
                && hit.offset == 0x100
                && hit.length == 64
                && hit.algorithm == "P-256"));
        let malformed = &arm[..63];
        assert!(
            !scan_region(malformed, &region(malformed, "code"), "aarch64")
                .iter()
                .any(|hit| hit.confidence == "instruction-candidate")
        );
    }

    #[test]
    fn no_short_primes_or_unbounded_findings() {
        assert!(scan(&[0u8; 4096]).is_empty());
        assert!(scan(&3329u16.to_le_bytes()).is_empty());
        assert!(scan(&8_380_417u32.to_le_bytes()).is_empty());
        let repeated = der_oid("1.3.101.112").repeat(MAX_REGION_FINDINGS + 123);
        let hits = scan(&repeated);
        assert_eq!(hits.len(), MAX_REGION_FINDINGS);
        let mut bad = region(&repeated, "data");
        bad.length += 1;
        assert!(scan_region(&repeated, &bad, "x86_64").is_empty());
    }
}

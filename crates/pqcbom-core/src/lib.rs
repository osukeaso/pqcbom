#![deny(unsafe_code)]

pub mod format;
pub mod signatures;

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_FILE_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_FINDINGS: usize = 10_000;

#[derive(Debug, Serialize)]
pub struct EvidencePreview {
    pub algorithm: String,
    pub family: String,
    pub evidence: String,
    pub offset: usize,
    pub length: usize,
    pub section: String,
    pub virtual_address: Option<String>,
    pub oid: Option<String>,
    pub confidence: String,
    pub signature_region: bool,
}

impl From<signatures::Finding> for EvidencePreview {
    fn from(finding: signatures::Finding) -> Self {
        Self {
            algorithm: finding.algorithm,
            family: finding.family,
            evidence: finding.evidence,
            offset: finding.offset,
            length: finding.length,
            section: finding.section,
            virtual_address: finding.virtual_address.map(|v| v.to_string()),
            oid: finding.oid,
            confidence: finding.confidence,
            signature_region: finding.signature_region,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub format: String,
    pub architecture: String,
    pub size: usize,
    pub sha256: String,
    pub findings_count: usize,
    pub families: BTreeMap<String, usize>,
    pub payload_findings: usize,
    pub signature_findings: usize,
    pub import_count: usize,
    pub first_three: Vec<EvidencePreview>,
    pub limited: bool,
    pub warnings: Vec<String>,
    pub interpretation: &'static str,
}

/// Read supplied bytes and return the bounded public summary. It does not run
/// the input, inspect other files, open a network connection or export a CBOM.
pub fn inspect_summary(bytes: &[u8]) -> Result<Summary, String> {
    if bytes.is_empty() || bytes.len() > MAX_FILE_BYTES {
        return Err("Input must be 1 byte to 128 MiB".into());
    }
    let parsed = format::parse(bytes)?;
    let mut warnings = parsed.warnings;
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();
    let mut limited = false;

    for region in &parsed.regions {
        if !matches!(region.kind.as_str(), "code" | "data" | "signature") {
            continue;
        }
        let end = region
            .offset
            .checked_add(region.length)
            .ok_or("Region length overflow")?;
        let data = bytes
            .get(region.offset..end)
            .ok_or("Region outside input")?;
        let architecture = if parsed.architecture.starts_with("universal(") {
            if region.name.contains("/aarch64/") {
                "aarch64"
            } else if region.name.contains("/x86_64/") {
                "x86_64"
            } else {
                "unknown"
            }
        } else {
            parsed.architecture.as_str()
        };
        let candidates = signatures::scan_region(data, region, architecture);
        if candidates.len() >= MAX_FINDINGS {
            limited = true;
        }
        for candidate in candidates {
            if findings.len() >= MAX_FINDINGS {
                limited = true;
                break;
            }
            let key = (
                candidate.offset,
                candidate.length,
                candidate.algorithm.clone(),
                candidate.evidence.clone(),
                candidate.signature_region,
            );
            if seen.insert(key) {
                findings.push(candidate);
            }
        }
        if findings.len() >= MAX_FINDINGS {
            limited = true;
            break;
        }
    }
    if limited {
        warnings.push(format!(
            "Finding output capped at {MAX_FINDINGS}; result is incomplete"
        ));
    }
    findings.sort_by(|a, b| {
        a.offset
            .cmp(&b.offset)
            .then_with(|| a.algorithm.cmp(&b.algorithm))
            .then_with(|| a.evidence.cmp(&b.evidence))
    });

    let mut families = BTreeMap::<String, usize>::new();
    for finding in &findings {
        *families.entry(finding.family.clone()).or_default() += 1;
    }
    let findings_count = findings.len();
    let signature_findings = findings.iter().filter(|f| f.signature_region).count();
    let first_three = findings
        .into_iter()
        .take(3)
        .map(EvidencePreview::from)
        .collect();
    Ok(Summary {
        format: parsed.format,
        architecture: parsed.architecture,
        size: bytes.len(),
        sha256: format!("{:x}", Sha256::digest(bytes)),
        findings_count,
        families,
        payload_findings: findings_count - signature_findings,
        signature_findings,
        import_count: parsed.imports.len(),
        first_three,
        limited,
        warnings,
        interpretation: "Observable static binary patterns only. No match does not establish absence of cryptography.",
    })
}

#[cfg(test)]
mod tests {
    use super::inspect_summary;

    #[test]
    fn public_summary_counts_all_and_returns_only_three() {
        let oid = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        // One passive data segment, five exact OID references.
        bytes.extend([11, 48, 1, 1, 45]);
        for _ in 0..5 {
            bytes.extend(oid);
        }
        let summary = inspect_summary(&bytes).unwrap();
        assert_eq!(summary.findings_count, 5);
        assert_eq!(summary.first_three.len(), 3);
        assert_eq!(summary.payload_findings, 5);
        assert_eq!(summary.signature_findings, 0);
        assert!(!summary.limited);
    }

    #[test]
    fn valid_empty_module_and_unsupported_input_are_distinguished() {
        let summary = inspect_summary(b"\0asm\x01\0\0\0").unwrap();
        assert_eq!(summary.findings_count, 0);
        assert!(summary
            .interpretation
            .contains("No match does not establish absence"));
        assert!(inspect_summary(b"ordinary text").is_err());
    }
}

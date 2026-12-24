use std::{path::PathBuf, process::Command};

fn example() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../pqcbom-core/tests/fixtures/formats/compiled.wasm")
}

#[test]
fn public_cli_outputs_summary_only() {
    let result = Command::new(env!("CARGO_BIN_EXE_pqcbom-summary"))
        .arg("--")
        .arg(example())
        .output()
        .unwrap();
    assert!(result.status.success());
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["format"], "WASM");
    assert_eq!(value["findings_count"], 1);
    assert_eq!(value["first_three"].as_array().unwrap().len(), 1);
    for excluded in ["cbom", "findings", "imports", "regions"] {
        assert!(value.get(excluded).is_none(), "unexpected {excluded}");
    }
}

#[test]
fn public_cli_rejects_non_summary_options() {
    for option in ["--report", "--cbom", "--mcp", "--fail-on-classical-pkc"] {
        let output = Command::new(env!("CARGO_BIN_EXE_pqcbom-summary"))
            .arg(example())
            .arg(option)
            .output()
            .unwrap();
        assert!(!output.status.success(), "unexpected acceptance: {option}");
    }
}

# PQCBOM summary
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-osukeaso-pqcbom-f8834367/badge.svg)](https://www.tensorblock.co/mcp/servers/github-osukeaso-pqcbom-f8834367)


Inspect a binary locally for exact cryptographic constants, DER OID references and a bounded set of immediate-load patterns. The summary identifies the binary format and architecture, counts matching evidence by family, distinguishes payload and declared signature-region matches, and shows up to three matches at their file offsets.

[Browser workbench](https://pqcbom.pages.dev/) · [Technical guides](https://pqcbom.pages.dev/guides/) · [Privacy and terms](https://pqcbom.pages.dev/legal.html)

## Run the local scanner

Build with Rust and Cargo. The lockfile fixes the dependency versions used in this repository.

```sh
cargo build --release --locked -p pqcbom-summary
cargo run --release --locked -p pqcbom-summary -- path/to/binary
```

For the included 100-byte compiled WebAssembly sample:

```sh
cargo run --release --locked -p pqcbom-summary -- crates/pqcbom-core/tests/fixtures/formats/compiled.wasm
```

It reports one complete DER EC public-key OID reference at its observed file offset. This sample is a small linked binary carrying public test bytes, without a cryptographic implementation.

The public command accepts one regular file from 1 byte to 128 MiB. You can use `--` before a path beginning with a hyphen. The scanner reads only the supplied file. It does not execute or upload the binary or make API requests. Cargo may download dependencies on the first build; when the dependencies are cached, add `--offline` to each Cargo command.

## What is inspected

| Format | File structures used |
|---|---|
| ELF 32/64 | Allocated file-backed sections, dynamic symbol and library metadata; bounded program-header fallback for sectionless files |
| PE32/PE32+ | Mapped code/data sections, ordinary import descriptors, named/ordinal imports, separate Authenticode certificate file range |
| Mach-O | Thin files, 32/64-bit universal slices, file-backed sections, dylib and undefined nlist evidence, declared code-signature ranges |
| WebAssembly | Core binary section order and bounds, import descriptors, code-body ranges and data segment payloads |

See the [signature catalogue and its primary references](signature_sources.md) for the exact curve integers and limb layouts, supported ML-KEM and ML-DSA table representations, OID encodings and limited x86-64/AArch64 immediate-load reconstruction.

A match is evidence of bytes at an offset. An OID may be a library capability, protocol identifier or a certificate field. It does not prove that an algorithm is implemented, reachable or actively used. No match does not establish absence of cryptography. Computed constants, optimized layouts, dynamically loaded code and unsupported or obfuscated representations can go undetected. The parser does not verify signatures, execute instructions or validate the complete executable. A result with `limited: true` is incomplete because the finding cap was reached. Import counts are metadata records and are not algorithm detections.

The public summary intentionally includes at most three finding records. It has no full report/CBOM output, archive or batch inspection, local MCP server, or policy exit-code mode. See the [workbench](https://pqcbom.pages.dev/) for the separate product.

## GitHub Action

The composite action performs the same single-file summary on a runner with Rust and Cargo installed. Check out and build your own project before invoking it. For a release workflow, pin the action to the reviewed commit you intend to use.

```yaml
- name: Binary crypto summary
  id: crypto
  uses: osukeaso/pqcbom@main
  with:
    binary-path: build/libexample.so
```

The result is the `steps.crypto.outputs.summary` JSON string. The action supplies the path through the environment and passes it as a single quoted argument. It returns an error when parsing or reading the input fails and does not act as an algorithm policy gate. There is no binary upload step; the result itself is CI workflow output that the caller controls. A cold Cargo cache may require the runner to fetch ordinary build dependencies. Use a trusted local runner and a trusted input path for confidential builds.

## Verification

```sh
cargo test --workspace --locked --offline
```

The structural tests include nine tiny, locally linked fixtures, checked against their absolute OID offsets. [Fixture provenance and structural test results](crates/pqcbom-core/tests/fixtures/formats/QA.md) are included. [QA ledger](qa/local-release-validation.json) records the local release validation hashes and counts, including real linked library tests that are not bundled with the public summary source.

The actual linked cross-architecture fixtures revealed misses: the linked ARM64 ML-KEM implementation had no recognized NTT-table match, and the linked SHA-2 implementation in those cross artifacts had no recognized implementation signature. Those observations are part of the validation record. Foreign-architecture binaries were scanned statically without being executed on their target operating systems.

Third-party dependency notice files for the related binary distribution are in [notices](notices/). Those notices retain the original component license texts.

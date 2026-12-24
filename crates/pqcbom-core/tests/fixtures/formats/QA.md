# Structural parser validation

## Scope and limits

- ELF 32/64-bit, little/big endian; section names, allocated payload sections, dynamic undefined symbols and DT_NEEDED names. A file without sections uses bounded PT_LOAD ranges with the header/program table excluded. Compressed sections are not decoded. A sectionless file does not get dynamic symbol decoding.
- PE32/PE32+; code and mapped data sections, standard import descriptors, named/ordinal thunks, and separate WIN_CERTIFICATE file ranges. Raw alignment padding and standard metadata-only sections are identified. Delay imports and bound IATs without an original lookup table are partial evidence, not interpreted as named imports. Certificate authentication is outside this parser.
- Thin Mach-O 32/64-bit (both endiannesses) and universal 32/64-bit; file-backed sections, architecture-labeled slice offsets, loaded dylib names, undefined external nlist symbols, and LC_CODE_SIGNATURE ranges. Dyld bind and chained-fixup symbol streams are not decoded. Code signature authentication is outside this parser.
- WebAssembly core version 1. LEB128 length and width bounds, section order and vector consistency, import descriptors, function body boundaries, data segments, and literal active data offsets are checked. Other section semantics and instruction validity are outside scope. Unsupported extended formats are rejected explicitly.
- All ranges use checked arithmetic. File-backed ranges that overlap incompatible headers or another section in formats that prohibit overlap are rejected. Limits include 65,536 structural sections/regions, 32,768 import evidence records, 1,000,000 vector/table entries where applicable, 1,024-byte bounded names, 64 universal slices, 4,096 PE certificate records, and 10,000 offset-expression operations. The core also bounds input size. The parser has no file access, network API, executable loading, or unsafe code.

## Tests on 2026-12-24 JST

The `format_tests.rs` test program passed 16 of 16 tests under rustc 1.100.1. The parser was built as a separate no-dependency library and the exact integration-test file was compiled against it using a temporary ASCII linker path (the default GNU linker fails on this workspace's Japanese path). This includes direct tests of malformed range/table/LEB inputs, big-endian and extended ELF section indexes, PE signature separation and imports, Mach-O absolute fat slice offsets and dylib/nlist evidence, WASM data bounds and memory64, every strict truncation of six structured fixtures, 5,000 deterministic malformed magic-prefix cases, and nine locally linked binary fixtures.

`generate_real.py` uses Python llvmlite LLVM 22.1.0 + rust-lld 23.1.5. It cross-compiles the same small IR module containing the public DER encoding of the id-ecPublicKey OID, links ELF32/64 LE, ELF64 BE, PE32/64, Mach-O x86_64/arm64, and WASM, and packages real Mach-O slices into an aligned universal FAT_MAGIC_64 image. ELF link passes `-s`; Mach-O passes `-S -x`; WASM passes `--strip-all`; PE contains no debugging/symbol-file request. All nine are valid linked formats. The test found one exact OID occurrence at the same absolute offset in the full input and its mapped code/data region (two occurrences for the fat image). Each file's provenance, target, size, command and SHA-256 is in `manifest.json`.

The small linked fixtures do not contain independently linked OpenSSL, ring or ML-KEM libraries and do not implement cryptographic algorithms. They verify only real compiler/linker format mapping and exact test bytes. No fixture was executed.

Seven installed binaries were read directly and parsed without modifying or redistributing them. These are representative actual PE inputs, not exhaustive ground-truth crypto inventories.

| Local file | Parsed format | Regions | Import evidence records | Signature ranges |
|---|---|---:|---:|---:|
| bcrypt.dll | PE x86_64 | 16 | 117 | 1 |
| crypt32.dll | PE x86_64 | 15 | 306 | 1 |
| ncrypt.dll | PE x86_64 | 16 | 122 | 1 |
| kernel32.dll | PE x86_64 | 15 | 1380 | 1 |
| cmd.exe | PE x86_64 | 14 | 329 | 0 |
| python.exe | PE x86_64 | 12 | 52 | 1 |
| rustc.exe | PE x86_64 | 11 | 300 | 0 |

An import evidence record can be a library name, a named import or an ordinal. These counts do not represent cryptographic use. A signature range indicates a declared, bounded file range; it does not establish signature validity. Scanner-wide false positive/negative rates cannot be established by structural fixtures alone.

## Specification references

- [ELF gABI sections](https://gabi.xinuos.com/elf/03-sheader.html) and [symbol table](https://gabi.xinuos.com/elf/05-symtab.html).
- [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).
- Apple open-source Mach-O [loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h) and [fat.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/fat.h).
- [WebAssembly core binary modules](https://webassembly.github.io/spec/core/binary/modules.html) and [integer encodings](https://webassembly.github.io/spec/core/binary/values.html).

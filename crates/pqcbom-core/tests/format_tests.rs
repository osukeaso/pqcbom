use pqcbom_core::format::parse;

fn put16(b: &mut [u8], o: usize, v: u16, be: bool) {
    b[o..o + 2].copy_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
}
fn put32(b: &mut [u8], o: usize, v: u32, be: bool) {
    b[o..o + 4].copy_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
}
fn put64(b: &mut [u8], o: usize, v: u64, be: bool) {
    b[o..o + 8].copy_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
}
fn copy(b: &mut [u8], o: usize, v: &[u8]) {
    b[o..o + v.len()].copy_from_slice(v);
}

fn elf64() -> Vec<u8> {
    let mut b = vec![0; 0x580];
    copy(&mut b, 0, b"\x7fELF\x02\x01\x01");
    put16(&mut b, 16, 3, false);
    put16(&mut b, 18, 62, false);
    put32(&mut b, 20, 1, false);
    put64(&mut b, 40, 0x400, false);
    put16(&mut b, 52, 64, false);
    put16(&mut b, 58, 64, false);
    put16(&mut b, 60, 6, false);
    put16(&mut b, 62, 5, false);
    let names = b"\0.text\0.rodata\0.dynstr\0.dynsym\0.shstrtab\0";
    copy(&mut b, 0x100, &[0x90, 0x90, 0xc3]);
    copy(&mut b, 0x110, &[6, 8, 42, 134, 72, 206]);
    copy(&mut b, 0x120, b"\0EVP_sha256\0");
    // Dynsym has reserved NULL entry then one undefined import symbol.
    put32(&mut b, 0x138 + 24, 1, false);
    b[0x138 + 24 + 4] = 0x12;
    copy(&mut b, 0x180, names);
    for (i, name, typ, flags, addr, off, len, link, stride) in [
        (1, 1, 1, 6, 0x400100, 0x100, 3, 0, 0),
        (2, 7, 1, 2, 0x400110, 0x110, 6, 0, 0),
        (3, 15, 3, 2, 0x400120, 0x120, 13, 0, 0),
        (4, 23, 11, 2, 0x400138, 0x138, 48, 3, 24),
        (5, 31, 3, 0, 0, 0x180, names.len() as u64, 0, 0),
    ] {
        let o = 0x400 + i * 64;
        put32(&mut b, o, name, false);
        put32(&mut b, o + 4, typ, false);
        put64(&mut b, o + 8, flags, false);
        put64(&mut b, o + 16, addr, false);
        put64(&mut b, o + 24, off, false);
        put64(&mut b, o + 32, len, false);
        put32(&mut b, o + 40, link, false);
        put64(&mut b, o + 56, stride, false);
    }
    b
}

#[test]
fn elf64_sections_dynamic_symbols_and_addresses() {
    let parsed = parse(&elf64()).unwrap();
    assert_eq!(parsed.format, "ELF");
    assert_eq!(parsed.architecture, "x86_64");
    let text = parsed.regions.iter().find(|r| r.name == ".text").unwrap();
    assert_eq!(
        (
            text.offset,
            text.length,
            text.virtual_address,
            text.kind.as_str()
        ),
        (0x100, 3, Some(0x400100), "code")
    );
    let rodata = parsed.regions.iter().find(|r| r.name == ".rodata").unwrap();
    assert_eq!(
        (rodata.offset, rodata.length, rodata.kind.as_str()),
        (0x110, 6, "data")
    );
    assert!(parsed
        .regions
        .iter()
        .any(|r| r.name == ".dynsym" && r.kind == "metadata"));
    assert_eq!(parsed.imports.len(), 1);
    assert_eq!(parsed.imports[0].name, "EVP_sha256");
    assert_eq!(parsed.imports[0].offset, 0x121);
}

#[test]
fn elf32_big_endian_extended_section_indexes() {
    let mut b = vec![0; 0x178];
    copy(&mut b, 0, b"\x7fELF\x01\x02\x01");
    put16(&mut b, 16, 2, true);
    put16(&mut b, 18, 20, true);
    put32(&mut b, 20, 1, true);
    put32(&mut b, 32, 0x100, true);
    put16(&mut b, 40, 52, true);
    put16(&mut b, 46, 40, true);
    put16(&mut b, 48, 0, true);
    put16(&mut b, 50, 0xffff, true);
    put32(&mut b, 0x100 + 20, 3, true);
    put32(&mut b, 0x100 + 24, 2, true);
    copy(&mut b, 0x60, &[1, 2, 3, 4]);
    copy(&mut b, 0x70, b"\0.data\0.shstrtab\0");
    let a = 0x128;
    put32(&mut b, a, 1, true);
    put32(&mut b, a + 4, 1, true);
    put32(&mut b, a + 8, 3, true);
    put32(&mut b, a + 12, 0x800060, true);
    put32(&mut b, a + 16, 0x60, true);
    put32(&mut b, a + 20, 4, true);
    let s = 0x150;
    put32(&mut b, s, 7, true);
    put32(&mut b, s + 4, 3, true);
    put32(&mut b, s + 16, 0x70, true);
    put32(&mut b, s + 20, 17, true);
    let p = parse(&b).unwrap();
    assert_eq!(p.architecture, "powerpc");
    assert_eq!(p.regions.len(), 1);
    assert_eq!(
        (
            p.regions[0].offset,
            p.regions[0].virtual_address,
            p.regions[0].name.as_str()
        ),
        (0x60, Some(0x800060), ".data")
    );
}

#[test]
fn elf_segment_fallback_excludes_headers() {
    let mut b = vec![0; 0x100];
    copy(&mut b, 0, b"\x7fELF\x02\x01\x01");
    put16(&mut b, 16, 2, false);
    put16(&mut b, 18, 62, false);
    put32(&mut b, 20, 1, false);
    put64(&mut b, 32, 64, false);
    put16(&mut b, 52, 64, false);
    put16(&mut b, 54, 56, false);
    put16(&mut b, 56, 1, false);
    put32(&mut b, 64, 1, false);
    put32(&mut b, 68, 5, false);
    put64(&mut b, 80, 0x400000, false);
    put64(&mut b, 96, 0x100, false);
    put64(&mut b, 104, 0x100, false);
    let p = parse(&b).unwrap();
    assert_eq!(p.regions.len(), 1);
    assert_eq!(p.regions[0].offset, 120);
    assert_eq!(p.regions[0].length, 136);
    assert_eq!(p.regions[0].virtual_address, Some(0x400078));
    assert!(!p.warnings.is_empty());
}

#[test]
fn elf_rejects_overlap_and_outside_range() {
    let mut b = elf64();
    put64(&mut b, 0x400 + 2 * 64 + 24, 0x101, false);
    assert!(parse(&b).is_err());
    let mut b = elf64();
    put64(&mut b, 0x400 + 2 * 64 + 32, u64::MAX, false);
    assert!(parse(&b).is_err());
    let mut b = elf64();
    put16(&mut b, 62, 9, false);
    assert!(parse(&b).is_err());
}

fn pe(wide: bool) -> Vec<u8> {
    let mut b = vec![0; 0x610];
    copy(&mut b, 0, b"MZ");
    put32(&mut b, 0x3c, 0x80, false);
    copy(&mut b, 0x80, b"PE\0\0");
    let coff = 0x84;
    let opt = coff + 20;
    let opt_len = if wide { 240 } else { 224 };
    put16(&mut b, coff, if wide { 0x8664 } else { 0x14c }, false);
    put16(&mut b, coff + 2, 2, false);
    put16(&mut b, coff + 16, opt_len as u16, false);
    put16(&mut b, opt, if wide { 0x20b } else { 0x10b }, false);
    if wide {
        put64(&mut b, opt + 24, 0x140000000, false);
    } else {
        put32(&mut b, opt + 28, 0x400000, false);
    }
    put32(&mut b, opt + 60, 0x200, false);
    let dirs = opt + if wide { 112 } else { 96 };
    put32(&mut b, dirs - 4, 16, false);
    put32(&mut b, dirs + 8, 0x2000, false);
    put32(&mut b, dirs + 12, 40, false);
    put32(&mut b, dirs + 32, 0x600, false);
    put32(&mut b, dirs + 36, 16, false);
    let sect = opt + opt_len;
    for (i, name, vs, va, offset, flags) in [
        (0, b".text\0\0\0", 16, 0x1000, 0x200, 0x6000_0020),
        (1, b".rdata\0\0", 0x200, 0x2000, 0x400, 0x4000_0040),
    ] {
        let o = sect + i * 40;
        copy(&mut b, o, name);
        put32(&mut b, o + 8, vs, false);
        put32(&mut b, o + 12, va, false);
        put32(&mut b, o + 16, 0x200, false);
        put32(&mut b, o + 20, offset, false);
        put32(&mut b, o + 36, flags, false);
    }
    put32(&mut b, 0x400, 0x2040, false);
    put32(&mut b, 0x40c, 0x2070, false);
    put32(&mut b, 0x410, 0x2060, false);
    if wide {
        put64(&mut b, 0x440, 0x2080, false);
        put64(&mut b, 0x448, 0x8000_0000_0000_0007, false);
    } else {
        put32(&mut b, 0x440, 0x2080, false);
        put32(&mut b, 0x444, 0x8000_0007, false);
    }
    copy(&mut b, 0x470, b"bcrypt.dll\0");
    copy(&mut b, 0x482, b"BCryptEncrypt\0");
    put32(&mut b, 0x600, 12, false);
    put16(&mut b, 0x604, 0x200, false);
    put16(&mut b, 0x606, 2, false);
    copy(&mut b, 0x608, &[0x30, 2, 0, 0]);
    b
}

#[test]
fn pe32_and_pe64_named_and_ordinal_imports_and_signature() {
    for wide in [false, true] {
        let p = parse(&pe(wide)).unwrap();
        assert_eq!(p.format, "PE");
        assert_eq!(p.architecture, if wide { "x86_64" } else { "x86" });
        let code = p.regions.iter().find(|r| r.name == ".text").unwrap();
        assert_eq!(
            (code.offset, code.length, code.kind.as_str()),
            (0x200, 16, "code")
        );
        assert_eq!(
            code.virtual_address,
            Some(if wide { 0x140001000 } else { 0x401000 })
        );
        let signature = p.regions.iter().find(|r| r.kind == "signature").unwrap();
        assert_eq!(
            (
                signature.offset,
                signature.length,
                signature.virtual_address
            ),
            (0x600, 16, None)
        );
        assert!(p
            .regions
            .iter()
            .all(|r| r.kind == "signature" || r.offset + r.length <= 0x600));
        assert_eq!(p.imports.len(), 3);
        assert_eq!(p.imports[0].name, "bcrypt.dll");
        assert_eq!(p.imports[1].name, "BCryptEncrypt");
        assert_eq!(p.imports[1].library.as_deref(), Some("bcrypt.dll"));
        assert_eq!(p.imports[1].offset, 0x482);
        assert_eq!(p.imports[2].name, "ordinal#7");
    }
}

#[test]
fn pe_rejects_signature_overlap_bad_rva_and_certificate_length() {
    let mut b = pe(true);
    put32(&mut b, 0x98 + 112 + 32, 0x400, false);
    assert!(parse(&b).is_err());
    let mut b = pe(true);
    put32(&mut b, 0x40c, 0xf000, false);
    assert!(parse(&b).is_err());
    let mut b = pe(true);
    put32(&mut b, 0x600, 7, false);
    assert!(parse(&b).is_err());
    let mut b = pe(true);
    put32(&mut b, 0x98 + 112 + 12, 20, false);
    assert!(parse(&b).is_err());
}

#[test]
fn pe_bound_iat_without_original_thunks_is_library_evidence_only() {
    let mut b = pe(true);
    put32(&mut b, 0x400, 0, false);
    put32(&mut b, 0x404, 1, false);
    let p = parse(&b).unwrap();
    assert_eq!(p.imports.len(), 1);
    assert!(p.warnings.iter().any(|s| s.contains("Bound PE IAT")));
}

fn macho64(cpu: u32) -> Vec<u8> {
    let mut b = vec![0; 0x240];
    copy(&mut b, 0, &[0xcf, 0xfa, 0xed, 0xfe]);
    put32(&mut b, 4, cpu, false);
    put32(&mut b, 12, 2, false);
    put32(&mut b, 16, 4, false);
    put32(&mut b, 20, 152 + 56 + 24 + 16, false);
    put32(&mut b, 24, 0x80, false);
    let seg = 32;
    put32(&mut b, seg, 0x19, false);
    put32(&mut b, seg + 4, 152, false);
    copy(&mut b, seg + 8, b"__TEXT");
    put64(&mut b, seg + 24, 0x100000000, false);
    put64(&mut b, seg + 32, 0x1000, false);
    put64(&mut b, seg + 40, 0, false);
    put64(&mut b, seg + 48, 0x1b0, false);
    put32(&mut b, seg + 64, 1, false);
    let s = seg + 72;
    copy(&mut b, s, b"__text");
    copy(&mut b, s + 16, b"__TEXT");
    put64(&mut b, s + 32, 0x1000001a0, false);
    put64(&mut b, s + 40, 16, false);
    put32(&mut b, s + 48, 0x1a0, false);
    put32(&mut b, s + 64, 0x8000_0400, false);
    let dyl = seg + 152;
    put32(&mut b, dyl, 0xc, false);
    put32(&mut b, dyl + 4, 56, false);
    put32(&mut b, dyl + 8, 24, false);
    copy(&mut b, dyl + 24, b"/usr/lib/libcrypto.dylib\0");
    let sym = dyl + 56;
    put32(&mut b, sym, 2, false);
    put32(&mut b, sym + 4, 24, false);
    put32(&mut b, sym + 8, 0x1c0, false);
    put32(&mut b, sym + 12, 1, false);
    put32(&mut b, sym + 16, 0x1d0, false);
    put32(&mut b, sym + 20, 0x20, false);
    put32(&mut b, 0x1c0, 1, false);
    b[0x1c4] = 1;
    put16(&mut b, 0x1c6, 0x100, false);
    copy(&mut b, 0x1d0, b"\0_EVP_sha256\0");
    let sig = sym + 24;
    put32(&mut b, sig, 0x1d, false);
    put32(&mut b, sig + 4, 16, false);
    put32(&mut b, sig + 8, 0x200, false);
    put32(&mut b, sig + 12, 0x40, false);
    b
}

#[test]
fn macho_thin_dylib_undefined_symbol_and_signature() {
    let p = parse(&macho64(0x0100_0007)).unwrap();
    assert_eq!(p.format, "Mach-O");
    assert_eq!(p.architecture, "x86_64");
    assert_eq!(p.regions[0].name, "__TEXT,__text");
    assert_eq!(p.regions[0].offset, 0x1a0);
    assert_eq!(p.regions[0].kind, "code");
    assert_eq!(p.regions[1].kind, "signature");
    assert_eq!(p.regions[1].offset, 0x200);
    assert_eq!(p.imports.len(), 2);
    assert_eq!(p.imports[1].name, "_EVP_sha256");
    assert_eq!(
        p.imports[1].library.as_deref(),
        Some("/usr/lib/libcrypto.dylib")
    );
}

fn fat64_parts(first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 0x2000 + second.len()];
    copy(&mut b, 0, &[0xca, 0xfe, 0xba, 0xbf]);
    put32(&mut b, 4, 2, true);
    for (i, cpu, offset, bytes) in [
        (0, 0x0100_0007, 0x1000, first),
        (1, 0x0100_000c, 0x2000, second),
    ] {
        let o = 8 + i * 32;
        put32(&mut b, o, cpu, true);
        put64(&mut b, o + 8, offset as u64, true);
        put64(&mut b, o + 16, bytes.len() as u64, true);
        put32(&mut b, o + 24, 12, true);
        copy(&mut b, offset, bytes);
    }
    b
}

#[test]
fn macho_fat_absolute_offsets_and_cpu_scoping() {
    let b = fat64_parts(&macho64(0x0100_0007), &macho64(0x0100_000c));
    let p = parse(&b).unwrap();
    assert_eq!(p.architecture, "universal(x86_64,aarch64)");
    assert_eq!(p.regions[0].name, "slice[0]/x86_64/__TEXT,__text");
    assert_eq!(p.regions[0].offset, 0x11a0);
    assert_eq!(p.regions[2].name, "slice[1]/aarch64/__TEXT,__text");
    assert_eq!(p.regions[2].offset, 0x21a0);
    assert_eq!(p.imports[3].offset, 0x21d1);
    let mut bad = b.clone();
    put64(&mut bad, 8 + 32 + 8, 0x1000, true);
    assert!(parse(&bad).is_err());
    let mut bad = b;
    put32(&mut bad, 8, 0x0100_000c, true);
    assert!(parse(&bad).is_err());
}

#[test]
fn macho_rejects_bad_command_and_section_header_overlap() {
    let mut b = macho64(0x0100_0007);
    put32(&mut b, 36, 0xffff_fff8, false);
    assert!(parse(&b).is_err());
    let mut b = macho64(0x0100_0007);
    put32(&mut b, 32 + 72 + 48, 32, false);
    assert!(parse(&b).is_err());
}

fn section(b: &mut Vec<u8>, id: u8, content: &[u8]) {
    assert!(content.len() < 128);
    b.push(id);
    b.push(content.len() as u8);
    b.extend_from_slice(content);
}

fn wasm() -> Vec<u8> {
    let mut b = b"\0asm\x01\0\0\0".to_vec();
    section(&mut b, 1, &[1, 0x60, 0, 0]);
    section(
        &mut b,
        2,
        &[
            1, 6, b'c', b'r', b'y', b'p', b't', b'o', 3, b'f', b'o', b'o', 0, 0,
        ],
    );
    section(&mut b, 3, &[1, 0]);
    section(&mut b, 5, &[1, 0, 1]);
    section(&mut b, 12, &[1]);
    section(&mut b, 10, &[1, 5, 0, 0x41, 0x0b, 0x1a, 0x0b]);
    section(&mut b, 11, &[1, 0, 0x41, 0x0b, 0x0b, 3, 0xaa, 0xbb, 0xcc]);
    b
}

#[test]
fn wasm_import_code_data_and_immediate_with_end_opcode_byte() {
    let b = wasm();
    let p = parse(&b).unwrap();
    assert_eq!(p.format, "WASM");
    assert_eq!(p.architecture, "wasm32");
    assert_eq!(p.imports[0].name, "foo");
    assert_eq!(p.imports[0].library.as_deref(), Some("crypto"));
    assert_eq!(&b[p.imports[0].offset..p.imports[0].offset + 3], b"foo");
    assert_eq!(p.regions.len(), 2);
    let code = &p.regions[0];
    let data = &p.regions[1];
    assert_eq!(code.kind, "code");
    assert_eq!(
        &b[code.offset..code.offset + code.length],
        &[0x41, 0x0b, 0x1a, 0x0b]
    );
    assert_eq!(data.kind, "data");
    assert_eq!(data.virtual_address, Some(11));
    assert_eq!(
        &b[data.offset..data.offset + data.length],
        &[0xaa, 0xbb, 0xcc]
    );
}

#[test]
fn wasm_passive_and_memory64_segments() {
    let mut b = b"\0asm\x01\0\0\0".to_vec();
    section(&mut b, 5, &[1, 4, 1]);
    section(&mut b, 11, &[2, 1, 1, 0x99, 0, 0x42, 0x7f, 0x0b, 1, 0x88]);
    let p = parse(&b).unwrap();
    assert_eq!(p.architecture, "wasm64");
    assert_eq!(p.regions.len(), 2);
    assert_eq!(p.regions[0].virtual_address, None);
    assert_eq!(p.regions[1].virtual_address, Some(u64::MAX));
}

#[test]
fn wasm_leb_width_order_count_and_truncation_rejected() {
    let mut b = b"\0asm\x01\0\0\0".to_vec();
    b.extend([11, 0x80, 0x80, 0x80, 0x80, 0x10]);
    assert!(parse(&b).is_err());
    let mut b = b"\0asm\x01\0\0\0".to_vec();
    b.extend([11, 0x80, 0x80, 0x80, 0x80, 0x80, 0]);
    assert!(parse(&b).is_err());
    let mut b = b"\0asm\x01\0\0\0".to_vec();
    section(
        &mut b,
        11,
        &[1, 0, 0x41, 0x80, 0x80, 0x80, 0x80, 0x08, 0x0b, 0],
    );
    assert!(parse(&b).is_err());
    let mut b = wasm();
    section(&mut b, 2, &[0]);
    assert!(parse(&b).is_err());
    let mut b = b"\0asm\x01\0\0\0".to_vec();
    section(&mut b, 3, &[1, 0]);
    assert!(parse(&b).is_err());
    let mut b = b"\0asm\x01\0\0\0".to_vec();
    section(&mut b, 12, &[1]);
    section(&mut b, 11, &[0]);
    assert!(parse(&b).is_err());
    let mut b = wasm();
    b.pop();
    assert!(parse(&b).is_err());
}

#[test]
fn structurally_valid_padded_leb_is_accepted() {
    // WebAssembly permits trailing zero bits in an integer encoding within the 5-byte u32 limit.
    let mut b = b"\0asm\x01\0\0\0".to_vec();
    b.extend([11, 0x81, 0x00, 0]);
    assert!(parse(&b).is_ok());
}

#[test]
fn arbitrary_prefixes_and_every_truncation_do_not_panic() {
    for data in [
        elf64(),
        pe(true),
        pe(false),
        macho64(0x0100_0007),
        fat64_parts(&macho64(0x0100_0007), &macho64(0x0100_000c)),
        wasm(),
    ] {
        for end in 0..data.len() {
            let _ = parse(&data[..end]);
        }
    }
    let mut seed = 0x4ea073b2u32;
    for magic in [
        b"\x7fELF".as_slice(),
        b"MZ".as_slice(),
        b"\0asm".as_slice(),
        &[0xcf, 0xfa, 0xed, 0xfe],
        &[0xca, 0xfe, 0xba, 0xbe],
    ] {
        for _ in 0..1000 {
            let mut b = vec![0; 256];
            copy(&mut b, 0, magic);
            for byte in &mut b[magic.len()..] {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                *byte = (seed >> 24) as u8;
            }
            let _ = parse(&b);
        }
    }
}

#[test]
fn real_llvm_linked_fixtures_have_exact_data_offsets() {
    let fixtures: &[(&str, &str, &str, &[u8], usize)] = &[
        (
            "ELF64 LE",
            "ELF",
            "x86_64",
            include_bytes!("fixtures/formats/elf64.so"),
            1,
        ),
        (
            "ELF32 LE",
            "ELF",
            "x86",
            include_bytes!("fixtures/formats/elf32.so"),
            1,
        ),
        (
            "ELF64 BE",
            "ELF",
            "powerpc64",
            include_bytes!("fixtures/formats/elf64-be.so"),
            1,
        ),
        (
            "PE64",
            "PE",
            "x86_64",
            include_bytes!("fixtures/formats/pe64.dll"),
            1,
        ),
        (
            "PE32",
            "PE",
            "x86",
            include_bytes!("fixtures/formats/pe32.dll"),
            1,
        ),
        (
            "Mach-O x86_64",
            "Mach-O",
            "x86_64",
            include_bytes!("fixtures/formats/macho-x86_64.dylib"),
            1,
        ),
        (
            "Mach-O arm64",
            "Mach-O",
            "aarch64",
            include_bytes!("fixtures/formats/macho-arm64.dylib"),
            1,
        ),
        (
            "Mach-O fat",
            "Mach-O",
            "universal(x86_64,aarch64)",
            include_bytes!("fixtures/formats/macho-universal.dylib"),
            2,
        ),
        (
            "WASM",
            "WASM",
            "wasm32",
            include_bytes!("fixtures/formats/compiled.wasm"),
            1,
        ),
    ];
    let oid = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    for &(label, format, arch, data, expected) in fixtures {
        let p = parse(data).unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(p.format, format, "{label}");
        assert_eq!(p.architecture, arch, "{label}");
        let absolute: Vec<usize> = data
            .windows(oid.len())
            .enumerate()
            .filter_map(|(p, b)| (b == oid).then_some(p))
            .collect();
        let observed: Vec<usize> = p
            .regions
            .iter()
            .filter(|r| r.kind == "data" || r.kind == "code")
            .flat_map(|r| {
                data[r.offset..r.offset + r.length]
                    .windows(oid.len())
                    .enumerate()
                    .filter_map(|(p, b)| (b == oid).then_some(r.offset + p))
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(absolute.len(), expected, "{label}");
        assert_eq!(observed, absolute, "{label}");
    }
}

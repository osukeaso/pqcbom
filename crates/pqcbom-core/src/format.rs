//! Bounded, read-only structural parsing for cryptographic inventory.
//!
//! References: ELF gABI sections/symbol table, Microsoft PE/COFF format,
//! Apple's mach-o/loader.h and fat.h, WebAssembly core binary format.
//! This is a scanner's structural parser, not an executable loader or a
//! complete validation, relocation, linking, or instruction engine.

const MAX_SECTIONS: usize = 65_536;
const MAX_ITEMS: usize = 1_000_000;
const MAX_IMPORTS: usize = 32_768;
const MAX_NAME: usize = 1024;

type Result<T> = core::result::Result<T, String>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    pub name: String,
    pub offset: usize,
    pub length: usize,
    pub virtual_address: Option<u64>,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportEvidence {
    pub name: String,
    pub library: Option<String>,
    pub offset: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedBinary {
    pub format: String,
    pub architecture: String,
    pub regions: Vec<Region>,
    pub imports: Vec<ImportEvidence>,
    pub warnings: Vec<String>,
}

impl ParsedBinary {
    fn new(format: &str, architecture: String) -> Self {
        Self {
            format: format.into(),
            architecture,
            regions: Vec::new(),
            imports: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn import(&mut self, import: ImportEvidence) -> Result<()> {
        if self.imports.len() >= MAX_IMPORTS {
            return Err("import evidence limit exceeded".into());
        }
        self.imports.push(import);
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

fn usize_from(n: u64) -> Result<usize> {
    usize::try_from(n).map_err(|_| "file offset exceeds addressable range".into())
}
fn sum(a: usize, b: usize) -> Result<usize> {
    a.checked_add(b)
        .ok_or_else(|| "file offset overflow".into())
}
fn product(a: usize, b: usize) -> Result<usize> {
    a.checked_mul(b).ok_or_else(|| "table size overflow".into())
}
fn bytes_at(data: &[u8], offset: usize, length: usize) -> Result<&[u8]> {
    data.get(offset..sum(offset, length)?)
        .ok_or_else(|| format!("file range outside input: offset {offset:#x}, size {length:#x}"))
}
fn count(n: usize, limit: usize, what: &str) -> Result<usize> {
    if n > limit {
        Err(format!("{what} count {n} exceeds parser limit {limit}"))
    } else {
        Ok(n)
    }
}
fn u16_at(data: &[u8], offset: usize, endian: Endian) -> Result<u16> {
    let mut a = [0u8; 2];
    a.copy_from_slice(bytes_at(data, offset, 2)?);
    Ok(match endian {
        Endian::Little => u16::from_le_bytes(a),
        Endian::Big => u16::from_be_bytes(a),
    })
}
fn u32_at(data: &[u8], offset: usize, endian: Endian) -> Result<u32> {
    let mut a = [0u8; 4];
    a.copy_from_slice(bytes_at(data, offset, 4)?);
    Ok(match endian {
        Endian::Little => u32::from_le_bytes(a),
        Endian::Big => u32::from_be_bytes(a),
    })
}
fn u64_at(data: &[u8], offset: usize, endian: Endian) -> Result<u64> {
    let mut a = [0u8; 8];
    a.copy_from_slice(bytes_at(data, offset, 8)?);
    Ok(match endian {
        Endian::Little => u64::from_le_bytes(a),
        Endian::Big => u64::from_be_bytes(a),
    })
}
fn width_at(data: &[u8], offset: usize, endian: Endian, wide: bool) -> Result<u64> {
    if wide {
        u64_at(data, offset, endian)
    } else {
        Ok(u64::from(u32_at(data, offset, endian)?))
    }
}
fn fixed_name(data: &[u8]) -> String {
    String::from_utf8_lossy(&data[..data.iter().position(|&c| c == 0).unwrap_or(data.len())])
        .into_owned()
}
fn cstr(data: &[u8], index: usize) -> Result<String> {
    let tail = data
        .get(index..)
        .ok_or_else(|| "string index outside table".to_owned())?;
    let length = tail
        .iter()
        .take(MAX_NAME + 1)
        .position(|&byte| byte == 0)
        .ok_or_else(|| "unterminated or over-limit table string".to_owned())?;
    Ok(String::from_utf8_lossy(&tail[..length]).into_owned())
}
fn region(name: String, offset: usize, length: usize, addr: Option<u64>, kind: &str) -> Region {
    Region {
        name,
        offset,
        length,
        virtual_address: addr,
        kind: kind.into(),
    }
}
fn overlaps(a: (usize, usize), b: (usize, usize)) -> bool {
    a.0 < a.1 && b.0 < b.1 && a.0 < b.1 && b.0 < a.1
}
fn nonoverlap(mut ranges: Vec<(usize, usize)>, what: &str) -> Result<()> {
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| overlaps(w[0], w[1])) {
        return Err(format!("overlapping {what} ranges"));
    }
    Ok(())
}

pub fn parse(data: &[u8]) -> Result<ParsedBinary> {
    if data.starts_with(b"\x7fELF") {
        return parse_elf(data);
    }
    if data.starts_with(b"MZ") {
        return parse_pe(data);
    }
    if data.starts_with(b"\0asm") {
        return parse_wasm(data);
    }
    if is_macho(data) {
        return parse_macho_thin(data).map(|(parsed, _)| parsed);
    }
    if fat_format(data).is_some() {
        return parse_macho_fat(data);
    }
    Err("unsupported binary format (expected ELF, PE, Mach-O, or core WebAssembly)".into())
}

fn elf_arch(machine: u16) -> String {
    match machine {
        3 => "x86".into(),
        62 => "x86_64".into(),
        40 => "arm".into(),
        183 => "aarch64".into(),
        8 => "mips".into(),
        20 => "powerpc".into(),
        21 => "powerpc64".into(),
        22 => "s390".into(),
        2 => "sparc".into(),
        43 => "sparc64".into(),
        243 => "riscv".into(),
        258 => "loongarch".into(),
        other => format!("elf-machine-{other}"),
    }
}

struct ElfSection {
    name: usize,
    kind: u32,
    flags: u64,
    addr: u64,
    offset: usize,
    size: usize,
    link: usize,
    info: usize,
    entsize: usize,
}

fn elf_section(data: &[u8], offset: usize, wide: bool, endian: Endian) -> Result<ElfSection> {
    let s = bytes_at(data, offset, if wide { 64 } else { 40 })?;
    Ok(ElfSection {
        name: u32_at(s, 0, endian)? as usize,
        kind: u32_at(s, 4, endian)?,
        flags: width_at(s, 8, endian, wide)?,
        addr: width_at(s, if wide { 16 } else { 12 }, endian, wide)?,
        offset: usize_from(width_at(s, if wide { 24 } else { 16 }, endian, wide)?)?,
        size: usize_from(width_at(s, if wide { 32 } else { 20 }, endian, wide)?)?,
        link: u32_at(s, if wide { 40 } else { 24 }, endian)? as usize,
        info: u32_at(s, if wide { 44 } else { 28 }, endian)? as usize,
        entsize: usize_from(width_at(s, if wide { 56 } else { 36 }, endian, wide)?)?,
    })
}

fn parse_elf(data: &[u8]) -> Result<ParsedBinary> {
    let ident = bytes_at(data, 0, 16)?;
    let wide = match ident[4] {
        1 => false,
        2 => true,
        _ => return Err("unsupported ELF class".into()),
    };
    let endian = match ident[5] {
        1 => Endian::Little,
        2 => Endian::Big,
        _ => return Err("unsupported ELF encoding".into()),
    };
    if ident[6] != 1 {
        return Err("unsupported ELF version".into());
    }
    let hdr_size = if wide { 64 } else { 52 };
    bytes_at(data, 0, hdr_size)?;
    if u32_at(data, 20, endian)? != 1 {
        return Err("unsupported ELF header version".into());
    }
    let filetype = u16_at(data, 16, endian)?;
    let machine = u16_at(data, 18, endian)?;
    let mut arch = elf_arch(machine);
    if machine == 243 {
        arch = if wide {
            "riscv64".into()
        } else {
            "riscv32".into()
        };
    }
    let mut out = ParsedBinary::new("ELF", arch);
    let phoff = usize_from(width_at(data, if wide { 32 } else { 28 }, endian, wide)?)?;
    let shoff = usize_from(width_at(data, if wide { 40 } else { 32 }, endian, wide)?)?;
    let ehsize = usize::from(u16_at(data, if wide { 52 } else { 40 }, endian)?);
    let phentsize = usize::from(u16_at(data, if wide { 54 } else { 42 }, endian)?);
    let mut phnum = usize::from(u16_at(data, if wide { 56 } else { 44 }, endian)?);
    let shentsize = usize::from(u16_at(data, if wide { 58 } else { 46 }, endian)?);
    let mut shnum = usize::from(u16_at(data, if wide { 60 } else { 48 }, endian)?);
    let mut shstr = usize::from(u16_at(data, if wide { 62 } else { 50 }, endian)?);
    if ehsize < hdr_size {
        return Err("invalid ELF header size".into());
    }
    bytes_at(data, 0, ehsize)?;
    if shoff == 0 {
        if shnum != 0 || shstr != 0 || phnum == 0xffff {
            return Err("ELF extended header indexes require section table".into());
        }
        out.warnings.push("ELF section table absent; scanning file-backed PT_LOAD ranges only, no dynamic symbol parsing.".into());
        return parse_elf_segments(
            data, endian, wide, filetype, phoff, phentsize, phnum, ehsize, out,
        );
    }
    if shentsize < if wide { 64 } else { 40 } {
        return Err("invalid ELF section entry size".into());
    }
    let sh0 = elf_section(data, shoff, wide, endian)?;
    if sh0.kind != 0 {
        return Err("ELF section zero must be SHT_NULL".into());
    }
    if shnum == 0 {
        shnum = sh0.size;
    }
    if shstr == 0xffff {
        shstr = sh0.link;
    }
    if phnum == 0xffff {
        phnum = sh0.info;
    }
    if shnum == 0 {
        return Err("ELF empty section table with nonzero offset".into());
    }
    count(shnum, MAX_SECTIONS, "ELF section")?;
    let section_table_size = product(shnum, shentsize)?;
    bytes_at(data, shoff, section_table_size)?;
    let section_table = (shoff, sum(shoff, section_table_size)?);
    if overlaps(section_table, (0, ehsize)) {
        return Err("ELF section table overlaps header".into());
    }
    let mut ph_table = (0, 0);
    if phnum > 0 {
        if phoff == 0 || phentsize < if wide { 56 } else { 32 } {
            return Err("invalid ELF program table".into());
        }
        count(phnum, MAX_SECTIONS, "ELF program header")?;
        let length = product(phnum, phentsize)?;
        bytes_at(data, phoff, length)?;
        ph_table = (phoff, sum(phoff, length)?);
        if overlaps(section_table, ph_table) || overlaps(ph_table, (0, ehsize)) {
            return Err("ELF header tables overlap".into());
        }
    }
    let mut sections = Vec::new();
    let mut ranges = Vec::new();
    for i in 0..shnum {
        let s = elf_section(data, sum(shoff, product(i, shentsize)?)?, wide, endian)?;
        if i > 0 && s.kind != 0 && s.kind != 8 && s.size > 0 {
            bytes_at(data, s.offset, s.size)?;
            let r = (s.offset, sum(s.offset, s.size)?);
            if overlaps(r, (0, ehsize)) || overlaps(r, section_table) || overlaps(r, ph_table) {
                return Err("ELF section overlaps a header table".into());
            }
            ranges.push(r);
        }
        sections.push(s);
    }
    nonoverlap(ranges, "ELF file-backed section")?;
    let names = if shstr == 0 {
        None
    } else {
        let s = sections
            .get(shstr)
            .ok_or_else(|| "ELF section-name index outside table".to_owned())?;
        if s.kind != 3 {
            return Err("ELF section-name table is not SHT_STRTAB".into());
        }
        Some(bytes_at(data, s.offset, s.size)?)
    };
    for (i, s) in sections.iter().enumerate().skip(1) {
        let name = match names {
            Some(n) => {
                let name = cstr(n, s.name)?;
                if name.is_empty() {
                    format!("section[{i}]")
                } else {
                    name
                }
            }
            None => format!("section[{i}]"),
        };
        if s.kind == 0 || s.kind == 8 || s.size == 0 {
            continue;
        }
        if s.flags & 0x800 != 0 {
            if s.flags & 2 != 0 {
                out.warnings
                    .push(format!("Compressed allocated ELF section {name} skipped."));
            }
            continue;
        }
        // File-backed allocated sections can hold constants; symbol/string and
        // link metadata are parsed as metadata instead of raw signature scans.
        if s.flags & 2 != 0 {
            let kind = if s.flags & 4 != 0 {
                "code"
            } else if s.kind == 1 || s.kind == 14 || s.kind == 15 || s.kind == 16 {
                "data"
            } else {
                "metadata"
            };
            let addr = if filetype == 1 { None } else { Some(s.addr) };
            out.regions.push(region(name, s.offset, s.size, addr, kind));
        }
        if s.kind != 11 && s.kind != 6 {
            continue;
        }
        let linked = sections
            .get(s.link)
            .ok_or_else(|| "ELF dynamic section string table out of range".to_owned())?;
        if linked.kind != 3 {
            return Err("ELF dynamic string table is not SHT_STRTAB".into());
        }
        let strings = bytes_at(data, linked.offset, linked.size)?;
        let min_entry = if s.kind == 11 {
            if wide {
                24
            } else {
                16
            }
        } else if wide {
            16
        } else {
            8
        };
        if s.entsize < min_entry || s.size % s.entsize != 0 {
            return Err("invalid ELF dynamic entry stride".into());
        }
        let entries = count(s.size / s.entsize, MAX_ITEMS, "ELF dynamic entry")?;
        for j in 0..entries {
            let symoff = sum(s.offset, product(j, s.entsize)?)?;
            let entry = bytes_at(data, symoff, min_entry)?;
            if s.kind == 11 {
                let nameidx = u32_at(entry, 0, endian)? as usize;
                let shndx = u16_at(entry, if wide { 6 } else { 14 }, endian)?;
                let binding = entry[if wide { 4 } else { 12 }] >> 4;
                if nameidx == 0 || shndx != 0 || binding == 0 {
                    continue;
                }
                let name = cstr(strings, nameidx)?;
                if !name.is_empty() {
                    out.import(ImportEvidence {
                        name,
                        library: None,
                        offset: sum(linked.offset, nameidx)?,
                    })?;
                }
            } else {
                let tag = width_at(entry, 0, endian, wide)?;
                if tag == 0 {
                    break;
                }
                if tag == 1 {
                    let nameidx =
                        usize_from(width_at(entry, if wide { 8 } else { 4 }, endian, wide)?)?;
                    let name = cstr(strings, nameidx)?;
                    if !name.is_empty() {
                        out.import(ImportEvidence {
                            name,
                            library: None,
                            offset: sum(linked.offset, nameidx)?,
                        })?;
                    }
                }
            }
        }
    }
    Ok(out)
}

fn parse_elf_segments(
    data: &[u8],
    endian: Endian,
    wide: bool,
    filetype: u16,
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    ehsize: usize,
    mut out: ParsedBinary,
) -> Result<ParsedBinary> {
    if phnum == 0 {
        return Err("ELF has no section or program table".into());
    }
    if phoff == 0 || phentsize < if wide { 56 } else { 32 } {
        return Err("invalid ELF program table".into());
    }
    count(phnum, MAX_SECTIONS, "ELF program header")?;
    let phlen = product(phnum, phentsize)?;
    bytes_at(data, phoff, phlen)?;
    let phend = sum(phoff, phlen)?;
    if overlaps((phoff, phend), (0, ehsize)) {
        return Err("ELF program table overlaps header".into());
    }
    for i in 0..phnum {
        let p = bytes_at(
            data,
            sum(phoff, product(i, phentsize)?)?,
            if wide { 56 } else { 32 },
        )?;
        if u32_at(p, 0, endian)? != 1 {
            continue;
        }
        let flags = u32_at(p, if wide { 4 } else { 24 }, endian)?;
        let offset = usize_from(width_at(p, if wide { 8 } else { 4 }, endian, wide)?)?;
        let addr = width_at(p, if wide { 16 } else { 8 }, endian, wide)?;
        let length = usize_from(width_at(p, if wide { 32 } else { 16 }, endian, wide)?)?;
        let memlen = width_at(p, if wide { 40 } else { 20 }, endian, wide)?;
        if length as u64 > memlen {
            return Err("ELF PT_LOAD filesz exceeds memsz".into());
        }
        if length == 0 {
            continue;
        }
        bytes_at(data, offset, length)?;
        let mut parts = vec![(offset, sum(offset, length)?)];
        for header in [(0, ehsize), (phoff, phend)] {
            let mut trimmed = Vec::new();
            for (start, end) in parts {
                if !overlaps((start, end), header) {
                    trimmed.push((start, end));
                    continue;
                }
                if start < header.0 {
                    trimmed.push((start, header.0));
                }
                if end > header.1 {
                    trimmed.push((header.1, end));
                }
            }
            parts = trimmed;
        }
        for (part, (start, end)) in parts.into_iter().enumerate() {
            count(out.regions.len() + 1, MAX_SECTIONS, "ELF PT_LOAD regions")?;
            let va = if filetype == 1 {
                None
            } else {
                Some(
                    addr.checked_add((start - offset) as u64)
                        .ok_or("ELF virtual address overflow")?,
                )
            };
            out.regions.push(region(
                format!("PT_LOAD[{i}].{part}"),
                start,
                end - start,
                va,
                if flags & 1 != 0 { "code" } else { "data" },
            ));
        }
    }
    if out.regions.is_empty() {
        out.warnings
            .push("No file-backed PT_LOAD data found.".into());
    }
    Ok(out)
}

fn pe_arch(machine: u16) -> String {
    match machine {
        0x14c => "x86".into(),
        0x8664 => "x86_64".into(),
        0x1c0 | 0x1c2 | 0x1c4 => "arm".into(),
        0xaa64 => "aarch64".into(),
        0x5064 => "riscv64".into(),
        0x5032 => "riscv32".into(),
        0x5128 => "riscv128".into(),
        0x200 => "ia64".into(),
        0xa641 => "arm64ec".into(),
        0xa64e => "arm64x".into(),
        other => format!("pe-machine-{other:#x}"),
    }
}

struct PeSection {
    name: String,
    rva: u32,
    virtual_size: u32,
    offset: usize,
    size: usize,
    flags: u32,
}

fn pe_rva_range(
    sections: &[PeSection],
    headers: usize,
    data: &[u8],
    rva: u32,
) -> Result<(usize, usize)> {
    if (rva as usize) < headers {
        return Ok((rva as usize, headers.min(data.len()) - rva as usize));
    }
    for s in sections {
        let Some(delta) = rva.checked_sub(s.rva) else {
            continue;
        };
        let d = delta as usize;
        if d < s.size {
            let mapped = if s.virtual_size == 0 {
                s.size
            } else {
                s.size.min(s.virtual_size as usize)
            };
            if d >= mapped {
                return Err("PE RVA points into raw alignment padding".into());
            }
            return Ok((sum(s.offset, d)?, mapped - d));
        }
    }
    Err(format!("PE RVA {rva:#x} has no file-backed mapped section"))
}

fn pe_rva_bytes<'a>(
    sections: &[PeSection],
    headers: usize,
    data: &'a [u8],
    rva: u32,
    length: usize,
) -> Result<(usize, &'a [u8])> {
    let (offset, available) = pe_rva_range(sections, headers, data, rva)?;
    if length > available {
        return Err("PE RVA range crosses file-backed section".into());
    }
    Ok((offset, bytes_at(data, offset, length)?))
}

fn pe_rva_name(
    sections: &[PeSection],
    headers: usize,
    data: &[u8],
    rva: u32,
    skip: usize,
) -> Result<(usize, String)> {
    if rva == 0 {
        return Err("PE missing import name RVA".into());
    }
    let (offset, available) = pe_rva_range(sections, headers, data, rva)?;
    if skip >= available {
        return Err("PE import name outside mapped range".into());
    }
    let text = cstr(bytes_at(data, offset, available)?, skip)?;
    if text.is_empty() {
        return Err("PE empty import name".into());
    }
    Ok((sum(offset, skip)?, text))
}

fn parse_pe(data: &[u8]) -> Result<ParsedBinary> {
    let e = Endian::Little;
    let coff = sum(u32_at(data, 0x3c, e)? as usize, 4)?;
    if coff < 68 || bytes_at(data, coff - 4, 4)? != b"PE\0\0" {
        return Err("invalid PE signature".into());
    }
    let header = bytes_at(data, coff, 20)?;
    let machine = u16_at(header, 0, e)?;
    let section_count = count(u16_at(header, 2, e)? as usize, 4096, "PE section")?;
    let optional_size = usize::from(u16_at(header, 16, e)?);
    let optional_offset = sum(coff, 20)?;
    let opt = bytes_at(data, optional_offset, optional_size)?;
    let wide = match u16_at(opt, 0, e)? {
        0x10b => false,
        0x20b => true,
        _ => return Err("unsupported PE optional header magic".into()),
    };
    let image_base = width_at(opt, if wide { 24 } else { 28 }, e, wide)?;
    let headers = u32_at(opt, 60, e)? as usize;
    let ndirs = u32_at(opt, if wide { 108 } else { 92 }, e)? as usize;
    let dir_base = if wide { 112 } else { 96 };
    if opt.len() < dir_base || ndirs > (opt.len() - dir_base) / 8 {
        return Err("PE data directory count exceeds optional header".into());
    }
    let directory = |i: usize| -> Result<(u32, u32)> {
        if i >= ndirs {
            return Ok((0, 0));
        }
        let at = sum(dir_base, product(i, 8)?)?;
        Ok((u32_at(opt, at, e)?, u32_at(opt, at + 4, e)?))
    };
    let section_offset = sum(optional_offset, optional_size)?;
    let table_size = product(section_count, 40)?;
    bytes_at(data, section_offset, table_size)?;
    if headers < sum(section_offset, table_size)? || headers > data.len() {
        return Err("PE SizeOfHeaders excludes section table or exceeds file".into());
    }
    let mut out = ParsedBinary::new("PE", pe_arch(machine));
    let mut sections = Vec::new();
    let mut file_ranges = Vec::new();
    let mut virtual_ranges = Vec::new();
    for i in 0..section_count {
        let row = bytes_at(data, sum(section_offset, product(i, 40)?)?, 40)?;
        let name = fixed_name(&row[..8]);
        let s = PeSection {
            name,
            virtual_size: u32_at(row, 8, e)?,
            rva: u32_at(row, 12, e)?,
            size: u32_at(row, 16, e)? as usize,
            offset: u32_at(row, 20, e)? as usize,
            flags: u32_at(row, 36, e)?,
        };
        if s.size > 0 {
            if s.offset < headers {
                return Err("PE section overlaps headers".into());
            }
            bytes_at(data, s.offset, s.size)?;
            file_ranges.push((s.offset, sum(s.offset, s.size)?));
            let mapped = if s.virtual_size == 0 {
                s.size
            } else {
                s.size.min(s.virtual_size as usize)
            };
            let mapped_end = sum(s.rva as usize, mapped)?;
            virtual_ranges.push((s.rva as usize, mapped_end));
            let va = image_base
                .checked_add(u64::from(s.rva))
                .ok_or("PE virtual address overflow")?;
            if mapped > 0 {
                let metadata = matches!(
                    s.name.as_str(),
                    ".idata" | ".pdata" | ".xdata" | ".reloc" | ".rsrc" | ".debug"
                );
                let kind = if s.flags & (0x20 | 0x2000_0000) != 0 {
                    "code"
                } else if !metadata && (s.flags & 0x40 != 0 || s.flags & 0x4000_0000 != 0) {
                    "data"
                } else {
                    "metadata"
                };
                out.regions
                    .push(region(s.name.clone(), s.offset, mapped, Some(va), kind));
            }
            if mapped < s.size {
                out.regions.push(region(
                    format!("{} raw padding", s.name),
                    sum(s.offset, mapped)?,
                    s.size - mapped,
                    None,
                    "metadata",
                ));
            }
        }
        sections.push(s);
    }
    nonoverlap(file_ranges.clone(), "PE section raw")?;
    nonoverlap(virtual_ranges, "PE file-backed section RVA")?;
    let (certificate_offset, certificate_size) = directory(4)?;
    if certificate_offset != 0 || certificate_size != 0 {
        if certificate_offset == 0
            || certificate_size == 0
            || certificate_offset % 8 != 0
            || certificate_size % 8 != 0
        {
            return Err("invalid PE certificate table alignment/range".into());
        }
        let co = certificate_offset as usize;
        let cs = certificate_size as usize;
        let end = sum(co, cs)?;
        let certs = bytes_at(data, co, cs)?;
        if co < headers || file_ranges.iter().any(|&r| overlaps(r, (co, end))) {
            return Err("PE certificate file range overlaps payload".into());
        }
        let mut at = 0usize;
        let mut certificates = 0usize;
        while at < cs {
            certificates += 1;
            count(certificates, 4096, "PE certificate")?;
            let rawlen = u32_at(certs, at, e)? as usize;
            if rawlen < 8 {
                return Err("invalid WIN_CERTIFICATE length".into());
            }
            let cert = bytes_at(certs, at, rawlen)?;
            let certificate_type = u16_at(cert, 6, e)?;
            if certificate_type != 2 {
                out.warnings.push(format!("WIN_CERTIFICATE type {certificate_type:#x} present; no PKCS#7 claim for that record."));
            }
            let aligned = sum(rawlen, 7)? & !7;
            bytes_at(certs, at, aligned)?;
            at = sum(at, aligned)?;
        }
        out.regions.push(region(
            "Authenticode certificate table (file offset)".into(),
            co,
            cs,
            None,
            "signature",
        ));
        out.warnings.push("PE certificate table identified by structure only; cryptographic signature authentication was not performed.".into());
    }
    let (import_rva, import_size) = directory(1)?;
    if import_rva != 0 || import_size != 0 {
        if import_rva == 0 || import_size < 20 {
            return Err("invalid PE import directory range".into());
        }
        let (_, descriptors) =
            pe_rva_bytes(&sections, headers, data, import_rva, import_size as usize)?;
        let descriptor_count = count(descriptors.len() / 20, MAX_SECTIONS, "PE import descriptor")?;
        let mut terminated = false;
        for i in 0..descriptor_count {
            let row = bytes_at(descriptors, product(i, 20)?, 20)?;
            if row.iter().all(|&b| b == 0) {
                terminated = true;
                break;
            }
            let oft = u32_at(row, 0, e)?;
            let timestamp = u32_at(row, 4, e)?;
            let dll_rva = u32_at(row, 12, e)?;
            let first_thunk = u32_at(row, 16, e)?;
            let (lib_offset, library) = pe_rva_name(&sections, headers, data, dll_rva, 0)?;
            out.import(ImportEvidence {
                name: library.clone(),
                library: None,
                offset: lib_offset,
            })?;
            if oft == 0 && timestamp != 0 {
                out.warnings.push(format!("Bound PE IAT with no original thunk table for {library}; library evidence only."));
                continue;
            }
            let table = if oft == 0 { first_thunk } else { oft };
            if table == 0 {
                return Err("PE import descriptor lacks thunk table".into());
            }
            let (table_offset, available) = pe_rva_range(&sections, headers, data, table)?;
            let stride = if wide { 8 } else { 4 };
            let ordmask = if wide { 1u64 << 63 } else { 1u64 << 31 };
            let mut thunk_terminated = false;
            for j in 0..(available / stride).min(MAX_IMPORTS + 1) {
                let offset = sum(table_offset, product(j, stride)?)?;
                let thunk = width_at(data, offset, e, wide)?;
                if thunk == 0 {
                    thunk_terminated = true;
                    break;
                }
                let (name_offset, name) = if thunk & ordmask != 0 {
                    if thunk & !(ordmask | 0xffff) != 0 {
                        return Err("PE invalid ordinal import bits".into());
                    }
                    (offset, format!("ordinal#{}", thunk & 0xffff))
                } else {
                    let name_rva =
                        u32::try_from(thunk).map_err(|_| "PE import name outside 32-bit RVA")?;
                    pe_rva_name(&sections, headers, data, name_rva, 2)?
                };
                out.import(ImportEvidence {
                    name,
                    library: Some(library.clone()),
                    offset: name_offset,
                })?;
            }
            if !thunk_terminated {
                return Err("unterminated or over-limit PE import thunk table".into());
            }
        }
        if !terminated {
            return Err("unterminated PE import descriptor table".into());
        }
    }
    if directory(13)? != (0, 0) {
        out.warnings
            .push("PE delay-load imports present; delay import table is not decoded.".into());
    }
    Ok(out)
}

fn macho_format(data: &[u8]) -> Option<(Endian, bool)> {
    match data.get(..4) {
        Some([0xce, 0xfa, 0xed, 0xfe]) => Some((Endian::Little, false)),
        Some([0xcf, 0xfa, 0xed, 0xfe]) => Some((Endian::Little, true)),
        Some([0xfe, 0xed, 0xfa, 0xce]) => Some((Endian::Big, false)),
        Some([0xfe, 0xed, 0xfa, 0xcf]) => Some((Endian::Big, true)),
        _ => None,
    }
}

fn is_macho(data: &[u8]) -> bool {
    macho_format(data).is_some()
}

fn fat_format(data: &[u8]) -> Option<(Endian, bool)> {
    match data.get(..4) {
        Some([0xca, 0xfe, 0xba, 0xbe]) => Some((Endian::Big, false)),
        Some([0xbe, 0xba, 0xfe, 0xca]) => Some((Endian::Little, false)),
        Some([0xca, 0xfe, 0xba, 0xbf]) => Some((Endian::Big, true)),
        Some([0xbf, 0xba, 0xfe, 0xca]) => Some((Endian::Little, true)),
        _ => None,
    }
}

fn macho_arch(cpu: u32) -> String {
    match cpu {
        7 => "x86".into(),
        0x0100_0007 => "x86_64".into(),
        12 => "arm".into(),
        0x0100_000c => "aarch64".into(),
        0x0200_000c => "arm64_32".into(),
        18 => "powerpc".into(),
        0x0100_0012 => "powerpc64".into(),
        other => format!("macho-cpu-{other:#x}"),
    }
}

fn parse_macho_fat(data: &[u8]) -> Result<ParsedBinary> {
    let (e, wide) = fat_format(data).ok_or("invalid universal Mach-O magic")?;
    let n = count(u32_at(data, 4, e)? as usize, 64, "Mach-O slice")?;
    if n == 0 {
        return Err("empty Mach-O universal slice list".into());
    }
    let stride = if wide { 32 } else { 20 };
    let table_end = sum(8, product(n, stride)?)?;
    bytes_at(data, 0, table_end)?;
    let mut slices = Vec::new();
    let mut ranges = Vec::new();
    for i in 0..n {
        let row = bytes_at(data, sum(8, product(i, stride)?)?, stride)?;
        let cpu = u32_at(row, 0, e)?;
        let offset = usize_from(width_at(row, 8, e, wide)?)?;
        let length = usize_from(width_at(row, if wide { 16 } else { 12 }, e, wide)?)?;
        let align = u32_at(row, if wide { 24 } else { 16 }, e)?;
        if wide && u32_at(row, 28, e)? != 0 {
            return Err("nonzero Mach-O fat_arch_64 reserved field".into());
        }
        if align >= usize::BITS
            || offset & ((1usize << align) - 1) != 0
            || offset < table_end
            || length == 0
        {
            return Err("invalid Mach-O universal slice range/alignment".into());
        }
        bytes_at(data, offset, length)?;
        ranges.push((offset, sum(offset, length)?));
        slices.push((cpu, offset, length));
    }
    nonoverlap(ranges, "Mach-O universal slice")?;
    let mut out = ParsedBinary::new("Mach-O", String::new());
    let mut architectures = Vec::new();
    for (i, (cpu, offset, length)) in slices.into_iter().enumerate() {
        let (parsed, thin_cpu) = parse_macho_thin(bytes_at(data, offset, length)?)?;
        if thin_cpu != cpu {
            return Err("Mach-O universal CPU does not match thin header".into());
        }
        let prefix = format!("slice[{i}]/{}/", parsed.architecture);
        architectures.push(parsed.architecture);
        count(
            sum(out.regions.len(), parsed.regions.len())?,
            MAX_SECTIONS,
            "Mach-O total regions",
        )?;
        for mut r in parsed.regions {
            r.offset = sum(offset, r.offset)?;
            r.name = format!("{prefix}{}", r.name);
            out.regions.push(r);
        }
        for mut item in parsed.imports {
            item.offset = sum(offset, item.offset)?;
            out.import(item)?;
        }
        for warning in parsed.warnings {
            out.warnings.push(format!("{prefix}{warning}"));
        }
    }
    out.architecture = format!("universal({})", architectures.join(","));
    Ok(out)
}

fn parse_macho_thin(data: &[u8]) -> Result<(ParsedBinary, u32)> {
    let (e, wide) = macho_format(data).ok_or("unsupported thin Mach-O format")?;
    let header_size = if wide { 32 } else { 28 };
    bytes_at(data, 0, header_size)?;
    let cpu = u32_at(data, 4, e)?;
    let filetype = u32_at(data, 12, e)?;
    let ncmds = count(
        u32_at(data, 16, e)? as usize,
        MAX_SECTIONS,
        "Mach-O load command",
    )?;
    let sizeofcmds = u32_at(data, 20, e)? as usize;
    let flags = u32_at(data, 24, e)?;
    let commands_end = sum(header_size, sizeofcmds)?;
    bytes_at(data, header_size, sizeofcmds)?;
    let mut out = ParsedBinary::new("Mach-O", macho_arch(cpu));
    let mut cursor = header_size;
    let mut file_ranges = Vec::new();
    let mut libraries = Vec::new();
    let mut symtab = None;
    let mut has_extra_binds = false;
    let mut saw_signature = false;
    for _ in 0..ncmds {
        if sum(cursor, 8)? > commands_end {
            return Err("truncated Mach-O load command header".into());
        }
        let cmd = u32_at(data, cursor, e)?;
        let size = u32_at(data, cursor + 4, e)? as usize;
        if size < 8 || size % if wide { 8 } else { 4 } != 0 || sum(cursor, size)? > commands_end {
            return Err("invalid Mach-O load command size/alignment".into());
        }
        let load = bytes_at(data, cursor, size)?;
        match cmd {
            1 | 0x19 => {
                if (cmd == 0x19) != wide {
                    return Err("Mach-O segment type does not match header width".into());
                }
                let base_size = if wide { 72 } else { 56 };
                let section_size = if wide { 80 } else { 68 };
                bytes_at(load, 0, base_size)?;
                let segname = fixed_name(bytes_at(load, 8, 16)?);
                let segment_offset =
                    usize_from(width_at(load, if wide { 40 } else { 32 }, e, wide)?)?;
                let segment_size =
                    usize_from(width_at(load, if wide { 48 } else { 36 }, e, wide)?)?;
                let nsects = count(
                    u32_at(load, if wide { 64 } else { 48 }, e)? as usize,
                    MAX_SECTIONS,
                    "Mach-O section",
                )?;
                if sum(base_size, product(nsects, section_size)?)? != size {
                    return Err("Mach-O segment section count does not match command size".into());
                }
                if segment_size != 0 {
                    bytes_at(data, segment_offset, segment_size)?;
                }
                let segment_end = sum(segment_offset, segment_size)?;
                for i in 0..nsects {
                    let s = bytes_at(
                        load,
                        sum(base_size, product(i, section_size)?)?,
                        section_size,
                    )?;
                    let secname = fixed_name(&s[..16]);
                    let secseg = fixed_name(&s[16..32]);
                    if !segname.is_empty() && segname != secseg && filetype != 1 {
                        return Err("Mach-O section parent segment name mismatch".into());
                    }
                    let addr = width_at(s, 32, e, wide)?;
                    let length = usize_from(width_at(s, if wide { 40 } else { 36 }, e, wide)?)?;
                    let offset = u32_at(s, if wide { 48 } else { 40 }, e)? as usize;
                    let secflags = u32_at(s, if wide { 64 } else { 56 }, e)?;
                    if length == 0 || matches!(secflags & 0xff, 0x1 | 0xc | 0x12) {
                        continue;
                    }
                    let end = sum(offset, length)?;
                    if offset < commands_end || offset < segment_offset || end > segment_end {
                        return Err(
                            "Mach-O file-backed section outside segment or overlaps header".into(),
                        );
                    }
                    bytes_at(data, offset, length)?;
                    file_ranges.push((offset, end));
                    let code = secflags & (0x8000_0000 | 0x400) != 0 || secname == "__text";
                    let name = format!("{secseg},{secname}");
                    let va = if filetype == 1 { None } else { Some(addr) };
                    out.regions.push(region(
                        name,
                        offset,
                        length,
                        va,
                        if code { "code" } else { "data" },
                    ));
                    count(out.regions.len(), MAX_SECTIONS, "Mach-O regions")?;
                }
            }
            0xc | 0x8000_0018 | 0x8000_001f | 0x20 | 0x8000_0023 => {
                bytes_at(load, 0, 24)?;
                let field = u32_at(load, 8, e)? as usize;
                if field < 24 {
                    return Err("Mach-O dylib name points into command header".into());
                }
                let name = cstr(load, field)?;
                if name.is_empty() {
                    return Err("empty Mach-O dylib path".into());
                }
                libraries.push(name.clone());
                out.import(ImportEvidence {
                    name,
                    library: None,
                    offset: sum(cursor, field)?,
                })?;
            }
            2 => {
                if symtab.is_some() || size != 24 {
                    return Err("duplicate or invalid Mach-O symbol table command".into());
                }
                symtab = Some((
                    u32_at(load, 8, e)? as usize,
                    u32_at(load, 12, e)? as usize,
                    u32_at(load, 16, e)? as usize,
                    u32_at(load, 20, e)? as usize,
                ));
            }
            0x1d => {
                if size != 16 || saw_signature {
                    return Err("duplicate or invalid Mach-O code signature command".into());
                }
                saw_signature = true;
                let offset = u32_at(load, 8, e)? as usize;
                let length = u32_at(load, 12, e)? as usize;
                if length != 0 {
                    if offset < commands_end {
                        return Err("Mach-O code signature overlaps header".into());
                    }
                    bytes_at(data, offset, length)?;
                    file_ranges.push((offset, sum(offset, length)?));
                    out.regions.push(region(
                        "LC_CODE_SIGNATURE blob".into(),
                        offset,
                        length,
                        None,
                        "signature",
                    ));
                }
            }
            0x22 | 0x8000_0022 | 0x8000_0034 => {
                has_extra_binds = true;
            }
            _ => {}
        }
        cursor = sum(cursor, size)?;
    }
    if cursor != commands_end {
        return Err("Mach-O load command sizes do not match sizeofcmds".into());
    }
    nonoverlap(file_ranges.clone(), "Mach-O file-backed section/signature")?;
    if let Some((offset, nsyms, stroff, strsize)) = symtab {
        let stride = if wide { 16 } else { 12 };
        count(nsyms, MAX_ITEMS, "Mach-O symbol")?;
        let symlen = product(nsyms, stride)?;
        bytes_at(data, offset, symlen)?;
        let strings = bytes_at(data, stroff, strsize)?;
        if (symlen != 0 && offset < commands_end) || (strsize != 0 && stroff < commands_end) {
            return Err("Mach-O symbol/string table overlaps headers".into());
        }
        let symbols_range = (offset, sum(offset, symlen)?);
        let strings_range = (stroff, sum(stroff, strsize)?);
        if overlaps(symbols_range, strings_range)
            || file_ranges
                .iter()
                .any(|&r| overlaps(r, symbols_range) || overlaps(r, strings_range))
        {
            return Err("Mach-O link symbol/string tables overlap file-backed sections".into());
        }
        for i in 0..nsyms {
            let sym = bytes_at(data, sum(offset, product(i, stride)?)?, stride)?;
            let idx = u32_at(sym, 0, e)? as usize;
            let typ = sym[4];
            if idx == 0 || typ & 0xe0 != 0 || typ & 1 == 0 || !matches!(typ & 0x0e, 0 | 0xc) {
                continue;
            }
            if typ & 0x0e == 0 && width_at(sym, 8, e, wide)? != 0 {
                // Common (tentative) object definitions use N_UNDF with size
                // in n_value, and are not external undefined imports.
                continue;
            }
            let name = cstr(strings, idx)?;
            if name.is_empty() {
                continue;
            }
            let desc = u16_at(sym, 6, e)?;
            let library = if flags & 0x80 != 0 {
                let ordinal = usize::from(desc >> 8);
                if ordinal >= 1 && ordinal <= libraries.len() {
                    Some(libraries[ordinal - 1].clone())
                } else {
                    None
                }
            } else {
                None
            };
            out.import(ImportEvidence {
                name,
                library,
                offset: sum(stroff, idx)?,
            })?;
        }
    } else {
        out.warnings
            .push("Mach-O nlist symbol table absent; dylib evidence only.".into());
    }
    if has_extra_binds {
        out.warnings.push("Mach-O dyld bind/chained-fixup symbol streams are not decoded; imports are dylib/nlist evidence.".into());
    }
    if out.regions.iter().any(|r| r.kind == "signature") {
        out.warnings.push("Mach-O code signature identified by file range only; cryptographic authentication was not performed.".into());
    }
    Ok((out, cpu))
}

struct WasmCursor<'a> {
    data: &'a [u8],
    base: usize,
    pos: usize,
}

impl<'a> WasmCursor<'a> {
    fn new(data: &'a [u8], base: usize) -> Self {
        Self { data, base, pos: 0 }
    }
    fn abs(&self) -> Result<usize> {
        sum(self.base, self.pos)
    }
    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let result = bytes_at(self.data, self.pos, length)?;
        self.pos = sum(self.pos, length)?;
        Ok(result)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn unsigned(&mut self, bits: u32) -> Result<u64> {
        let mut value = 0u128;
        for i in 0..bits.div_ceil(7) {
            let b = self.byte()?;
            value |= u128::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                if value >= (1u128 << bits) {
                    return Err("WASM unsigned LEB128 exceeds width".into());
                }
                return Ok(value as u64);
            }
        }
        Err("WASM unsigned LEB128 exceeds byte limit".into())
    }
    fn signed(&mut self, bits: u32) -> Result<i64> {
        let mut value = 0i128;
        for i in 0..bits.div_ceil(7) {
            let b = self.byte()?;
            value |= i128::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                if b & 0x40 != 0 {
                    value -= 1i128 << (7 * (i + 1));
                }
                let bound = 1i128 << (bits - 1);
                if value < -bound || value >= bound {
                    return Err("WASM signed LEB128 exceeds width".into());
                }
                return Ok(value as i64);
            }
        }
        Err("WASM signed LEB128 exceeds byte limit".into())
    }
    fn uint(&mut self) -> Result<usize> {
        Ok(self.unsigned(32)? as usize)
    }
    fn items(&mut self, what: &str) -> Result<usize> {
        let n = count(self.uint()?, MAX_ITEMS, what)?;
        if n > self.data.len() - self.pos {
            return Err(format!("WASM {what} count exceeds remaining bytes"));
        }
        Ok(n)
    }
    fn name(&mut self) -> Result<(usize, String)> {
        let length = count(self.uint()?, MAX_NAME, "WASM name length")?;
        let offset = self.abs()?;
        let text = std::str::from_utf8(self.take(length)?)
            .map_err(|_| "WASM name is not valid UTF-8".to_owned())?;
        Ok((offset, text.into()))
    }
    fn finish(&self, what: &str) -> Result<()> {
        if self.pos != self.data.len() {
            Err(format!("WASM {what} has trailing bytes"))
        } else {
            Ok(())
        }
    }
    fn valtype(&mut self) -> Result<()> {
        match self.byte()? {
            0x7b..=0x7f | 0x65..=0x73 => Ok(()),
            0x63 | 0x64 => {
                self.signed(33)?;
                Ok(())
            }
            b => Err(format!("unsupported WASM value/ref type {b:#x}")),
        }
    }
    fn limits(&mut self, memory: bool) -> Result<bool> {
        let flags = self.byte()?;
        let valid = if memory {
            matches!(flags, 0 | 1 | 3 | 4 | 5 | 7)
        } else {
            matches!(flags, 0 | 1 | 4 | 5)
        };
        if !valid {
            return Err("unsupported WASM limits flags".into());
        }
        let wide = flags & 4 != 0;
        let bits = if wide { 64 } else { 32 };
        let min = self.unsigned(bits)?;
        if flags & 1 != 0 {
            let max = self.unsigned(bits)?;
            if max < min {
                return Err("WASM limits maximum below minimum".into());
            }
        }
        Ok(wide)
    }
    fn table_type(&mut self) -> Result<()> {
        match self.byte()? {
            0x65..=0x73 => {}
            0x63 | 0x64 => {
                self.signed(33)?;
            }
            _ => return Err("invalid or unsupported WASM table reference type".into()),
        }
        self.limits(false)?;
        Ok(())
    }
    fn global_type(&mut self) -> Result<()> {
        self.valtype()?;
        if self.byte()? > 1 {
            return Err("invalid WASM global mutability".into());
        }
        Ok(())
    }
    fn tag_type(&mut self) -> Result<()> {
        if self.byte()? != 0 {
            return Err("unsupported WASM tag attribute".into());
        }
        self.uint()?;
        Ok(())
    }
    fn offset_expr(&mut self) -> Result<Option<u64>> {
        let mut steps = 0usize;
        let mut literal = None;
        loop {
            let opcode = self.byte()?;
            if opcode == 0x0b {
                return if steps == 0 {
                    Err("empty WASM data offset expression".into())
                } else {
                    Ok(if steps == 1 { literal } else { None })
                };
            }
            steps += 1;
            if steps > 10000 {
                return Err("WASM offset expression limit exceeded".into());
            }
            literal = match opcode {
                0x41 => Some(self.signed(32)? as i32 as u32 as u64),
                0x42 => Some(self.signed(64)? as u64),
                0x23 | 0xd2 => {
                    self.uint()?;
                    None
                }
                0x43 => {
                    self.take(4)?;
                    None
                }
                0x44 => {
                    self.take(8)?;
                    None
                }
                0xd0 => {
                    self.signed(33)?;
                    None
                }
                0x6a | 0x6b | 0x6c | 0x7c | 0x7d | 0x7e => None,
                0xfd => {
                    if self.uint()? != 12 {
                        return Err("unsupported WASM SIMD const opcode".into());
                    }
                    self.take(16)?;
                    None
                }
                op => {
                    return Err(format!(
                        "unsupported WASM data offset expression opcode {op:#x}"
                    ))
                }
            };
        }
    }
}

fn parse_wasm(data: &[u8]) -> Result<ParsedBinary> {
    if bytes_at(data, 4, 4)? != [1, 0, 0, 0] {
        return Err("unsupported WebAssembly binary version (core version 1 only)".into());
    }
    let mut c = WasmCursor::new(bytes_at(data, 8, data.len() - 8)?, 8);
    let mut out = ParsedBinary::new("WASM", "wasm32".into());
    // In the core format tag and data-count IDs do not follow numeric order.
    let order = [0u8, 1, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13, 11, 6];
    let mut previous = 0u8;
    let mut functions = 0usize;
    let mut codes = 0usize;
    let mut data_segments = 0usize;
    let mut expected_data = None;
    let mut memory64 = false;
    let mut memory32 = false;
    let mut section_count = 0usize;
    while c.pos < c.data.len() {
        section_count += 1;
        count(section_count, MAX_SECTIONS, "WASM section")?;
        let id = c.byte()? as usize;
        let rank = *order
            .get(id)
            .ok_or_else(|| format!("unsupported WASM section id {id}"))?;
        if rank != 0 {
            if rank <= previous {
                return Err("duplicate or out-of-order WASM section".into());
            }
            previous = rank;
        }
        let length = c.uint()?;
        let base = c.abs()?;
        let mut s = WasmCursor::new(c.take(length)?, base);
        match id {
            2 => {
                let n = count(s.items("import")?, MAX_IMPORTS, "WASM import")?;
                for _ in 0..n {
                    let (_, library) = s.name()?;
                    let (offset, name) = s.name()?;
                    match s.byte()? {
                        0 => {
                            s.uint()?;
                        }
                        1 => {
                            s.table_type()?;
                        }
                        2 => {
                            if s.limits(true)? {
                                memory64 = true;
                            } else {
                                memory32 = true;
                            }
                        }
                        3 => {
                            s.global_type()?;
                        }
                        4 => {
                            s.tag_type()?;
                        }
                        _ => return Err("unsupported WASM import descriptor".into()),
                    }
                    if !name.is_empty() || !library.is_empty() {
                        out.import(ImportEvidence {
                            name,
                            library: Some(library),
                            offset,
                        })?;
                    }
                }
                s.finish("import section")?;
            }
            3 => {
                functions = s.items("function")?;
                for _ in 0..functions {
                    s.uint()?;
                }
                s.finish("function section")?;
            }
            5 => {
                let memories = s.items("memory")?;
                for _ in 0..memories {
                    if s.limits(true)? {
                        memory64 = true;
                    } else {
                        memory32 = true;
                    }
                }
                s.finish("memory section")?;
            }
            10 => {
                codes = s.items("code")?;
                count(codes, MAX_SECTIONS, "WASM code regions")?;
                for i in 0..codes {
                    let body_size = s.uint()?;
                    let body_offset = s.abs()?;
                    let mut body = WasmCursor::new(s.take(body_size)?, body_offset);
                    let locals = body.items("local group")?;
                    let mut local_total = 0usize;
                    for _ in 0..locals {
                        local_total = sum(local_total, body.uint()?)?;
                        count(local_total, MAX_ITEMS, "WASM local")?;
                        body.valtype()?;
                    }
                    let opcode_start = body.abs()?;
                    let length = body.data.len() - body.pos;
                    if length == 0 || body.data.last() != Some(&0x0b) {
                        return Err("WASM code body missing terminal end opcode".into());
                    }
                    out.regions.push(region(
                        format!("code[{i}]"),
                        opcode_start,
                        length,
                        None,
                        "code",
                    ));
                }
                s.finish("code section")?;
            }
            11 => {
                data_segments = count(s.items("data segment")?, MAX_SECTIONS, "WASM data segment")?;
                count(
                    sum(out.regions.len(), data_segments)?,
                    MAX_SECTIONS,
                    "WASM regions",
                )?;
                for i in 0..data_segments {
                    let flags = s.uint()?;
                    let (mode, addr) = match flags {
                        0 => ("memory[0]".to_owned(), s.offset_expr()?),
                        1 => ("passive".into(), None),
                        2 => (format!("memory[{}]", s.uint()?), s.offset_expr()?),
                        _ => return Err("unsupported WASM data segment flags".into()),
                    };
                    let length = s.uint()?;
                    let offset = s.abs()?;
                    s.take(length)?;
                    if length != 0 {
                        out.regions.push(region(
                            format!("data[{i}] {mode}"),
                            offset,
                            length,
                            addr,
                            "data",
                        ));
                    }
                }
                s.finish("data section")?;
            }
            12 => {
                expected_data = Some(s.uint()?);
                s.finish("data count section")?;
            }
            _ => {}
        }
    }
    if functions != codes {
        return Err("WASM function and code vector lengths differ".into());
    }
    if expected_data.is_some_and(|n| n != data_segments) {
        return Err("WASM data count disagrees with data section".into());
    }
    if memory64 {
        out.architecture = if memory32 {
            "wasm32+wasm64".into()
        } else {
            "wasm64".into()
        };
    }
    out.warnings.push("WASM import/data/code boundaries are decoded. Other section semantics and instruction validity are not fully validated.".into());
    Ok(out)
}

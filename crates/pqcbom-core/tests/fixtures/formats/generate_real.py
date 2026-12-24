"""Create tiny LLVM/LLD native-format fixtures containing a public DER OID.

These are real linked binaries, not cryptographic library implementations.
They contain only an exported function returning an address of test bytes.
The Universal image uses two linked Mach-O dylibs and standard fat headers.
Nothing in the fixtures is executed. The script uses local installed tools.
"""

from pathlib import Path
import hashlib
import json
import shutil
import struct
import subprocess
import tempfile

import llvmlite.binding as llvm


ROOT = Path(__file__).resolve().parent
IR = r'''
@fixture_oid = private constant [9 x i8] c"\06\07\2A\86\48\CE\3D\02\01", align 1
define ptr @fixture_address() nounwind {
entry:
  ret ptr @fixture_oid
}
'''


def emit_object(triple: str, dest: Path) -> None:
    target = llvm.Target.from_triple(triple)
    # llvmlite's Windows JIT default forces ELF even for COFF/Mach-O;
    # this is AOT cross compilation, so select the ordinary code model.
    machine = target.create_target_machine(reloc="pic", codemodel="default")
    module = llvm.parse_assembly(IR)
    module.triple = triple
    module.data_layout = str(machine.target_data)
    module.verify()
    dest.write_bytes(machine.emit_object(module))


def link(lld: Path, temp: Path, args: list[str]) -> None:
    process = subprocess.run([str(lld), *args], cwd=temp, text=True,
                             capture_output=True, check=False)
    if process.returncode:
        raise RuntimeError(f"LLD fixture link failed: {args[0]}, {process.stderr.strip()}")


def make_fat(first: bytes, second: bytes) -> bytes:
    # Apple's FAT_MAGIC_64, BE file positions, two 4 KiB-aligned slices.
    align = 4096
    a_off = align
    b_off = (a_off + len(first) + align - 1) // align * align
    data = bytearray(b_off + len(second))
    struct.pack_into(">II", data, 0, 0xCAFEBABF, 2)
    struct.pack_into(">IIQQII", data, 8, 0x01000007, 3, a_off, len(first), 12, 0)
    struct.pack_into(">IIQQII", data, 40, 0x0100000C, 0, b_off, len(second), 12, 0)
    data[a_off:a_off + len(first)] = first
    data[b_off:b_off + len(second)] = second
    return bytes(data)


def main() -> None:
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    host = next(x.split(": ", 1)[1] for x in subprocess.check_output(["rustc", "-vV"], text=True).splitlines() if x.startswith("host: "))
    lld = sysroot / "lib" / "rustlib" / host / "bin" / "rust-lld.exe"
    if not lld.exists():
        lld = sysroot / "lib" / "rustlib" / host / "bin" / "rust-lld"
    llvm.initialize_all_targets()
    llvm.initialize_all_asmprinters()

    cases = [
        ("x86_64-unknown-linux-gnu", "elf64.so", "elf64.o",
         ["-flavor", "gnu", "-shared", "-s", "-o", "elf64.so", "elf64.o"]),
        ("i386-unknown-linux-gnu", "elf32.so", "elf32.o",
         ["-flavor", "gnu", "-shared", "-s", "-o", "elf32.so", "elf32.o"]),
        ("powerpc64-unknown-linux-gnu", "elf64-be.so", "elf64-be.o",
         ["-flavor", "gnu", "-shared", "-s", "-o", "elf64-be.so", "elf64-be.o"]),
        ("x86_64-pc-windows-msvc", "pe64.dll", "pe64.obj",
         ["-flavor", "link", "/DLL", "/NOENTRY", "/NODEFAULTLIB", "/EXPORT:fixture_address", "/OUT:pe64.dll", "pe64.obj"]),
        ("i686-pc-windows-msvc", "pe32.dll", "pe32.obj",
         ["-flavor", "link", "/DLL", "/NOENTRY", "/NODEFAULTLIB", "/EXPORT:fixture_address", "/OUT:pe32.dll", "pe32.obj"]),
        ("x86_64-apple-macosx11.0.0", "macho-x86_64.dylib", "macho-x86_64.o",
         ["-flavor", "darwin", "-dylib", "-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", "-install_name", "@rpath/pqcbom-fixture.dylib", "-S", "-x", "-o", "macho-x86_64.dylib", "macho-x86_64.o"]),
        ("arm64-apple-macosx11.0.0", "macho-arm64.dylib", "macho-arm64.o",
         ["-flavor", "darwin", "-dylib", "-arch", "arm64", "-platform_version", "macos", "11.0", "11.0", "-install_name", "@rpath/pqcbom-fixture.dylib", "-S", "-x", "-o", "macho-arm64.dylib", "macho-arm64.o"]),
        ("wasm32-unknown-unknown", "compiled.wasm", "compiled.o",
         ["-flavor", "wasm", "--no-entry", "--export=fixture_address", "--strip-all", "-o", "compiled.wasm", "compiled.o"]),
    ]
    records = []
    with tempfile.TemporaryDirectory(prefix="pqcbom-formats-") as temporary:
        temp = Path(temporary)
        for triple, filename, objectname, args in cases:
            emit_object(triple, temp / objectname)
            link(lld, temp, args)
            shutil.copyfile(temp / filename, ROOT / filename)
            records.append({"name": filename, "target": triple, "link_args": args})
        fat = make_fat((ROOT / "macho-x86_64.dylib").read_bytes(), (ROOT / "macho-arm64.dylib").read_bytes())
        (ROOT / "macho-universal.dylib").write_bytes(fat)
        records.append({"name": "macho-universal.dylib", "target": "fat_arch_64 of linked x86_64 and arm64 dylibs", "link_args": []})
    for record in records:
        artifact = ROOT / record["name"]
        record["size"] = artifact.stat().st_size
        record["sha256"] = hashlib.sha256(artifact.read_bytes()).hexdigest()
    report = {
        "fixture_scope": "Public DER OID fixture; not independently linked third-party cryptographic libraries and not executed.",
        "llvm": ".".join(map(str, llvm.llvm_version_info)),
        "lld": subprocess.check_output([str(lld), "-flavor", "gnu", "--version"], text=True).strip(),
        "artifacts": records,
    }
    (ROOT / "manifest.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

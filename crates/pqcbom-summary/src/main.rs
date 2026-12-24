use std::{env, fs::File, io::Read, path::Path, process::ExitCode};

use pqcbom_core::{inspect_summary, MAX_FILE_BYTES};

const USAGE: &str = "Usage: pqcbom-summary [--] <binary>\n\
Inspect one ELF, PE, Mach-O or core WebAssembly binary locally.\n\
Print counts and the first three evidence items as JSON. No match does not prove absence of cryptography.";

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let path = match args.as_slice() {
        [path] if !path.to_string_lossy().starts_with('-') => Path::new(path),
        [separator, path] if separator == "--" => Path::new(path),
        _ => return Err(format!("Expected exactly one input pathname.\n{USAGE}")),
    };
    let file = File::open(path).map_err(|error| format!("Cannot open input: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("Cannot inspect input: {error}"))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_FILE_BYTES as u64 {
        return Err("Input must be a regular file, 1 byte to 128 MiB".into());
    }
    let mut data = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|error| format!("Cannot read input: {error}"))?;
    let summary = inspect_summary(&data)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&summary).map_err(|error| error.to_string())?
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

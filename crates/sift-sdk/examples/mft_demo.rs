//! Demo driver for [`sift_sdk::ntfs`].
//!
//! Walks the whole MFT of a volume, prints what it found, then reads the
//! payload of a few files directly from their runlist.
//!
//! ```text
//! cargo run --example mft_demo -- C:
//! cargo run --example mft_demo -- C: 5 1048576
//! ```
//!
//! Arguments are positional and optional: volume (default `C:`), number of
//! files to read (default 3), and the size limit in bytes (default 100 MiB).
//!
//! Must run from an elevated shell: opening `\\.\C:` for reading requires
//! Administrator rights.

#[cfg(not(windows))]
fn main() {
    eprintln!("mft_demo only runs on Windows: it talks to the NTFS volume device.");
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    use sift_sdk::ntfs::{DemoOptions, MAX_READ_BYTES};

    let mut args = std::env::args().skip(1);

    let drive = args.next().unwrap_or_else(|| "C:".to_string());
    let samples = args
        .next()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(3);
    let size_limit = args
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(MAX_READ_BYTES);

    let resolve_extensions = args
        .next()
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let opts = DemoOptions {
        drive: drive.clone(),
        size_limit,
        samples,
        resolve_extensions,
    };

    println!("scanning {drive} ...");
    let started = std::time::Instant::now();

    // Returning the error lets Rust print the whole anyhow chain for us.
    let report = sift_sdk::ntfs::run_demo(&opts)?;

    let elapsed = started.elapsed();

    println!();
    println!("volume");
    println!("  serial            {:#018x}", report.serial);
    println!(
        "  sector/cluster    {} / {} bytes",
        report.bytes_per_sector, report.bytes_per_cluster
    );
    println!("  record size       {} bytes", report.bytes_per_record);
    println!(
        "  MFT               {} bytes ({} bytes covered by the runlist)",
        report.mft_valid_len, report.mft_mapped_bytes
    );

    println!();
    println!("scan");
    println!("  records read      {}", report.records);
    println!("  records in use    {}", report.in_use);
    println!("  read errors       {}", report.read_errors);
    println!("  files             {}", report.files);
    println!("  directories       {}", report.dirs);
    println!("  nameless          {}", report.nameless);
    println!(
        "  eligible (<= {})  {} files, {} total",
        human(size_limit),
        report.eligible_files,
        human(report.eligible_bytes)
    );
    println!("  compressed/encrypted (skipped)  {}", report.unsupported);
    println!("  elapsed           {:.2?}", elapsed);

    if !report.warnings.is_empty() {
        println!();
        println!("warnings");
        for warning in &report.warnings {
            println!("  - {warning}");
        }
    }

    println!();
    println!("content read straight from the runlist");
    if report.samples.is_empty() {
        println!("  (no eligible file found)");
    }

    for sample in &report.samples {
        println!();
        match &sample.path {
            Some(path) => println!("  {path}"),
            None => println!("  <orphaned record>"),
        }
        println!(
            "    size {} | read {} bytes | {}",
            human(sample.size),
            human(sample.bytes_read as u64),
            if sample.resident {
                "resident, from the MFT record"
            } else {
                "non-resident, from the runlist"
            }
        );
        match &sample.error {
            Some(err) => println!("    error: {err}"),
            None => println!("    head: {}", sample.preview),
        }
    }

    Ok(())
}

/// Format a byte count with a binary unit suffix.
#[cfg(windows)]
fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

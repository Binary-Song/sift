//! Unit tests for the record layer.
//!
//! Kept out of `mft.rs` so the module reads as production code end to end.

use super::*;

/// Build a syntactically valid 1 KiB MFT record around the given attributes.
fn record(attributes: &[Vec<u8>], flags: u16, base_entry: u64) -> Vec<u8> {
    let mut buf = vec![0u8; 1024];
    const USA_OFFSET: usize = 0x30;
    let first = 0x38usize;

    buf[0..4].copy_from_slice(b"FILE");
    buf[0x04..0x06].copy_from_slice(&(USA_OFFSET as u16).to_le_bytes());
    buf[0x06..0x08].copy_from_slice(&3u16.to_le_bytes()); // 2 sectors + usa
    buf[0x10..0x12].copy_from_slice(&7u16.to_le_bytes()); // sequence
    buf[0x12..0x14].copy_from_slice(&1u16.to_le_bytes()); // link count
    buf[0x14..0x16].copy_from_slice(&(first as u16).to_le_bytes());
    buf[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
    buf[0x1C..0x20].copy_from_slice(&1024u32.to_le_bytes());
    buf[0x20..0x28].copy_from_slice(&base_entry.to_le_bytes());

    let mut offset = first;
    for attribute in attributes {
        buf[offset..offset + attribute.len()].copy_from_slice(attribute);
        offset += attribute.len();
    }
    buf[offset..offset + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    buf[0x18..0x1C].copy_from_slice(&((offset + 4) as u32).to_le_bytes());

    // Update sequence array: [usn, saved word 0, saved word 1].
    let usn = 0x0005u16;
    buf[USA_OFFSET..USA_OFFSET + 2].copy_from_slice(&usn.to_le_bytes());
    buf[510..512].copy_from_slice(&usn.to_le_bytes());
    buf[1022..1024].copy_from_slice(&usn.to_le_bytes());

    buf
}

/// A resident attribute, padded so the next header stays 8-byte aligned.
fn resident(ty: u32, value: &[u8]) -> Vec<u8> {
    let len = (0x18 + value.len()).div_ceil(8) * 8;
    let mut attr = vec![0u8; len];
    attr[0..4].copy_from_slice(&ty.to_le_bytes());
    attr[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    attr[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
    attr[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
    attr[0x18..0x18 + value.len()].copy_from_slice(value);
    attr
}

fn file_name(parent_entry: u64, name: &str, namespace: u8) -> Vec<u8> {
    let mut value = vec![0u8; 0x42];
    value[0..8].copy_from_slice(&parent_entry.to_le_bytes());
    value[0x40] = name.encode_utf16().count() as u8;
    value[0x41] = namespace;
    for unit in name.encode_utf16() {
        value.extend_from_slice(&unit.to_le_bytes());
    }
    resident(0x30, &value)
}

/// A non-resident `$DATA` with one run: `clusters` clusters at `lcn`.
fn non_resident_data(lcn: u64, clusters: u64, real_size: u64) -> Vec<u8> {
    non_resident_segment(0, lcn, clusters, real_size)
}

/// One segment of a possibly split stream: starts at `start_vcn` and holds
/// `clusters` clusters at `lcn`.
fn non_resident_segment(start_vcn: u64, lcn: u64, clusters: u64, real_size: u64) -> Vec<u8> {
    let mut runlist = vec![0x21u8];
    runlist.push(clusters as u8);
    runlist.extend_from_slice(&(lcn as u16).to_le_bytes());
    runlist.push(0x00);

    let len = (0x40 + runlist.len()).div_ceil(8) * 8;
    let mut attr = vec![0u8; len];
    attr[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    attr[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    attr[8] = 1; // non-resident
    attr[0x10..0x18].copy_from_slice(&start_vcn.to_le_bytes()); // first vcn
    attr[0x18..0x20].copy_from_slice(&(start_vcn + clusters - 1).to_le_bytes()); // last vcn
    attr[0x20..0x22].copy_from_slice(&0x40u16.to_le_bytes()); // runlist offset
    attr[0x28..0x30].copy_from_slice(&(clusters * 4096).to_le_bytes()); // allocated
    attr[0x30..0x38].copy_from_slice(&real_size.to_le_bytes());
    attr[0x38..0x40].copy_from_slice(&real_size.to_le_bytes()); // initialized
    attr[0x40..0x40 + runlist.len()].copy_from_slice(&runlist);
    attr
}

fn parse(buf: Vec<u8>) -> MftEntry {
    MftEntry::from_buffer(buf, 42).expect("record should parse")
}

#[test]
fn folds_resident_stream_into_a_row() {
    let buf = record(
        &[file_name(5, "hello.txt", 1), resident(0x80, b"abc")],
        0x0001,
        0,
    );
    let entry = parse(buf);

    let record = file_record(&entry).expect("row");
    assert_eq!(record.record_number, 42);
    assert_eq!(record.sequence, 7);
    assert_eq!(record.name, "hello.txt");
    assert_eq!(parent_of(&entry), Some(5));
    assert!(!record.is_dir);
    assert_eq!(record.size, 3);
    assert_eq!(record.resident_data.as_deref(), Some(&b"abc"[..]));
}

#[test]
fn folds_non_resident_stream_into_extents() {
    let buf = record(
        &[
            file_name(5, "big.bin", 1),
            non_resident_data(3, 24, 24 * 4096),
        ],
        0x0001,
        0,
    );
    let entry = parse(buf);

    let record = file_record(&entry).expect("row");
    assert_eq!(entry.valid_fixup, Some(true));
    assert_eq!(record.size, 24 * 4096);
    assert_eq!(
        record.runs,
        vec![Run {
            vcn: 0,
            lcn: 3,
            clusters: 24
        }]
    );
    assert!(record.resident_data.is_none());
}

#[test]
fn skips_deleted_and_extension_records() {
    let deleted = record(&[file_name(5, "gone.txt", 1)], 0x0000, 0);
    assert!(file_record(&parse(deleted)).is_none());

    let extension = record(&[file_name(5, "part.txt", 1)], 0x0001, 9);
    assert!(file_record(&parse(extension)).is_none());
}

#[test]
fn merges_names_from_extension_records() {
    let base = record(&[file_name(5, "one.txt", 1)], 0x0001, 0);
    let extension = record(&[file_name(5, "two.txt", 1)], 0x0001, 42);

    let mut record = file_record(&parse(base)).expect("row");
    record.merge_names(&parse(extension));
    assert_eq!(record.name, "one.txt");
    assert_eq!(record.other_names, vec!["two.txt".to_string()]);
    assert_eq!(
        record.names().collect::<Vec<_>>(),
        vec!["one.txt", "two.txt"]
    );
}

#[test]
fn skips_dos_namespace_aliases() {
    let buf = record(
        &[
            file_name(5, "PROGRA~1", 2),
            file_name(5, "Program Files", 1),
        ],
        0x0001,
        0,
    );
    let record = file_record(&parse(buf)).expect("row");
    assert_eq!(record.name, "Program Files");
    assert!(record.other_names.is_empty());
}

#[test]
fn sparse_holes_advance_vcn_but_produce_no_extent() {
    let data_runs = vec![
        DataRun {
            lcn_offset: 32,
            lcn_length: 8,
            run_type: RunType::Standard,
        },
        DataRun {
            lcn_offset: 0,
            lcn_length: 5,
            run_type: RunType::Sparse,
        },
        DataRun {
            lcn_offset: 16,
            lcn_length: 16,
            run_type: RunType::Standard,
        },
    ];

    assert_eq!(
        runs_with_base(&data_runs, 0),
        vec![
            Run {
                vcn: 0,
                lcn: 32,
                clusters: 8
            },
            Run {
                vcn: 13,
                lcn: 16,
                clusters: 16
            },
        ]
    );
}

#[test]
fn continuation_segment_starts_at_its_vcn() {
    let data_runs = vec![DataRun {
        lcn_offset: 500,
        lcn_length: 50,
        run_type: RunType::Standard,
    }];

    assert_eq!(
        runs_with_base(&data_runs, 100),
        vec![Run {
            vcn: 100,
            lcn: 500,
            clusters: 50
        }]
    );
}

#[test]
fn split_stream_segments_are_merged_in_vcn_order() {
    // The continuation is written *before* the first segment, so the order
    // has to come from vnc_first rather than from attribute order.
    let buf = record(
        &[
            file_name(5, "split.bin", 1),
            non_resident_segment(100, 500, 50, 150 * 4096),
            non_resident_segment(0, 900, 100, 150 * 4096),
        ],
        0x0001,
        0,
    );
    let entry = parse(buf);

    let expected = vec![
        Run {
            vcn: 0,
            lcn: 900,
            clusters: 100,
        },
        Run {
            vcn: 100,
            lcn: 500,
            clusters: 50,
        },
    ];

    assert_eq!(file_record(&entry).expect("row").runs, expected);
    assert_eq!(runs_from(&entry), expected);
}

#[test]
fn split_stream_keeps_every_segment() {
    // Three segments out of order: dropping any of them would truncate reads.
    let buf = record(
        &[
            file_name(5, "three.bin", 1),
            non_resident_segment(200, 30, 10, 310 * 4096),
            non_resident_segment(0, 10, 100, 310 * 4096),
            non_resident_segment(100, 20, 100, 310 * 4096),
        ],
        0x0001,
        0,
    );

    let runs = file_record(&parse(buf)).expect("row").runs;
    assert_eq!(
        runs,
        vec![
            Run {
                vcn: 0,
                lcn: 10,
                clusters: 100
            },
            Run {
                vcn: 100,
                lcn: 20,
                clusters: 100
            },
            Run {
                vcn: 200,
                lcn: 30,
                clusters: 10
            },
        ]
    );
    // Contiguous, so a read of the whole stream touches every cluster.
    assert_eq!(runs.first().unwrap().vcn, 0);
    assert_eq!(
        runs.last().unwrap().vcn + runs.last().unwrap().clusters,
        210
    );
}

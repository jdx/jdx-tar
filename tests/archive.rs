use jdx_tar::{Archive, Builder, SparseSegment};
#[cfg(all(unix, feature = "unpack"))]
use jdx_tar::{EntryType, SkipReason};
#[cfg(feature = "unpack")]
use jdx_tar::{EntryUnpacker, UnpackOptions};
#[cfg(all(unix, feature = "unpack"))]
use std::cell::RefCell;
use std::io::{Cursor, Read};
#[cfg(all(unix, feature = "unpack"))]
use std::path::PathBuf;
#[cfg(all(unix, feature = "unpack"))]
use std::rc::Rc;

fn octal(field: &mut [u8], value: u64) {
    field.fill(0);
    let text = format!("{:0width$o}", value, width = field.len() - 1);
    field[..text.len()].copy_from_slice(text.as_bytes());
}

fn header(name: &str, size: u64, kind: u8) -> [u8; 512] {
    let mut block = [0_u8; 512];
    block[..name.len()].copy_from_slice(name.as_bytes());
    octal(&mut block[100..108], 0o644);
    octal(&mut block[108..116], 0);
    octal(&mut block[116..124], 0);
    octal(&mut block[124..136], size);
    octal(&mut block[136..148], 1_700_000_000);
    block[148..156].fill(b' ');
    block[156] = kind;
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    let checksum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
    let sum = format!("{checksum:06o}\0 ");
    block[148..156].copy_from_slice(sum.as_bytes());
    block
}

fn finish_header(block: &mut [u8; 512]) {
    block[148..156].fill(b' ');
    let checksum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
    let sum = format!("{checksum:06o}\0 ");
    block[148..156].copy_from_slice(sum.as_bytes());
}

#[cfg(feature = "unpack")]
fn link_header(name: &str, target: &str, kind: u8) -> [u8; 512] {
    let mut block = header(name, 0, kind);
    block[157..157 + target.len()].copy_from_slice(target.as_bytes());
    finish_header(&mut block);
    block
}

#[allow(clippy::large_types_passed_by_value)]
fn append_entry(tar: &mut Vec<u8>, block: [u8; 512], data: &[u8]) {
    tar.extend_from_slice(&block);
    tar.extend_from_slice(data);
    tar.resize(tar.len().div_ceil(512) * 512, 0);
}

fn pax_record(key: &str, value: &str) -> String {
    let body = format!(" {key}={value}\n");
    let mut length = body.len() + 1;
    loop {
        let record = format!("{length}{body}");
        if record.len() == length {
            return record;
        }
        length = record.len();
    }
}

fn pax_header(records: &[(&str, &str)]) -> (Vec<u8>, [u8; 512]) {
    let data = records
        .iter()
        .map(|(key, value)| pax_record(key, value))
        .collect::<String>()
        .into_bytes();
    let block = header("PaxHeaders/test", data.len() as u64, b'x');
    (data, block)
}

fn terminate(tar: &mut Vec<u8>) {
    tar.resize(tar.len() + 1024, 0);
}

#[test]
fn reads_dense_and_pax_path() {
    let mut tar = Vec::new();
    let (pax, pax_block) = pax_header(&[("path", "deep/δ/file.txt")]);
    append_entry(&mut tar, pax_block, &pax);
    append_entry(&mut tar, header("ignored", 5, b'0'), b"hello");
    terminate(&mut tar);

    let mut archive = Archive::new(Cursor::new(tar));
    let mut entries = archive.entries().unwrap();
    let mut entry = entries.next().unwrap().unwrap();
    assert_eq!(entry.path().unwrap().to_string_lossy(), "deep/δ/file.txt");
    let mut body = String::new();
    entry.read_to_string(&mut body).unwrap();
    assert_eq!(body, "hello");
    assert!(entries.next().is_none());
}

// Maven's plexus-archiver writes `ustar\0` with a `\0\0` version, which
// GNU tar and libarchive read as ustar.
fn with_identity(mut block: [u8; 512], identity: [u8; 8]) -> [u8; 512] {
    block[257..265].copy_from_slice(&identity);
    finish_header(&mut block);
    block
}

fn read_paths(tar: Vec<u8>) -> Vec<(String, Option<String>)> {
    let mut archive = Archive::new(Cursor::new(tar));
    archive
        .entries()
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.path().unwrap().to_string_lossy().into_owned(),
                entry
                    .header()
                    .link_name()
                    .map(|link| link.to_string_lossy().into_owned()),
            )
        })
        .collect()
}

#[test]
fn reads_extensions_and_prefix_regardless_of_ustar_version() {
    let long = format!("tool/{}/{}/file.txt", "a".repeat(60), "b".repeat(60));
    let long_target = format!("{}/{}/target.txt", "c".repeat(60), "d".repeat(60));

    for identity in [*b"ustar\0\0\0", *b"ustar\0  ", *b"ustar\0 \0", *b"ustar   "] {
        let mut tar = Vec::new();

        let name = format!("{long}\0");
        append_entry(
            &mut tar,
            with_identity(header("././@LongLink", name.len() as u64, b'L'), identity),
            name.as_bytes(),
        );
        let target = format!("{long_target}\0");
        append_entry(
            &mut tar,
            with_identity(header("././@LongLink", target.len() as u64, b'K'), identity),
            target.as_bytes(),
        );
        let mut link = header(&long[..100], 0, b'2');
        link[157..257].copy_from_slice(&long_target.as_bytes()[..100]);
        append_entry(&mut tar, with_identity(link, identity), &[]);

        if identity.starts_with(b"ustar\0") {
            let (pax, pax_block) = pax_header(&[("path", "pax/long/path.txt")]);
            append_entry(&mut tar, with_identity(pax_block, identity), &pax);
            append_entry(
                &mut tar,
                with_identity(header("ignored", 0, b'0'), identity),
                &[],
            );

            let mut prefixed = header("file.txt", 0, b'0');
            prefixed[345..356].copy_from_slice(b"prefix/path");
            append_entry(&mut tar, with_identity(prefixed, identity), &[]);
        }

        terminate(&mut tar);

        let mut expected = vec![(long.clone(), Some(long_target.clone()))];
        if identity.starts_with(b"ustar\0") {
            expected.push(("pax/long/path.txt".into(), None));
            expected.push(("prefix/path/file.txt".into(), None));
        }

        assert_eq!(read_paths(tar), expected, "identity {identity:?}");
    }
}

#[test]
fn empty_pax_numeric_records_delete_the_field() {
    let mut tar = Vec::new();
    let global = [("uid", "1000"), ("gid", "1000"), ("mtime", "5")]
        .iter()
        .map(|(key, value)| pax_record(key, value))
        .collect::<String>()
        .into_bytes();
    append_entry(
        &mut tar,
        header("PaxHeaders/global", global.len() as u64, b'g'),
        &global,
    );
    let (local, local_block) = pax_header(&[("uid", ""), ("mtime", "")]);
    append_entry(&mut tar, local_block, &local);
    append_entry(&mut tar, header("a.txt", 5, b'0'), b"hello");
    append_entry(&mut tar, header("b.txt", 5, b'0'), b"world");
    let (tombstone, tombstone_block) = pax_header(&[("gid", "")]);
    append_entry(&mut tar, tombstone_block, &tombstone);
    append_entry(&mut tar, header("c.txt", 5, b'0'), b"again");
    terminate(&mut tar);

    let mut archive = Archive::new(Cursor::new(tar));
    let mut entries = archive.entries().unwrap();
    // The local tombstones delete the field instead of restoring the ustar
    // value or falling back to the global one; gid keeps its global value.
    let a = entries.next().unwrap().unwrap();
    assert_eq!(a.header().uid(), 0);
    assert!(!a.header().has_mtime());
    assert_eq!(a.header().mtime(), 0);
    assert_eq!(a.header().gid(), 1000);
    drop(a);
    let b = entries.next().unwrap().unwrap();
    assert_eq!(b.header().uid(), 1000);
    assert!(b.header().has_mtime());
    assert_eq!(b.header().mtime(), 5);
    drop(b);
    let c = entries.next().unwrap().unwrap();
    assert_eq!(c.header().gid(), 0);
}

#[cfg(feature = "unpack")]
#[test]
fn global_pax_mtime_tombstone_persists_and_extraction_skips_the_time() {
    let mut tar = Vec::new();
    let global = pax_record("mtime", "").into_bytes();
    append_entry(
        &mut tar,
        header("PaxHeaders/global", global.len() as u64, b'g'),
        &global,
    );
    append_entry(&mut tar, header("a.txt", 5, b'0'), b"hello");
    terminate(&mut tar);

    let dir = tempfile::tempdir().unwrap();
    Archive::new(Cursor::new(tar))
        .unpack(dir.path(), &mut UnpackOptions::default())
        .unwrap();
    let modified = std::fs::metadata(dir.path().join("a.txt"))
        .unwrap()
        .modified()
        .unwrap();
    // The ustar header says 2023-11-14; a deleted mtime must not restore it.
    assert!(modified.elapsed().unwrap().as_secs() < 3600);
}

#[test]
fn builder_rejects_a_header_without_mtime() {
    let mut tar = Vec::new();
    let (pax, pax_block) = pax_header(&[("mtime", "")]);
    append_entry(&mut tar, pax_block, &pax);
    append_entry(&mut tar, header("a.txt", 5, b'0'), b"hello");
    terminate(&mut tar);

    let mut archive = Archive::new(Cursor::new(tar));
    let mut entries = archive.entries().unwrap();
    let entry = entries.next().unwrap().unwrap();
    let mut copy = entry.header().clone();
    assert!(!copy.has_mtime());

    let mut out = Vec::new();
    let mut builder = Builder::new(&mut out);
    let err = builder
        .append_data(&mut copy, "a.txt", &b"hello"[..])
        .unwrap_err();
    assert!(err.to_string().contains("set_mtime"), "{err}");
    copy.set_mtime(7);
    assert!(copy.has_mtime());
    builder
        .append_data(&mut copy, "a.txt", &b"hello"[..])
        .unwrap();
}

#[test]
fn pax_size_deletion_is_rejected() {
    let mut tar = Vec::new();
    let (pax, pax_block) = pax_header(&[("size", "")]);
    append_entry(&mut tar, pax_block, &pax);
    append_entry(&mut tar, header("a.txt", 5, b'0'), b"hello");
    terminate(&mut tar);

    let mut archive = Archive::new(Cursor::new(tar));
    let mut entries = archive.entries().unwrap();
    assert!(entries.next().unwrap().is_err());
}

#[cfg(feature = "unpack")]
#[test]
fn securely_unpacks_selected_entries() {
    let mut tar = Vec::new();
    append_entry(&mut tar, header("root/whiteout", 3, b'0'), b"old");
    append_entry(&mut tar, header("root/tool", 5, b'0'), b"hello");
    terminate(&mut tar);

    let temp = tempfile::tempdir().unwrap();
    let mut archive = Archive::new(Cursor::new(tar));
    let mut entries = archive.entries().unwrap();

    let skipped = entries.next().unwrap().unwrap();
    assert_eq!(
        skipped.path().unwrap().as_ref(),
        std::path::Path::new("root/whiteout")
    );

    let mut tool = entries.next().unwrap().unwrap();
    let mut options = UnpackOptions::default();
    options.strip_components = 1;
    let mut unpacker = EntryUnpacker::new(temp.path(), &mut options).unwrap();
    let summary = unpacker.unpack(&mut tool).unwrap();
    unpacker.finish().unwrap();
    assert_eq!(summary.files, 1);
    assert_eq!(std::fs::read(temp.path().join("tool")).unwrap(), b"hello");
    assert!(!temp.path().join("whiteout").exists());
}

#[cfg(feature = "unpack")]
#[test]
fn entry_unpack_handles_sparse_data_and_rejects_traversal() {
    let mut sparse = Vec::new();
    let (pax, pax_block) = pax_header(&[
        ("GNU.sparse.major", "0"),
        ("GNU.sparse.minor", "1"),
        ("GNU.sparse.size", "12"),
        ("GNU.sparse.map", "1,2,9,1"),
    ]);
    append_entry(&mut sparse, pax_block, &pax);
    append_entry(&mut sparse, header("root/sparse", 3, b'0'), b"abc");
    terminate(&mut sparse);

    let temp = tempfile::tempdir().unwrap();
    let mut archive = Archive::new(Cursor::new(sparse));
    let mut entry = archive.entries().unwrap().next().unwrap().unwrap();
    let mut options = UnpackOptions::default();
    let mut unpacker = EntryUnpacker::new(temp.path(), &mut options).unwrap();
    let summary = unpacker.unpack(&mut entry).unwrap();
    unpacker.finish().unwrap();
    assert_eq!(summary.files, 1);
    assert_eq!(summary.sparse_files, 1);
    assert_eq!(
        std::fs::read(temp.path().join("root/sparse")).unwrap(),
        b"\0ab\0\0\0\0\0\0c\0\0"
    );

    let mut traversal = Vec::new();
    append_entry(&mut traversal, header("../outside", 1, b'0'), b"x");
    terminate(&mut traversal);
    let mut archive = Archive::new(Cursor::new(traversal));
    let mut entry = archive.entries().unwrap().next().unwrap().unwrap();
    let mut options = UnpackOptions::default();
    let mut unpacker = EntryUnpacker::new(temp.path(), &mut options).unwrap();
    assert!(unpacker.unpack(&mut entry).is_err());
}

#[cfg(all(unix, feature = "unpack"))]
#[test]
fn entry_unpack_rejects_symlinked_parent() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), temp.path().join("link")).unwrap();

    let mut tar = Vec::new();
    append_entry(&mut tar, header("link/escape", 1, b'0'), b"x");
    terminate(&mut tar);
    let mut archive = Archive::new(Cursor::new(tar));
    let mut entry = archive.entries().unwrap().next().unwrap().unwrap();
    let mut options = UnpackOptions::default();
    let mut unpacker = EntryUnpacker::new(temp.path(), &mut options).unwrap();
    assert!(unpacker.unpack(&mut entry).is_err());
    assert!(!outside.path().join("escape").exists());
}

#[cfg(feature = "unpack")]
#[test]
fn entry_unpacker_defers_directory_metadata_until_finish() {
    let mut tar = Vec::new();
    append_entry(&mut tar, header("dir/", 0, b'5'), b"");
    append_entry(&mut tar, header("dir/file", 1, b'0'), b"x");
    terminate(&mut tar);

    let temp = tempfile::tempdir().unwrap();
    let mut archive = Archive::new(Cursor::new(tar));
    let mut entries = archive.entries().unwrap();
    let mut options = UnpackOptions::default();
    let mut unpacker = EntryUnpacker::new(temp.path(), &mut options).unwrap();
    unpacker
        .unpack(&mut entries.next().unwrap().unwrap())
        .unwrap();
    unpacker
        .unpack(&mut entries.next().unwrap().unwrap())
        .unwrap();
    unpacker.finish().unwrap();

    let modified = std::fs::metadata(temp.path().join("dir"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(modified, 1_700_000_000);
}

#[test]
fn reads_pax_sparse_1_0_as_logical_content() {
    let mut tar = Vec::new();
    let (pax, pax_block) = pax_header(&[
        ("GNU.sparse.major", "1"),
        ("GNU.sparse.minor", "0"),
        ("GNU.sparse.name", "root/sparse.bin"),
        ("GNU.sparse.realsize", "20"),
        // Go's archive/tar writes the logical size here while retaining the
        // packed size in the following tar header.
        ("size", "20"),
    ]);
    append_entry(&mut tar, pax_block, &pax);
    let map = b"2\n2\n3\n15\n2\n";
    let mut physical = map.to_vec();
    physical.resize(512, 0);
    physical.extend_from_slice(b"abcXY");
    append_entry(
        &mut tar,
        header("GNUSparseFile.1/sparse.bin", physical.len() as u64, b'0'),
        &physical,
    );
    terminate(&mut tar);

    let mut archive = Archive::new(Cursor::new(tar));
    let mut entries = archive.entries().unwrap();
    let mut entry = entries.next().unwrap().unwrap();
    assert_eq!(entry.path().unwrap().to_string_lossy(), "root/sparse.bin");
    assert_eq!(entry.size(), 20);
    assert_eq!(
        entry.sparse_map().unwrap(),
        [
            SparseSegment { offset: 2, len: 3 },
            SparseSegment { offset: 15, len: 2 }
        ]
    );
    let mut body = Vec::new();
    entry.read_to_end(&mut body).unwrap();
    assert_eq!(&body[2..5], b"abc");
    assert_eq!(&body[15..17], b"XY");
    assert!(
        body[..2]
            .iter()
            .chain(&body[5..15])
            .chain(&body[17..])
            .all(|b| *b == 0)
    );
}

#[test]
fn reads_pax_sparse_0_0_and_0_1() {
    for records in [
        vec![
            ("GNU.sparse.major", "0"),
            ("GNU.sparse.minor", "0"),
            ("GNU.sparse.size", "12"),
            ("GNU.sparse.numblocks", "2"),
            ("GNU.sparse.offset", "1"),
            ("GNU.sparse.numbytes", "2"),
            ("GNU.sparse.offset", "9"),
            ("GNU.sparse.numbytes", "1"),
        ],
        vec![
            ("GNU.sparse.major", "0"),
            ("GNU.sparse.minor", "1"),
            ("GNU.sparse.size", "12"),
            ("GNU.sparse.map", "1,2,9,1"),
        ],
    ] {
        let mut tar = Vec::new();
        let (pax, pax_block) = pax_header(&records);
        append_entry(&mut tar, pax_block, &pax);
        append_entry(&mut tar, header("sparse", 3, b'0'), b"abc");
        terminate(&mut tar);
        let mut archive = Archive::new(Cursor::new(tar));
        let mut entries = archive.entries().unwrap();
        let mut entry = entries.next().unwrap().unwrap();
        let mut body = Vec::new();
        entry.read_to_end(&mut body).unwrap();
        assert_eq!(body.len(), 12);
        assert_eq!(&body[1..3], b"ab");
        assert_eq!(body[9], b'c');
    }
}

#[test]
fn reads_old_gnu_sparse() {
    let mut tar = Vec::new();
    let mut block = header("old-sparse", 3, b'S');
    block[257..265].copy_from_slice(b"ustar  \0");
    octal(&mut block[386..398], 2);
    octal(&mut block[398..410], 2);
    octal(&mut block[410..422], 10);
    octal(&mut block[422..434], 1);
    octal(&mut block[483..495], 16);
    finish_header(&mut block);
    append_entry(&mut tar, block, b"abc");
    terminate(&mut tar);
    let mut archive = Archive::new(Cursor::new(tar));
    let mut entries = archive.entries().unwrap();
    let mut entry = entries.next().unwrap().unwrap();
    let mut body = Vec::new();
    entry.read_to_end(&mut body).unwrap();
    assert_eq!(&body[2..4], b"ab");
    assert_eq!(body[10], b'c');
    assert_eq!(body.len(), 16);
}

#[cfg(feature = "unpack")]
#[test]
fn secure_unpack_strips_after_sparse_name_resolution() {
    let mut tar = Vec::new();
    let (pax, pax_block) = pax_header(&[
        ("GNU.sparse.major", "1"),
        ("GNU.sparse.minor", "0"),
        ("GNU.sparse.name", "one/two/file"),
        ("GNU.sparse.realsize", "4"),
    ]);
    append_entry(&mut tar, pax_block, &pax);
    let mut physical = b"0\n".to_vec();
    physical.resize(512, 0);
    append_entry(&mut tar, header("mangled", 512, b'0'), &physical);
    terminate(&mut tar);
    let temp = tempfile::tempdir().unwrap();
    let mut options = UnpackOptions::default();
    options.strip_components = 2;
    let summary = Archive::new(Cursor::new(tar))
        .unpack(temp.path(), &mut options)
        .unwrap();
    assert_eq!(summary.sparse_files, 1);
    assert_eq!(
        std::fs::metadata(temp.path().join("file")).unwrap().len(),
        4
    );
}

#[cfg(all(unix, feature = "unpack"))]
#[test]
fn unpack_reports_callbacks_and_complete_summary() {
    let mut tar = Vec::new();
    append_entry(&mut tar, header("root/dir/", 0, b'5'), b"");
    let dense = vec![b'x'; 70 * 1024];
    append_entry(
        &mut tar,
        header("root/dir/dense", dense.len() as u64, b'0'),
        &dense,
    );

    let (pax, pax_block) = pax_header(&[
        ("GNU.sparse.major", "0"),
        ("GNU.sparse.minor", "1"),
        ("GNU.sparse.size", "12"),
        ("GNU.sparse.map", "1,2,9,1"),
    ]);
    append_entry(&mut tar, pax_block, &pax);
    append_entry(&mut tar, header("root/sparse", 3, b'0'), b"abc");
    append_entry(&mut tar, link_header("root/link", "dir/dense", b'2'), b"");
    append_entry(
        &mut tar,
        link_header("root/hard", "root/dir/dense", b'1'),
        b"",
    );
    append_entry(&mut tar, header("root/device", 0, b'3'), b"");
    append_entry(&mut tar, header("stripped", 0, b'0'), b"");
    terminate(&mut tar);
    let archive_len = tar.len() as u64;

    let progress = Rc::new(RefCell::new(Vec::new()));
    let entries = Rc::new(RefCell::new(Vec::new()));
    let mut options = UnpackOptions::default();
    options.strip_components = 1;
    options.on_progress = Some(Box::new({
        let progress = Rc::clone(&progress);
        move |update| progress.borrow_mut().push(update.bytes_read)
    }));
    options.on_entry = Some(Box::new({
        let entries = Rc::clone(&entries);
        move |entry| {
            entries.borrow_mut().push((
                entry.path.clone(),
                entry.entry_type,
                entry.size,
                entry.sparse,
            ));
        }
    }));

    let temp = tempfile::tempdir().unwrap();
    let summary = Archive::new(Cursor::new(tar))
        .unpack(temp.path(), &mut options)
        .unwrap();

    assert_eq!(summary.files, 2);
    assert_eq!(summary.dirs, 1);
    assert_eq!(summary.symlinks, 1);
    assert_eq!(summary.hardlinks, 1);
    assert_eq!(summary.sparse_files, 1);
    assert_eq!(
        summary
            .skipped
            .iter()
            .map(|entry| (&entry.path, &entry.reason))
            .collect::<Vec<_>>(),
        [
            (&PathBuf::from("root/device"), &SkipReason::UnsupportedType),
            (&PathBuf::from("stripped"), &SkipReason::Stripped),
        ]
    );

    let entries = entries.borrow();
    assert_eq!(entries.len(), 7);
    assert_eq!(
        entries[0],
        (PathBuf::from("root/dir"), EntryType::Directory, 0, false)
    );
    assert_eq!(entries[1].0, PathBuf::from("root/dir/dense"));
    assert_eq!(entries[1].2, dense.len() as u64);
    assert_eq!(
        entries[2],
        (PathBuf::from("root/sparse"), EntryType::File, 12, true)
    );
    assert_eq!(entries[6].0, PathBuf::from("stripped"));

    let progress = progress.borrow();
    assert!(!progress.is_empty());
    assert!(progress.windows(2).all(|pair| pair[0] <= pair[1]));
    assert_eq!(progress.last(), Some(&archive_len));
    assert!(progress.iter().any(|bytes| *bytes >= 64 * 1024));
}

#[test]
fn rejects_checksum_mismatch() {
    let mut corrupt = header("file", 0, b'0').to_vec();
    corrupt[0] ^= 1;
    corrupt.resize(1536, 0);
    let mut archive = Archive::new(Cursor::new(corrupt));
    assert!(archive.entries().unwrap().next().unwrap().is_err());
}

#[cfg(feature = "unpack")]
#[test]
fn rejects_traversal_and_symlink_escape() {
    let mut traversal = Vec::new();
    append_entry(&mut traversal, header("../outside", 1, b'0'), b"x");
    terminate(&mut traversal);
    let temp = tempfile::tempdir().unwrap();
    assert!(
        Archive::new(Cursor::new(traversal))
            .unpack(temp.path(), &mut UnpackOptions::default())
            .is_err()
    );

    let mut links = Vec::new();
    let mut symlink = header("link", 0, b'2');
    symlink[157..160].copy_from_slice(b"../");
    finish_header(&mut symlink);
    append_entry(&mut links, symlink, b"");
    append_entry(&mut links, header("link/pwn", 1, b'0'), b"x");
    terminate(&mut links);
    assert!(
        Archive::new(Cursor::new(links))
            .unpack(temp.path(), &mut UnpackOptions::default())
            .is_err()
    );
}

#[cfg(feature = "unpack")]
#[test]
fn rejects_absolute_paths() {
    let temp = tempfile::tempdir().unwrap();
    let mut absolute = Vec::new();
    append_entry(&mut absolute, header("/outside", 1, b'0'), b"x");
    terminate(&mut absolute);
    assert!(
        Archive::new(Cursor::new(absolute))
            .unpack(temp.path(), &mut UnpackOptions::default())
            .is_err()
    );
}

#[test]
fn rejects_oversized_truncated_and_invalid_sparse_inputs() {
    let mut oversized_metadata = header("PaxHeaders/huge", 1024 * 1024 + 1, b'x').to_vec();
    oversized_metadata.resize(1536, 0);
    let mut archive = Archive::new(Cursor::new(oversized_metadata));
    assert!(archive.entries().unwrap().next().unwrap().is_err());

    let mut invalid_sparse = Vec::new();
    let (pax, pax_block) = pax_header(&[("GNU.sparse.size", "5"), ("GNU.sparse.map", "4,2")]);
    append_entry(&mut invalid_sparse, pax_block, &pax);
    append_entry(&mut invalid_sparse, header("sparse", 2, b'0'), b"xx");
    terminate(&mut invalid_sparse);
    let mut archive = Archive::new(Cursor::new(invalid_sparse));
    assert!(archive.entries().unwrap().next().unwrap().is_err());

    let mut orphaned_sparse_name = Vec::new();
    let (pax, pax_block) = pax_header(&[("GNU.sparse.name", "alias")]);
    append_entry(&mut orphaned_sparse_name, pax_block, &pax);
    append_entry(&mut orphaned_sparse_name, header("real", 0, b'0'), b"");
    terminate(&mut orphaned_sparse_name);
    let mut archive = Archive::new(Cursor::new(orphaned_sparse_name));
    assert!(archive.entries().unwrap().next().unwrap().is_err());

    let mut truncated = header("file", 5, b'0').to_vec();
    truncated.extend_from_slice(b"hi");
    let mut archive = Archive::new(Cursor::new(truncated));
    let mut entries = archive.entries().unwrap();
    let mut entry = entries.next().unwrap().unwrap();
    let mut body = Vec::new();
    assert!(entry.read_to_end(&mut body).is_err());
}

/// Input that ends right after a file's header fails the skip past it, and
/// the entry still held then reports that failure instead of a clean end.
#[test]
fn an_entry_whose_skip_hit_the_end_of_input_does_not_read_as_complete() {
    let mut archive = Archive::new(Cursor::new(header("file", 5, b'0').to_vec()));
    let mut entries = archive.entries().unwrap();
    let mut entry = entries.next().unwrap().unwrap();
    assert!(entries.next().unwrap().is_err());
    let mut buf = [0_u8; 8];
    assert!(entry.read(&mut buf).is_err());
}

#[cfg(all(unix, feature = "unpack"))]
#[test]
fn unpack_rejects_what_the_path_checks_reject() {
    use jdx_tar::{check_directory_suffixes, checked_hardlink_target, checked_relative_path};

    let cases: [(&str, [u8; 512]); 4] = [
        ("absolute", header("/outside", 0, b'0')),
        ("traversal", header("dir/../../outside", 0, b'0')),
        ("file with directory suffix", header("dir/file/", 0, b'0')),
        (
            "hardlink target traversal",
            link_header("link", "../outside", b'1'),
        ),
    ];
    for (name, block) in cases {
        let mut tar = Vec::new();
        append_entry(&mut tar, block, b"");
        terminate(&mut tar);

        let mut archive = Archive::new(Cursor::new(tar.clone()));
        let entry = archive.entries().unwrap().next().unwrap().unwrap();
        let path = entry.path().unwrap();
        let link = entry.header().link_name();
        let pure = check_directory_suffixes(&path, entry.entry_type(), link.as_deref())
            .and_then(|()| checked_relative_path(&path, 0))
            .and_then(|_| match &link {
                Some(target) if entry.entry_type() == EntryType::Hardlink => {
                    checked_hardlink_target(target, 0).map(drop)
                }
                _ => Ok(()),
            });
        assert!(pure.is_err(), "{name} passed the path checks");

        // `InvalidData` tells a path rejected by the checks apart from, say,
        // a hard-link source that is missing (`NotFound`).
        let temp = tempfile::tempdir().unwrap();
        let err = Archive::new(Cursor::new(tar))
            .unpack(temp.path(), &mut UnpackOptions::default())
            .expect_err(name);
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{name}: {err}");
    }
}

#[cfg(all(windows, feature = "unpack"))]
#[test]
fn hardlink_through_a_drive_like_directory_is_refused() {
    // Pushing `C:foo` onto the destination would replace it, so the checks on
    // the target's parents would look somewhere else. The file itself is at
    // `a/file`, so the error can only come from the link.
    let mut tar = Vec::new();
    append_entry(&mut tar, header("a/file", 1, b'0'), b"x");
    append_entry(&mut tar, link_header("link", "a/C:foo/file", b'1'), b"");
    terminate(&mut tar);
    let temp = tempfile::tempdir().unwrap();
    let err = Archive::new(Cursor::new(tar))
        .unpack(temp.path(), &mut UnpackOptions::default())
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    assert!(!temp.path().join("link").exists());
}

/// Off Windows, `C:foo` is an ordinary directory name, and a hardlink
/// through it works.
#[cfg(all(unix, feature = "unpack"))]
#[test]
fn hardlink_through_a_drive_like_directory_works_off_windows() {
    let mut tar = Vec::new();
    append_entry(&mut tar, header("a/C:foo/file", 1, b'0'), b"x");
    append_entry(&mut tar, link_header("link", "a/C:foo/file", b'1'), b"");
    terminate(&mut tar);
    let temp = tempfile::tempdir().unwrap();
    Archive::new(Cursor::new(tar))
        .unpack(temp.path(), &mut UnpackOptions::default())
        .unwrap();
    assert_eq!(std::fs::read(temp.path().join("link")).unwrap(), b"x");
}

/// Fails the first read that starts at byte `at`, consuming nothing.
struct FailOnceAt {
    inner: Cursor<Vec<u8>>,
    at: u64,
    failed: bool,
}

impl FailOnceAt {
    fn new(tar: Vec<u8>, at: u64) -> Self {
        Self {
            inner: Cursor::new(tar),
            at,
            failed: false,
        }
    }
}

impl Read for FailOnceAt {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.failed && self.inner.position() == self.at {
            self.failed = true;
            return Err(std::io::Error::other("injected read failure"));
        }
        self.inner.read(buf)
    }
}

/// A PAX sparse 0.1 entry of `size` bytes storing `stored` at the offsets in
/// `map`, followed by the end-of-archive marker. Its data starts at 1536.
fn sparse_archive(name: &str, size: &str, map: &str, stored: &[u8]) -> Vec<u8> {
    let mut tar = Vec::new();
    let (pax, pax_block) = pax_header(&[
        ("GNU.sparse.major", "0"),
        ("GNU.sparse.minor", "1"),
        ("GNU.sparse.size", size),
        ("GNU.sparse.map", map),
    ]);
    append_entry(&mut tar, pax_block, &pax);
    append_entry(&mut tar, header(name, stored.len() as u64, b'0'), stored);
    terminate(&mut tar);
    tar
}

#[cfg(feature = "unpack")]
#[test]
fn failed_sparse_unpack_keeps_the_leading_hole() {
    let tar = sparse_archive("sparse", "4", "3,1", b"x");
    let mut archive = Archive::new(FailOnceAt::new(tar, 1536));
    let mut entries = archive.entries().unwrap();
    let mut entry = entries.next().unwrap().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let mut options = UnpackOptions::default();
    let mut unpacker = EntryUnpacker::new(temp.path(), &mut options).unwrap();
    let err = unpacker.unpack(&mut entry).unwrap_err();
    assert_eq!(err.to_string(), "injected read failure");
    let mut body = Vec::new();
    entry.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"\0\0\0x");
}

#[test]
fn failed_skip_leaves_the_retained_entry_readable() {
    let mut dense = Vec::new();
    append_entry(&mut dense, header("first", 5, b'0'), b"hello");
    append_entry(&mut dense, header("second", 1, b'0'), b"z");
    terminate(&mut dense);
    let sparse = sparse_archive("sparse", "4", "3,1", b"x");
    for (tar, at, expected) in [(dense, 512, &b"hello"[..]), (sparse, 1536, &b"\0\0\0x"[..])] {
        let mut archive = Archive::new(FailOnceAt::new(tar, at));
        let mut entries = archive.entries().unwrap();
        let mut entry = entries.next().unwrap().unwrap();
        let err = entries.next().unwrap().err().unwrap();
        assert_eq!(err.to_string(), "injected read failure");
        let mut body = Vec::new();
        entry.read_to_end(&mut body).unwrap();
        assert_eq!(body, expected);
    }
}

/// An entry with no stored bytes left (all hole, or empty) is left behind by
/// a skip that consumes nothing; a read of the next header that fails then
/// still invalidates it, as it does after any skip that leaves the entry.
#[test]
fn a_skip_that_leaves_an_entry_without_reading_invalidates_it() {
    let hole = sparse_archive("hole", "1", "1,0", b"");
    let mut archive = Archive::new(FailOnceAt::new(hole, 1536));
    let mut entries = archive.entries().unwrap();
    let mut entry = entries.next().unwrap().unwrap();
    let err = entries.next().unwrap().err().unwrap();
    assert_eq!(err.to_string(), "injected read failure");
    let err = entry.read(&mut [0_u8; 4]).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
}

#[cfg(feature = "unpack")]
#[test]
fn an_empty_entry_left_by_a_failed_skip_is_not_unpacked() {
    let mut empty = Vec::new();
    append_entry(&mut empty, header("empty", 0, b'0'), b"");
    terminate(&mut empty);
    let mut archive = Archive::new(FailOnceAt::new(empty, 512));
    let mut entries = archive.entries().unwrap();
    let mut entry = entries.next().unwrap().unwrap();
    let err = entries.next().unwrap().err().unwrap();
    assert_eq!(err.to_string(), "injected read failure");
    let temp = tempfile::tempdir().unwrap();
    let mut options = UnpackOptions::default();
    let mut unpacker = EntryUnpacker::new(temp.path(), &mut options).unwrap();
    let err = unpacker.unpack(&mut entry).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
    assert!(!temp.path().join("empty").exists());
}

/// An input that the test can append to after reading from it.
#[derive(Clone, Default)]
struct Growing(std::rc::Rc<std::cell::RefCell<(Vec<u8>, usize)>>);

impl Read for Growing {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut state = self.0.borrow_mut();
        let (bytes, position) = &mut *state;
        let n = buf.len().min(bytes.len() - *position);
        buf[..n].copy_from_slice(&bytes[*position..*position + n]);
        *position += n;
        Ok(n)
    }
}

#[test]
fn entries_reads_again_after_an_empty_input_grows() {
    let input = Growing::default();
    let mut archive = Archive::new(input.clone());
    assert!(archive.entries().unwrap().next().is_none());
    let mut tar = Vec::new();
    append_entry(&mut tar, header("late", 4, b'0'), b"late");
    terminate(&mut tar);
    input.0.borrow_mut().0 = tar;
    let mut entries = archive.entries().unwrap();
    let mut entry = entries.next().unwrap().unwrap();
    let mut body = Vec::new();
    entry.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"late");
    drop(entry);
    assert!(entries.next().is_none());
}

/// Counts the reads made of the input.
struct CountReads<R> {
    inner: R,
    reads: std::rc::Rc<std::cell::Cell<usize>>,
}

impl<R: Read> Read for CountReads<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.set(self.reads.get() + 1);
        self.inner.read(buf)
    }
}

#[test]
fn skipping_a_sparse_entry_reads_its_extents_together() {
    // A thousand one-byte extents, which reading must take one at a time but
    // skipping can discard in one read.
    let map = (0..1000)
        .map(|index| format!("{},1", index * 2))
        .collect::<Vec<_>>()
        .join(",");
    let mut tar = sparse_archive("sparse", "2000", &map, &[b'x'; 1000]);
    tar.truncate(tar.len() - 1024);
    append_entry(&mut tar, header("after", 1, b'0'), b"z");
    terminate(&mut tar);
    let reads = std::rc::Rc::default();
    let mut archive = Archive::new(CountReads {
        inner: Cursor::new(tar),
        reads: std::rc::Rc::clone(&reads),
    });
    let mut entries = archive.entries().unwrap();
    let sparse = entries.next().unwrap().unwrap();
    assert_eq!(sparse.sparse_map().unwrap().len(), 1000);
    let before = reads.get();
    let mut after = entries.next().unwrap().unwrap();
    assert!(reads.get() - before < 10, "{} reads", reads.get() - before);
    let mut body = Vec::new();
    after.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"z");
}

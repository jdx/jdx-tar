//! The push reader must report exactly what the pull reader reports, for any
//! way the input is split into chunks, including when the input is cut short.

use flate2::read::GzDecoder;
use jdx_tar::{
    Archive, Builder, EntryMetadata, EntryType, Event, Header, PushArchive, SparseSegment,
};
use std::io::{ErrorKind, Read};
use std::path::Path;

const CHUNK_SIZES: [usize; 7] = [1, 7, 511, 512, 513, 64 * 1024, usize::MAX];

#[derive(Debug, PartialEq)]
struct Record {
    path: Vec<u8>,
    entry_type: EntryType,
    size: u64,
    sparse: Option<Vec<SparseSegment>>,
    pax: Vec<(String, Vec<u8>)>,
    header: String,
    link_name: Option<String>,
    data_len: u64,
    data_hash: u64,
    /// The first bytes of data, which make a mismatch easier to read.
    data_head: Vec<u8>,
}

impl Record {
    fn new(metadata: &EntryMetadata) -> Self {
        Self {
            path: metadata.path_bytes().to_vec(),
            entry_type: metadata.entry_type(),
            size: metadata.size(),
            sparse: metadata.sparse_map().map(<[_]>::to_vec),
            pax: metadata
                .pax_extensions()
                .map(|(key, value)| (key.to_owned(), value.to_vec()))
                .collect(),
            header: format!("{:?}", metadata.header()),
            link_name: metadata
                .header()
                .link_name()
                .map(|link| link.to_string_lossy().into_owned()),
            data_len: 0,
            data_hash: 0xcbf2_9ce4_8422_2325,
            data_head: Vec::new(),
        }
    }

    fn add(&mut self, bytes: &[u8]) {
        self.data_len += bytes.len() as u64;
        let room = 64 - self.data_head.len().min(64);
        self.data_head
            .extend_from_slice(&bytes[..room.min(bytes.len())]);
        // FNV-1a, which gives one result however the data is chunked. Sparse
        // fixtures hold tens of MiB of zeroes, so zero runs, found with a
        // fast slice comparison, are hashed in one step.
        for block in bytes.chunks(ZEROES.len()) {
            if block == &ZEROES[..block.len()] {
                self.data_hash = self
                    .data_hash
                    .wrapping_mul(fnv_prime_pow(block.len() as u64));
            } else {
                for byte in block {
                    self.data_hash = (self.data_hash ^ u64::from(*byte)).wrapping_mul(FNV_PRIME);
                }
            }
        }
    }
}

/// A larger entry ends the comparison: a damaged sparse header can claim
/// an exabyte of holes.
const MAX_ENTRY: u64 = 64 << 20;

fn too_large() -> std::io::Error {
    std::io::Error::other("entry too large to compare")
}

const FNV_PRIME: u64 = 0x0100_0000_01b3;
static ZEROES: [u8; 4096] = [0; 4096];

/// `FNV_PRIME` to the power `exponent`: the FNV-1a step for that many zeroes.
fn fnv_prime_pow(mut exponent: u64) -> u64 {
    let mut base = FNV_PRIME;
    let mut result = 1_u64;
    while exponent != 0 {
        if exponent & 1 == 1 {
            result = result.wrapping_mul(base);
        }
        base = base.wrapping_mul(base);
        exponent >>= 1;
    }
    result
}

#[derive(Debug, PartialEq)]
struct Outcome {
    records: Vec<Record>,
    error: Option<(ErrorKind, String)>,
}

fn failure(records: Vec<Record>, error: &std::io::Error) -> Outcome {
    Outcome {
        records,
        error: Some((error.kind(), error.to_string())),
    }
}

fn pull(bytes: &[u8]) -> Outcome {
    let mut archive = Archive::new(bytes);
    let mut records = Vec::new();
    let mut buf = vec![0_u8; 10_000];
    for item in archive.entries().unwrap() {
        let mut entry = match item {
            Ok(entry) => entry,
            Err(error) => return failure(records, &error),
        };
        let mut record = Record::new(entry.metadata());
        if entry.size() > MAX_ENTRY {
            records.push(record);
            return failure(records, &too_large());
        }
        loop {
            match entry.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => record.add(&buf[..n]),
                Err(error) => {
                    records.push(record);
                    return failure(records, &error);
                }
            }
        }
        records.push(record);
    }
    Outcome {
        records,
        error: None,
    }
}

#[derive(Default)]
struct Collector {
    records: Vec<Record>,
    open: bool,
    ended: bool,
}

impl Collector {
    fn on_event(&mut self, event: Event<'_>) -> std::io::Result<()> {
        assert!(!self.ended, "event after the end: {event:?}");
        match event {
            Event::Entry(metadata) => {
                assert!(!self.open, "entry inside an entry");
                self.records.push(Record::new(metadata));
                if metadata.size() > MAX_ENTRY {
                    return Err(too_large());
                }
                self.open = true;
            }
            Event::Data(bytes) => {
                assert!(self.open, "data outside an entry");
                assert!(!bytes.is_empty(), "empty data event");
                self.records.last_mut().unwrap().add(bytes);
            }
            Event::EntryEnd => {
                assert!(self.open, "entry end outside an entry");
                self.open = false;
            }
            Event::End => {
                assert!(!self.open, "end inside an entry");
                self.ended = true;
            }
            _ => unreachable!("no other events exist"),
        }
        Ok(())
    }
}

fn push(bytes: &[u8], chunk_size: usize) -> Outcome {
    let mut archive = PushArchive::new();
    let mut collector = Collector::default();
    let chunk_size = chunk_size.min(bytes.len()).max(1);
    for chunk in bytes.chunks(chunk_size) {
        if let Err(error) = archive.feed(chunk, |event| collector.on_event(event)) {
            return failure(collector.records, &error);
        }
    }
    if let Err(error) = archive.finish(|event| collector.on_event(event)) {
        return failure(collector.records, &error);
    }
    assert!(collector.ended, "a successful parse reports the end");
    assert!(archive.is_done());
    // Finishing twice, or feeding after the end, reports nothing more.
    archive
        .finish(|event| panic!("event after finish: {event:?}"))
        .unwrap();
    archive
        .feed(&[0; 1024], |event| panic!("event after the end: {event:?}"))
        .unwrap();
    Outcome {
        records: collector.records,
        error: None,
    }
}

fn assert_push_matches_pull(name: &str, bytes: &[u8], chunk_sizes: &[usize]) -> Outcome {
    let expected = pull(bytes);
    for &chunk_size in chunk_sizes {
        let actual = push(bytes, chunk_size);
        assert!(
            actual == expected,
            "{name}: push in {chunk_size}-byte chunks differs from pull\npush: {actual:#?}\npull: {expected:#?}"
        );
    }
    expected
}

/// Every prefix of a small archive. For a larger one, prefixes around each
/// block boundary of its first 16 KiB, where the headers and sparse maps of
/// the test archives are, and a sample of the rest.
fn cut_points(len: usize) -> Vec<usize> {
    if len <= 6 * 1024 {
        return (0..len).collect();
    }
    let mut cuts = Vec::new();
    for block in (0..16 * 1024).step_by(512) {
        cuts.extend([block, block + 1, block + 100, block + 511]);
    }
    for cut in (16 * 1024..len).step_by((len / 32).max(1)) {
        cuts.extend([cut, cut + 1]);
    }
    cuts.retain(|cut| *cut < len);
    cuts
}

fn assert_truncations_match(name: &str, bytes: &[u8]) {
    // Feeding a large archive a byte at a time hundreds of times is slow,
    // and its chunking is covered by the whole-archive comparison.
    let chunk_sizes: &[usize] = if bytes.len() > 256 * 1024 {
        &[4096, usize::MAX]
    } else {
        &[1, 7, 513, usize::MAX]
    };
    for cut in cut_points(bytes.len()) {
        assert_push_matches_pull(&format!("{name} cut at {cut}"), &bytes[..cut], chunk_sizes);
    }
}

fn check(name: &str, bytes: &[u8]) -> Outcome {
    let outcome = assert_push_matches_pull(name, bytes, &CHUNK_SIZES);
    assert_truncations_match(name, bytes);
    outcome
}

// Archive construction, as in tests/archive.rs.

fn octal(field: &mut [u8], value: u64) {
    field.fill(0);
    let text = format!("{:0width$o}", value, width = field.len() - 1);
    field[..text.len()].copy_from_slice(text.as_bytes());
}

fn finish_header(block: &mut [u8; 512]) {
    block[148..156].fill(b' ');
    let checksum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
    let sum = format!("{checksum:06o}\0 ");
    block[148..156].copy_from_slice(sum.as_bytes());
}

fn header(name: &str, size: u64, kind: u8) -> [u8; 512] {
    let mut block = [0_u8; 512];
    block[..name.len()].copy_from_slice(name.as_bytes());
    octal(&mut block[100..108], 0o644);
    octal(&mut block[108..116], 0);
    octal(&mut block[116..124], 0);
    octal(&mut block[124..136], size);
    octal(&mut block[136..148], 1_700_000_000);
    block[156] = kind;
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    finish_header(&mut block);
    block
}

fn link_header(name: &str, target: &str, kind: u8) -> [u8; 512] {
    let mut block = header(name, 0, kind);
    block[157..157 + target.len()].copy_from_slice(target.as_bytes());
    finish_header(&mut block);
    block
}

fn with_identity(mut block: [u8; 512], identity: [u8; 8]) -> [u8; 512] {
    block[257..265].copy_from_slice(&identity);
    finish_header(&mut block);
    block
}

fn append_entry(tar: &mut Vec<u8>, block: &[u8; 512], data: &[u8]) {
    tar.extend_from_slice(block);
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

fn pax_block(kind: u8, records: &[(&str, &str)]) -> (Vec<u8>, [u8; 512]) {
    let data = records
        .iter()
        .map(|(key, value)| pax_record(key, value))
        .collect::<String>()
        .into_bytes();
    let block = header("PaxHeaders/test", data.len() as u64, kind);
    (data, block)
}

fn append_pax(tar: &mut Vec<u8>, kind: u8, records: &[(&str, &str)]) {
    let (data, block) = pax_block(kind, records);
    append_entry(tar, &block, &data);
}

fn terminate(tar: &mut Vec<u8>) {
    tar.resize(tar.len() + 1024, 0);
}

fn archive(build: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut tar = Vec::new();
    build(&mut tar);
    terminate(&mut tar);
    tar
}

fn old_gnu_sparse(
    name: &str,
    inline: &[(u64, u64)],
    extended: bool,
    realsize: u64,
    stored: u64,
) -> [u8; 512] {
    let mut block = header(name, stored, b'S');
    block[257..265].copy_from_slice(b"ustar  \0");
    for (index, (offset, len)) in inline.iter().enumerate() {
        let at = 386 + index * 24;
        octal(&mut block[at..at + 12], *offset);
        octal(&mut block[at + 12..at + 24], *len);
    }
    block[482] = u8::from(extended);
    octal(&mut block[483..495], realsize);
    finish_header(&mut block);
    block
}

fn old_gnu_extension(pairs: &[(u64, u64)], more: bool) -> [u8; 512] {
    let mut block = [0_u8; 512];
    for (index, (offset, len)) in pairs.iter().enumerate() {
        let at = index * 24;
        octal(&mut block[at..at + 12], *offset);
        octal(&mut block[at + 12..at + 24], *len);
    }
    block[504] = u8::from(more);
    block
}

#[allow(clippy::too_many_lines)]
fn corpus() -> Vec<(String, Vec<u8>)> {
    let mut corpus = Vec::new();
    let mut add = |name: &str, tar: Vec<u8>| corpus.push((name.to_owned(), tar));

    add(
        "pax path",
        archive(|tar| {
            append_pax(tar, b'x', &[("path", "deep/δ/file.txt")]);
            append_entry(tar, &header("ignored", 5, b'0'), b"hello");
        }),
    );

    let long = format!("tool/{}/{}/file.txt", "a".repeat(60), "b".repeat(60));
    let long_target = format!("{}/{}/target.txt", "c".repeat(60), "d".repeat(60));
    for identity in [*b"ustar\0\0\0", *b"ustar\0  ", *b"ustar\0 \0", *b"ustar   "] {
        add(
            &format!("long names {identity:?}"),
            archive(|tar| {
                let name = format!("{long}\0");
                append_entry(
                    tar,
                    &with_identity(header("././@LongLink", name.len() as u64, b'L'), identity),
                    name.as_bytes(),
                );
                let target = format!("{long_target}\0");
                append_entry(
                    tar,
                    &with_identity(header("././@LongLink", target.len() as u64, b'K'), identity),
                    target.as_bytes(),
                );
                let mut link = header(&long[..100], 0, b'2');
                link[157..257].copy_from_slice(&long_target.as_bytes()[..100]);
                append_entry(tar, &with_identity(link, identity), &[]);
                if identity.starts_with(b"ustar\0") {
                    let (pax, block) = pax_block(b'x', &[("path", "pax/long/path.txt")]);
                    append_entry(tar, &with_identity(block, identity), &pax);
                    append_entry(
                        tar,
                        &with_identity(header("ignored", 0, b'0'), identity),
                        &[],
                    );
                    let mut prefixed = header("file.txt", 0, b'0');
                    prefixed[345..356].copy_from_slice(b"prefix/path");
                    append_entry(tar, &with_identity(prefixed, identity), &[]);
                }
            }),
        );
    }

    add(
        "global and local pax tombstones",
        archive(|tar| {
            append_pax(
                tar,
                b'g',
                &[
                    ("uid", "1000"),
                    ("gid", "1000"),
                    ("mtime", "5"),
                    ("comment", "hi"),
                ],
            );
            append_pax(tar, b'x', &[("uid", ""), ("mtime", "")]);
            append_entry(tar, &header("a.txt", 5, b'0'), b"hello");
            append_entry(tar, &header("b.txt", 5, b'0'), b"world");
            append_pax(tar, b'g', &[("comment", "")]);
            append_pax(tar, b'x', &[("gid", ""), ("vendor.key", "value")]);
            append_entry(tar, &header("c.txt", 5, b'0'), b"again");
        }),
    );
    add(
        "global mtime tombstone",
        archive(|tar| {
            append_pax(tar, b'g', &[("mtime", "")]);
            append_entry(tar, &header("a.txt", 5, b'0'), b"hello");
        }),
    );
    add(
        "pax size deletion",
        archive(|tar| {
            append_pax(tar, b'x', &[("size", "")]);
            append_entry(tar, &header("a.txt", 5, b'0'), b"hello");
        }),
    );
    add(
        "pax size override",
        archive(|tar| {
            append_pax(
                tar,
                b'x',
                &[("size", "700"), ("mtime", "-1.5"), ("uid", "70000000")],
            );
            append_entry(tar, &header("a.txt", 0, b'0'), &[b'z'; 700]);
        }),
    );
    add(
        "plain files",
        archive(|tar| {
            append_entry(tar, &header("root/whiteout", 3, b'0'), b"old");
            append_entry(tar, &header("root/tool", 5, b'0'), b"hello");
            append_entry(tar, &header("root/empty", 0, b'0'), b"");
            append_entry(tar, &header("root/block", 512, b'0'), &[7; 512]);
            append_entry(tar, &header("root/v7", 3, 0), b"v7!");
            append_entry(tar, &header("root/contiguous", 2, b'7'), b"c7");
        }),
    );
    add(
        "pax sparse 0.1",
        archive(|tar| {
            append_pax(
                tar,
                b'x',
                &[
                    ("GNU.sparse.major", "0"),
                    ("GNU.sparse.minor", "1"),
                    ("GNU.sparse.size", "12"),
                    ("GNU.sparse.map", "1,2,9,1"),
                ],
            );
            append_entry(tar, &header("root/sparse", 3, b'0'), b"abc");
        }),
    );
    add(
        "pax sparse 0.0",
        archive(|tar| {
            append_pax(
                tar,
                b'x',
                &[
                    ("GNU.sparse.major", "0"),
                    ("GNU.sparse.minor", "0"),
                    ("GNU.sparse.size", "12"),
                    ("GNU.sparse.numblocks", "2"),
                    ("GNU.sparse.offset", "1"),
                    ("GNU.sparse.numbytes", "2"),
                    ("GNU.sparse.offset", "9"),
                    ("GNU.sparse.numbytes", "1"),
                ],
            );
            append_entry(tar, &header("sparse", 3, b'0'), b"abc");
        }),
    );
    add(
        "pax sparse 1.0",
        archive(|tar| {
            append_pax(
                tar,
                b'x',
                &[
                    ("GNU.sparse.major", "1"),
                    ("GNU.sparse.minor", "0"),
                    ("GNU.sparse.name", "root/sparse.bin"),
                    ("GNU.sparse.realsize", "20"),
                    ("size", "20"),
                ],
            );
            let mut physical = b"2\n2\n3\n15\n2\n".to_vec();
            physical.resize(512, 0);
            physical.extend_from_slice(b"abcXY");
            append_entry(
                tar,
                &header("GNUSparseFile.1/sparse.bin", physical.len() as u64, b'0'),
                &physical,
            );
        }),
    );
    add(
        "pax sparse 1.0 with an empty map",
        archive(|tar| {
            append_pax(
                tar,
                b'x',
                &[
                    ("GNU.sparse.major", "1"),
                    ("GNU.sparse.minor", "0"),
                    ("GNU.sparse.name", "one/two/file"),
                    ("GNU.sparse.realsize", "4"),
                ],
            );
            let mut physical = b"0\n".to_vec();
            physical.resize(512, 0);
            append_entry(tar, &header("mangled", 512, b'0'), &physical);
        }),
    );
    add(
        "pax sparse 1.0 with a map over one block",
        archive(|tar| {
            let segments = 120_u64;
            append_pax(
                tar,
                b'x',
                &[
                    ("GNU.sparse.major", "1"),
                    ("GNU.sparse.minor", "0"),
                    ("GNU.sparse.name", "big-map"),
                    ("GNU.sparse.realsize", &(segments * 100_000).to_string()),
                ],
            );
            let mut physical = format!("{segments}\n").into_bytes();
            for index in 0..segments {
                physical.extend_from_slice(format!("{}\n3\n", index * 100_000 + 50_000).as_bytes());
            }
            physical.resize(physical.len().div_ceil(512) * 512, 0);
            for index in 0..segments {
                physical.extend_from_slice(&[b'a' + u8::try_from(index % 26).unwrap(); 3]);
            }
            append_entry(
                tar,
                &header("GNUSparseFile.1/big-map", physical.len() as u64, b'0'),
                &physical,
            );
        }),
    );
    add(
        "pax sparse 1.0 with a truncated map",
        archive(|tar| {
            append_pax(
                tar,
                b'x',
                &[
                    ("GNU.sparse.major", "1"),
                    ("GNU.sparse.minor", "0"),
                    ("GNU.sparse.realsize", "4"),
                ],
            );
            append_entry(tar, &header("short-map", 3, b'0'), b"2\n1");
        }),
    );
    add(
        "old GNU sparse",
        archive(|tar| {
            append_entry(
                tar,
                &old_gnu_sparse("old-sparse", &[(2, 2), (10, 1)], false, 16, 3),
                b"abc",
            );
        }),
    );
    add(
        "old GNU sparse with extension blocks",
        archive(|tar| {
            let inline = [(0, 1), (10, 1), (20, 1), (30, 1)];
            let first = (4..25).map(|index| (index * 10, 1)).collect::<Vec<_>>();
            let second = [(250, 2), (1000, 1)];
            let stored = 4 + 21 + 3;
            tar.extend_from_slice(&old_gnu_sparse("old-extended", &inline, true, 2000, stored));
            tar.extend_from_slice(&old_gnu_extension(&first, true));
            tar.extend_from_slice(&old_gnu_extension(&second, false));
            let data = (0..stored)
                .map(|byte| b'A' + u8::try_from(byte % 26).unwrap())
                .collect::<Vec<_>>();
            tar.extend_from_slice(&data);
            tar.resize(tar.len().div_ceil(512) * 512, 0);
        }),
    );
    add(
        "links, directories, and devices",
        archive(|tar| {
            append_entry(tar, &header("root/dir/", 0, b'5'), b"");
            append_entry(
                tar,
                &header("root/dir/dense", 70 * 1024, b'0'),
                &vec![b'x'; 70 * 1024],
            );
            append_entry(tar, &link_header("root/link", "dir/dense", b'2'), b"");
            append_entry(tar, &link_header("root/hard", "root/dir/dense", b'1'), b"");
            append_entry(tar, &header("root/device", 0, b'3'), b"");
            append_entry(tar, &header("root/fifo", 0, b'6'), b"");
            append_entry(tar, &header("root/other", 4, b'V'), b"vvvv");
            append_entry(tar, &header("stripped", 0, b'0'), b"");
        }),
    );
    add(
        "unsafe paths the reader allows",
        archive(|tar| {
            append_entry(tar, &header("../outside", 1, b'0'), b"x");
            append_entry(tar, &header("/absolute", 1, b'0'), b"x");
            append_entry(tar, &link_header("link", "../", b'2'), b"");
            append_entry(tar, &header("link/pwn", 1, b'0'), b"x");
        }),
    );

    let mut corrupt = header("file", 0, b'0').to_vec();
    corrupt[0] ^= 1;
    corrupt.resize(1536, 0);
    add("checksum mismatch", corrupt);
    let mut oversized = header("PaxHeaders/huge", 1024 * 1024 + 1, b'x').to_vec();
    oversized.resize(1536, 0);
    add("oversized metadata", oversized);
    add(
        "invalid sparse map",
        archive(|tar| {
            append_pax(
                tar,
                b'x',
                &[("GNU.sparse.size", "5"), ("GNU.sparse.map", "4,2")],
            );
            append_entry(tar, &header("sparse", 2, b'0'), b"xx");
        }),
    );
    add(
        "orphaned sparse name",
        archive(|tar| {
            append_pax(tar, b'x', &[("GNU.sparse.name", "alias")]);
            append_entry(tar, &header("real", 0, b'0'), b"");
        }),
    );
    add(
        "extension without a member",
        archive(|tar| append_pax(tar, b'x', &[("path", "nothing")])),
    );
    add("zero block then a header", {
        let mut tar = vec![0; 512];
        append_entry(&mut tar, &header("late", 0, b'0'), b"");
        tar
    });
    add("one zero block", vec![0; 512]);
    add("empty", Vec::new());
    add("no end marker", {
        let mut tar = Vec::new();
        append_entry(&mut tar, &header("file", 5, b'0'), b"hello");
        tar
    });
    add("trailing record padding and garbage", {
        let mut tar = archive(|tar| append_entry(tar, &header("file", 5, b'0'), b"hello"));
        tar.resize(10_240, 0);
        tar.extend_from_slice(b"garbage after the end");
        tar
    });

    add("builder output", {
        let mut bytes = Vec::new();
        let mut builder = Builder::new(&mut bytes);
        let mut dir = Header::new_gnu(EntryType::Directory);
        dir.set_mode(0o755);
        builder
            .append_data(&mut dir, "pkg/", std::io::empty())
            .unwrap();
        let long_path = format!("root/{}/tool", "nested/".repeat(20));
        let mut file = Header::new_gnu(EntryType::File);
        file.set_mode(0o755);
        file.set_uid(1000);
        file.set_gid(1001);
        file.set_mtime(42);
        file.set_size(5);
        builder
            .append_data(&mut file, &long_path, &b"hello"[..])
            .unwrap();
        let mut link = Header::new_gnu(EntryType::Symlink);
        builder
            .append_link(&mut link, "pkg/link", format!("../{}", "deep/".repeat(30)))
            .unwrap();
        builder.finish().unwrap();
        bytes
    });
    corpus
}

#[test]
fn push_matches_pull_on_built_archives() {
    for (name, bytes) in corpus() {
        check(&name, &bytes);
    }
}

#[test]
fn push_matches_pull_on_fixtures() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut names = std::fs::read_dir(&fixtures)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".tar.gz"))
        .collect::<Vec<_>>();
    names.sort();
    for name in names {
        let mut bytes = Vec::new();
        GzDecoder::new(std::fs::File::open(fixtures.join(&name)).unwrap())
            .read_to_end(&mut bytes)
            .unwrap();
        let outcome = check(&name, &bytes);
        assert!(outcome.error.is_none(), "{name}: {:?}", outcome.error);
        assert_ne!(outcome.records.len(), 0, "{name} has no entries");
    }
}

#[test]
fn corpus_covers_success_and_failure() {
    let outcomes = corpus()
        .iter()
        .map(|(name, bytes)| (name.clone(), pull(bytes)))
        .collect::<Vec<_>>();
    let failed = |name: &str| {
        outcomes
            .iter()
            .find(|(candidate, _)| candidate == name)
            .unwrap()
            .1
            .error
            .clone()
    };
    assert_eq!(failed("pax path"), None);
    assert_eq!(failed("old GNU sparse with extension blocks"), None);
    assert_eq!(failed("pax sparse 1.0 with a map over one block"), None);
    assert_eq!(failed("trailing record padding and garbage"), None);
    assert_eq!(failed("no end marker"), None);
    assert_eq!(
        failed("checksum mismatch").unwrap().0,
        ErrorKind::InvalidData
    );
    assert_eq!(
        failed("oversized metadata").unwrap().0,
        ErrorKind::InvalidData
    );
    assert_eq!(
        failed("pax sparse 1.0 with a truncated map").unwrap().0,
        ErrorKind::InvalidData
    );
    assert_eq!(
        failed("extension without a member").unwrap().0,
        ErrorKind::InvalidData
    );
}

#[test]
fn push_reports_truncation_as_unexpected_eof() {
    let tar = archive(|tar| append_entry(tar, &header("file", 5, b'0'), b"hello"));
    let mut events = 0;
    let mut archive = PushArchive::new();
    archive
        .feed(&tar[..514], |_| {
            events += 1;
            Ok(())
        })
        .unwrap();
    // The entry and its first two bytes.
    assert_eq!(events, 2);
    let error = archive.finish(|_| Ok(())).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
    assert_eq!(archive.bytes_consumed(), 514);
}

#[test]
fn push_delivers_sparse_holes_as_zeroes() {
    let tar = archive(|tar| {
        append_entry(
            tar,
            &old_gnu_sparse("sparse", &[(40_000, 1)], false, 100_000, 1),
            b"x",
        );
    });
    let mut data = Vec::new();
    let mut largest = 0;
    let mut archive = PushArchive::new();
    let mut on_event = |event: Event<'_>| {
        if let Event::Data(bytes) = event {
            largest = largest.max(bytes.len());
            data.extend_from_slice(bytes);
        }
        Ok(())
    };
    archive.feed(&tar, &mut on_event).unwrap();
    archive.finish(&mut on_event).unwrap();
    assert_eq!(data.len(), 100_000);
    assert_eq!(data[40_000], b'x');
    assert_eq!(data.iter().filter(|byte| **byte != 0).count(), 1);
    // Holes come in bounded chunks rather than one allocation.
    assert!(largest <= 64 * 1024);
}

#[test]
fn push_stops_after_a_callback_error() {
    let tar = archive(|tar| {
        append_entry(tar, &header("a", 1, b'0'), b"a");
        append_entry(tar, &header("b", 1, b'0'), b"b");
    });
    let mut archive = PushArchive::new();
    let error = archive
        .feed(&tar, |event| match event {
            Event::Entry(_) => Err(std::io::Error::other("stop")),
            _ => Ok(()),
        })
        .unwrap_err();
    assert_eq!(error.to_string(), "stop");
    assert!(archive.feed(&tar, |_| Ok(())).is_err());
    assert!(archive.finish(|_| Ok(())).is_err());
}

/// A small deterministic generator, so failures reproduce.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % bound as u64).unwrap()
    }
}

fn has_valid_checksum(block: &[u8]) -> bool {
    let mut copy = [0_u8; 512];
    copy.copy_from_slice(block);
    let stored = copy[148..156].to_vec();
    finish_header(&mut copy);
    copy[148..156] == stored[..] && block.iter().any(|byte| *byte != 0)
}

/// Damages the corpus archives at random, repairing header checksums so the
/// damage reaches the parser past checksum verification, and compares the
/// readers on each result.
#[test]
fn push_matches_pull_on_damaged_archives() {
    let mut random = XorShift(0x9e37_79b9_7f4a_7c15);
    for (name, original) in corpus() {
        if original.len() > 16 * 1024 {
            continue;
        }
        let headers = (0..original.len() / 512)
            .filter(|index| has_valid_checksum(&original[index * 512..(index + 1) * 512]))
            .collect::<Vec<_>>();
        for round in 0..150 {
            let mut bytes = original.clone();
            for _ in 0..=random.below(3) {
                if bytes.is_empty() {
                    break;
                }
                let at = random.below(bytes.len());
                bytes[at] = match random.below(4) {
                    0 => 0,
                    1 => b'0' + u8::try_from(random.below(10)).unwrap(),
                    2 => b'\n',
                    _ => u8::try_from(random.below(256)).unwrap(),
                };
            }
            if random.below(2) == 0 {
                for index in &headers {
                    let mut block = [0_u8; 512];
                    block.copy_from_slice(&bytes[index * 512..(index + 1) * 512]);
                    finish_header(&mut block);
                    bytes[index * 512..(index + 1) * 512].copy_from_slice(&block);
                }
            }
            if random.below(4) == 0 {
                let cut = random.below(bytes.len() + 1);
                bytes.truncate(cut);
            }
            assert_push_matches_pull(
                &format!("{name} damaged #{round}"),
                &bytes,
                &[1, 7, 513, usize::MAX],
            );
        }
    }
}

#[test]
fn push_refuses_to_continue_after_a_callback_panic() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    // A trailing hole of 64 KiB arrives as several data events.
    let tar = archive(|tar| {
        append_pax(
            tar,
            b'x',
            &[
                ("GNU.sparse.major", "0"),
                ("GNU.sparse.minor", "1"),
                ("GNU.sparse.size", "65537"),
                ("GNU.sparse.map", "0,1"),
            ],
        );
        append_entry(tar, &header("sparse", 1, b'0'), b"x");
    });
    let mut archive = PushArchive::new();
    let mut data_events = 0;
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        archive.feed(&tar, |event| {
            if let Event::Data(_) = event {
                data_events += 1;
                assert!(data_events < 3, "callback panics mid-hole");
            }
            Ok(())
        })
    }));
    assert!(panicked.is_err());
    let error = archive.feed(&[], |_| Ok(())).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert!(archive.finish(|_| Ok(())).is_err());

    // A panic while `finish` delivers the end is caught the same way.
    let tar = archive_without_end(|tar| append_entry(tar, &header("a", 1, b'0'), b"a"));
    let mut archive = PushArchive::new();
    archive.feed(&tar, |_| Ok(())).unwrap();
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        archive.finish(|event| {
            assert!(!matches!(event, Event::End), "callback panics at the end");
            Ok(())
        })
    }));
    assert!(panicked.is_err());
    assert!(
        !archive.is_done(),
        "an end the callback did not take is not done"
    );
    let error = archive.finish(|_| Ok(())).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert!(!archive.is_done());

    // The same through `feed`, which delivers the end when the marker arrives.
    let tar = self::archive(|tar| append_entry(tar, &header("a", 1, b'0'), b"a"));
    let mut fed = PushArchive::new();
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        fed.feed(&tar, |event| {
            assert!(!matches!(event, Event::End), "callback panics at the end");
            Ok(())
        })
    }));
    assert!(panicked.is_err());
    assert!(!fed.is_done());
}

fn archive_without_end(build: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut tar = Vec::new();
    build(&mut tar);
    tar
}

#[test]
fn global_pax_records_are_bounded_per_archive() {
    // Each global header is under the 1 MiB record limit and names a new
    // key, so the records it keeps add up.
    let value = "v".repeat(400 * 1024);
    let tar = archive(|tar| {
        for index in 0..3 {
            append_pax(tar, b'g', &[(&format!("comment{index}"), &value)]);
            append_entry(tar, &header(&format!("file{index}"), 1, b'0'), b"x");
        }
    });
    let outcome = assert_push_matches_pull("global pax budget", &tar, &[4096, usize::MAX]);
    assert_eq!(outcome.records.len(), 2);
    let (kind, message) = outcome.error.unwrap();
    assert_eq!(kind, ErrorKind::InvalidData);
    assert!(message.contains("global PAX"), "{message}");

    // Under the budget, every member is read.
    let small = "v".repeat(100 * 1024);
    let tar = archive(|tar| {
        for index in 0..3 {
            append_pax(tar, b'g', &[(&format!("comment{index}"), &small)]);
            append_entry(tar, &header(&format!("file{index}"), 1, b'0'), b"x");
        }
    });
    let outcome = assert_push_matches_pull("global pax under budget", &tar, &[4096, usize::MAX]);
    assert_eq!(outcome.error, None);
    assert_eq!(outcome.records.len(), 3);
}

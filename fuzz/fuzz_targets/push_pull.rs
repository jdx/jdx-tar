#![no_main]

//! The push reader must report what the pull reader reports, however the
//! input is chunked.

use jdx_tar::{Archive, EntryMetadata, Event, PushArchive};
use libfuzzer_sys::fuzz_target;
use std::fmt::Write as _;
use std::io::Read;

/// Bytes both readers may produce in total: each entry's logical size and the
/// metadata hashed to describe it. The entry that would exceed it ends the
/// comparison, since a sparse entry's logical size is unbounded, and inherited
/// global PAX records repeat in every entry's metadata, so a small input can
/// make many large entries.
const BUDGET: u64 = 4 << 20;

#[derive(Debug, PartialEq)]
enum Record {
    /// An entry's metadata, as the length and FNV-1a hash of its description,
    /// so no description is kept.
    Entry(u64, u64),
    /// A body's length and FNV-1a hash, so no body is kept.
    Data(u64, u64),
    Error(std::io::ErrorKind, String),
    TooLarge,
}

/// An entry body's length and hash, which do not depend on how it was split.
struct Body {
    len: u64,
    hash: u64,
}

impl Body {
    const fn new() -> Self {
        Self {
            len: 0,
            hash: 0xcbf2_9ce4_8422_2325,
        }
    }

    fn add(&mut self, bytes: &[u8]) {
        self.len += bytes.len() as u64;
        for byte in bytes {
            self.hash = (self.hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }

    const fn record(&self) -> Record {
        Record::Data(self.len, self.hash)
    }
}

/// Formatted text is hashed as it is written, so none is kept.
impl std::fmt::Write for Body {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        self.add(text.as_bytes());
        Ok(())
    }
}

/// Hashes an entry's metadata, takes the bytes hashed and the entry's
/// logical size from what is left of the budget, and records the entry, or
/// reports that it does not fit.
fn spend(budget: &mut u64, records: &mut Vec<Record>, metadata: &EntryMetadata) -> bool {
    let mut digest = Body::new();
    let _ = write!(
        digest,
        "{:?} {:?} {} {:?} {:?}",
        metadata.path_bytes(),
        metadata.entry_type(),
        metadata.size(),
        metadata.sparse_map(),
        metadata.header(),
    );
    for (key, value) in metadata.pax_extensions() {
        for part in [key.as_bytes(), value] {
            digest.add(&(part.len() as u64).to_le_bytes());
            digest.add(part);
        }
    }
    records.push(Record::Entry(digest.len, digest.hash));
    match budget
        .checked_sub(digest.len)
        .and_then(|left| left.checked_sub(metadata.size()))
    {
        Some(left) => {
            *budget = left;
            true
        }
        None => false,
    }
}

fn pull(data: &[u8]) -> Vec<Record> {
    let mut records = Vec::new();
    let mut budget = BUDGET;
    let mut buf = vec![0_u8; 16 * 1024];
    let mut archive = Archive::new(data);
    for item in archive.entries().unwrap() {
        let mut entry = match item {
            Ok(entry) => entry,
            Err(error) => {
                records.push(Record::Error(error.kind(), error.to_string()));
                return records;
            }
        };
        if !spend(&mut budget, &mut records, entry.metadata()) {
            records.push(Record::TooLarge);
            return records;
        }
        let mut body = Body::new();
        loop {
            match entry.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => body.add(&buf[..n]),
                Err(error) => {
                    records.push(body.record());
                    records.push(Record::Error(error.kind(), error.to_string()));
                    return records;
                }
            }
        }
        records.push(body.record());
    }
    records
}

fn push(data: &[u8], chunk: usize) -> Vec<Record> {
    let mut records = Vec::new();
    let mut budget = BUDGET;
    let mut body: Option<Body> = None;
    let mut too_large = false;
    let mut on_event = |event: Event<'_>| {
        match event {
            Event::Entry(metadata) => {
                if !spend(&mut budget, &mut records, metadata) {
                    too_large = true;
                    return Err(std::io::Error::other("too large"));
                }
                body = Some(Body::new());
            }
            Event::Data(bytes) => body.as_mut().unwrap().add(bytes),
            Event::EntryEnd => records.push(body.take().unwrap().record()),
            _ => {}
        }
        Ok(())
    };
    let mut archive = PushArchive::new();
    let mut result = Ok(());
    for piece in data.chunks(chunk) {
        result = archive.feed(piece, &mut on_event);
        if result.is_err() {
            break;
        }
    }
    if result.is_ok() {
        result = archive.finish(&mut on_event);
    }
    if too_large {
        records.push(Record::TooLarge);
    } else if let Err(error) = result {
        if let Some(body) = body.take() {
            records.push(body.record());
        }
        records.push(Record::Error(error.kind(), error.to_string()));
    }
    records
}

fuzz_target!(|input: &[u8]| {
    let Some((&chunk, data)) = input.split_first() else {
        return;
    };
    let expected = pull(data);
    for chunk in [usize::from(chunk).max(1), 1, data.len().max(1)] {
        assert_eq!(push(data, chunk), expected, "chunk size {chunk}");
    }
});

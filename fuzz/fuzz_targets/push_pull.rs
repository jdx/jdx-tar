#![no_main]

//! The push reader must report what the pull reader reports, however the
//! input is chunked.

use jdx_tar::{Archive, EntryMetadata, Event, PushArchive};
use libfuzzer_sys::fuzz_target;
use std::io::Read;

/// Logical bytes both readers may produce in total. The entry that would
/// exceed it ends the comparison, since a sparse entry's logical size is
/// unbounded and a small input can hold many such entries.
const BUDGET: u64 = 4 << 20;

#[derive(Debug, PartialEq)]
enum Record {
    Entry(String),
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

/// Takes an entry's logical size from what is left of the budget, or
/// reports that it does not fit.
fn spend(budget: &mut u64, metadata: &EntryMetadata) -> bool {
    match budget.checked_sub(metadata.size()) {
        Some(left) => {
            *budget = left;
            true
        }
        None => false,
    }
}

fn describe(metadata: &EntryMetadata) -> String {
    format!(
        "{:?} {:?} {} {:?} {:?} {:?}",
        metadata.path_bytes(),
        metadata.entry_type(),
        metadata.size(),
        metadata.sparse_map(),
        metadata.pax_extensions().collect::<Vec<_>>(),
        metadata.header(),
    )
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
        records.push(Record::Entry(describe(entry.metadata())));
        if !spend(&mut budget, entry.metadata()) {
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
                records.push(Record::Entry(describe(metadata)));
                if !spend(&mut budget, metadata) {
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

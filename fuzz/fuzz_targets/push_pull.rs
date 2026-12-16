#![no_main]

//! The push reader must report what the pull reader reports, however the
//! input is chunked.

use jdx_tar::{Archive, EntryMetadata, Event, PushArchive};
use libfuzzer_sys::fuzz_target;
use std::io::Read;

/// Entries larger than this end the comparison, since a sparse entry's
/// logical size is unbounded.
const MAX_ENTRY: u64 = 1 << 20;

#[derive(Debug, PartialEq)]
enum Record {
    Entry(String),
    Data(Vec<u8>),
    Error(std::io::ErrorKind, String),
    TooLarge,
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
        if entry.size() > MAX_ENTRY {
            records.push(Record::TooLarge);
            return records;
        }
        let mut body = Vec::new();
        let result = entry.read_to_end(&mut body);
        records.push(Record::Data(body));
        if let Err(error) = result {
            records.push(Record::Error(error.kind(), error.to_string()));
            return records;
        }
    }
    records
}

fn push(data: &[u8], chunk: usize) -> Vec<Record> {
    let mut records = Vec::new();
    let mut body: Option<Vec<u8>> = None;
    let mut too_large = false;
    let mut on_event = |event: Event<'_>| {
        match event {
            Event::Entry(metadata) => {
                records.push(Record::Entry(describe(metadata)));
                if metadata.size() > MAX_ENTRY {
                    too_large = true;
                    return Err(std::io::Error::other("too large"));
                }
                body = Some(Vec::new());
            }
            Event::Data(bytes) => body.as_mut().unwrap().extend_from_slice(bytes),
            Event::EntryEnd => records.push(Record::Data(body.take().unwrap())),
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
            records.push(Record::Data(body));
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

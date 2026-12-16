//! A secure, synchronous, streaming tar reader, writer, and extractor.
//!
//! This crate reads already-decompressed tar streams and supports all GNU
//! sparse formats commonly found in release archives.
//!
//! # Features
//!
//! - `unpack` (default): extraction to the filesystem with
//!   `Archive::unpack` and `EntryUnpacker`. Without it the crate only
//!   reads and writes archives, has no dependencies, and builds for targets
//!   with no filesystem, such as `wasm32-unknown-unknown`.
#![cfg_attr(docsrs, feature(doc_cfg))]

mod builder;
mod check;
mod format;
mod parser;
mod push;
#[cfg(feature = "unpack")]
mod unpack;

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "unpack")]
use std::fs::File;
use std::io::{self, ErrorKind, Read};
#[cfg(feature = "unpack")]
use std::io::{Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::path::Path;
use std::rc::Rc;

pub use builder::Builder;
pub use check::{
    check_directory_suffixes, checked_hardlink_target, checked_relative_path,
    is_windows_reserved_path,
};
use format::bytes_to_path;
use parser::{Item, Parser, Piece};
pub use push::{Event, PushArchive};
#[cfg(feature = "unpack")]
#[cfg_attr(docsrs, doc(cfg(feature = "unpack")))]
pub use unpack::{
    EntryCallback, EntryInfo, EntryUnpacker, Progress, ProgressCallback, SkipReason, SkippedEntry,
    UnpackOptions, UnpackSummary,
};
#[cfg(feature = "unpack")]
use unpack::{ProgressReporter, unpack_archive};

const BLOCK: u64 = 512;
const MAX_METADATA_SIZE: u64 = 1024 * 1024;
const MAX_SPARSE_SEGMENTS: usize = 1_000_000;
const PAX_HEADER_KEYS: [&str; 7] = ["path", "linkpath", "size", "mode", "uid", "gid", "mtime"];
type PaxRecords = Vec<(String, Vec<u8>)>;

struct PaxLayer {
    parent: Option<Rc<Self>>,
    records: BTreeMap<String, Vec<u8>>,
}

impl Drop for PaxLayer {
    fn drop(&mut self) {
        // Retained entries can keep a long update chain alive. Release uniquely
        // owned ancestors iteratively rather than recursively dropping it.
        let mut parent = self.parent.take();
        while let Some(mut layer) = parent {
            parent = Rc::get_mut(&mut layer).and_then(|layer| layer.parent.take());
        }
    }
}

/// The crate's result type.
pub type Result<T> = io::Result<T>;

/// One contiguous data region in a sparse file. Gaps are logical holes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SparseSegment {
    /// Logical byte offset at which data begins.
    pub offset: u64,
    /// Number of data bytes stored at this offset.
    pub len: u64,
}

/// The kind of an archive entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EntryType {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink,
    /// A hard link.
    Hardlink,
    /// A character device.
    CharDevice,
    /// A block device.
    BlockDevice,
    /// A FIFO.
    Fifo,
    /// An unrecognized type flag.
    Other(u8),
}

impl EntryType {
    fn from_flag(flag: u8) -> Self {
        match flag {
            0 | b'0' | b'7' | b'S' => Self::File,
            b'5' => Self::Directory,
            b'2' => Self::Symlink,
            b'1' => Self::Hardlink,
            b'3' => Self::CharDevice,
            b'4' => Self::BlockDevice,
            b'6' => Self::Fifo,
            other => Self::Other(other),
        }
    }

    const fn type_flag(self) -> u8 {
        match self {
            Self::File => b'0',
            Self::Directory => b'5',
            Self::Symlink => b'2',
            Self::Hardlink => b'1',
            Self::CharDevice => b'3',
            Self::BlockDevice => b'4',
            Self::Fifo => b'6',
            Self::Other(flag) => flag,
        }
    }
}

/// Parsed metadata for a tar header.
#[derive(Clone, Debug)]
pub struct Header {
    path: Vec<u8>,
    link_name: Option<Vec<u8>>,
    mode: u32,
    uid: u64,
    gid: u64,
    stored_size: u64,
    mtime: i64,
    mtime_deleted: bool,
    type_flag: u8,
}

impl Header {
    /// Creates a deterministic GNU-format header for `entry_type`.
    ///
    /// Numeric fields default to zero. Callers must set the entry size before
    /// appending regular-file data. Paths and checksums are populated by
    /// [`Builder`].
    #[must_use]
    pub fn new_gnu(entry_type: EntryType) -> Self {
        Self {
            path: Vec::new(),
            link_name: None,
            mode: 0,
            uid: 0,
            gid: 0,
            stored_size: 0,
            mtime: 0,
            mtime_deleted: false,
            type_flag: entry_type.type_flag(),
        }
    }

    /// File mode from the header.
    #[must_use]
    pub const fn mode(&self) -> u32 {
        self.mode
    }
    /// User id from the header.
    #[must_use]
    pub const fn uid(&self) -> u64 {
        self.uid
    }
    /// Group id from the header.
    #[must_use]
    pub const fn gid(&self) -> u64 {
        self.gid
    }
    /// Raw stored size before sparse expansion.
    #[must_use]
    pub const fn stored_size(&self) -> u64 {
        self.stored_size
    }
    /// Modification time as seconds since the Unix epoch.
    #[must_use]
    pub const fn mtime(&self) -> i64 {
        self.mtime
    }
    /// Whether the entry has a modification time.
    ///
    /// A zero-length pax `mtime` record deletes the field, so this is `false`
    /// and [`mtime`](Self::mtime) reads as zero. Extraction leaves such files
    /// with the time they were written.
    #[must_use]
    pub const fn has_mtime(&self) -> bool {
        !self.mtime_deleted
    }
    /// Raw tar type flag.
    #[must_use]
    pub const fn type_flag(&self) -> u8 {
        self.type_flag
    }

    /// Sets the file mode stored in the header.
    pub const fn set_mode(&mut self, mode: u32) {
        self.mode = mode;
    }

    /// Sets the numeric user id stored in the header.
    pub const fn set_uid(&mut self, uid: u64) {
        self.uid = uid;
    }

    /// Sets the numeric group id stored in the header.
    pub const fn set_gid(&mut self, gid: u64) {
        self.gid = gid;
    }

    /// Sets the number of data bytes that follow the header.
    pub const fn set_size(&mut self, size: u64) {
        self.stored_size = size;
    }

    /// Sets the modification time as seconds since the Unix epoch.
    pub const fn set_mtime(&mut self, mtime: i64) {
        self.mtime = mtime;
        self.mtime_deleted = false;
    }

    /// Link target, when present.
    pub fn link_name(&self) -> Option<Cow<'_, Path>> {
        self.link_name.as_deref().map(bytes_to_path)
    }
}

/// The pull reader's shared state: the input, the parser, and which entry is
/// current.
struct Shared<R> {
    reader: R,
    parser: Parser,
    generation: u64,
    scratch: Vec<u8>,
}

impl<R: Read> Shared<R> {
    /// Reads until the parser produces the next member, skipping whatever is
    /// left of the current one. Never reads past what the parser asks for.
    fn next_metadata(&mut self) -> Result<Option<EntryMetadata>> {
        let Self {
            reader,
            parser,
            scratch,
            ..
        } = self;
        loop {
            if parser.is_end() {
                return Ok(None);
            }
            // Skipped data is discarded, so it is read in large pieces even
            // when a sparse entry stores many small extents.
            let want = parser.wanted_for_skip().min(scratch.len());
            let n = if want == 0 {
                0
            } else {
                let n = reader.read(&mut scratch[..want])?;
                if n == 0 {
                    // An input that has not started yet may still grow, so
                    // leave the parser where a later iterator can read it.
                    if parser.raw() != 0 {
                        parser.eof()?;
                    }
                    return Ok(None);
                }
                n
            };
            let mut input = &scratch[..n];
            loop {
                let (used, item) = parser.advance(input)?;
                input = &input[used..];
                match item {
                    Some(Item::Entry(metadata)) => {
                        debug_assert!(input.is_empty(), "a header ends what the parser asked for");
                        return Ok(Some(metadata));
                    }
                    Some(Item::End) => return Ok(None),
                    Some(Item::Data(_) | Item::Hole(_) | Item::EntryEnd) | None => {}
                }
                if input.is_empty() {
                    break;
                }
                debug_assert!(
                    used != 0 || item.is_some(),
                    "the parser consumes what it asked for"
                );
            }
        }
    }

    /// The parser's position: archive bytes consumed and the logical offset in
    /// the current entry's data, which a sparse hole advances without input,
    /// or `None` once it has left that data, which an entry with no stored
    /// bytes left does without input too.
    fn position(&self) -> (u64, Option<u64>) {
        (self.parser.raw(), self.parser.data_position())
    }

    /// Reads the current entry's next logical bytes into `buf`.
    fn read_data(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.parser.data_piece() {
            None => self.parser.check_not_failed().map(|()| 0),
            Some(Piece::Finished) => Ok(0),
            Some(Piece::Hole(len)) => {
                let n = usize::try_from(len).map_or(buf.len(), |len| len.min(buf.len()));
                buf[..n].fill(0);
                self.parser.consume_hole(n as u64);
                Ok(n)
            }
            Some(Piece::Physical(len)) => {
                let want = usize::try_from(len).map_or(buf.len(), |len| len.min(buf.len()));
                let n = self.reader.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(error(ErrorKind::UnexpectedEof, "truncated entry data"));
                }
                self.parser.consume_physical(n as u64);
                Ok(n)
            }
        }
    }
}

/// A tar archive over a non-seekable input stream.
///
/// To parse input that arrives in chunks rather than through [`Read`], use
/// [`PushArchive`]; both share one parser.
pub struct Archive<R: Read> {
    state: Rc<RefCell<Shared<R>>>,
}

impl<R: Read> Archive<R> {
    /// Creates an archive reader. Compression must already have been removed.
    pub fn new(reader: R) -> Self {
        Self {
            state: Rc::new(RefCell::new(Shared {
                reader,
                parser: Parser::new(),
                generation: 0,
                scratch: vec![0; 8192],
            })),
        }
    }

    /// Returns a streaming iterator over logical archive entries.
    ///
    /// # Errors
    ///
    /// Returns an error if a previous iterator has consumed archive bytes.
    pub fn entries(&mut self) -> Result<Entries<'_, R>> {
        if self.state.borrow().parser.raw() != 0 {
            return Err(error(
                ErrorKind::InvalidInput,
                "cannot restart entry iteration after consuming archive bytes",
            ));
        }
        Ok(Entries {
            state: Rc::clone(&self.state),
            done: false,
            marker: PhantomData,
        })
    }

    /// Securely extracts this archive into `dest`.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed archives, unsafe paths, truncated input,
    /// callback-independent I/O failures, or filesystem extraction failures.
    #[cfg(feature = "unpack")]
    #[cfg_attr(docsrs, doc(cfg(feature = "unpack")))]
    pub fn unpack<P: AsRef<Path>>(
        mut self,
        dest: P,
        opts: &mut UnpackOptions,
    ) -> Result<UnpackSummary> {
        unpack_archive(&mut self, dest.as_ref(), opts)
    }
}

/// Streaming iterator returned by [`Archive::entries`].
pub struct Entries<'a, R: Read> {
    state: Rc<RefCell<Shared<R>>>,
    done: bool,
    marker: PhantomData<&'a mut Archive<R>>,
}

impl<R: Read> Iterator for Entries<'_, R> {
    type Item = Result<Entry<R>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let (result, generation) = {
            let mut state = self.state.borrow_mut();
            let before = state.position();
            let result = state.next_metadata();
            // A read that failed before the skip moved leaves the current
            // entry readable, as it was.
            if result.is_ok() || state.position() != before {
                state.generation = state.generation.wrapping_add(1);
            }
            (result, state.generation)
        };
        match result {
            Ok(Some(meta)) => Some(Ok(Entry {
                state: Rc::clone(&self.state),
                meta,
                logical_pos: 0,
                generation,
                #[cfg(feature = "unpack")]
                extraction_started: false,
            })),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(err) => {
                self.done = true;
                Some(Err(err))
            }
        }
    }
}

/// The resolved metadata of one archive entry, as the pull reader's
/// [`Entry`] and the push reader's [`Event::Entry`] expose it.
#[derive(Clone)]
pub struct EntryMetadata {
    header: Header,
    kind: EntryType,
    pax_global: Option<Rc<PaxLayer>>,
    pax_local: PaxRecords,
    pax_local_keys: BTreeSet<String>,
    sparse: Option<Rc<[SparseSegment]>>,
    logical_size: u64,
}

impl EntryMetadata {
    /// Returns the parsed header.
    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }
    /// Returns the final path after long-name, PAX, and sparse-name resolution.
    ///
    /// # Errors
    ///
    /// Reserved for platform-specific path conversion failures.
    pub fn path(&self) -> Result<Cow<'_, Path>> {
        Ok(bytes_to_path(&self.header.path))
    }
    /// Returns the final path as the bytes stored in the archive, after
    /// long-name, PAX, and sparse-name resolution.
    #[must_use]
    pub fn path_bytes(&self) -> &[u8] {
        &self.header.path
    }
    /// Returns this entry's type.
    #[must_use]
    pub const fn entry_type(&self) -> EntryType {
        self.kind
    }
    /// Returns the logical size, including sparse holes.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.logical_size
    }
    /// Returns data extents for a sparse entry, or `None` for a dense entry.
    #[must_use]
    pub fn sparse_map(&self) -> Option<&[SparseSegment]> {
        self.sparse.as_deref()
    }
    /// Iterates over effective PAX key/value records.
    pub fn pax_extensions(&self) -> impl Iterator<Item = (&str, &[u8])> {
        let mut layers = Vec::new();
        let mut layer = self.pax_global.as_deref();
        while let Some(current) = layer {
            layers.push(current);
            layer = current.parent.as_deref();
        }
        let mut global = BTreeMap::new();
        for layer in layers.into_iter().rev() {
            for (key, value) in &layer.records {
                if value.is_empty() {
                    global.remove(key.as_str());
                } else {
                    global.insert(key.as_str(), value.as_slice());
                }
            }
        }
        global.retain(|key, _| !self.pax_local_keys.contains(*key));
        global.into_iter().chain(
            self.pax_local
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_slice())),
        )
    }
}

impl std::fmt::Debug for EntryMetadata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryMetadata")
            .field("path", &bytes_to_path(&self.header.path))
            .field("entry_type", &self.kind)
            .field("size", &self.logical_size)
            .field("sparse_map", &self.sparse.as_deref())
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

/// A logical archive entry. Reading a sparse entry materializes holes as zeroes.
pub struct Entry<R: Read> {
    state: Rc<RefCell<Shared<R>>>,
    meta: EntryMetadata,
    logical_pos: u64,
    generation: u64,
    #[cfg(feature = "unpack")]
    extraction_started: bool,
}

impl<R: Read> Entry<R> {
    /// Returns this entry's resolved metadata, the same type the push reader
    /// reports in [`Event::Entry`].
    #[must_use]
    pub const fn metadata(&self) -> &EntryMetadata {
        &self.meta
    }
    /// Returns the parsed header.
    #[must_use]
    pub const fn header(&self) -> &Header {
        self.meta.header()
    }
    /// Returns the final path after long-name, PAX, and sparse-name resolution.
    ///
    /// # Errors
    ///
    /// Reserved for platform-specific path conversion failures.
    pub fn path(&self) -> Result<Cow<'_, Path>> {
        self.meta.path()
    }
    /// Returns this entry's type.
    #[must_use]
    pub const fn entry_type(&self) -> EntryType {
        self.meta.entry_type()
    }
    /// Returns the logical size, including sparse holes.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.meta.size()
    }
    /// Returns data extents for a sparse entry, or `None` for a dense entry.
    #[must_use]
    pub fn sparse_map(&self) -> Option<&[SparseSegment]> {
        self.meta.sparse_map()
    }
    /// Iterates over effective PAX key/value records.
    pub fn pax_extensions(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.meta.pax_extensions()
    }
    /// Returns cumulative raw bytes consumed from the underlying stream.
    #[must_use]
    pub fn bytes_read(&self) -> u64 {
        self.state.borrow().parser.raw()
    }

    fn check_current(&self, state: &Shared<R>) -> io::Result<()> {
        if self.generation != state.generation {
            return Err(error(
                ErrorKind::InvalidInput,
                "entry is stale because iteration advanced",
            ));
        }
        Ok(())
    }

    /// Writes the entry's stored extents at their logical offsets, leaving
    /// holes unwritten.
    #[cfg(feature = "unpack")]
    fn copy_sparse_to(
        &mut self,
        file: &mut File,
        progress: &mut ProgressReporter<'_>,
    ) -> Result<()> {
        file.set_len(self.meta.logical_size)?;
        let mut buf = vec![0_u8; 64 * 1024];
        let mut position = 0_u64;
        loop {
            let mut state = self.state.borrow_mut();
            self.check_current(&state)?;
            // Holes skipped before a stored extent stay undelivered until its
            // read succeeds, so a failed read leaves the entry readable.
            let mark = state.parser.hole_mark();
            let len = loop {
                match state.parser.data_piece() {
                    None => return state.parser.check_not_failed(),
                    Some(Piece::Finished) => return Ok(()),
                    Some(Piece::Hole(len)) => state.parser.consume_hole(len),
                    Some(Piece::Physical(len)) => break len,
                }
            };
            let offset = state.parser.data_offset();
            let want = usize::try_from(len).map_or(buf.len(), |len| len.min(buf.len()));
            let Shared { reader, parser, .. } = &mut *state;
            let n = match reader.read(&mut buf[..want]) {
                Ok(0) => Err(error(ErrorKind::UnexpectedEof, "truncated entry data")),
                result => result,
            }
            .inspect_err(|_| {
                if let Some(mark) = mark {
                    parser.rewind_holes(mark);
                }
            })?;
            parser.consume_physical(n as u64);
            let bytes_read = parser.raw();
            drop(state);
            if position != offset {
                file.seek(SeekFrom::Start(offset))?;
            }
            file.write_all(&buf[..n])?;
            position = offset + n as u64;
            progress.update(bytes_read)?;
        }
    }
}

impl<R: Read> Read for Entry<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.logical_pos >= self.meta.logical_size {
            return Ok(0);
        }
        let mut state = self.state.borrow_mut();
        self.check_current(&state)?;
        let n = state.read_data(buf)?;
        self.logical_pos += n as u64;
        Ok(n)
    }
}

fn padding(size: u64) -> u64 {
    (BLOCK - size % BLOCK) % BLOCK
}
fn invalid(message: &'static str) -> io::Error {
    error(ErrorKind::InvalidData, message)
}
fn error(kind: ErrorKind, message: &'static str) -> io::Error {
    io::Error::new(kind, message)
}

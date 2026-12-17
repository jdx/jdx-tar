use super::parser::{Item, Parser};
use super::{EntryMetadata, Result};
use std::io::{self, ErrorKind};

/// Zeroes handed out for sparse holes, so a hole costs no allocation.
static ZEROES: [u8; 16 * 1024] = [0; 16 * 1024];

/// One thing the push reader found in the archive.
///
/// For each entry the reader reports [`Event::Entry`], then its logical data
/// as zero or more [`Event::Data`] chunks, then [`Event::EntryEnd`]. After the
/// last entry it reports [`Event::End`] once.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Event<'a> {
    /// A new entry, with its path, type, size, sparse map, and PAX records
    /// resolved, exactly as [`Entry`](crate::Entry) reports them.
    Entry(&'a EntryMetadata),
    /// The next bytes of the current entry's logical contents, the same
    /// bytes [`Entry`](crate::Entry)'s `Read` yields: holes in a sparse entry
    /// arrive as zeroes. Chunks are never empty.
    Data(&'a [u8]),
    /// The current entry's data is complete.
    EntryEnd,
    /// The archive ended cleanly.
    End,
}

/// A tar reader that is fed bytes as they arrive instead of reading them,
/// for callers that cannot block on [`Read`](std::io::Read), such as a
/// WebAssembly module receiving a streamed download.
///
/// It runs the same parser as [`Archive`](crate::Archive), so it accepts and
/// rejects the same archives and resolves entries the same way. Entry data is
/// passed through as it arrives and never buffered, however large the entries
/// are. What the reader keeps comes from the archive's metadata: the header
/// or extension record being collected (each at most 1 MiB), the current
/// entry's resolved metadata and sparse map, and the global PAX records,
/// which apply to every later entry and so are kept to the end of the
/// archive. Global PAX records may total at most 1 MiB per archive; an
/// archive with more is rejected with
/// [`ErrorKind::InvalidData`](std::io::ErrorKind::InvalidData).
///
/// Compression must already have been removed.
///
/// Holes in a sparse entry take no space in the archive, so an entry's
/// logical size can be far larger than the archive itself, and its zeroes
/// all arrive as [`Event::Data`]. To bound the work, check
/// [`EntryMetadata::size`] in [`Event::Entry`] and return an error from the
/// callback to stop.
///
/// # Examples
///
/// ```
/// use jdx_tar::{Event, PushArchive};
///
/// # fn chunks() -> Vec<Vec<u8>> {
/// #     let mut tar = Vec::new();
/// #     let mut builder = jdx_tar::Builder::new(&mut tar);
/// #     let mut header = jdx_tar::Header::new_gnu(jdx_tar::EntryType::File);
/// #     header.set_size(5);
/// #     builder.append_data(&mut header, "bin/tool", &b"hello"[..]).unwrap();
/// #     builder.finish().unwrap();
/// #     tar.chunks(100).map(<[u8]>::to_vec).collect()
/// # }
/// let mut archive = PushArchive::new();
/// let mut sizes = Vec::new();
/// let mut on_event = |event: Event<'_>| {
///     match event {
///         Event::Entry(entry) => sizes.push((entry.path()?.into_owned(), 0)),
///         Event::Data(bytes) => sizes.last_mut().unwrap().1 += bytes.len(),
///         _ => {}
///     }
///     Ok(())
/// };
/// for chunk in chunks() {
///     archive.feed(&chunk, &mut on_event)?;
/// }
/// archive.finish(&mut on_event)?;
/// assert_eq!(sizes, [("bin/tool".into(), 5)]);
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct PushArchive {
    parser: Parser,
    /// Set while `on_event` runs. Still set on a later call, it means the
    /// callback panicked, so the parser is past data it never delivered.
    delivering: bool,
}

impl Default for PushArchive {
    fn default() -> Self {
        Self::new()
    }
}

impl PushArchive {
    /// Creates a push reader at the start of an archive.
    #[must_use]
    pub fn new() -> Self {
        Self {
            parser: Parser::new(),
            delivering: false,
        }
    }

    /// Parses the next `chunk` of the archive, calling `on_event` for each
    /// event it completes. Chunks may split the archive anywhere.
    ///
    /// Bytes after the end-of-archive marker are ignored.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed archive, or the first error
    /// `on_event` returns. After an error, or a panic in `on_event`, the
    /// reader is unusable: later calls fail.
    pub fn feed<F>(&mut self, chunk: &[u8], mut on_event: F) -> Result<()>
    where
        F: FnMut(Event<'_>) -> Result<()>,
    {
        self.check_not_interrupted()?;
        let mut input = chunk;
        loop {
            let (used, item) = self.parser.advance(input)?;
            input = &input[used..];
            match item {
                Some(item) => self.deliver(item, &mut on_event)?,
                None if input.is_empty() || self.parser.is_end() => return Ok(()),
                None => {}
            }
        }
    }

    /// Ends the input. Reports [`Event::End`] if the archive ended between
    /// entries without its end-of-archive marker, and nothing if the marker
    /// was already seen.
    ///
    /// Ending between entries is accepted, as [`Archive`](crate::Archive)
    /// accepts it, so this cannot tell a complete archive from one cut off
    /// between two entries. Check that the input is complete (its length or
    /// checksum) before relying on what was read.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::UnexpectedEof`](std::io::ErrorKind::UnexpectedEof)
    /// when the input stopped inside a header, metadata record, or entry
    /// data; [`ErrorKind::InvalidData`](std::io::ErrorKind::InvalidData) when
    /// it stopped after an extension header that no entry followed; the
    /// first error `on_event` returns; or an error when an earlier call
    /// failed or `on_event` panicked.
    pub fn finish<F>(&mut self, mut on_event: F) -> Result<()>
    where
        F: FnMut(Event<'_>) -> Result<()>,
    {
        // Report what needs no more input, such as a trailing sparse hole.
        self.feed(&[], &mut on_event)?;
        if let Some(item) = self.parser.eof()? {
            self.deliver(item, &mut on_event)?;
        }
        Ok(())
    }

    /// Passes `item` to `on_event`, and stops the parser if it fails.
    fn deliver<F>(&mut self, item: Item<'_>, on_event: &mut F) -> Result<()>
    where
        F: FnMut(Event<'_>) -> Result<()>,
    {
        self.delivering = true;
        let result = emit(item, on_event);
        self.delivering = false;
        if result.is_err() {
            self.parser.fail();
        }
        result
    }

    /// Fails if `on_event` panicked during an earlier call, since the parser
    /// has moved past data the callback never received.
    fn check_not_interrupted(&mut self) -> Result<()> {
        if self.delivering {
            self.parser.fail();
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "tar archive cannot be read further after the event callback panicked",
            ));
        }
        Ok(())
    }

    /// Whether the archive has ended, so later input is ignored. Not while
    /// the end was being delivered when the callback panicked: the archive
    /// cannot be read further then.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        self.parser.is_end() && !self.delivering
    }

    /// Archive bytes consumed so far, not counting bytes after the
    /// end-of-archive marker.
    #[must_use]
    pub const fn bytes_consumed(&self) -> u64 {
        self.parser.raw()
    }
}

fn emit<F>(item: Item<'_>, on_event: &mut F) -> Result<()>
where
    F: FnMut(Event<'_>) -> Result<()>,
{
    match item {
        Item::Entry(metadata) => on_event(Event::Entry(&metadata)),
        Item::Data(bytes) => on_event(Event::Data(bytes)),
        Item::Hole(mut len) => {
            while len != 0 {
                let n = usize::try_from(len).map_or(ZEROES.len(), |len| len.min(ZEROES.len()));
                on_event(Event::Data(&ZEROES[..n]))?;
                len -= n as u64;
            }
            Ok(())
        }
        Item::EntryEnd => on_event(Event::EntryEnd),
        Item::End => on_event(Event::End),
    }
}

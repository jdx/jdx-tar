//! The one tar parser. It is a state machine that consumes bytes as they
//! arrive and never reads on its own, so the pull reader ([`crate::Archive`])
//! and the push reader ([`crate::PushArchive`]) both drive it.

use super::format::{
    apply_pax_header, parse_decimal, parse_header, parse_number, parse_pax, parse_sparse_csv,
    parse_sparse_pairs, pax_text_checked, pax_u64_checked, pax_value, push_sparse_pair,
    trim_metadata, validate_sparse, verify_checksum,
};
use super::{
    BLOCK, EntryMetadata, EntryType, Header, MAX_METADATA_SIZE, MAX_SPARSE_SEGMENTS,
    PAX_HEADER_KEYS, PaxLayer, PaxRecords, Result, SparseSegment, error, invalid, padding,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind};
use std::rc::Rc;

/// What the parser produced from the bytes it was given.
pub(crate) enum Item<'a> {
    /// A member header, fully resolved. Its data follows.
    Entry(EntryMetadata),
    /// Stored data bytes of the current entry, borrowed from the input.
    Data(&'a [u8]),
    /// A run of logical zeroes in a sparse entry, which takes no input.
    Hole(u64),
    /// The current entry's data is complete.
    EntryEnd,
    /// The end of the archive.
    End,
}

/// The next part of the current entry's logical data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Piece {
    /// This many logical zeroes come next.
    Hole(u64),
    /// This many stored bytes come next.
    Physical(u64),
    /// The entry's data is complete.
    Finished,
}

pub(crate) struct Parser {
    /// Archive bytes consumed so far.
    raw: u64,
    phase: Phase,
    /// The header, metadata payload, or sparse block being collected.
    collect: Vec<u8>,
    zero_blocks: u8,
    global_pax: BTreeMap<String, Vec<u8>>,
    /// Global PAX payload bytes read so far. Global records are retained for
    /// the rest of the archive, so their total is bounded, not each one.
    global_pax_bytes: u64,
    global_pax_snapshot: Option<Rc<PaxLayer>>,
    local_pax: Option<PaxRecords>,
    long_name: Option<Vec<u8>>,
    long_link: Option<Vec<u8>>,
}

enum Phase {
    /// Collecting a 512-byte header block.
    Header,
    /// Collecting a PAX or GNU long-name payload of `size` bytes.
    Metadata { flag: u8, size: u64 },
    /// Skipping the padding after a collected payload, which is applied
    /// once the padding has been read.
    MetadataPadding { flag: u8, left: u64 },
    /// Skipping block padding before the next header.
    Padding(u64),
    /// Collecting an old GNU sparse extension block.
    OldSparse(Box<Member>),
    /// Reading the GNU sparse 1.0 map at the start of the entry data.
    Sparse10(Box<Member>, Box<SparseMap>),
    /// Delivering the current entry's data.
    Data(DataState),
    /// The archive ended; later input is ignored.
    End,
    /// An error occurred; the parser cannot continue.
    Failed,
}

/// A member whose header has been read but whose sparse map has not.
struct Member {
    header: Header,
    flag: u8,
    pax: PaxRecords,
    pax_global: Option<Rc<PaxLayer>>,
    pax_local: PaxRecords,
    pax_local_keys: BTreeSet<String>,
    pax_size: u64,
    has_pax_sparse: bool,
    physical_size: u64,
    /// Stored bytes not yet consumed by the sparse 1.0 map.
    physical_left: u64,
    /// Old GNU sparse: map so far, metadata size, and the real-size field.
    map: Vec<SparseSegment>,
    metadata_bytes: u64,
    realsize_field: [u8; 12],
    /// Sparse 1.0: the logical size from `GNU.sparse.realsize`.
    logical: u64,
}

/// Progress through a GNU sparse 1.0 map: decimal lines, then padding.
#[derive(Default)]
struct SparseMap {
    consumed: u64,
    digits: Vec<u8>,
    count: Option<usize>,
    offset: Option<u64>,
    map: Vec<SparseSegment>,
    /// Padding left after the map, once the map is complete.
    extra: Option<u64>,
}

/// A position in the current entry's data, from [`Parser::hole_mark`].
#[cfg(feature = "unpack")]
#[derive(Clone, Copy)]
pub(crate) struct HoleMark {
    index: usize,
    logical_pos: u64,
    physical_left: u64,
}

pub(crate) struct DataState {
    map: Option<Rc<[SparseSegment]>>,
    /// First sparse segment that has not ended at `logical_pos`.
    index: usize,
    logical_pos: u64,
    logical_size: u64,
    physical_left: u64,
    padding: u64,
}

impl DataState {
    fn piece(&self) -> Piece {
        let Some(map) = self.map.as_deref() else {
            return if self.physical_left == 0 {
                Piece::Finished
            } else {
                Piece::Physical(self.physical_left)
            };
        };
        if let Some(segment) = map.get(self.index) {
            if self.logical_pos < segment.offset {
                return Piece::Hole(segment.offset - self.logical_pos);
            }
            return Piece::Physical(segment.offset + segment.len - self.logical_pos);
        }
        if self.logical_pos < self.logical_size {
            Piece::Hole(self.logical_size - self.logical_pos)
        } else {
            Piece::Finished
        }
    }

    fn skip_ended_segments(&mut self) {
        if let Some(map) = self.map.as_deref() {
            while map
                .get(self.index)
                .is_some_and(|segment| self.logical_pos >= segment.offset + segment.len)
            {
                self.index += 1;
            }
        }
    }

    fn consume_hole(&mut self, len: u64) {
        debug_assert!(matches!(self.piece(), Piece::Hole(hole) if len <= hole));
        self.logical_pos += len;
        self.skip_ended_segments();
    }

    fn consume_physical(&mut self, len: u64) {
        debug_assert!(matches!(self.piece(), Piece::Physical(stored) if len <= stored));
        self.logical_pos += len;
        self.physical_left -= len;
        self.skip_ended_segments();
    }
}

fn clamp(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// Appends up to `want - buffer.len()` bytes of `input` to `buffer`.
fn fill(buffer: &mut Vec<u8>, want: usize, input: &[u8]) -> usize {
    let n = want.saturating_sub(buffer.len()).min(input.len());
    buffer.extend_from_slice(&input[..n]);
    n
}

impl Parser {
    pub(crate) fn new() -> Self {
        Self {
            raw: 0,
            phase: Phase::Header,
            collect: Vec::with_capacity(512),
            zero_blocks: 0,
            global_pax: BTreeMap::new(),
            global_pax_bytes: 0,
            global_pax_snapshot: None,
            local_pax: None,
            long_name: None,
            long_link: None,
        }
    }

    /// Archive bytes consumed so far.
    pub(crate) const fn raw(&self) -> u64 {
        self.raw
    }

    pub(crate) const fn is_end(&self) -> bool {
        matches!(self.phase, Phase::End)
    }

    /// The error a read from a parser that has failed reports, so a retained
    /// entry whose input ended or broke does not look complete.
    pub(crate) fn check_not_failed(&self) -> io::Result<()> {
        if matches!(self.phase, Phase::Failed) {
            return Err(failed());
        }
        Ok(())
    }

    /// Stops the parser after an error outside it, such as a failed callback.
    pub(crate) fn fail(&mut self) {
        self.phase = Phase::Failed;
    }

    /// The most bytes the parser can take next without reading past the
    /// current header, payload, or data region. Zero means it has an item to
    /// produce, or an error to report, without input.
    pub(crate) fn wanted(&self) -> usize {
        match &self.phase {
            Phase::Header | Phase::OldSparse(_) => 512 - self.collect.len(),
            Phase::Metadata { size, .. } => clamp(*size) - self.collect.len(),
            Phase::Padding(left) | Phase::MetadataPadding { left, .. } => clamp(*left),
            Phase::Sparse10(_, map) => map.extra.map_or(1, clamp),
            Phase::Data(data) => match data.piece() {
                Piece::Physical(len) => clamp(len),
                Piece::Hole(_) | Piece::Finished => 0,
            },
            Phase::End | Phase::Failed => 0,
        }
    }

    /// The next part of the current entry's data, or `None` between entries.
    pub(crate) fn data_piece(&self) -> Option<Piece> {
        match &self.phase {
            Phase::Data(data) => Some(data.piece()),
            _ => None,
        }
    }

    /// The most bytes the parser can take next when the caller discards the
    /// current entry's data: all of its remaining stored bytes, rather than
    /// one sparse extent at a time. [`Self::advance`] consumes them one
    /// extent per call.
    pub(crate) fn wanted_for_skip(&self) -> usize {
        match &self.phase {
            Phase::Data(data) if data.physical_left != 0 => clamp(data.physical_left),
            _ => self.wanted(),
        }
    }

    /// The logical offset of the next data byte of the current entry, or zero
    /// between entries.
    #[cfg(feature = "unpack")]
    pub(crate) fn data_offset(&self) -> u64 {
        self.data_position().unwrap_or(0)
    }

    /// The logical offset of the next data byte of the current entry, or
    /// `None` once the parser has left its data, which offset zero alone
    /// cannot tell from an entry with nothing read.
    pub(crate) fn data_position(&self) -> Option<u64> {
        match &self.phase {
            Phase::Data(data) => Some(data.logical_pos),
            _ => None,
        }
    }

    /// Where the current entry's data stands, so holes delivered after it can
    /// be taken back with [`Self::rewind_holes`].
    #[cfg(feature = "unpack")]
    pub(crate) fn hole_mark(&self) -> Option<HoleMark> {
        match &self.phase {
            Phase::Data(data) => Some(HoleMark {
                index: data.index,
                logical_pos: data.logical_pos,
                physical_left: data.physical_left,
            }),
            _ => None,
        }
    }

    /// Takes back the holes recorded as delivered since `mark`, when no stored
    /// byte was consumed in between.
    #[cfg(feature = "unpack")]
    pub(crate) fn rewind_holes(&mut self, mark: HoleMark) {
        if let Phase::Data(data) = &mut self.phase
            && data.physical_left == mark.physical_left
            && data.logical_pos >= mark.logical_pos
        {
            data.index = mark.index;
            data.logical_pos = mark.logical_pos;
        }
    }

    /// Records `len` zeroes of the current hole as delivered.
    pub(crate) fn consume_hole(&mut self, len: u64) {
        if let Phase::Data(data) = &mut self.phase {
            data.consume_hole(len);
        }
    }

    /// Records `len` stored bytes, read by the caller, as delivered.
    pub(crate) fn consume_physical(&mut self, len: u64) {
        if let Phase::Data(data) = &mut self.phase {
            data.consume_physical(len);
            self.raw += len;
        }
    }

    /// Consumes bytes from `input` until it produces an item or needs more
    /// input. Returns the number of bytes consumed. Given at most
    /// [`Self::wanted`] bytes, it consumes all of them.
    pub(crate) fn advance<'a>(&mut self, input: &'a [u8]) -> Result<(usize, Option<Item<'a>>)> {
        let mut used = 0;
        loop {
            let rest = &input[used..];
            // An error returns with the phase left as `Failed`.
            match std::mem::replace(&mut self.phase, Phase::Failed) {
                Phase::Failed => return Err(failed()),
                Phase::End => {
                    // Bytes after the end-of-archive marker are not archive.
                    self.phase = Phase::End;
                    return Ok((input.len(), None));
                }
                Phase::Header => {
                    let n = fill(&mut self.collect, 512, rest);
                    used += n;
                    self.raw += n as u64;
                    if self.collect.len() < 512 {
                        self.phase = Phase::Header;
                        return Ok((used, None));
                    }
                    let mut block = [0_u8; 512];
                    block.copy_from_slice(&self.collect);
                    self.collect.clear();
                    if let Some(item) = self.on_header(&block)? {
                        return Ok((used, Some(item)));
                    }
                }
                Phase::Metadata { flag, size } => {
                    let n = fill(&mut self.collect, clamp(size), rest);
                    used += n;
                    self.raw += n as u64;
                    if (self.collect.len() as u64) < size {
                        self.phase = Phase::Metadata { flag, size };
                        return Ok((used, None));
                    }
                    self.phase = Phase::MetadataPadding {
                        flag,
                        left: padding(size),
                    };
                }
                Phase::MetadataPadding { flag, left } => {
                    let (n, left) = self.skip(left, rest);
                    used += n;
                    if left != 0 {
                        self.phase = Phase::MetadataPadding { flag, left };
                        return Ok((used, None));
                    }
                    let payload = std::mem::replace(&mut self.collect, Vec::with_capacity(512));
                    self.on_metadata(flag, payload)?;
                    self.phase = Phase::Header;
                }
                Phase::Padding(left) => {
                    let (n, left) = self.skip(left, rest);
                    used += n;
                    if left != 0 {
                        self.phase = Phase::Padding(left);
                        return Ok((used, None));
                    }
                    self.phase = Phase::Header;
                }
                Phase::OldSparse(member) => {
                    let n = fill(&mut self.collect, 512, rest);
                    used += n;
                    self.raw += n as u64;
                    if self.collect.len() < 512 {
                        self.phase = Phase::OldSparse(member);
                        return Ok((used, None));
                    }
                    if let Some(entry) = self.on_old_sparse_block(member)? {
                        return Ok((used, Some(Item::Entry(entry))));
                    }
                }
                Phase::Sparse10(member, map) => {
                    let (n, entry) = self.on_sparse_1_0_map(member, map, rest)?;
                    used += n;
                    if let Some(entry) = entry {
                        return Ok((used, Some(Item::Entry(entry))));
                    }
                    if matches!(self.phase, Phase::Sparse10(..)) {
                        return Ok((used, None));
                    }
                }
                Phase::Data(data) => {
                    let (n, item) = self.advance_data(data, rest);
                    return Ok((used + n, item));
                }
            }
        }
    }

    /// Consumes up to `left` bytes of `input`; returns how many it consumed
    /// and how many remain.
    fn skip(&mut self, left: u64, input: &[u8]) -> (usize, u64) {
        let n = clamp(left).min(input.len());
        self.raw += n as u64;
        (n, left - n as u64)
    }

    fn advance_data<'a>(
        &mut self,
        mut data: DataState,
        input: &'a [u8],
    ) -> (usize, Option<Item<'a>>) {
        match data.piece() {
            Piece::Hole(len) => {
                data.consume_hole(len);
                self.phase = Phase::Data(data);
                (0, Some(Item::Hole(len)))
            }
            Piece::Physical(len) => {
                let n = clamp(len).min(input.len());
                if n == 0 {
                    self.phase = Phase::Data(data);
                    return (0, None);
                }
                data.consume_physical(n as u64);
                self.raw += n as u64;
                self.phase = Phase::Data(data);
                (n, Some(Item::Data(&input[..n])))
            }
            Piece::Finished => {
                self.phase = Phase::Padding(data.padding);
                (0, Some(Item::EntryEnd))
            }
        }
    }

    /// Reports the end of input. A clean end between members yields
    /// [`Item::End`]; anywhere else the archive is truncated. Call it only
    /// once [`Self::advance`] has nothing more to produce without input.
    pub(crate) fn eof(&mut self) -> Result<Option<Item<'static>>> {
        match std::mem::replace(&mut self.phase, Phase::Failed) {
            Phase::Header if self.collect.is_empty() => {
                self.finish_stream()?;
                self.phase = Phase::End;
                Ok(Some(Item::End))
            }
            Phase::End => {
                self.phase = Phase::End;
                Ok(None)
            }
            Phase::Failed => Err(failed()),
            Phase::Data(_) => Err(error(ErrorKind::UnexpectedEof, "truncated entry data")),
            _ => Err(error(ErrorKind::UnexpectedEof, "truncated tar archive")),
        }
    }

    fn finish_stream(&self) -> Result<()> {
        if self.local_pax.is_some() || self.long_name.is_some() || self.long_link.is_some() {
            return Err(invalid("extension entry was not followed by a member"));
        }
        Ok(())
    }

    fn on_header(&mut self, block: &[u8; 512]) -> Result<Option<Item<'static>>> {
        if block.iter().all(|byte| *byte == 0) {
            self.zero_blocks += 1;
            if self.zero_blocks == 2 {
                self.finish_stream()?;
                self.phase = Phase::End;
                return Ok(Some(Item::End));
            }
            self.phase = Phase::Header;
            return Ok(None);
        }
        if self.zero_blocks != 0 {
            return Err(invalid(
                "tar zero block was not followed by a second zero block",
            ));
        }
        verify_checksum(block)?;
        let header = parse_header(block)?;
        let flag = header.type_flag;
        let size = header.stored_size;

        // Only the magic identifies the format, as in GNU tar and
        // libarchive. Some writers emit other version bytes, such as
        // Maven's plexus-archiver, which writes `ustar\0` with `\0\0`.
        let magic = &block[257..263];
        let is_ustar = magic == b"ustar\0";
        let is_gnu = magic == b"ustar ";
        if matches!(flag, b'x' | b'g') && !is_ustar {
            return Err(invalid("PAX extension requires a USTAR carrier"));
        }
        if matches!(flag, b'L' | b'K') && !(is_ustar || is_gnu) {
            return Err(invalid(
                "GNU long-name/link extension requires a USTAR or GNU carrier",
            ));
        }

        if matches!(flag, b'x' | b'g' | b'L' | b'K') {
            if size > MAX_METADATA_SIZE {
                return Err(error(
                    ErrorKind::InvalidData,
                    "tar metadata exceeds 1 MiB limit",
                ));
            }
            if flag == b'g' {
                let total = self
                    .global_pax_bytes
                    .checked_add(size)
                    .ok_or_else(|| invalid("global PAX metadata size overflow"))?;
                if total > MAX_METADATA_SIZE {
                    return Err(invalid(
                        "global PAX metadata exceeds 1 MiB limit per archive",
                    ));
                }
                self.global_pax_bytes = total;
            }
            let size_usize =
                usize::try_from(size).map_err(|_| invalid("metadata size cannot fit in memory"))?;
            self.collect = Vec::with_capacity(size_usize);
            self.phase = Phase::Metadata { flag, size };
            return Ok(None);
        }

        Ok(self.start_member(block, header)?.map(Item::Entry))
    }

    fn on_metadata(&mut self, flag: u8, payload: Vec<u8>) -> Result<()> {
        match flag {
            b'x' => {
                if self.local_pax.is_some() {
                    return Err(invalid("two local PAX headers describe one entry"));
                }
                self.local_pax = Some(parse_pax(&payload)?);
            }
            b'g' => {
                let records = parse_pax(&payload)?;
                // Sparse metadata describes one member, not an inherited default.
                if records
                    .iter()
                    .any(|(key, _)| key.starts_with("GNU.sparse."))
                {
                    return Err(invalid("GNU sparse PAX metadata is not valid globally"));
                }
                // An empty header changes nothing. Adding a layer for it would
                // keep every earlier layer alive while a caller holds the
                // previous entry's metadata, with no payload bytes to bound it.
                // A record with an empty value is a deletion, so it applies.
                if records.is_empty() {
                    return Ok(());
                }
                for (key, value) in &records {
                    self.global_pax.insert(key.clone(), value.clone());
                }
                if let Some(layer) = self.global_pax_snapshot.as_mut().and_then(Rc::get_mut) {
                    layer.records.extend(records);
                } else {
                    self.global_pax_snapshot = Some(Rc::new(PaxLayer {
                        parent: self.global_pax_snapshot.take(),
                        records: records.into_iter().collect(),
                    }));
                }
            }
            b'L' => {
                if self.long_name.is_some() {
                    return Err(invalid("two GNU long-name headers describe one entry"));
                }
                self.long_name = Some(trim_metadata(payload));
            }
            b'K' => {
                if self.long_link.is_some() {
                    return Err(invalid("two GNU long-link headers describe one entry"));
                }
                self.long_link = Some(trim_metadata(payload));
            }
            _ => unreachable!("only extension flags carry metadata"),
        }
        Ok(())
    }

    /// Starts a member: resolves its header, then reads its sparse map or
    /// starts its data.
    fn start_member(&mut self, block: &[u8; 512], header: Header) -> Result<Option<EntryMetadata>> {
        let mut member = self.resolve_member(header)?;
        if member.flag == b'S' {
            if &block[257..265] != b"ustar  \0" {
                return Err(invalid("old GNU sparse entry lacks a GNU header"));
            }
            for chunk in block[386..482].as_chunks::<24>().0 {
                if !push_sparse_pair(&mut member.map, &chunk[..12], &chunk[12..])? {
                    break;
                }
            }
            member.realsize_field.copy_from_slice(&block[483..495]);
            // Include the inline descriptors and each full continuation block.
            member.metadata_bytes = 96;
            if block[482] != 0 {
                self.expect_old_sparse_block(member)?;
                return Ok(None);
            }
            return self.finish_old_sparse(*member).map(Some);
        }
        if !member.has_pax_sparse {
            let physical_size = member.physical_size;
            return self.finish_member(*member, None, physical_size).map(Some);
        }
        self.start_pax_sparse(member)
    }

    /// Applies the pending extension headers to a member's header.
    fn resolve_member(&mut self, mut header: Header) -> Result<Box<Member>> {
        let flag = header.type_flag;
        let size = header.stored_size;
        let pax_global = self.global_pax_snapshot.clone();
        let pax_local = self.local_pax.take().unwrap_or_default();
        let pax_local_keys = pax_local
            .iter()
            .map(|(key, _)| key.clone())
            .collect::<BTreeSet<_>>();

        // Resolve only fields used by header/sparse interpretation. Other
        // global records remain shared until a caller requests them.
        let mut pax = Vec::new();
        for key in PAX_HEADER_KEYS {
            if let Some(value) = self
                .global_pax
                .get(key)
                .filter(|_| !pax_local_keys.contains(key))
            {
                pax.push((key.to_owned(), value.clone()));
            }
        }
        for (key, value) in self.global_pax.range("GNU.sparse.".to_owned()..) {
            if !key.starts_with("GNU.sparse.") {
                break;
            }
            if !pax_local_keys.contains(key) {
                pax.push((key.clone(), value.clone()));
            }
        }
        pax.extend(
            pax_local
                .iter()
                .filter(|(key, _)| {
                    PAX_HEADER_KEYS.contains(&key.as_str()) || key.starts_with("GNU.sparse.")
                })
                .cloned(),
        );
        if self.long_name.is_some() && pax_value(&pax, "path").is_some_and(|path| !path.is_empty())
        {
            return Err(invalid(
                "PAX path and GNU long-name describe the same entry",
            ));
        }
        if self.long_link.is_some()
            && pax_value(&pax, "linkpath").is_some_and(|link| !link.is_empty())
        {
            return Err(invalid(
                "PAX linkpath and GNU long-link describe the same entry",
            ));
        }
        apply_pax_header(&mut header, &pax)?;
        if let Some(name) = self.long_name.take() {
            header.path = name;
        }
        if let Some(link) = self.long_link.take() {
            header.link_name = Some(link);
        }

        // GNU sparse PAX archives use the tar header's size for the packed
        // body. Some writers (notably Go's archive/tar) also emit a PAX
        // `size` record containing the logical sparse size.
        let pax_size = header.stored_size;
        let has_pax_sparse = pax.iter().any(|(key, _)| key.starts_with("GNU.sparse."));
        if has_pax_sparse && !matches!(flag, 0 | b'0' | b'7') {
            return Err(invalid("GNU sparse PAX metadata requires a regular file"));
        }
        let physical_size = if has_pax_sparse { size } else { pax_size };
        if matches!(flag, b'1'..=b'6') && (size != 0 || physical_size != 0) {
            return Err(invalid("nonregular tar entry cannot carry payload"));
        }
        header.stored_size = physical_size;
        Ok(Box::new(Member {
            header,
            flag,
            pax,
            pax_global,
            pax_local,
            pax_local_keys,
            pax_size,
            has_pax_sparse,
            physical_size,
            physical_left: physical_size,
            map: Vec::new(),
            metadata_bytes: 0,
            realsize_field: [0; 12],
            logical: 0,
        }))
    }

    /// Reads a member's GNU sparse PAX metadata. Format 1.0 keeps its map at
    /// the start of the data, which is read next.
    fn start_pax_sparse(&mut self, mut member: Box<Member>) -> Result<Option<EntryMetadata>> {
        let physical_size = member.physical_size;
        let pax = &member.pax;
        let major = pax_text_checked(pax, "GNU.sparse.major")?;
        let minor = pax_text_checked(pax, "GNU.sparse.minor")?;
        if major == Some("1") && minor == Some("0") {
            if pax.iter().any(|(key, _)| {
                matches!(
                    key.as_str(),
                    "GNU.sparse.map"
                        | "GNU.sparse.numblocks"
                        | "GNU.sparse.offset"
                        | "GNU.sparse.numbytes"
                        | "GNU.sparse.size"
                )
            }) {
                return Err(invalid(
                    "GNU sparse 1.0 metadata mixes sparse representations",
                ));
            }
            member.logical = pax_u64_checked(pax, "GNU.sparse.realsize")?
                .ok_or_else(|| invalid("PAX sparse 1.0 lacks GNU.sparse.realsize"))?;
            self.phase = Phase::Sparse10(member, Box::default());
            return Ok(None);
        }
        let is_version_zero = major == Some("0") && matches!(minor, Some("0" | "1"));
        if (major.is_some() || minor.is_some()) && !is_version_zero {
            return Err(invalid(
                "unsupported or contradictory GNU sparse PAX version",
            ));
        }
        let size = pax_u64_checked(pax, "GNU.sparse.size")?;
        let realsize = pax_u64_checked(pax, "GNU.sparse.realsize")?;
        if size
            .zip(realsize)
            .is_some_and(|(size, realsize)| size != realsize)
        {
            return Err(invalid(
                "GNU sparse PAX metadata has conflicting logical sizes",
            ));
        }
        let logical = size
            .or(realsize)
            .ok_or_else(|| invalid("GNU sparse PAX metadata lacks logical size"))?;
        let map = if let Some(value) = pax_text_checked(pax, "GNU.sparse.map")? {
            if pax
                .iter()
                .any(|(key, _)| matches!(key.as_str(), "GNU.sparse.offset" | "GNU.sparse.numbytes"))
            {
                return Err(invalid("GNU sparse PAX metadata mixes maps and pairs"));
            }
            let map = parse_sparse_csv(value)?;
            if pax_u64_checked(pax, "GNU.sparse.numblocks")?
                .is_some_and(|count| usize::try_from(count).ok() != Some(map.len()))
            {
                return Err(invalid("GNU sparse PAX map count does not match"));
            }
            map
        } else if let Some(count) = pax_u64_checked(pax, "GNU.sparse.numblocks")? {
            parse_sparse_pairs(pax, count)?
        } else {
            return Err(invalid("orphaned GNU sparse PAX metadata"));
        };
        validate_sparse(&map, logical, physical_size, true)?;
        self.finish_member(*member, Some(map), logical).map(Some)
    }

    /// Waits for another old GNU sparse extension block, within the
    /// metadata limit.
    fn expect_old_sparse_block(&mut self, mut member: Box<Member>) -> Result<()> {
        member.metadata_bytes = member
            .metadata_bytes
            .checked_add(BLOCK)
            .ok_or_else(|| invalid("old GNU sparse metadata size overflow"))?;
        if member.metadata_bytes > MAX_METADATA_SIZE {
            return Err(invalid("old GNU sparse metadata exceeds 1 MiB limit"));
        }
        self.collect.clear();
        self.phase = Phase::OldSparse(member);
        Ok(())
    }

    fn on_old_sparse_block(&mut self, mut member: Box<Member>) -> Result<Option<EntryMetadata>> {
        let mut ext = [0_u8; 512];
        ext.copy_from_slice(&self.collect);
        self.collect.clear();
        for chunk in ext[..504].as_chunks::<24>().0 {
            if !push_sparse_pair(&mut member.map, &chunk[..12], &chunk[12..])? {
                break;
            }
        }
        if member.map.len() > MAX_SPARSE_SEGMENTS {
            return Err(invalid("sparse map has too many segments"));
        }
        if ext[504] != 0 {
            self.expect_old_sparse_block(member)?;
            return Ok(None);
        }
        self.finish_old_sparse(*member).map(Some)
    }

    fn finish_old_sparse(&mut self, mut member: Member) -> Result<EntryMetadata> {
        let logical = parse_number(&member.realsize_field)?;
        let map = std::mem::take(&mut member.map);
        validate_sparse(&map, logical, member.physical_size, true)?;
        self.finish_member(member, Some(map), logical)
    }

    /// Consumes GNU sparse 1.0 map bytes from `input`, one decimal line at a
    /// time, then the padding that follows the map.
    fn on_sparse_1_0_map(
        &mut self,
        mut member: Box<Member>,
        mut map: Box<SparseMap>,
        input: &[u8],
    ) -> Result<(usize, Option<EntryMetadata>)> {
        let mut used = 0;
        loop {
            if let Some(extra) = map.extra {
                let n = clamp(extra).min(input.len() - used);
                used += n;
                self.raw += n as u64;
                let extra = extra - n as u64;
                if extra != 0 {
                    map.extra = Some(extra);
                    self.phase = Phase::Sparse10(member, map);
                    return Ok((used, None));
                }
                let map_bytes = map.consumed + padding(map.consumed);
                let packed = member
                    .physical_size
                    .checked_sub(map_bytes)
                    .ok_or_else(|| invalid("sparse map exceeds entry size"))?;
                let segments = std::mem::take(&mut map.map);
                validate_sparse(&segments, member.logical, packed, true)?;
                let logical = member.logical;
                return self
                    .finish_member(*member, Some(segments), logical)
                    .map(|entry| (used, Some(entry)));
            }
            if map.count.is_some_and(|count| map.map.len() == count) {
                let map_bytes = map
                    .consumed
                    .checked_add(padding(map.consumed))
                    .ok_or_else(|| invalid("sparse map overflow"))?;
                let extra = map_bytes - map.consumed;
                if extra > member.physical_left {
                    return Err(invalid("sparse map exceeds entry size"));
                }
                member.physical_left -= extra;
                map.extra = Some(extra);
                continue;
            }
            if map.consumed >= MAX_METADATA_SIZE {
                return Err(invalid("GNU sparse 1.0 metadata exceeds 1 MiB limit"));
            }
            if member.physical_left == 0 {
                return Err(invalid("truncated GNU sparse 1.0 map"));
            }
            let Some(&byte) = input.get(used) else {
                self.phase = Phase::Sparse10(member, map);
                return Ok((used, None));
            };
            used += 1;
            self.raw += 1;
            member.physical_left -= 1;
            map.consumed += 1;
            if byte != b'\n' {
                if !byte.is_ascii_digit() || map.digits.len() == 20 {
                    return Err(invalid("invalid decimal in GNU sparse 1.0 map"));
                }
                map.digits.push(byte);
                continue;
            }
            if map.digits.is_empty() {
                return Err(invalid("empty decimal in GNU sparse 1.0 map"));
            }
            let value = parse_decimal(&map.digits)?;
            map.digits.clear();
            if map.count.is_none() {
                let count = usize::try_from(value)
                    .map_err(|_| invalid("sparse segment count is too large"))?;
                if count > MAX_SPARSE_SEGMENTS {
                    return Err(invalid("sparse map has too many segments"));
                }
                map.count = Some(count);
            } else if let Some(offset) = map.offset.take() {
                map.map.push(SparseSegment { offset, len: value });
            } else {
                map.offset = Some(value);
            }
        }
    }

    /// Applies the checks that need the whole member, then starts its data.
    fn finish_member(
        &mut self,
        member: Member,
        map: Option<Vec<SparseSegment>>,
        logical_size: u64,
    ) -> Result<EntryMetadata> {
        let Member {
            mut header,
            flag,
            pax,
            pax_global,
            pax_local,
            pax_local_keys,
            pax_size,
            has_pax_sparse,
            physical_size,
            physical_left,
            ..
        } = member;
        if has_pax_sparse && pax_size != physical_size && pax_size != logical_size {
            return Err(invalid(
                "GNU sparse PAX size conflicts with physical and logical sizes",
            ));
        }
        if let Some(name) = pax_value(&pax, "GNU.sparse.name") {
            header.path = name.to_vec();
        }
        if header.path.is_empty() && pax_value(&pax, "path").is_some_and(<[u8]>::is_empty) {
            return Err(invalid("PAX path deletion leaves entry without a path"));
        }
        if matches!(flag, b'1' | b'2')
            && pax_value(&pax, "linkpath").is_some_and(<[u8]>::is_empty)
            && header.link_name.as_ref().is_none_or(Vec::is_empty)
        {
            return Err(invalid(
                "PAX linkpath deletion leaves link without a target",
            ));
        }
        let kind = EntryType::from_flag(flag);
        if header.path.is_empty() {
            return Err(invalid("tar entry has an empty effective path"));
        }
        if header.path.contains(&0) {
            return Err(invalid("tar entry path contains a NUL byte"));
        }
        if matches!(kind, EntryType::Symlink | EntryType::Hardlink)
            && header
                .link_name
                .as_ref()
                .is_none_or(|target| target.is_empty() || target.contains(&0))
        {
            return Err(invalid("tar link entry has an empty or NUL-bearing target"));
        }
        let sparse: Option<Rc<[SparseSegment]>> = map.map(Into::into);
        let mut data = DataState {
            map: sparse.clone(),
            index: 0,
            logical_pos: 0,
            logical_size,
            physical_left,
            padding: padding(physical_size),
        };
        data.skip_ended_segments();
        self.phase = Phase::Data(data);
        Ok(EntryMetadata {
            header,
            kind,
            pax_global,
            pax_local,
            pax_local_keys,
            sparse,
            logical_size,
        })
    }
}

fn failed() -> io::Error {
    error(
        ErrorKind::InvalidInput,
        "tar archive cannot be read further after an earlier error",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A USTAR header block for `name`, `size` bytes of type `flag`.
    fn block(name: &str, size: usize, flag: u8) -> Vec<u8> {
        let mut block = vec![0_u8; 512];
        block[..name.len()].copy_from_slice(name.as_bytes());
        block[100..108].copy_from_slice(b"0000644\0");
        block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        block[156] = flag;
        block[257..263].copy_from_slice(b"ustar\0");
        block[263..265].copy_from_slice(b"00");
        block[148..156].fill(b' ');
        let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
        block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        block
    }

    fn member(tar: &mut Vec<u8>, name: &str, flag: u8, data: &[u8]) {
        tar.extend(block(name, data.len(), flag));
        tar.extend(data);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }

    /// The metadata of each entry in `tar`, fed as the parser asks.
    fn entries(tar: &[u8]) -> Vec<EntryMetadata> {
        let mut parser = Parser::new();
        let mut input = tar;
        let mut entries = vec![];
        loop {
            let want = parser.wanted().min(input.len());
            let (used, item) = parser.advance(&input[..want]).unwrap();
            input = &input[used..];
            match item {
                Some(Item::Entry(meta)) => entries.push(meta),
                Some(Item::End) => return entries,
                _ => {}
            }
        }
    }

    /// An empty global PAX header adds no layer that would keep the earlier
    /// ones alive; a record with an empty value still applies.
    #[test]
    fn an_empty_global_pax_header_changes_nothing() {
        let mut tar = Vec::new();
        member(&mut tar, "g", b'g', b"13 comment=x\n");
        member(&mut tar, "a", b'0', b"");
        member(&mut tar, "g", b'g', b"");
        member(&mut tar, "b", b'0', b"");
        member(&mut tar, "g", b'g', b"12 comment=\n");
        member(&mut tar, "c", b'0', b"");
        tar.extend([0_u8; 1024]);
        let entries = entries(&tar);
        let layer = |meta: &EntryMetadata| meta.pax_global.clone().unwrap();
        assert!(Rc::ptr_eq(&layer(&entries[0]), &layer(&entries[1])));
        let comment = |meta: &EntryMetadata| {
            meta.pax_extensions()
                .find(|(key, _)| *key == "comment")
                .map(|(_, value)| value.to_vec())
        };
        assert_eq!(comment(&entries[1]), Some(b"x".to_vec()));
        assert!(!Rc::ptr_eq(&layer(&entries[1]), &layer(&entries[2])));
        assert_ne!(comment(&entries[2]), Some(b"x".to_vec()));
    }
}

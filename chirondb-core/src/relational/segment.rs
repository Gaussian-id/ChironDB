//! Immutable sorted storage runs for native relational rows and indexes.
//!
//! The segment owns integrity and bounded point-lookup metadata inside the
//! existing application-level encryption envelope. Publication remains the
//! manifest's responsibility, so an interrupted writer can leave only an
//! unreachable immutable file.

mod admission;
mod generation;
mod record;
mod streaming;
use admission::AccountedMetadata;
pub(in crate::relational) use admission::EncodedBuffer;
pub(in crate::relational) use record::{OWNER_BYTES as RECORD_OWNER_BYTES, RecordBytes};

pub(super) use generation::Generation;
pub(super) use streaming::SegmentCursor;

use std::{fs, path::Path, sync::Arc};

use crc32fast::Hasher;
use serde::{Deserialize, Serialize};

use crate::{
    GaussError, Result,
    encryption::{FileType, PersistentFile},
    fs_util::Durability,
};

const MAGIC: &[u8; 8] = b"CHRNRSG1";
const VERSION: u32 = 2;
const HEADER_LEN: usize = 56;
const RECORD_HEADER_LEN: usize = 12;
pub(super) const SPARSE_STRIDE: usize = 128;
const BLOOM_HASHES: u8 = 3;
const MIN_BLOOM_BYTES: usize = 64;
const MAX_BLOOM_BYTES: usize = 8 * 1024 * 1024;
const MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;

#[cfg(test)]
thread_local! {
    /// Framed records decoded on this thread (index, locator and row loads).
    pub(super) static FRAMES_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Prefix-cursor frames and plaintext bytes, counted per frame where the
    /// lookup metrics were once incremented.
    pub(super) static PREFIX_FRAMES: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
    /// Frame keys compared against a prefix cursor's lower bound.
    pub(super) static BOUND_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SegmentKind {
    Row,
    Index,
}

impl SegmentKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Row => 1,
            Self::Index => 2,
        }
    }

    fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            1 => Ok(Self::Row),
            2 => Ok(Self::Index),
            _ => Err(corruption(format!("unknown relational segment kind {tag}"))),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct SegmentRecord {
    pub key: RecordBytes,
    pub value: RecordBytes,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SparseEntry {
    pub key: Vec<u8>,
    /// Plaintext byte offset relative to the beginning of the record body.
    pub offset: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SegmentMetadata {
    pub kind: SegmentKind,
    pub sequence: u64,
    pub record_count: u64,
    pub min_key: Option<Vec<u8>>,
    pub max_key: Option<Vec<u8>>,
    pub bloom_hashes: u8,
    pub bloom: Vec<u8>,
    pub sparse_stride: u32,
    pub sparse: Vec<SparseEntry>,
}

impl SegmentMetadata {
    pub fn may_contain(&self, key: &[u8]) -> bool {
        if self.record_count == 0 || self.bloom.is_empty() {
            return false;
        }
        let bits = self.bloom.len() * 8;
        (0..self.bloom_hashes).all(|seed| {
            let bit = bloom_hash(key, seed) % bits;
            self.bloom[bit / 8] & (1 << (bit % 8)) != 0
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(test)]
pub(super) struct ImmutableSegment {
    pub metadata: SegmentMetadata,
    pub records: Vec<SegmentRecord>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(test)]
pub(super) struct SegmentLookup {
    pub value: Vec<u8>,
    pub records_examined: usize,
    pub plaintext_bytes_read: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(test)]
pub(super) struct SegmentScan {
    pub records: Vec<SegmentRecord>,
    pub records_examined: usize,
    pub plaintext_bytes_read: usize,
}

#[derive(Debug)]
struct SegmentLayout {
    file: Arc<PersistentFile>,
    metadata: AccountedMetadata,
    body_start: usize,
    body_end: usize,
    body_crc: u32,
    // Last field: close the mapping before deleting a private run directory.
    // Both full and prefix cursors share this layout and keep it alive.
    _scratch: Option<tempfile::TempDir>,
    _generation: Option<Arc<Generation>>,
    _scratch_parent: Option<Arc<tempfile::TempDir>>,
}

#[derive(Debug)]
pub(super) struct SegmentReader {
    layout: Arc<SegmentLayout>,
}

impl SegmentReader {
    pub(super) fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            layout: Arc::new(open_segment(path)?),
        })
    }

    pub(super) fn open_scratch(path: &Path, directory: tempfile::TempDir) -> Result<Self> {
        let mut layout = open_segment(path)?;
        layout._scratch = Some(directory);
        Ok(Self {
            layout: Arc::new(layout),
        })
    }

    pub(super) fn open_generation(path: &Path, generation: Arc<Generation>) -> Result<Self> {
        let mut layout = open_segment(path)?;
        layout._generation = Some(generation);
        Ok(Self {
            layout: Arc::new(layout),
        })
    }

    pub(super) fn path(&self) -> &Path {
        self.layout.file.path()
    }

    /// Only fresh readers are adopted; full/prefix cursors subsequently share
    /// this owner so a dropped map cannot recursively remove a live run.
    pub(super) fn with_scratch_parent(mut self, parent: Arc<tempfile::TempDir>) -> Self {
        Arc::get_mut(&mut self.layout)
            .expect("fresh scratch reader")
            ._scratch_parent = Some(parent);
        self
    }
    pub(super) fn metadata(&self) -> &SegmentMetadata {
        &self.layout.metadata
    }
    #[cfg(test)]
    pub(super) fn scan_prefix(&self, prefix: &[u8], limit: usize) -> Result<SegmentScan> {
        scan_layout_prefix(&self.layout, prefix, limit)
    }

    pub(super) fn prefix_cursor(&self, prefix: &[u8]) -> Result<SegmentPrefixCursor> {
        SegmentPrefixCursor::new(Arc::clone(&self.layout), prefix)
    }

    pub(super) fn prefix_cursor_from(
        &self,
        prefix: &[u8],
        lower_bound: &[u8],
    ) -> Result<SegmentPrefixCursor> {
        SegmentPrefixCursor::new_from(Arc::clone(&self.layout), prefix, lower_bound)
    }

    pub(super) fn range_cursor_from(&self, lower_bound: &[u8]) -> Result<SegmentPrefixCursor> {
        SegmentPrefixCursor::new_range_from(Arc::clone(&self.layout), lower_bound)
    }

    pub(super) fn cursor(&self) -> SegmentCursor {
        SegmentCursor::from_layout(Arc::clone(&self.layout))
    }

    #[cfg(test)]
    pub(super) fn scratch_directory(&self) -> Option<&Path> {
        self.layout
            ._scratch
            .as_ref()
            .map(|directory| directory.path())
    }

    pub(super) fn read_record(&self, offset: usize, length: usize) -> Result<SegmentRecord> {
        let (_, record, _) = read_frame(
            &self.layout,
            offset,
            Some(length),
            crate::resource_profile::current().sql_request_working_set_bytes as usize,
        )?;
        Ok(record)
    }
}

/// One framed record at a time, retaining the same immutable mapping as its
/// snapshot. Sparse routing never allocates an entire 128-record block.
pub(super) struct SegmentPrefixCursor {
    layout: Arc<SegmentLayout>,
    prefix: RecordBytes,
    lower_bound: RecordBytes,
    offset: usize,
    /// A frame at or past `lower_bound` was reached. Keys only grow after it,
    /// so later frames skip the bound comparison; `admits` still checks each.
    reached_bound: bool,
    finished: bool,
    /// Frames and plaintext bytes read but not yet published to the lookup
    /// metrics. A registry lookup per record cost ~40% of an index walk.
    unpublished: (u64, u64),
}

impl Drop for SegmentPrefixCursor {
    fn drop(&mut self) {
        let (records, bytes) = std::mem::take(&mut self.unpublished);
        if records > 0 {
            metrics::counter!("chirondb_relational_segment_lookup_records_total")
                .increment(records);
            metrics::counter!("chirondb_relational_segment_lookup_plaintext_bytes_total")
                .increment(bytes);
        }
    }
}

impl SegmentPrefixCursor {
    fn new(layout: Arc<SegmentLayout>, prefix: &[u8]) -> Result<Self> {
        Self::new_from(layout, prefix, prefix)
    }

    fn new_from(layout: Arc<SegmentLayout>, prefix: &[u8], lower_bound: &[u8]) -> Result<Self> {
        if prefix.is_empty() {
            return Err(invalid("relational segment prefix must not be empty"));
        }
        Self::new_inner(layout, prefix, lower_bound)
    }

    fn new_range_from(layout: Arc<SegmentLayout>, lower_bound: &[u8]) -> Result<Self> {
        if lower_bound.is_empty() {
            return Err(invalid("relational segment range bound must not be empty"));
        }
        Self::new_inner(layout, b"", lower_bound)
    }

    fn new_inner(layout: Arc<SegmentLayout>, prefix: &[u8], lower_bound: &[u8]) -> Result<Self> {
        if !lower_bound.starts_with(prefix) {
            return Err(invalid("relational segment lower bound is outside prefix"));
        }
        // Exact-key probes often touch several disjoint immutable runs. Do
        // not decode a sparse block when this run cannot contain the prefix.
        let outside = match layout.metadata.min_key.as_deref() {
            None => true,
            Some(min_key) => {
                let max_key = layout
                    .metadata
                    .max_key
                    .as_deref()
                    .ok_or_else(|| corruption("non-empty segment is missing maximum key"))?;
                max_key < lower_bound
                    || (!prefix.is_empty() && min_key > prefix && !min_key.starts_with(prefix))
            }
        };
        if outside {
            return Ok(Self {
                offset: layout.body_end,
                layout,
                prefix: RecordBytes::copy(prefix)?,
                lower_bound: RecordBytes::copy(lower_bound)?,
                reached_bound: false,
                finished: true,
                unpublished: (0, 0),
            });
        }
        let position = layout
            .metadata
            .sparse
            .partition_point(|entry| entry.key.as_slice() < lower_bound)
            .saturating_sub(1);
        let relative = layout
            .metadata
            .sparse
            .get(position)
            .map_or(0, |entry| entry.offset);
        let offset = usize::try_from(relative)
            .ok()
            .and_then(|offset| layout.body_start.checked_add(offset))
            .filter(|offset| *offset <= layout.body_end)
            .ok_or_else(|| corruption("prefix cursor offset overflow"))?;
        Ok(Self {
            layout,
            prefix: RecordBytes::copy(prefix)?,
            lower_bound: RecordBytes::copy(lower_bound)?,
            offset,
            reached_bound: false,
            finished: false,
            unpublished: (0, 0),
        })
    }

    /// Moves the cursor forward to `lower_bound`, which must not precede its
    /// current bound. It re-seeks only when the sparse entry for the new bound
    /// lies past the current position; otherwise it keeps reading forward,
    /// which never reads more frames than a fresh seek would. Returns whether
    /// it re-seeked.
    pub(super) fn advance_to(&mut self, lower_bound: &[u8]) -> Result<bool> {
        if lower_bound < self.lower_bound.as_slice() {
            return Err(invalid("relational segment cursor cannot move backwards"));
        }
        let fresh = Self::new_inner(Arc::clone(&self.layout), &self.prefix, lower_bound)?;
        if self.finished || fresh.finished || fresh.offset > self.offset {
            *self = fresh;
            return Ok(true);
        }
        self.lower_bound = RecordBytes::copy(lower_bound)?;
        // The raised bound has not been reached yet: compare keys again.
        self.reached_bound = false;
        Ok(false)
    }

    fn read_next(&mut self) -> Result<Option<SegmentRecord>> {
        // Metric totals are identical to one increment per frame; they are
        // published once per cursor, when it is dropped or replaced.
        let (mut records, mut bytes) = std::mem::take(&mut self.unpublished);
        let result = self.read_next_counted(&mut records, &mut bytes);
        self.unpublished = (records, bytes);
        result
    }

    fn read_next_counted(
        &mut self,
        records: &mut u64,
        bytes: &mut u64,
    ) -> Result<Option<SegmentRecord>> {
        while let Some(start) = self.skip_below_bound(records, bytes)? {
            // [2] The first frame at or past the bound: full read and CRC.
            let (_, record, end) = read_frame(
                &self.layout,
                start,
                None,
                crate::resource_profile::current().sql_request_working_set_bytes as usize,
            )?;
            self.consumed(start, end, records, bytes);
            match self.admits(&record.key) {
                Some(true) => return Ok(Some(record)),
                Some(false) => return Ok(None),
                None => {}
            }
        }
        Ok(None)
    }

    /// The next record, borrowed by `visit` instead of returned. A frame of
    /// up to [`SMALL_FRAME`] bytes is read and verified on the stack, so a
    /// walk of small frames (index entries) allocates and charges nothing
    /// per frame; a larger one takes the owned path of [`Iterator::next`].
    pub(super) fn visit_next<T>(
        &mut self,
        mut visit: impl FnMut(&[u8], &[u8]) -> T,
    ) -> Result<Option<T>> {
        if self.finished {
            return Ok(None);
        }
        let (mut records, mut bytes) = std::mem::take(&mut self.unpublished);
        let result = (|| {
            while let Some(start) = self.skip_below_bound(&mut records, &mut bytes)? {
                let mut frame = [0; SMALL_FRAME];
                let (admitted, end) = match read_small_frame(&self.layout, start, &mut frame)? {
                    Some((key, value, end)) => (
                        self.admits(key).map(|ok| ok.then(|| visit(key, value))),
                        end,
                    ),
                    None => {
                        let (_, record, end) = read_frame(
                            &self.layout,
                            start,
                            None,
                            crate::resource_profile::current().sql_request_working_set_bytes
                                as usize,
                        )?;
                        let admitted = self
                            .admits(&record.key)
                            .map(|ok| ok.then(|| visit(&record.key, &record.value)));
                        (admitted, end)
                    }
                };
                self.consumed(start, end, &mut records, &mut bytes);
                if let Some(visited) = admitted {
                    return Ok(visited);
                }
            }
            Ok(None)
        })();
        self.unpublished = (records, bytes);
        if !matches!(result, Ok(Some(_))) {
            self.finished = true;
        }
        result
    }

    /// [1] Steps over frames before the bound, comparing only their keys and
    /// skipping value copy and CRC; returns where the next frame at or past
    /// the bound starts. Every frame the cursor yields is read and verified.
    fn skip_below_bound(&mut self, records: &mut u64, bytes: &mut u64) -> Result<Option<usize>> {
        if self.reached_bound {
            return Ok((self.offset < self.layout.body_end).then_some(self.offset));
        }
        while self.offset < self.layout.body_end {
            super::check_sql_cancelled_hot()?;
            let start = self.offset;
            let (below, end) = frame_key_below(&self.layout, start, &self.lower_bound)?;
            if !below {
                self.reached_bound = true;
                return Ok(Some(start));
            }
            self.consumed(start, end, records, bytes);
        }
        Ok(None)
    }

    fn consumed(&mut self, start: usize, end: usize, records: &mut u64, bytes: &mut u64) {
        self.offset = end;
        *records += 1;
        *bytes += (end - start) as u64;
        #[cfg(test)]
        PREFIX_FRAMES.with(|frames| {
            let (count, size) = frames.get();
            frames.set((count + 1, size + (end - start) as u64));
        });
    }

    /// For a verified key: `None` below the bound (read on), `Some(false)`
    /// past the prefix (the cursor ends), `Some(true)` yielded.
    fn admits(&self, key: &[u8]) -> Option<bool> {
        (key >= self.lower_bound.as_slice()).then(|| key.starts_with(&self.prefix))
    }
}

impl Iterator for SegmentPrefixCursor {
    type Item = Result<SegmentRecord>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        match self.read_next() {
            Ok(Some(record)) => Some(Ok(record)),
            result => {
                self.finished = true;
                result.transpose()
            }
        }
    }
}

#[cfg(test)]
pub(super) fn write_segment(
    path: &Path,
    kind: SegmentKind,
    sequence: u64,
    records: &[SegmentRecord],
) -> Result<AccountedMetadata> {
    write_segment_iter(path, kind, sequence, records.iter(), records.len())
}

#[cfg(test)]
pub(super) fn write_segment_iter<'a>(
    path: &Path,
    kind: SegmentKind,
    sequence: u64,
    records: impl Iterator<Item = &'a SegmentRecord> + Clone,
    count: usize,
) -> Result<AccountedMetadata> {
    streaming::write_records(path, kind, sequence, records, count, Durability::Durable)
}

/// [`write_segment`] with the durability chosen by the directory's owner.
pub(super) fn write_segment_as(
    path: &Path,
    kind: SegmentKind,
    sequence: u64,
    records: &[SegmentRecord],
    durability: Durability,
) -> Result<AccountedMetadata> {
    streaming::write_records(
        path,
        kind,
        sequence,
        records.iter(),
        records.len(),
        durability,
    )
}

pub(super) fn write_segment_stream<I: Iterator<Item = Result<SegmentRecord>>>(
    path: &Path,
    kind: SegmentKind,
    sequence: u64,
    source: impl Fn() -> Result<I>,
) -> Result<AccountedMetadata> {
    write_segment_stream_as(path, kind, sequence, Durability::Durable, source)
}

/// [`write_segment_stream`] with the durability chosen by the directory's owner.
pub(super) fn write_segment_stream_as<I: Iterator<Item = Result<SegmentRecord>>>(
    path: &Path,
    kind: SegmentKind,
    sequence: u64,
    durability: Durability,
    source: impl Fn() -> Result<I>,
) -> Result<AccountedMetadata> {
    streaming::write_stream(path, kind, sequence, durability, source)
}

#[cfg(test)]
pub(super) fn read_segment(path: &Path) -> Result<ImmutableSegment> {
    let cursor = SegmentCursor::open(path)?;
    let metadata = cursor.metadata().clone();
    let records = cursor.collect::<Result<Vec<_>>>()?;
    Ok(ImmutableSegment { metadata, records })
}

/// Performs a bounded exact-key lookup using min/max, Bloom, and the sparse
/// directory. It authenticates/decrypts only the selected plaintext range and
/// verifies every examined record independently; full scans additionally check
/// the whole-body CRC.
#[cfg(test)]
pub(super) fn lookup_segment(path: &Path, key: &[u8]) -> Result<Option<SegmentLookup>> {
    let layout = open_segment(path)?;
    let Some(min_key) = layout.metadata.min_key.as_deref() else {
        return Ok(None);
    };
    let max_key = layout
        .metadata
        .max_key
        .as_deref()
        .ok_or_else(|| corruption("non-empty segment is missing maximum key"))?;
    if key < min_key || key > max_key || !layout.metadata.may_contain(key) {
        return Ok(None);
    }
    let position = layout
        .metadata
        .sparse
        .partition_point(|entry| entry.key.as_slice() <= key)
        .saturating_sub(1);
    let entry = layout
        .metadata
        .sparse
        .get(position)
        .ok_or_else(|| corruption("sparse directory cannot route an in-range key"))?;
    let start =
        usize::try_from(entry.offset).map_err(|_| corruption("sparse offset exceeds usize"))?;
    let body_len = layout.body_end - layout.body_start;
    let end = layout
        .metadata
        .sparse
        .get(position + 1)
        .map(|next| usize::try_from(next.offset))
        .transpose()
        .map_err(|_| corruption("sparse offset exceeds usize"))?
        .unwrap_or(body_len);
    let bytes = layout.file.read_range_admitted(
        layout
            .body_start
            .checked_add(start)
            .ok_or_else(|| corruption("lookup start overflow"))?
            ..layout
                .body_start
                .checked_add(end)
                .ok_or_else(|| corruption("lookup end overflow"))?,
    )?;
    let mut cursor = 0_usize;
    let mut examined = 0_usize;
    while cursor < bytes.len() {
        let (record, next) = decode_record(&bytes, cursor)?;
        examined += 1;
        match record.key.as_slice().cmp(key) {
            std::cmp::Ordering::Less => cursor = next,
            std::cmp::Ordering::Equal => {
                return Ok(Some(SegmentLookup {
                    value: record.value.to_vec(),
                    records_examined: examined,
                    plaintext_bytes_read: bytes.len(),
                }));
            }
            std::cmp::Ordering::Greater => return Ok(None),
        }
    }
    Ok(None)
}

/// Scans one contiguous key prefix from sparse-directory routed ranges.
/// Callers must provide a finite limit so a low-selectivity index cannot turn
/// an equality lookup into an unaccounted full-segment materialization.
#[cfg(test)]
pub(super) fn scan_segment_prefix(path: &Path, prefix: &[u8], limit: usize) -> Result<SegmentScan> {
    SegmentReader::open(path)?.scan_prefix(prefix, limit)
}

#[cfg(test)]
fn scan_layout_prefix(layout: &SegmentLayout, prefix: &[u8], limit: usize) -> Result<SegmentScan> {
    if prefix.is_empty() || limit == 0 {
        return Err(invalid(
            "relational segment prefix scans require a non-empty prefix and positive limit",
        ));
    }
    let Some(min_key) = layout.metadata.min_key.as_deref() else {
        return Ok(SegmentScan {
            records: Vec::new(),
            records_examined: 0,
            plaintext_bytes_read: 0,
        });
    };
    let max_key = layout
        .metadata
        .max_key
        .as_deref()
        .ok_or_else(|| corruption("non-empty segment is missing maximum key"))?;
    if max_key < prefix || (min_key > prefix && !min_key.starts_with(prefix)) {
        return Ok(SegmentScan {
            records: Vec::new(),
            records_examined: 0,
            plaintext_bytes_read: 0,
        });
    }
    let mut sparse_position = layout
        .metadata
        .sparse
        .partition_point(|entry| entry.key.as_slice() < prefix)
        .saturating_sub(1);
    let body_len = layout.body_end - layout.body_start;
    let mut scan = SegmentScan {
        records: Vec::new(),
        records_examined: 0,
        plaintext_bytes_read: 0,
    };
    while sparse_position < layout.metadata.sparse.len() {
        let start = usize::try_from(layout.metadata.sparse[sparse_position].offset)
            .map_err(|_| corruption("sparse offset exceeds usize"))?;
        let end = layout
            .metadata
            .sparse
            .get(sparse_position + 1)
            .map(|next| usize::try_from(next.offset))
            .transpose()
            .map_err(|_| corruption("sparse offset exceeds usize"))?
            .unwrap_or(body_len);
        let bytes = layout.file.read_range_admitted(
            layout
                .body_start
                .checked_add(start)
                .ok_or_else(|| corruption("prefix scan start overflow"))?
                ..layout
                    .body_start
                    .checked_add(end)
                    .ok_or_else(|| corruption("prefix scan end overflow"))?,
        )?;
        scan.plaintext_bytes_read = scan
            .plaintext_bytes_read
            .checked_add(bytes.len())
            .ok_or_else(|| {
                GaussError::ResourceExhausted("prefix scan byte count overflow".into())
            })?;
        let mut cursor = 0_usize;
        while cursor < bytes.len() {
            let (record, next) = decode_record(&bytes, cursor)?;
            scan.records_examined = scan.records_examined.checked_add(1).ok_or_else(|| {
                GaussError::ResourceExhausted("prefix scan record count overflow".into())
            })?;
            if record.key.as_slice() < prefix {
                cursor = next;
                continue;
            }
            if !record.key.starts_with(prefix) {
                return Ok(scan);
            }
            scan.records.push(record);
            if scan.records.len() == limit {
                return Ok(scan);
            }
            cursor = next;
        }
        sparse_position += 1;
    }
    Ok(scan)
}

pub(super) fn remove_segment_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn open_segment(path: &Path) -> Result<SegmentLayout> {
    let file = Arc::new(PersistentFile::open(path)?);
    if file.len() < HEADER_LEN {
        return Err(corruption("relational segment is shorter than its header"));
    }
    let header = file.read_range_admitted(0..HEADER_LEN)?;
    if &header[..8] != MAGIC {
        return Err(corruption("relational segment magic is unsupported"));
    }
    let version = u32::from_le_bytes(header[8..12].try_into().expect("segment version"));
    if version != VERSION {
        return Err(corruption(format!(
            "unsupported relational segment version {version}; expected {VERSION}"
        )));
    }
    let kind = SegmentKind::from_tag(header[12])?;
    if header[13..16] != [0_u8; 3] {
        return Err(corruption("relational segment reserved bytes are non-zero"));
    }
    let sequence = u64::from_le_bytes(header[16..24].try_into().expect("segment sequence"));
    let record_count = u64::from_le_bytes(header[24..32].try_into().expect("record count"));
    let metadata_len = bounded_length(&header[32..40], MAX_METADATA_BYTES, "metadata")?;
    let body_len = bounded_length(&header[40..48], usize::MAX - HEADER_LEN, "body")?;
    let metadata_crc = u32::from_le_bytes(header[48..52].try_into().expect("metadata CRC"));
    let body_crc = u32::from_le_bytes(header[52..56].try_into().expect("body CRC"));
    let body_start = HEADER_LEN
        .checked_add(metadata_len)
        .ok_or_else(|| corruption("relational segment metadata offset overflow"))?;
    let body_end = body_start
        .checked_add(body_len)
        .ok_or_else(|| corruption("relational segment body offset overflow"))?;
    if body_end != file.len() {
        return Err(corruption("relational segment length mismatch"));
    }
    let metadata = admission::read_metadata(&file, HEADER_LEN..body_start, metadata_crc)?;
    validate_metadata(&metadata, kind, sequence, record_count, body_len)?;
    Ok(SegmentLayout {
        file,
        metadata,
        body_start,
        body_end,
        body_crc,
        _scratch: None,
        _generation: None,
        _scratch_parent: None,
    })
}

fn validate_metadata(
    metadata: &SegmentMetadata,
    kind: SegmentKind,
    sequence: u64,
    record_count: u64,
    body_len: usize,
) -> Result<()> {
    let expected_sparse = usize::try_from(record_count)
        .map_err(|_| corruption("record count exceeds usize"))?
        .div_ceil(SPARSE_STRIDE);
    let empty_shape = record_count == 0
        && metadata.min_key.is_none()
        && metadata.max_key.is_none()
        && metadata.sparse.is_empty()
        && body_len == 0;
    let non_empty_shape = record_count > 0
        && metadata.min_key.is_some()
        && metadata.max_key.is_some()
        && metadata.sparse.len() == expected_sparse
        && metadata
            .sparse
            .first()
            .is_some_and(|entry| entry.offset == 0)
        && metadata
            .sparse
            .windows(2)
            .all(|pair| pair[0].key < pair[1].key && pair[0].offset < pair[1].offset)
        && metadata
            .sparse
            .iter()
            .all(|entry| usize::try_from(entry.offset).is_ok_and(|offset| offset < body_len));
    if metadata.kind != kind
        || metadata.sequence != sequence
        || metadata.record_count != record_count
        || metadata.bloom_hashes != BLOOM_HASHES
        || metadata.bloom.is_empty()
        || metadata.sparse_stride != SPARSE_STRIDE as u32
        || (!empty_shape && !non_empty_shape)
    {
        return Err(corruption("relational segment metadata/header mismatch"));
    }
    Ok(())
}

/// Reserve each payload before copying/decrypting its range. Returned byte
/// owners keep their leases after the cursor advances, closes, or is moved.
/// Whether the key of the frame at `offset` sorts before `bound`, and the
/// frame's end, without reading its value or checking its CRC.
fn frame_key_below(layout: &SegmentLayout, offset: usize, bound: &[u8]) -> Result<(bool, usize)> {
    #[cfg(test)]
    BOUND_PROBES.with(|probes| probes.set(probes.get() + 1));
    // [1] The header is copied to the stack: no allocation or memory charge.
    let header_end = offset
        .checked_add(RECORD_HEADER_LEN)
        .filter(|end| offset >= layout.body_start && *end <= layout.body_end)
        .ok_or_else(|| corruption("row locator points outside its source body"))?;
    let mut header = [0; RECORD_HEADER_LEN];
    layout.file.read_into(offset, &mut header)?;
    let key_len = u32::from_le_bytes(header[..4].try_into().expect("key length")) as usize;
    let value_len = u32::from_le_bytes(header[4..8].try_into().expect("value length")) as usize;
    let key_end = header_end
        .checked_add(key_len)
        .ok_or_else(|| corruption("record key offset overflow"))?;
    let end = key_end
        .checked_add(value_len)
        .filter(|end| *end <= layout.body_end)
        .ok_or_else(|| corruption("truncated relational segment record"))?;
    // [2] Short keys (every index and row key today) are compared from the
    //     stack too; a longer one goes through an admitted range.
    const STACK_KEY: usize = 64;
    let below = if key_len <= STACK_KEY {
        let mut key = [0; STACK_KEY];
        layout.file.read_into(header_end, &mut key[..key_len])?;
        &key[..key_len] < bound
    } else {
        layout
            .file
            .read_range_admitted(header_end..key_end)?
            .as_ref()
            < bound
    };
    Ok((below, end))
}

fn read_frame(
    layout: &SegmentLayout,
    offset: usize,
    expected_length: Option<usize>,
    record_limit: usize,
) -> Result<([u8; RECORD_HEADER_LEN], SegmentRecord, usize)> {
    let (header, header_end, key_end, end) = frame_bounds(layout, offset)?;
    if expected_length.is_some_and(|length| end - offset != length) {
        return Err(corruption("row locator frame length mismatch"));
    }
    if end - offset > record_limit {
        return Err(GaussError::ResourceExhausted(
            "relational segment record exceeds SQL working-set budget".into(),
        ));
    }
    let key = RecordBytes::read(&layout.file, header_end..key_end)?;
    let value = RecordBytes::read(&layout.file, key_end..end)?;
    if record_crc(&key, &value) != u32::from_le_bytes(header[8..].try_into().expect("record CRC")) {
        return Err(corruption("relational segment record CRC mismatch"));
    }
    Ok((header, SegmentRecord { key, value }, end))
}

/// Frames up to this size are verified on the stack by
/// [`SegmentPrefixCursor::visit_next`].
const SMALL_FRAME: usize = 256;

/// The header and the key, value and frame ends of the frame at `offset`,
/// checked against the body. Counts the frame read for tests.
fn frame_bounds(
    layout: &SegmentLayout,
    offset: usize,
) -> Result<([u8; RECORD_HEADER_LEN], usize, usize, usize)> {
    super::check_sql_cancelled_hot()?;
    #[cfg(test)]
    FRAMES_READ.with(|frames| frames.set(frames.get() + 1));
    let mut header = [0; RECORD_HEADER_LEN];
    frame_header_end(layout, offset)?;
    layout.file.read_into(offset, &mut header)?;
    let (header_end, key_end, end) = frame_ends(layout, offset, &header)?;
    Ok((header, header_end, key_end, end))
}

/// Where the header of the frame at `offset` ends, if it lies in the body.
fn frame_header_end(layout: &SegmentLayout, offset: usize) -> Result<usize> {
    offset
        .checked_add(RECORD_HEADER_LEN)
        .filter(|end| offset >= layout.body_start && *end <= layout.body_end)
        .ok_or_else(|| corruption("row locator points outside its source body"))
}

/// The header, key and frame ends of the frame at `offset` with `header`,
/// checked against the body.
fn frame_ends(
    layout: &SegmentLayout,
    offset: usize,
    header: &[u8; RECORD_HEADER_LEN],
) -> Result<(usize, usize, usize)> {
    let header_end = frame_header_end(layout, offset)?;
    let key_len = u32::from_le_bytes(header[..4].try_into().expect("key length")) as usize;
    let value_len = u32::from_le_bytes(header[4..8].try_into().expect("value length")) as usize;
    let key_end = header_end
        .checked_add(key_len)
        .ok_or_else(|| corruption("record key offset overflow"))?;
    let end = key_end
        .checked_add(value_len)
        .filter(|end| *end <= layout.body_end)
        .ok_or_else(|| corruption("truncated relational segment record"))?;
    Ok((header_end, key_end, end))
}

/// A verified small frame's key, value and end offset.
type SmallFrame<'f> = (&'f [u8], &'f [u8], usize);

/// The CRC-verified key and value of a frame of at most [`SMALL_FRAME`]
/// bytes and the frame's end. One read of up to [`SMALL_FRAME`] bytes covers
/// header and body (one chunk lookup on encrypted storage instead of two);
/// `None` for a larger frame, which [`read_frame`] reads again.
fn read_small_frame<'f>(
    layout: &SegmentLayout,
    offset: usize,
    frame: &'f mut [u8; SMALL_FRAME],
) -> Result<Option<SmallFrame<'f>>> {
    super::check_sql_cancelled_hot()?;
    frame_header_end(layout, offset)?;
    let read = (layout.body_end - offset).min(SMALL_FRAME);
    layout.file.read_into(offset, &mut frame[..read])?;
    let header: [u8; RECORD_HEADER_LEN] = frame[..RECORD_HEADER_LEN]
        .try_into()
        .expect("record header");
    let (_, key_end, end) = frame_ends(layout, offset, &header)?;
    if end - offset > SMALL_FRAME {
        return Ok(None);
    }
    #[cfg(test)]
    FRAMES_READ.with(|frames| frames.set(frames.get() + 1));
    let (key, value) =
        frame[RECORD_HEADER_LEN..end - offset].split_at(key_end - offset - RECORD_HEADER_LEN);
    if record_crc(key, value) != u32::from_le_bytes(header[8..].try_into().expect("record CRC")) {
        return Err(corruption("relational segment record CRC mismatch"));
    }
    Ok(Some((key, value, end)))
}

#[cfg(test)]
fn decode_record(bytes: &[u8], cursor: usize) -> Result<(SegmentRecord, usize)> {
    let header_end = cursor
        .checked_add(RECORD_HEADER_LEN)
        .ok_or_else(|| corruption("record header offset overflow"))?;
    let header = bytes
        .get(cursor..header_end)
        .ok_or_else(|| corruption("truncated relational segment record header"))?;
    let key_len = u32::from_le_bytes(header[..4].try_into().expect("key length")) as usize;
    let value_len = u32::from_le_bytes(header[4..8].try_into().expect("value length")) as usize;
    let expected_crc = u32::from_le_bytes(header[8..12].try_into().expect("record CRC"));
    let key_end = header_end
        .checked_add(key_len)
        .ok_or_else(|| corruption("record key offset overflow"))?;
    let value_end = key_end
        .checked_add(value_len)
        .ok_or_else(|| corruption("record value offset overflow"))?;
    let key = bytes
        .get(header_end..key_end)
        .ok_or_else(|| corruption("truncated relational segment key"))?;
    let value = bytes
        .get(key_end..value_end)
        .ok_or_else(|| corruption("truncated relational segment value"))?;
    if record_crc(key, value) != expected_crc {
        return Err(corruption("relational segment record CRC mismatch"));
    }
    Ok((
        SegmentRecord {
            key: (key.to_vec()).into(),
            value: (value.to_vec()).into(),
        },
        value_end,
    ))
}

fn bounded_length(bytes: &[u8], maximum: usize, label: &str) -> Result<usize> {
    let value = u64::from_le_bytes(bytes.try_into().expect("segment length"));
    let value = usize::try_from(value)
        .map_err(|_| corruption(format!("relational segment {label} length exceeds usize")))?;
    if value > maximum {
        return Err(corruption(format!(
            "relational segment {label} length exceeds its bound"
        )));
    }
    Ok(value)
}

fn bloom_insert(bloom: &mut [u8], key: &[u8]) {
    let bits = bloom.len() * 8;
    for seed in 0..BLOOM_HASHES {
        let bit = bloom_hash(key, seed) % bits;
        bloom[bit / 8] |= 1 << (bit % 8);
    }
}

fn bloom_hash(key: &[u8], seed: u8) -> usize {
    let mut hasher = Hasher::new();
    hasher.update(&[seed]);
    hasher.update(key);
    hasher.finalize() as usize
}

fn record_crc(key: &[u8], value: &[u8]) -> u32 {
    let mut hasher = Hasher::new();
    hasher.update(key);
    hasher.update(value);
    hasher.finalize()
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut hasher = Hasher::new();
    hasher.update(bytes);
    hasher.finalize()
}

fn invalid(message: impl Into<String>) -> GaussError {
    GaussError::InvalidRequest(message.into())
}

fn corruption(message: impl Into<String>) -> GaussError {
    GaussError::SegmentCorruption {
        path: "relational-segment".into(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn immutable_segment_round_trips_sorted_records_and_metadata() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("rows.rseg");
        let records = vec![
            SegmentRecord {
                key: (b"a".to_vec()).into(),
                value: (b"one".to_vec()).into(),
            },
            SegmentRecord {
                key: (b"b".to_vec()).into(),
                value: (b"two".to_vec()).into(),
            },
        ];
        let written = write_segment(&path, SegmentKind::Row, 7, &records).unwrap();
        assert_eq!(written.min_key.as_deref(), Some(b"a".as_slice()));
        assert_eq!(written.max_key.as_deref(), Some(b"b".as_slice()));
        assert_eq!(written.sparse.len(), 1);
        assert!(written.may_contain(b"a"));
        let recovered = read_segment(&path).unwrap();
        assert_eq!(recovered.metadata, *written);
        assert_eq!(recovered.records, records);
    }

    #[test]
    fn immutable_segment_rejects_unsorted_and_corrupt_bytes() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("index.rseg");
        let unsorted = vec![
            SegmentRecord {
                key: (b"b".to_vec()).into(),
                value: (Vec::new()).into(),
            },
            SegmentRecord {
                key: (b"a".to_vec()).into(),
                value: (Vec::new()).into(),
            },
        ];
        assert!(write_segment(&path, SegmentKind::Index, 1, &unsorted).is_err());
        let records = vec![SegmentRecord {
            key: (b"a".to_vec()).into(),
            value: (Vec::new()).into(),
        }];
        write_segment(&path, SegmentKind::Index, 1, &records).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&path, bytes).unwrap();
        assert!(read_segment(&path).is_err());
        assert!(lookup_segment(&path, b"a").is_err());
    }

    #[test]
    fn sparse_directory_bounds_exact_point_lookup() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("lookup.rseg");
        let records = (0_u32..400)
            .map(|value| SegmentRecord {
                key: (format!("key-{value:04}").into_bytes()).into(),
                value: (value.to_le_bytes().to_vec()).into(),
            })
            .collect::<Vec<_>>();
        let metadata = write_segment(&path, SegmentKind::Index, 9, &records).unwrap();
        assert_eq!(metadata.sparse.len(), 4);
        for value in [0_u32, 127, 128, 255, 399] {
            let key = format!("key-{value:04}");
            let found = lookup_segment(&path, key.as_bytes()).unwrap().unwrap();
            assert_eq!(found.value, value.to_le_bytes());
            assert!(found.records_examined <= SPARSE_STRIDE);
            assert!(found.plaintext_bytes_read < fs::metadata(&path).unwrap().len() as usize);
        }
        assert!(lookup_segment(&path, b"aaa").unwrap().is_none());
        assert!(lookup_segment(&path, b"zzz").unwrap().is_none());
        assert!(lookup_segment(&path, b"key-0128x").unwrap().is_none());
    }

    #[test]
    fn sparse_directory_bounds_prefix_scan_and_limit() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("prefix.rseg");
        let records = (0_u32..400)
            .map(|value| SegmentRecord {
                key: (format!("key-{value:04}").into_bytes()).into(),
                value: (value.to_le_bytes().to_vec()).into(),
            })
            .collect::<Vec<_>>();
        write_segment(&path, SegmentKind::Index, 11, &records).unwrap();

        let scan = scan_segment_prefix(&path, b"key-01", 10).unwrap();
        assert_eq!(scan.records.len(), 10);
        assert_eq!(scan.records[0].key.as_slice(), b"key-0100");
        assert_eq!(scan.records[9].key.as_slice(), b"key-0109");
        assert!(scan.records_examined <= SPARSE_STRIDE);
        assert!(scan.plaintext_bytes_read < fs::metadata(&path).unwrap().len() as usize);

        let all = scan_segment_prefix(&path, b"key-039", 32).unwrap();
        assert_eq!(all.records.len(), 10);
        assert_eq!(all.records[0].key.as_slice(), b"key-0390");
        assert_eq!(all.records[9].key.as_slice(), b"key-0399");
        assert!(
            scan_segment_prefix(&path, b"zzz", 1)
                .unwrap()
                .records
                .is_empty()
        );
        assert!(scan_segment_prefix(&path, b"", 1).is_err());
        assert!(scan_segment_prefix(&path, b"key", 0).is_err());
    }

    #[test]
    fn prefix_cursor_skips_disjoint_runs_without_reading_frames() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("prefix-range.rseg");
        let records = (100_u32..300)
            .map(|value| SegmentRecord {
                key: format!("key-{value:04}").into_bytes().into(),
                value: value.to_le_bytes().to_vec().into(),
            })
            .collect::<Vec<_>>();
        write_segment(&path, SegmentKind::Index, 12, &records).unwrap();
        let reader = SegmentReader::open(&path).unwrap();
        for prefix in [b"aaa".as_slice(), b"key-0300", b"zzz"] {
            let mut cursor = reader.prefix_cursor(prefix).unwrap();
            assert!(cursor.finished, "{prefix:?} must be outside the run");
            assert_eq!(cursor.offset, cursor.layout.body_end);
            assert!(cursor.next().is_none());
        }
        let mut matching = reader.prefix_cursor(b"key-01").unwrap();
        assert!(!matching.finished);
        assert_eq!(
            matching.next().unwrap().unwrap().key.as_slice(),
            b"key-0100"
        );
        let mut whole = reader.prefix_cursor(b"key").unwrap();
        assert!(!whole.finished);
        assert_eq!(whole.next().unwrap().unwrap().key.as_slice(), b"key-0100");
    }

    #[test]
    fn prefix_cursor_from_seeks_sparse_directory_and_keeps_prefix_bound() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("range.rseg");
        let records = (0_u32..1024)
            .map(|value| SegmentRecord {
                key: format!("key-{value:04}").into_bytes().into(),
                value: value.to_le_bytes().to_vec().into(),
            })
            .collect::<Vec<_>>();
        write_segment(&path, SegmentKind::Index, 1, &records).unwrap();
        let reader = SegmentReader::open(&path).unwrap();
        let mut cursor = reader.prefix_cursor_from(b"key-", b"key-0800").unwrap();
        assert_eq!(
            cursor.offset,
            cursor.layout.body_start + reader.metadata().sparse[6].offset as usize
        );
        assert_eq!(cursor.next().unwrap().unwrap(), records[800]);
        assert_eq!(cursor.collect::<Result<Vec<_>>>().unwrap(), records[801..]);

        let mut outside = reader.prefix_cursor_from(b"key-", b"key-1024").unwrap();
        assert!(outside.finished);
        assert!(outside.next().is_none());
        assert!(reader.prefix_cursor_from(b"key-", b"other").is_err());
    }

    #[test]
    fn visited_frames_match_owned_frames_and_small_frames_still_check_crc() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("visit.rseg");
        // Every 7th frame is past SMALL_FRAME, so both read paths alternate.
        let records = (0_u32..600)
            .map(|value| SegmentRecord {
                key: format!("key-{value:04}").into_bytes().into(),
                value: vec![(value % 251) as u8; if value % 7 == 0 { 2 * SMALL_FRAME } else { 16 }]
                    .into(),
            })
            .collect::<Vec<_>>();
        write_segment(&path, SegmentKind::Index, 13, &records).unwrap();
        let reader = SegmentReader::open(&path).unwrap();
        for (prefix, lower) in [
            (b"key-".as_slice(), b"key-".as_slice()),
            (b"key-0", b"key-0123"),
            (b"key-04", b"key-04"),
            (b"key-", b"key-0599"),
            (b"zzz", b"zzz"),
        ] {
            let owned = reader
                .prefix_cursor_from(prefix, lower)
                .unwrap()
                .map(|record| record.map(|record| (record.key.to_vec(), record.value.to_vec())))
                .collect::<Result<Vec<_>>>()
                .unwrap();
            let mut cursor = reader.prefix_cursor_from(prefix, lower).unwrap();
            let mut visited = Vec::new();
            while let Some(record) = cursor
                .visit_next(|key, value| (key.to_vec(), value.to_vec()))
                .unwrap()
            {
                visited.push(record);
            }
            assert_eq!(visited, owned, "{prefix:?} from {lower:?}");
            assert!(cursor.visit_next(|_, _| ()).unwrap().is_none());
        }
        // A flipped value byte in a small frame fails its CRC on the visit path.
        let mut bytes = fs::read(&path).unwrap();
        let at = bytes
            .windows(8)
            .position(|window| window == b"key-0123")
            .unwrap()
            + 8;
        bytes[at] ^= 0xff;
        fs::write(&path, bytes).unwrap();
        let reader = SegmentReader::open(&path).unwrap();
        let mut cursor = reader.prefix_cursor_from(b"key-", b"key-0123").unwrap();
        assert!(cursor.visit_next(|_, _| ()).is_err());
        assert!(cursor.visit_next(|_, _| ()).unwrap().is_none());
    }

    #[test]
    fn prefix_cursor_streams_single_frames_and_retains_unlinked_generation() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("cursor.rseg");
        let records = (0..400)
            .map(|id| SegmentRecord {
                key: (format!("key-{id:04}").into_bytes()).into(),
                value: (vec![37; 8192]).into(),
            })
            .collect::<Vec<_>>();
        write_segment(&path, SegmentKind::Index, 1, &records).unwrap();
        let reader = SegmentReader::open(&path).unwrap();
        assert!(reader.prefix_cursor(b"").is_err());
        let mut cursor = reader.prefix_cursor(b"key-01").unwrap();
        assert_eq!(cursor.next().unwrap().unwrap(), records[100]);
        let offset = cursor.offset;
        assert_eq!(cursor.next().unwrap().unwrap(), records[101]);
        assert_eq!(
            cursor.offset - offset,
            RECORD_HEADER_LEN + records[101].key.len() + 8192
        );
        drop(reader);
        fs::remove_file(&path).unwrap();
        assert_eq!(
            cursor.collect::<Result<Vec<_>>>().unwrap(),
            records[102..200]
        );
        assert!(SegmentReader::open(&path).is_err());

        write_segment(&path, SegmentKind::Index, 1, &records).unwrap();
        let reader = SegmentReader::open(&path).unwrap();
        let mut encoded = fs::read(&path).unwrap();
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        // In-place overwrite, preserving the size of the active mapping.
        use std::io::Write;
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .write_all(&encoded)
            .unwrap();
        let mut cursor = reader.prefix_cursor(b"key-0399").unwrap();
        assert!(cursor.next().unwrap().is_err());
        assert!(cursor.next().is_none());
    }
}

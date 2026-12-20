use std::{borrow::Borrow, collections::HashMap};

use serde_json::Value;

use crate::{
    filter::tokenize,
    model::{Point, SparseVector},
};

// ── BM25 parameters ──────────────────────────────────────────────────────────

const BM25_K1: f32 = 1.5;
const BM25_B: f32 = 0.75;

/// Compute BM25-weighted sparse vectors from text fields in a collection.
///
/// `text_fields` lists which payload fields to treat as text.  Empty means
/// every top-level string value is included.  The term vocabulary is built from
/// `corpus` on each call; call once per batch for efficiency.
pub fn bm25_encode_text(
    text: &str,
    corpus: &HashMap<String, Point>,
    text_fields: &[String],
) -> SparseVector {
    let corpus_stats = build_bm25_corpus(corpus, text_fields);
    encode_bm25(&corpus_stats, text)
}

/// Corpus statistics required to compute BM25 weights.
pub struct Bm25Corpus {
    /// Stable term → dimension-index mapping (sorted term order → stable dim).
    term_to_dim: HashMap<String, u32>,
    /// Per-dimension document frequency (how many docs contain the term).
    dim_df: HashMap<u32, usize>,
    /// Total number of documents in the corpus.
    doc_count: usize,
    /// Sum of all document lengths (token counts) for avgdl.
    total_tokens: usize,
}

/// Build BM25 corpus statistics from a collection's current points.
pub fn build_bm25_corpus(points: &HashMap<String, Point>, text_fields: &[String]) -> Bm25Corpus {
    build_bm25_corpus_from_points(&points.values().collect::<Vec<_>>(), text_fields)
}

/// Slice-of-refs variant: multi-segment collections pass the chained live
/// view (streamer + searchers) without materializing a merged map.
pub fn build_bm25_corpus_from_points(points: &[&Point], text_fields: &[String]) -> Bm25Corpus {
    // Collect all unique terms and assign stable dimension indices.
    let mut all_terms: Vec<String> = Vec::new();
    for point in points.iter() {
        for term in extract_text_terms(point, text_fields) {
            if !all_terms.contains(&term) {
                all_terms.push(term);
            }
        }
    }
    all_terms.sort();
    let term_to_dim: HashMap<String, u32> = all_terms
        .into_iter()
        .enumerate()
        .map(|(i, t)| (t, i as u32))
        .collect();

    let mut dim_df: HashMap<u32, usize> = HashMap::new();
    let mut total_tokens = 0_usize;

    for point in points.iter() {
        let terms = extract_text_terms(point, text_fields);
        total_tokens += terms.len();
        let doc_terms: std::collections::HashSet<String> = terms.into_iter().collect();
        for term in &doc_terms {
            if let Some(&dim) = term_to_dim.get(term) {
                *dim_df.entry(dim).or_default() += 1;
            }
        }
    }

    Bm25Corpus {
        term_to_dim,
        dim_df,
        doc_count: points.len(),
        total_tokens,
    }
}

/// Encode a text string as a BM25-weighted sparse vector using the given corpus.
pub fn encode_bm25(corpus: &Bm25Corpus, text: &str) -> SparseVector {
    if corpus.doc_count == 0 {
        return SparseVector {
            indices: Vec::new(),
            values: Vec::new(),
        };
    }

    let n = corpus.doc_count as f32;
    let avgdl = if corpus.doc_count == 0 {
        1.0
    } else {
        corpus.total_tokens as f32 / corpus.doc_count as f32
    };

    let terms = tokenize(text);
    let doc_len = terms.len() as f32;
    if terms.is_empty() {
        return SparseVector {
            indices: Vec::new(),
            values: Vec::new(),
        };
    }

    // Count term frequencies in the query document.
    let mut tf: HashMap<String, f32> = HashMap::new();
    for term in &terms {
        *tf.entry(term.clone()).or_default() += 1.0;
    }

    let mut indices: Vec<u32> = Vec::new();
    let mut values: Vec<f32> = Vec::new();

    for (term, &raw_tf) in &tf {
        let Some(&dim) = corpus.term_to_dim.get(term) else {
            continue;
        };
        let df = corpus.dim_df.get(&dim).copied().unwrap_or(0) as f32;
        let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
        let tf_norm = raw_tf * (BM25_K1 + 1.0)
            / (raw_tf + BM25_K1 * (1.0 - BM25_B + BM25_B * doc_len / avgdl));
        let weight = idf * tf_norm;
        if weight > 0.0 {
            indices.push(dim);
            values.push(weight);
        }
    }

    // Sort by dimension index for canonical ordering.
    let mut pairs: Vec<(u32, f32)> = indices.into_iter().zip(values).collect();
    pairs.sort_by_key(|&(dim, _)| dim);
    let (indices, values) = pairs.into_iter().unzip();
    SparseVector { indices, values }
}

fn extract_text_terms(point: &Point, text_fields: &[String]) -> Vec<String> {
    let Some(payload) = point.payload.as_object() else {
        return Vec::new();
    };
    let mut terms = Vec::new();
    for (field, value) in payload {
        let include = text_fields.is_empty() || text_fields.iter().any(|f| f == field);
        if include {
            collect_string_terms(value, &mut terms);
        }
    }
    terms
}

fn collect_string_terms(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.extend(tokenize(s)),
        Value::Array(arr) => {
            for item in arr {
                collect_string_terms(item, out);
            }
        }
        _ => {}
    }
}

pub(crate) const SPARSE_BLOCK_SIZE: usize = 16;

#[derive(Debug, Default)]
pub(crate) struct SparseIndex {
    pub(crate) dimensions: HashMap<u32, SparsePostingList>,
    pub(crate) text: crate::bm25::TextIndex,
    /// L1 mass of every indexed sparse vector, for the average document
    /// length used by [`sparse_length_divisor`].
    mass: MassStatistics,
    /// The same per payload `tenant_id`, so a tenant-scoped caller's scores
    /// use only its own tenant's statistics, as BM25's `avgdl` does.
    tenant_mass: HashMap<Option<String>, MassStatistics>,
}

#[derive(Clone, Copy, Debug, Default)]
struct MassStatistics {
    total: f64,
    documents: usize,
}

impl MassStatistics {
    fn average(&self) -> f32 {
        if self.documents == 0 || self.total <= 0.0 {
            0.0
        } else {
            (self.total / self.documents as f64) as f32
        }
    }
}

impl SparseIndex {
    pub(crate) fn with_text_analyzer(analyzer: crate::model::TextAnalyzer) -> Self {
        Self {
            dimensions: HashMap::new(),
            text: crate::bm25::TextIndex::with_analyzer(analyzer),
            mass: MassStatistics::default(),
            tenant_mass: HashMap::new(),
        }
    }

    /// Mean L1 mass of the indexed sparse vectors in the caller's statistics
    /// domain: one tenant's for a tenant-scoped caller, every point's
    /// otherwise. 0 when the domain has none.
    pub(crate) fn average_mass(&self, tenant: Option<&str>) -> f32 {
        match tenant {
            Some(tenant) => self
                .tenant_mass
                .get(&Some(tenant.to_owned()))
                .map_or(0.0, MassStatistics::average),
            None => self.mass.average(),
        }
    }

    fn add_mass(&mut self, tenant: Option<String>, mass: f32) {
        for stats in [&mut self.mass, self.tenant_mass.entry(tenant).or_default()] {
            stats.total += f64::from(mass);
            stats.documents += 1;
        }
    }

    fn remove_mass(&mut self, tenant: Option<String>, mass: f32) {
        self.mass.total -= f64::from(mass);
        self.mass.documents = self.mass.documents.saturating_sub(1);
        if let Some(stats) = self.tenant_mass.get_mut(&tenant) {
            stats.total -= f64::from(mass);
            stats.documents = stats.documents.saturating_sub(1);
            if stats.documents == 0 {
                self.tenant_mass.remove(&tenant);
            }
        }
    }
}

/// The payload tenant a point's statistics are filed under (as in BM25).
pub(crate) fn point_tenant(point: &Point) -> Option<String> {
    point
        .payload
        .get(crate::tenant::TENANT_FIELD)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// A payload update changed `old`'s payload in place to `new`'s, leaving its
/// sparse vector and postings untouched: move its mass to the new tenant.
pub(crate) fn retenant_sparse_point(
    index: &mut SparseIndex,
    old_tenant: Option<String>,
    new: &Point,
) {
    let Some(sparse_vector) = new.sparse_vector.as_ref() else {
        return;
    };
    let new_tenant = point_tenant(new);
    if sparse_vector.indices.is_empty() || old_tenant == new_tenant {
        return;
    }
    let mass = sparse_mass(sparse_vector);
    index.remove_mass(old_tenant, mass);
    index.add_mass(new_tenant, mass);
}

/// L1 mass of a sparse vector: the sparse analogue of BM25's document length
/// (the sum of term frequencies).
fn sparse_mass(vector: &SparseVector) -> f32 {
    vector.values.iter().map(|value| value.abs()).sum()
}

/// Length damping for the sparse dot product, from pivoted document-length
/// normalisation (Singhal, Buckley & Mitra, SIGIR 1996), the `b` term of
/// BM25 (Robertson & Zaragoza 2009), with document length = L1 mass:
/// `max(1, (1 - b) + b * mass / average_mass)`.
///
/// A document that stuffs many terms or heavy weights is divided in
/// proportion to its excess mass, so a single heavy term saturates like
/// BM25's `tf / (tf + k)` with `k = avg * (1 - b) / b`, independent of the
/// weight scale. The divisor is floored at 1, so documents at or below the
/// average mass keep their raw score: impact-weighted vectors (BM25, SPLADE)
/// already carry their own length normalisation, and the pivot's boost for
/// short documents would count it twice. On BEIR SciFact sparse-only
/// (BM25-encoded) nDCG@10 is 0.6543 unnormalised, 0.6502 with this floor and
/// 0.6378 without it.
pub(crate) fn sparse_length_divisor(mass: f32, average_mass: f32) -> f32 {
    if average_mass > 0.0 {
        ((1.0 - BM25_B) + BM25_B * mass / average_mass).max(1.0)
    } else {
        1.0
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SparsePosting {
    pub(crate) id: String,
    pub(crate) value: f32,
    /// L1 mass of the whole sparse vector this posting belongs to.
    pub(crate) mass: f32,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SparsePostingList {
    pub(crate) postings: Vec<SparsePosting>,
    pub(crate) blocks: Vec<SparsePostingBlock>,
    pub(crate) max_value: f32,
    pub(crate) min_value: f32,
    /// Smallest document mass in the list: with `max_value`, bounds the
    /// length-normalised contribution for block-max pruning.
    pub(crate) min_mass: f32,
}

#[derive(Clone, Debug)]
pub(crate) struct SparsePostingBlock {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) max_value: f32,
    pub(crate) min_mass: f32,
}

#[cfg(test)]
pub(crate) fn build_sparse_index(points: &HashMap<String, Point>) -> SparseIndex {
    try_build_sparse_index_iter(points.values().map(Ok), Default::default())
        .expect("in-memory sparse fixture")
}

/// Iterator variant: builds from any live-point stream (multi-segment
/// collections chain the streamer and every searcher store).
pub(crate) fn try_build_sparse_index_iter<P: Borrow<Point>>(
    points: impl Iterator<Item = crate::Result<P>>,
    analyzer: crate::model::TextAnalyzer,
) -> crate::Result<SparseIndex> {
    let mut index = SparseIndex::with_text_analyzer(analyzer);
    for point in points {
        let point = point?;
        let point = point.borrow();
        index.text.insert(point);
        let Some(sparse_vector) = &point.sparse_vector else {
            continue;
        };
        let mass = sparse_mass(sparse_vector);
        if !sparse_vector.indices.is_empty() {
            index.add_mass(point_tenant(point), mass);
        }
        for (&dimension, &value) in sparse_vector.indices.iter().zip(&sparse_vector.values) {
            index
                .dimensions
                .entry(dimension)
                .or_default()
                .postings
                .push(SparsePosting {
                    id: point.id.clone(),
                    value,
                    mass,
                });
        }
    }
    for list in index.dimensions.values_mut() {
        rebuild_sparse_posting_blocks(list);
    }
    Ok(index)
}

pub(crate) fn insert_sparse_point(index: &mut SparseIndex, point: &Point) {
    index.text.insert(point);
    let Some(sparse_vector) = &point.sparse_vector else {
        return;
    };
    let mass = sparse_mass(sparse_vector);
    if !sparse_vector.indices.is_empty() {
        index.add_mass(point_tenant(point), mass);
    }
    for (&dimension, &value) in sparse_vector.indices.iter().zip(&sparse_vector.values) {
        let list = index.dimensions.entry(dimension).or_default();
        list.postings.push(SparsePosting {
            id: point.id.clone(),
            value,
            mass,
        });
        rebuild_sparse_posting_blocks(list);
    }
}

pub(crate) fn remove_sparse_point(index: &mut SparseIndex, point: &Point) {
    index.text.remove(point);
    let Some(sparse_vector) = &point.sparse_vector else {
        return;
    };
    let mut removed_mass = None;
    for dimension in &sparse_vector.indices {
        if let Some(postings) = index.dimensions.get_mut(dimension) {
            postings.postings.retain(|posting| {
                let keep = posting.id != point.id;
                if !keep {
                    removed_mass = Some(posting.mass);
                }
                keep
            });
            rebuild_sparse_posting_blocks(postings);
            if postings.postings.is_empty() {
                index.dimensions.remove(dimension);
            }
        }
    }
    // Count only what was indexed, so a repeated removal is still a no-op.
    if let Some(mass) = removed_mass {
        index.remove_mass(point_tenant(point), mass);
    }
}

pub(crate) fn rebuild_sparse_posting_blocks(list: &mut SparsePostingList) {
    list.postings.sort_by(|left, right| {
        right
            .value
            .total_cmp(&left.value)
            .then_with(|| left.id.cmp(&right.id))
    });
    list.blocks.clear();
    list.max_value = f32::NEG_INFINITY;
    list.min_value = f32::INFINITY;
    list.min_mass = f32::INFINITY;
    for posting in &list.postings {
        list.max_value = list.max_value.max(posting.value);
        list.min_value = list.min_value.min(posting.value);
        list.min_mass = list.min_mass.min(posting.mass);
    }
    if list.postings.is_empty() {
        list.max_value = 0.0;
        list.min_value = 0.0;
        list.min_mass = 0.0;
        return;
    }
    for start in (0..list.postings.len()).step_by(SPARSE_BLOCK_SIZE) {
        let end = (start + SPARSE_BLOCK_SIZE).min(list.postings.len());
        let block = &list.postings[start..end];
        let max_value = block
            .iter()
            .map(|posting| posting.value)
            .fold(f32::NEG_INFINITY, f32::max);
        let min_mass = block
            .iter()
            .map(|posting| posting.mass)
            .fold(f32::INFINITY, f32::min);
        list.blocks.push(SparsePostingBlock {
            start,
            end,
            max_value,
            min_mass,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{bm25_encode_text, build_bm25_corpus, encode_bm25};
    use crate::model::Point;
    use serde_json::json;
    use std::collections::HashMap;

    fn make_text_point(id: &str, title: &str) -> Point {
        Point {
            id: id.to_string(),
            vector: vec![0.0],
            vectors: HashMap::new(),
            sparse_vector: None,
            payload: json!({"title": title}),
        }
    }

    #[test]
    fn average_mass_tracks_inserts_and_idempotent_removals() {
        let sparse = |id: &str, values: Vec<f32>| Point {
            id: id.to_string(),
            vector: vec![0.0],
            vectors: HashMap::new(),
            sparse_vector: Some(crate::model::SparseVector {
                indices: (0..values.len() as u32).collect(),
                values,
            }),
            payload: json!({}),
        };
        let short = sparse("short", vec![1.0, -1.0]);
        let long = sparse("long", vec![2.0; 5]);
        let empty = sparse("empty", Vec::new());
        let mut index = super::SparseIndex::default();
        for point in [&short, &long, &empty] {
            super::insert_sparse_point(&mut index, point);
        }
        assert_eq!(index.average_mass(None), 6.0);
        super::remove_sparse_point(&mut index, &long);
        super::remove_sparse_point(&mut index, &long);
        super::remove_sparse_point(&mut index, &empty);
        assert_eq!(index.average_mass(None), 2.0);
        super::remove_sparse_point(&mut index, &short);
        assert_eq!(index.average_mass(None), 0.0);
        assert_eq!(super::sparse_length_divisor(5.0, 0.0), 1.0);
        assert_eq!(super::sparse_length_divisor(2.0, 2.0), 1.0);
        assert_eq!(super::sparse_length_divisor(0.5, 2.0), 1.0, "never boosts");
        assert_eq!(super::sparse_length_divisor(10.0, 2.0), 4.0);
    }

    #[test]
    fn average_mass_is_kept_per_tenant_and_follows_payload_retags() {
        let sparse = |id: &str, tenant: Option<&str>, weight: f32| Point {
            id: id.to_string(),
            vector: vec![0.0],
            vectors: HashMap::new(),
            sparse_vector: Some(crate::model::SparseVector {
                indices: vec![0, 1],
                values: vec![weight, weight],
            }),
            payload: tenant.map_or(json!({}), |tenant| json!({"tenant_id": tenant})),
        };
        let mut index = super::SparseIndex::default();
        super::insert_sparse_point(&mut index, &sparse("a", Some("tenant-a"), 1.0));
        super::insert_sparse_point(&mut index, &sparse("b", Some("tenant-b"), 9.0));
        super::insert_sparse_point(&mut index, &sparse("none", None, 5.0));
        assert_eq!(index.average_mass(Some("tenant-a")), 2.0);
        assert_eq!(index.average_mass(Some("tenant-b")), 18.0);
        assert_eq!(index.average_mass(Some("tenant-c")), 0.0);
        assert_eq!(index.average_mass(None), 10.0);

        // A payload update moves "b" to tenant-a without touching postings.
        let moved = sparse("b", Some("tenant-a"), 9.0);
        super::retenant_sparse_point(&mut index, Some("tenant-b".to_string()), &moved);
        assert_eq!(index.average_mass(Some("tenant-a")), 10.0);
        assert_eq!(index.average_mass(Some("tenant-b")), 0.0);
        super::remove_sparse_point(&mut index, &moved);
        assert_eq!(index.average_mass(Some("tenant-a")), 2.0);
        assert_eq!(index.average_mass(None), 6.0);
    }

    #[test]
    fn bm25_encodes_nonempty_text_to_sparse_vector() {
        let mut points = HashMap::new();
        points.insert(
            "a".to_string(),
            make_text_point("a", "vector database search"),
        );
        points.insert(
            "b".to_string(),
            make_text_point("b", "machine learning models"),
        );
        points.insert(
            "c".to_string(),
            make_text_point("c", "vector similarity search"),
        );

        let sv = bm25_encode_text("vector search", &points, &[]);
        assert!(
            !sv.indices.is_empty(),
            "should produce non-empty sparse vector"
        );
        assert_eq!(sv.indices.len(), sv.values.len());
        assert!(
            sv.values.iter().all(|&v| v > 0.0),
            "all BM25 weights should be positive"
        );
    }

    #[test]
    fn bm25_indices_are_sorted() {
        let mut points = HashMap::new();
        points.insert(
            "a".to_string(),
            make_text_point("a", "rust database engine fast"),
        );
        points.insert(
            "b".to_string(),
            make_text_point("b", "database systems rust"),
        );

        let sv = bm25_encode_text("rust database", &points, &[]);
        for window in sv.indices.windows(2) {
            assert!(window[0] < window[1], "indices must be sorted ascending");
        }
    }

    #[test]
    fn bm25_rare_term_gets_higher_weight() {
        let mut points = HashMap::new();
        // "common" appears in all 4 docs; "rare" appears in only 1
        for i in 0..4 {
            let text = if i == 0 {
                "common rare term"
            } else {
                "common term"
            };
            points.insert(i.to_string(), make_text_point(&i.to_string(), text));
        }
        let corpus = build_bm25_corpus(&points, &[]);
        let sv = encode_bm25(&corpus, "common rare");

        let common_dim = corpus.term_to_dim.get("common").copied().unwrap();
        let rare_dim = corpus.term_to_dim.get("rare").copied().unwrap();

        let common_w = sv
            .indices
            .iter()
            .zip(&sv.values)
            .find_map(|(&i, &v)| if i == common_dim { Some(v) } else { None })
            .unwrap_or(0.0);
        let rare_w = sv
            .indices
            .iter()
            .zip(&sv.values)
            .find_map(|(&i, &v)| if i == rare_dim { Some(v) } else { None })
            .unwrap_or(0.0);

        assert!(
            rare_w > common_w,
            "rare term should have higher IDF weight: rare={rare_w} common={common_w}"
        );
    }

    #[test]
    fn bm25_empty_corpus_returns_empty_vector() {
        let points: HashMap<String, Point> = HashMap::new();
        let sv = bm25_encode_text("anything", &points, &[]);
        assert!(sv.indices.is_empty());
    }

    #[test]
    fn bm25_field_filter_restricts_vocabulary() {
        let mut points = HashMap::new();
        points.insert(
            "a".to_string(),
            Point {
                id: "a".to_string(),
                vector: vec![0.0],
                vectors: HashMap::new(),
                sparse_vector: None,
                payload: json!({"title": "vector search", "body": "other content here"}),
            },
        );
        let title_sv = bm25_encode_text("vector search", &points, &["title".to_string()]);
        let all_sv = bm25_encode_text("vector search", &points, &[]);
        // title-only should produce fewer or equal dimensions
        assert!(title_sv.indices.len() <= all_sv.indices.len());
    }
}

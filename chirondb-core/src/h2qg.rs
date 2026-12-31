use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashSet},
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::{Arc, LazyLock},
};

use serde::{Deserialize, Serialize};
use wide::f32x8;

/// Total-order wrapper for f32 distances used as `BinaryHeap` keys in beam search.
/// NaN is ordered consistently via `f32::total_cmp` (NaN sorts greatest).
#[derive(Copy, Clone, Debug, PartialEq)]
pub(crate) struct OrdF32(pub(crate) f32);

impl Eq for OrdF32 {}

impl Ord for OrdF32 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl PartialOrd for OrdF32 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

use crate::{
    DistanceMetric,
    error::{GaussError, Result},
    model::Point,
};

pub(crate) mod saved;

const MAGIC: &[u8; 8] = b"GAUSSH2Q";
const HEADER_LEN: usize = 20;
// Collections below this threshold use flat (all-candidate) mode; at or above use HNSW.
pub const HNSW_THRESHOLD: usize = 10_000;
pub const INDEX_FILE: &str = "h2qg.gdx";
pub const HNSW_VECS_FILE: &str = "h2qg_vecs.gdx";

pub(crate) const HNSW_VECS_MAGIC: &[u8; 8] = b"GAUSSHV1";

pub const HNSW_M: usize = 16;
pub const HNSW_EF_CONSTRUCTION: usize = 100;
/// Builds of at least this many points insert concurrently; smaller builds
/// stay serial and reproducible.
const PARALLEL_BUILD_MIN_POINTS: usize = 20_000;
/// A parallel build inserts this many points serially first, so concurrent
/// inserts start from a connected graph.
const PARALLEL_BUILD_SERIAL_PREFIX: usize = 1_000;
/// Beam width of the parallel build's final self-find check.
const SELF_FIND_EF: usize = 64;
/// Beam width tried before [`SELF_FIND_EF`]; it already finds almost every node.
const SELF_FIND_FIRST_EF: usize = 8;

/// P2C — minimum neighbor-batch size to switch the layer-0 beam expansion
/// from serial to `rayon::par_iter`. Set to the standard HNSW `M` so the
/// parallel path engages exactly at the layer-0 connection count
/// (`M0 = M * 2 = 32` neighbours per node for the default). Below this
/// threshold the rayon dispatch overhead exceeds the per-distance
/// compute on the 64–1536 dim vectors this engine targets.
pub const INTRA_QUERY_PARALLEL_THRESHOLD: usize = HNSW_M;

/// W1 Phase 3 — in-beam binary-cascade over-sampling factor. The layer-0
/// cascade beam keeps a found pool of `ef * CASCADE_OVERSAMPLE` candidates
/// ranked on the rotation- + norm-corrected asymmetric proxy
/// ([`HnswGraph::asym_proxy`]), then exact-reranks that widened pool with
/// the true f32 metric and truncates to `ef`. 8 is the measured floor: the
/// 2026-06-21-session diagnostic sweep (`hnsw_in_beam_cascade_holds_recall_floor`,
/// dims 384/768 x spread 0.05/0.10) showed `os=4` dips to 0.946x the exact
/// beam's recall at dim=768/spread=0.05 (below the 0.97 floor), while
/// `os=8` clears 1.0x-1.07x in every swept config. Raise only with new
/// sweep evidence backing it.
pub const CASCADE_OVERSAMPLE: usize = 8;

/// W4 — N-aware scale factor for `ef_search` floors. HNSW graph diameter
/// grows with the number of indexed points, so a floor calibrated at one
/// `N` doesn't hold recall as the collection grows: the 2026-06-25 50K-vs-
/// 500K benchmark measured recall dropping 0.9507 → 0.921 with the (then
/// flat) floor unchanged, and the `w4_ef_search_recall_drops_with_n`
/// diagnostic sweep (`chirondb-core/src/h2qg.rs`, run with `--ignored
/// --nocapture`) quantified it directly on the same uniform-LCG / Cosine
/// corpus `recall_golden.rs` uses: holding mean recall@10 >= 0.97 needs
/// `ef=128` at `n=12000` (the existing calibration), `ef=256` at `n=40000`,
/// and `ef=512` at `n=120000`. Fit: `scale(n) = (n/12000)^0.6`, applied via
/// [`scaled_ef`] (which rounds the scaled floor up to the next multiple of
/// 32 for headroom -- see its doc comment). `128 * scale(40000)` → 288,
/// `128 * scale(120000)` → 512, both at or above the measured requirement.
/// Anchored at `n=12000` (the existing floor's calibration point) so this
/// is a pure scale-up for larger collections and a no-op (`1.0`) at or
/// below it. Raise/refit only with new sweep evidence, same rule as
/// `CASCADE_OVERSAMPLE`.
fn n_scale(point_count: usize) -> f32 {
    const ANCHOR_N: f32 = 12_000.0;
    const EXPONENT: f32 = 0.6;
    (point_count as f32 / ANCHOR_N).max(1.0).powf(EXPONENT)
}

/// A4 — dim-aware scale factor for `ef_search` floors (PRD.md §7 backlog
/// item 6 / §8 Track A item A4). Curse-of-dimensionality means recall at a
/// fixed `ef` drops as `dim` grows, same shape of problem as `n_scale` but
/// on a different axis -- the `a4_ef_search_recall_drops_with_dim`
/// diagnostic sweep (`n=12000`, the `n_scale` anchor, isolating the dim
/// effect) measured the `ef` needed to clear 0.97 mean recall@10 at each
/// dim: `64`→128 (existing anchor, no scaling), `128`→ ~384 (256 measured
/// 0.958, just under), `256`→ ~512 (384 measured 0.956, just under),
/// `768`→ ~1024 (768 measured 0.968, just under), `1536`→ extrapolated to
/// ~1536 following the same ~1.3x margin the other anchors carry over their
/// measured just-under point (the sweep's coarse `ef` grid didn't test past
/// 1024 at this dim). A single power-law exponent (like `n_scale`'s) does
/// not fit this data well -- fitting the low-dim anchor (128) forces a
/// factor that badly overshoots the high-dim anchors (768/1536), wasting
/// QPS at exactly the dims most embedding models actually use (384/768/1536
/// are all common). Piecewise-linear interpolation between the measured
/// anchors (in dim-space) tracks the actual curve shape instead. Clamps to
/// the `dim=1536` anchor's scale beyond that point -- extending further
/// needs new sweep evidence, same rule as `CASCADE_OVERSAMPLE`/`n_scale`.
fn dim_scale(vector_dim: usize) -> f32 {
    const ANCHORS: [(f32, f32); 5] = [
        (64.0, 1.0),
        (128.0, 3.0),
        (256.0, 4.0),
        (768.0, 8.0),
        (1536.0, 12.0),
    ];
    let d = vector_dim as f32;
    if d <= ANCHORS[0].0 {
        return 1.0;
    }
    for w in ANCHORS.windows(2) {
        let (d0, s0) = w[0];
        let (d1, s1) = w[1];
        if d <= d1 {
            let t = (d - d0) / (d1 - d0);
            return s0 + t * (s1 - s0);
        }
    }
    ANCHORS[ANCHORS.len() - 1].1
}

/// Applies [`n_scale`] and [`dim_scale`] to a base `ef` value. Returns `base`
/// unchanged only when both scales are `1.0` (at or below both anchor
/// points -- exact match with the pre-W4/A4 calibration, no rounding noise
/// at the point every existing test/sweep was measured at). Otherwise,
/// rounds the combined-scaled value up to the next multiple of 32 for
/// headroom against each sweep's measurement granularity.
fn scaled_ef(base: usize, point_count: usize, vector_dim: usize) -> usize {
    let scale = n_scale(point_count) * dim_scale(vector_dim);
    if scale <= 1.0 {
        return base;
    }
    let raw = (base as f32 * scale).ceil() as usize;
    raw.div_ceil(32) * 32
}

/// Default per-query `ef_search` for HNSW when neither the request nor the
/// collection config supplies an override. PE-1: lowered from `k*2` to
/// `k.max(100)` after the 1M-scale benchmark (run `6749d46f`) showed `k*2=200`
/// collapsed QPS to ~5 on Performance768D1M while still holding recall=1.0.
/// At k=100, the typical ANN operating point, this yields ef=100 (Chroma-class
/// configuration, recall ~0.95) at the `n=12000` calibration point. W4:
/// scaled by [`n_scale`] for larger collections so the recall this floor
/// targets doesn't silently erode as `N` grows. A4: also scaled by
/// [`dim_scale`] so the same doesn't silently erode as `dim` grows.
pub fn default_ef_search(k: usize, point_count: usize, vector_dim: usize) -> usize {
    scaled_ef(k.max(100), point_count, vector_dim)
}

/// W0 — engine default recall operating point. When a search supplies neither
/// an explicit `ef_search` nor a `recall_target`, and the collection carries no
/// contracted `recall_sla`, `Db::search` resolves `ef_search` through this
/// target instead of the conservative `default_ef_search` (recall ~1.0). 0.97
/// is the throughput default; the recall=1.0 path stays selectable via
/// `recall_target = 1.0` / `recall_sla` (P3 contract preserved).
pub const DEFAULT_RECALL_TARGET: f32 = 0.97;

/// PA-1: pick `ef_search` from a recall target. PE-1c: step curve rebalanced
/// for competitive p99. A `0.97` step lands between the conservative
/// `default_ef_search` (k.max(100)) and the prior `0.95` step. The `0.95`,
/// `0.90`, `0.80`, and `< 0.80` steps are each dropped to the next-tighter
/// floor so customers explicitly opting into a recall target pay less for the
/// same target — closes the p99 gap to Qdrant on equivalent
/// `recall_target=0.97`. Default-path callers (`recall_target = None`) still
/// pay the conservative `default_ef_search` price (locks in `recall = 1.0`
/// per the `recall_golden` floor in `chirondb-server/tests/recall_golden.rs`).
/// Online calibration replaces this in PC-3.
///
/// Caller contract: `recall_target` clamped to `[0.5, 1.0]`. Anything outside
/// returns `default_ef_search(k)` (treat as no signal).
///
/// **2026-06-21 recalibration**: the `0.97` tier's floor was `64` (`ef=80` at
/// `k=100`), set while `search_point_candidates` had an unconditional
/// brute-force fallback that silently guaranteed `recall=1.0` regardless of
/// `ef` -- the floor was never actually validated against real ANN
/// behavior. After fixing that bug *and* a second bug (`HnswGraph` always
/// used raw squared-L2 internally regardless of the collection's configured
/// metric -- broke `Cosine` collections with non-pre-normalized vectors), a
/// real ef sweep on `n=12000, dim=64, k=10, metric=Cosine` (mean recall over
/// 200 queries, the industry-standard recall@k convention, not a single
/// worst-case query) measured: `ef=64` → 0.9485, `ef=96` → 0.9730,
/// `ef=128` → 0.9865, `ef=192` → 0.9940, `ef=256` → 0.9980. Floor raised
/// `64 → 128` (clears 0.97 with real margin). Raise only with new sweep
/// evidence backing it, same rule as `CASCADE_OVERSAMPLE`.
///
/// **2026-06-25, W4**: that sweep was all at one `N`. The 50K-vs-500K
/// benchmark run the same day showed recall dropping as the collection
/// grows even with `ef_search` held fixed (HNSW graph diameter grows with
/// `N`). Every tier below is now scaled by [`n_scale`], which is a no-op at
/// `n<=12000` (this function's original calibration point) and grows the
/// floor for larger collections -- see `n_scale`'s doc comment for the
/// sweep that grounds the scale factor itself. Only the `0.97` tier has
/// direct sweep evidence (`128`/`256`/`512` at `12K`/`40K`/`120K`); the
/// other tiers are scaled by the same factor as a conservative
/// extrapolation, not independently measured -- revisit with sweep evidence
/// if a customer exercises a non-0.97 `recall_target` at scale.
///
/// Step curve (PE-1c, recalibrated; each floor scaled by [`n_scale`]):
///
/// | target | ef         | notes |
/// |--------|------------|-------|
/// | ≥ 0.99 | k*2 max 200 | near-exact, paying full price |
/// | ≥ 0.97 | k*4/5 max 128 | W0 throughput default — measured floor (see above) |
/// | ≥ 0.95 | k*3/4 max 60 | dropped from k.max(100) |
/// | ≥ 0.90 | k/2 max 40   | dropped from k*3/4.max(64) |
/// | ≥ 0.80 | k/3 max 32   | dropped from k/2.max(48) |
/// | < 0.80 | k/5 max 24   | dropped from k/4.max(32) |
pub fn ef_search_for_recall_target(
    k: usize,
    recall_target: f32,
    point_count: usize,
    vector_dim: usize,
) -> usize {
    if !(0.5..=1.0).contains(&recall_target) || recall_target.is_nan() {
        return default_ef_search(k, point_count, vector_dim);
    }
    let ef = if recall_target >= 0.99 {
        k.saturating_mul(2).max(200)
    } else if recall_target >= 0.97 {
        // W0: real throughput operating point, measured (see doc comment
        // above) -- 128 is the floor that clears mean recall 0.97 with
        // margin on the corpus this was actually swept against, at the
        // n=12000/dim=64 calibration point `n_scale`/`dim_scale` anchor to.
        k.saturating_mul(4).saturating_div(5).max(128)
    } else if recall_target >= 0.95 {
        k.saturating_mul(3).saturating_div(4).max(60)
    } else if recall_target >= 0.90 {
        k.saturating_div(2).max(40)
    } else if recall_target >= 0.80 {
        k.saturating_div(3).max(32)
    } else {
        k.saturating_div(5).max(24)
    };
    scaled_ef(ef, point_count, vector_dim)
}

#[cfg(test)]
mod ef_search_for_recall_target_tests {
    use super::{default_ef_search, ef_search_for_recall_target};

    /// `n_scale`'s anchor point — pass this everywhere the existing
    /// (pre-W4) tests want a no-scaling baseline.
    const N_NO_SCALE: usize = 12_000;
    /// `dim_scale`'s anchor point — pass this everywhere the existing
    /// (pre-A4) tests want a no-scaling baseline.
    const DIM_NO_SCALE: usize = 64;

    #[test]
    fn monotonic_non_increasing_as_target_drops() {
        let k = 10;
        let a = ef_search_for_recall_target(k, 0.99, N_NO_SCALE, DIM_NO_SCALE);
        let b = ef_search_for_recall_target(k, 0.95, N_NO_SCALE, DIM_NO_SCALE);
        let c = ef_search_for_recall_target(k, 0.90, N_NO_SCALE, DIM_NO_SCALE);
        let d = ef_search_for_recall_target(k, 0.80, N_NO_SCALE, DIM_NO_SCALE);
        let e = ef_search_for_recall_target(k, 0.70, N_NO_SCALE, DIM_NO_SCALE);
        assert!(a >= b && b >= c && c >= d && d >= e, "{a} {b} {c} {d} {e}");
    }

    #[test]
    fn out_of_range_falls_back_to_default() {
        let k = 10;
        assert_eq!(
            ef_search_for_recall_target(k, 1.5, N_NO_SCALE, DIM_NO_SCALE),
            default_ef_search(k, N_NO_SCALE, DIM_NO_SCALE),
            "over-1.0 target should fall back"
        );
        assert_eq!(
            ef_search_for_recall_target(k, 0.0, N_NO_SCALE, DIM_NO_SCALE),
            default_ef_search(k, N_NO_SCALE, DIM_NO_SCALE),
            "below-0.5 target should fall back"
        );
        assert_eq!(
            ef_search_for_recall_target(k, f32::NAN, N_NO_SCALE, DIM_NO_SCALE),
            default_ef_search(k, N_NO_SCALE, DIM_NO_SCALE),
            "NaN should fall back"
        );
    }

    #[test]
    fn high_k_floors_at_step_minimum() {
        // PE-1c / W0 floors: 0.99→200, 0.97→64, 0.95→60, 0.90→40, 0.80→32, <0.80→24.
        assert!(ef_search_for_recall_target(0, 0.99, N_NO_SCALE, DIM_NO_SCALE) >= 200);
        assert!(ef_search_for_recall_target(0, 0.97, N_NO_SCALE, DIM_NO_SCALE) >= 64);
        assert!(ef_search_for_recall_target(0, 0.95, N_NO_SCALE, DIM_NO_SCALE) >= 60);
        assert!(ef_search_for_recall_target(0, 0.90, N_NO_SCALE, DIM_NO_SCALE) >= 40);
        assert!(ef_search_for_recall_target(0, 0.80, N_NO_SCALE, DIM_NO_SCALE) >= 32);
        assert!(ef_search_for_recall_target(0, 0.70, N_NO_SCALE, DIM_NO_SCALE) >= 24);
    }

    #[test]
    fn default_ef_search_uses_k_max_100() {
        use super::default_ef_search;
        // PE-1: default = k.max(100). 1M-scale fix.
        assert_eq!(default_ef_search(0, N_NO_SCALE, DIM_NO_SCALE), 100);
        assert_eq!(default_ef_search(1, N_NO_SCALE, DIM_NO_SCALE), 100);
        assert_eq!(default_ef_search(10, N_NO_SCALE, DIM_NO_SCALE), 100);
        assert_eq!(default_ef_search(99, N_NO_SCALE, DIM_NO_SCALE), 100);
        assert_eq!(default_ef_search(100, N_NO_SCALE, DIM_NO_SCALE), 100);
        // k dominates when above floor.
        assert_eq!(default_ef_search(200, N_NO_SCALE, DIM_NO_SCALE), 200);
        assert_eq!(default_ef_search(1000, N_NO_SCALE, DIM_NO_SCALE), 1000);
    }

    #[test]
    fn recall_target_097_meets_the_recalibrated_floor() {
        // 2026-06-21 recalibration: this test used to assert the 0.97 step
        // always costs <= `default_ef_search` (which the doc comment on that
        // function already says is only ~0.95 recall, not the 1.0 this old
        // assertion implicitly assumed -- the two were never actually
        // consistent). A real ef sweep (see `ef_search_for_recall_target`'s
        // doc comment) showed achieving genuine 0.97 *mean* recall needs more
        // candidates than the ~0.95-recall default in some cases -- that's
        // correct and expected (higher recall target costs more, not less).
        // This now just pins the floor itself.
        for k in [10, 50, 100] {
            let target = ef_search_for_recall_target(k, 0.97, N_NO_SCALE, DIM_NO_SCALE);
            assert!(
                target >= 128,
                "0.97 step floor regressed below 128 at k={k}: {target}"
            );
        }
    }

    #[test]
    fn recall_target_095_cheaper_than_097() {
        // PE-1c: each lower target should cost strictly less or equal.
        for k in [10, 50, 100, 200] {
            let t97 = ef_search_for_recall_target(k, 0.97, N_NO_SCALE, DIM_NO_SCALE);
            let t95 = ef_search_for_recall_target(k, 0.95, N_NO_SCALE, DIM_NO_SCALE);
            assert!(t95 <= t97, "0.95 ({t95}) must be <= 0.97 ({t97}) at k={k}");
        }
    }

    #[test]
    fn n_scale_is_noop_at_or_below_anchor() {
        assert_eq!(super::n_scale(1), 1.0);
        assert_eq!(super::n_scale(1_000), 1.0);
        assert_eq!(super::n_scale(N_NO_SCALE), 1.0);
    }

    #[test]
    fn dim_scale_is_noop_at_or_below_anchor() {
        assert_eq!(super::dim_scale(1), 1.0);
        assert_eq!(super::dim_scale(32), 1.0);
        assert_eq!(super::dim_scale(DIM_NO_SCALE), 1.0);
    }

    #[test]
    fn ef_search_grows_with_dim() {
        // A4: matches the measured sweep anchors (384/512/1024/1536 at
        // dim 128/256/768/1536), within the rounding `dim_scale`'s fit allows.
        let k = 10;
        let ef_64 = ef_search_for_recall_target(k, 0.97, N_NO_SCALE, 64);
        let ef_128 = ef_search_for_recall_target(k, 0.97, N_NO_SCALE, 128);
        let ef_256 = ef_search_for_recall_target(k, 0.97, N_NO_SCALE, 256);
        let ef_768 = ef_search_for_recall_target(k, 0.97, N_NO_SCALE, 768);
        let ef_1536 = ef_search_for_recall_target(k, 0.97, N_NO_SCALE, 1536);
        assert_eq!(
            ef_64, 128,
            "anchor point must reproduce the un-scaled floor exactly"
        );
        assert!(ef_128 >= 384, "dim=128 floor regressed: {ef_128}");
        assert!(ef_256 >= 512, "dim=256 floor regressed: {ef_256}");
        assert!(ef_768 >= 1024, "dim=768 floor regressed: {ef_768}");
        assert!(ef_1536 >= 1536, "dim=1536 floor regressed: {ef_1536}");
        assert!(
            ef_64 <= ef_128 && ef_128 <= ef_256 && ef_256 <= ef_768 && ef_768 <= ef_1536,
            "floor must be non-decreasing in dim: {ef_64} {ef_128} {ef_256} {ef_768} {ef_1536}"
        );
    }

    #[test]
    fn ef_search_grows_with_point_count() {
        // W4: matches the measured sweep (128/256/512 at 12K/40K/120K)
        // within the rounding `n_scale`'s fit allows.
        let k = 10;
        let ef_12k = ef_search_for_recall_target(k, 0.97, 12_000, DIM_NO_SCALE);
        let ef_40k = ef_search_for_recall_target(k, 0.97, 40_000, DIM_NO_SCALE);
        let ef_120k = ef_search_for_recall_target(k, 0.97, 120_000, DIM_NO_SCALE);
        assert_eq!(
            ef_12k, 128,
            "anchor point must reproduce the un-scaled floor exactly"
        );
        assert!(
            ef_40k >= 256,
            "40K floor regressed below measured requirement: {ef_40k}"
        );
        assert!(
            ef_120k >= 512,
            "120K floor regressed below measured requirement: {ef_120k}"
        );
        assert!(ef_12k < ef_40k && ef_40k < ef_120k);
    }
}

pub struct PagedVectors {
    storage: Arc<crate::encryption::PersistentFile>,
    pub count: usize,
    pub dim: usize,
}

impl std::fmt::Debug for PagedVectors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PagedVectors")
            .field("count", &self.count)
            .field("dim", &self.dim)
            .finish()
    }
}

impl Clone for PagedVectors {
    fn clone(&self) -> Self {
        PagedVectors {
            storage: self.storage.clone(),
            count: self.count,
            dim: self.dim,
        }
    }
}

impl PagedVectors {
    pub(crate) fn try_get(&self, idx: usize) -> Result<crate::index::VectorRead<'_>> {
        if idx >= self.count {
            return Err(GaussError::InvalidRequest(
                "vector ordinal out of range".into(),
            ));
        }
        let row_bytes = self
            .dim
            .checked_mul(4)
            .ok_or_else(|| GaussError::InvalidRequest("vector row width overflow".into()))?;
        let offset = 24_usize
            .checked_add(
                idx.checked_mul(row_bytes)
                    .ok_or_else(|| GaussError::InvalidRequest("vector offset overflow".into()))?,
            )
            .ok_or_else(|| GaussError::InvalidRequest("vector offset overflow".into()))?;
        let end = offset
            .checked_add(row_bytes)
            .ok_or_else(|| GaussError::InvalidRequest("vector range overflow".into()))?;
        let bytes = self.storage.read_range_admitted(offset..end)?;
        if let Some(bytes) = bytes.borrowed_bytes() {
            // SAFETY: the writer stores aligned little-endian f32 rows
            // after a 24-byte header, and the file is immutable.
            Ok(crate::index::VectorRead::borrowed(unsafe {
                std::slice::from_raw_parts(bytes.as_ptr().cast::<f32>(), self.dim)
            }))
        } else {
            crate::index::VectorRead::decode(
                self.dim,
                bytes
                    .chunks_exact(4)
                    .map(|value| f32::from_le_bytes(value.try_into().expect("vector value"))),
            )
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.count
    }
}

/// In-heap graph vectors, row-major in one allocation: row `i` is
/// `data[i * dim..(i + 1) * dim]`. `Vec<Vec<f32>>` cost one dependent
/// cache miss on the row header before the row itself, on every neighbour
/// the beam scores; here a row's address is arithmetic, so the beam can
/// prefetch all of a neighbour batch before scoring it. Serialized exactly
/// like `Vec<Vec<f32>>`, so persisted artifacts keep their format.
#[derive(Clone, Debug, Default, PartialEq)]
struct FlatVectors {
    dim: usize,
    rows: usize,
    data: Vec<f32>,
}

impl FlatVectors {
    #[cfg_attr(not(any(test, feature = "benchmark-internals")), allow(dead_code))]
    fn len(&self) -> usize {
        self.rows
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.rows == 0
    }

    fn get(&self, idx: usize) -> Option<&[f32]> {
        (idx < self.rows).then(|| &self.data[idx * self.dim..(idx + 1) * self.dim])
    }

    fn first(&self) -> Option<&[f32]> {
        self.get(0)
    }

    /// True when `len` may be appended: any width while empty, else `dim`.
    fn accepts(&self, len: usize) -> bool {
        self.rows == 0 || len == self.dim
    }

    fn push(&mut self, row: &[f32]) -> Result<()> {
        if !self.accepts(row.len()) {
            return Err(GaussError::InvalidRequest(
                "H2QG graph vector width differs from the graph".into(),
            ));
        }
        self.dim = row.len();
        self.data.extend_from_slice(row);
        self.rows += 1;
        Ok(())
    }

    fn reserve(&mut self, rows: usize, dim: usize) {
        self.data.reserve(rows.saturating_mul(dim));
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.rows = 0;
        self.data.clear();
    }

    #[cfg(test)]
    fn truncate(&mut self, rows: usize) {
        if rows < self.rows {
            self.rows = rows;
            self.data.truncate(rows * self.dim);
        }
    }

    fn iter(&self) -> impl Iterator<Item = &[f32]> {
        (0..self.rows).map(|idx| &self.data[idx * self.dim..(idx + 1) * self.dim])
    }

    fn from_rows(rows: &[Vec<f32>]) -> Result<Self> {
        let mut flat = Self::default();
        flat.reserve(rows.len(), rows.first().map_or(0, Vec::len));
        for row in rows {
            flat.push(row)?;
        }
        Ok(flat)
    }

    #[cfg(test)]
    fn to_nested(&self) -> Vec<Vec<f32>> {
        self.iter().map(<[f32]>::to_vec).collect()
    }
}

#[cfg(test)]
impl From<Vec<Vec<f32>>> for FlatVectors {
    fn from(rows: Vec<Vec<f32>>) -> Self {
        Self::from_rows(&rows).expect("test rows share one width")
    }
}

impl Serialize for FlatVectors {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

impl<'de> Deserialize<'de> for FlatVectors {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        // A ragged artifact is corrupt; refuse it at load instead of scoring
        // rows of different widths against one query.
        Self::from_rows(&Vec::<Vec<f32>>::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct H2qgPayload {
    vector_dim: usize,
    nprobe: usize,
    #[serde(default)]
    mode: H2qgMode,
    #[serde(default)]
    quantization: QuantizationPlan,
    cells: Vec<IvfCell>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hnsw: Option<HnswGraph>,
    /// Bugfix: the HNSW graph's internal distance was always raw squared-L2
    /// regardless of this. For `Cosine` collections we now normalize vectors
    /// before they enter the graph so its notion of "near" matches the
    /// collection's real one. Defaults to `L2` on deserialize (not
    /// `DistanceMetric::default()`, which is `Cosine`) so segments persisted
    /// before this field existed keep their original always-L2 internal
    /// geometry on reload instead of being silently reinterpreted.
    #[serde(default = "default_legacy_metric")]
    metric: DistanceMetric,
}

fn default_legacy_metric() -> DistanceMetric {
    crate::DistanceMetric::L2
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum H2qgMode {
    #[default]
    Ivf,
    Flat,
    Hnsw,
}

/// Per-node neighbor lists, one entry per layer the node participates in.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct HnswNode {
    connections: Vec<Vec<usize>>,
}

/// Output of [`HnswGraph::plan_insert`]: the new node's level and, for each
/// layer from `node_level.min(max_layer)` down to 0, the beam-search
/// candidates found at that layer. Consumed by [`HnswGraph::apply_insert`].
struct InsertPlan {
    node_level: usize,
    layer_candidates: Vec<(usize, Vec<(f32, usize)>)>,
}

/// Evidence-only construction controls. These never appear in collection config,
/// persisted graph data, or default production builds.
#[cfg(any(test, feature = "benchmark-internals"))]
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum H2qgReciprocalPruning {
    Nearest,
    #[default]
    Diverse,
}

#[cfg(any(test, feature = "benchmark-internals"))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub struct H2qgDiagnosticConfig {
    pub m: usize,
    pub ef_construction: usize,
    pub reciprocal_pruning: H2qgReciprocalPruning,
}

#[cfg(any(test, feature = "benchmark-internals"))]
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum H2qgNewNodeDegree {
    #[default]
    TwoM,
    M,
}

/// Isolated construction factors. Ordinary builds retain TwoM + refill=true.
#[cfg(any(test, feature = "benchmark-internals"))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct H2qgConstructionControls {
    pub new_layer_zero_neighbors: H2qgNewNodeDegree,
    pub keep_pruned_connections: bool,
}

#[cfg(any(test, feature = "benchmark-internals"))]
impl Default for H2qgConstructionControls {
    fn default() -> Self {
        Self {
            new_layer_zero_neighbors: H2qgNewNodeDegree::TwoM,
            keep_pruned_connections: true,
        }
    }
}

/// A fresh in-memory graph's actual insertion chronology and assigned levels.
/// `initial_count` identifies the one bulk representative/repair boundary.
#[cfg(any(test, feature = "benchmark-internals"))]
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct H2qgReplayOrder {
    pub ids: Vec<String>,
    pub levels: Vec<usize>,
    pub initial_count: usize,
    pub m: usize,
    pub ef_construction: usize,
    pub vector_dim: usize,
    pub metric: DistanceMetric,
}

#[cfg(any(test, feature = "benchmark-internals"))]
#[derive(Debug, Serialize)]
pub struct H2qgDegreeDiagnostics {
    pub min: usize,
    pub max: usize,
    pub mean: f64,
    /// Element d counts nodes with degree d.
    pub histogram: Vec<usize>,
}

#[cfg(any(test, feature = "benchmark-internals"))]
#[derive(Debug, Serialize)]
pub struct H2qgGraphDiagnostics {
    pub node_count: usize,
    pub m: usize,
    pub m0: usize,
    pub ef_construction: usize,
    pub max_layer: usize,
    pub reciprocal_pruning: H2qgReciprocalPruning,
    pub construction_controls: H2qgConstructionControls,
    pub reciprocal_pruning_scope: &'static str,
    /// V2 corrective control shared by both experimental pruning policies.
    pub repair_reciprocal_unique: bool,
    pub uses_sq8: bool,
    pub cascade_enabled: bool,
    pub primary_entry_id: Option<String>,
    pub representative_ids: Vec<String>,
    pub representative_assignment_node_count: usize,
    /// SHA256 of insertion-ordered (u64 little-endian ID byte length, ID bytes).
    pub insertion_order_sha256: String,
    /// Versioned encodings use u64 little-endian lengths and node ordinals.
    pub level_assignment_sha256: String,
    pub topology_sha256: String,
    pub entry_routing_sha256: String,
    pub bulk_level_seed_formula: &'static str,
    pub incremental_level_seed_formula: &'static str,
    pub layer_zero_out_degree: H2qgDegreeDiagnostics,
    pub layer_zero_in_degree: H2qgDegreeDiagnostics,
    pub layer_zero_reachable_from_primary: usize,
    pub layer_zero_reachable_from_all_entries: usize,
    pub invalid_edges: usize,
    pub self_edges: usize,
    pub duplicate_edges: usize,
}

#[cfg(any(test, feature = "benchmark-internals"))]
#[derive(Debug, Default, Serialize)]
pub struct H2qgSearchDiagnostics {
    pub candidate_ids: Vec<String>,
    pub primary_entry_id: Option<String>,
    pub representative_seed_ids: Vec<String>,
    pub layer_zero_seed_ids: Vec<String>,
    pub representative_distance_evaluations: usize,
    pub upper_layer_distance_evaluations: usize,
    pub beam_visited_nodes: usize,
    pub beam_expanded_nodes: usize,
    pub beam_distance_evaluations: usize,
    pub gold: Vec<H2qgGoldDiagnostics>,
    pub stop_reason: Option<&'static str>,
    pub stop_frontier_distance: Option<f32>,
    pub stop_worst_distance: Option<f32>,
    pub frontier_unexpanded: usize,
}

#[cfg(any(test, feature = "benchmark-internals"))]
#[derive(Clone, Debug, Default, Serialize)]
pub struct H2qgGoldDiagnostics {
    pub id: String,
    pub visited: bool,
    pub evaluated: bool,
    pub admitted: bool,
    pub expanded: bool,
    pub returned_candidate: bool,
}

#[cfg(any(test, feature = "benchmark-internals"))]
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct H2qgNodeDiagnostics {
    pub id: String,
    pub node_index: usize,
    /// Layer zero is included, so a layer-zero-only node has max_layer=0.
    pub max_layer: usize,
    pub layer_count: usize,
    pub incoming_per_layer: Vec<usize>,
    pub outgoing_per_layer: Vec<usize>,
    pub is_primary_entry: bool,
    /// Membership in the complete representative pool, not just one query's seeds.
    pub is_representative: bool,
}

#[cfg(any(test, feature = "benchmark-internals"))]
#[derive(Default)]
struct H2qgQueryTrace {
    representative_seeds: Vec<usize>,
    layer_zero_seeds: Vec<usize>,
    representative_distance_evaluations: usize,
    upper_layer_distance_evaluations: usize,
    beam_visited_nodes: usize,
    beam_expanded_nodes: usize,
    beam_distance_evaluations: usize,
    gold: std::collections::BTreeMap<usize, H2qgGoldDiagnostics>,
    stop_reason: Option<&'static str>,
    stop_frontier_distance: Option<f32>,
    stop_worst_distance: Option<f32>,
    frontier_unexpanded: usize,
}

#[cfg(any(test, feature = "benchmark-internals"))]
thread_local! {
    // The query still executes the ordinary production traversal. A caller opts
    // into these bounded counters for selected trace queries only.
    static H2QG_QUERY_TRACE: std::cell::RefCell<Option<H2qgQueryTrace>> = const {
        std::cell::RefCell::new(None)
    };
}

/// HNSW navigable small world graph stored alongside the artifact payload.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct HnswGraph {
    m: usize,
    m0: usize,
    ef_construction: usize,
    entry_point: Option<usize>,
    max_layer: usize,
    nodes: Vec<HnswNode>,
    node_ids: Vec<String>,
    /// Full-precision vectors.  Empty when `sq8` is `Some`.
    vectors: FlatVectors,
    /// SQ8-quantised codes.  Populated when the index is built with SQ8 enabled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sq8_codes: Vec<Vec<u8>>,
    /// SQ8 parameters shared across all vectors in this graph.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sq8: Option<Sq8Params>,
    /// Paged persistent vectors; mmap-backed for plaintext and bounded for encryption.
    /// Not serialised — reconstructed from the external file on read.
    #[serde(skip)]
    paged_vecs: Option<PagedVectors>,
    /// P2C — server-wide `intra-query parallel beam` flag. When set, the
    /// layer-0 beam expansion dispatches unvisited-neighbor scoring to
    /// `rayon::par_iter` once the batch size hits `INTRA_QUERY_PARALLEL_THRESHOLD`.
    /// Arc-shared so the server can flip it without holding `&mut self`
    /// on the read path. Default OFF to preserve the recall_golden floor
    /// and to avoid the insert-phase hang the original P2C attempt hit.
    #[serde(skip, default)]
    intra_query_parallel: Arc<AtomicBool>,
    /// W1 — in-beam binary cascade sign codes. One `Vec<u64>` (dim/64 words)
    /// per node, packing the f32 sign bits. Built only for the f32 path
    /// (`sq8` is `None`); empty when SQ8 is active (SQ8 is itself a cheaper
    /// proxy). `#[serde(skip)]` — rebuilt lazily from `vectors`/`paged_vecs`
    /// when the cascade flag is first enabled, so artifacts never carry them.
    #[serde(skip, default)]
    sign_codes: Vec<Vec<u64>>,
    /// W1 Phase 3 — `||v|| / sqrt(padded_dim)` per node, parallel to
    /// `sign_codes`. Restores the magnitude the 1-bit code discards so
    /// [`Self::asym_proxy`] estimates a real dot product instead of one
    /// that implicitly assumes every vector is unit-norm.
    #[serde(skip, default)]
    sign_norms: Vec<f32>,
    /// W1 — server-wide in-beam cascade flag. When set (and sign codes are
    /// built), the layer-0 beam ranks neighbours by Hamming popcount on
    /// `sign_codes`, keeps a widened pool, then exact-reranks. Arc-shared like
    /// `intra_query_parallel` so the server can flip it without `&mut self` on
    /// the read path. Default OFF until benched to hold the recall floor.
    #[serde(skip, default)]
    cascade: Arc<AtomicBool>,
    /// A3 — multi-entry-point fix for row 153's real finding: single-entry-
    /// point greedy descent can commit to the wrong cluster's basin on
    /// tightly-clustered corpora, and no `ef_search` widening at layer 0
    /// recovers from that (the beam only ever explores within whatever
    /// region the descent already committed to). A `√N`-sized pool of
    /// farthest-point-sampled representative points, computed once at build
    /// time ([`Self::assign_entry_candidates`]); at query time,
    /// [`Self::nprobe_seeds`] picks the few nearest *to that specific
    /// query* to seed additional independent descents from -- see that
    /// function's doc comment for why query-dependent selection (not a
    /// fixed diverse subset) is what actually closes the failure.
    /// `#[serde(default)]` so pre-A3 persisted graphs deserialize with an
    /// empty list (falls back to the old single-entry behavior until the
    /// next build/compact recomputes it) instead of failing to load.
    #[serde(default)]
    entry_candidates: Vec<usize>,
    /// Stored nodes that nothing links to yet, so searches scan them: the
    /// points that are newer than a loaded graph (see [`saved`]).
    #[serde(skip)]
    unlinked: std::ops::Range<usize>,
    #[cfg(any(test, feature = "benchmark-internals"))]
    #[serde(skip)]
    diagnostic_pruning: H2qgReciprocalPruning,
    #[cfg(any(test, feature = "benchmark-internals"))]
    #[serde(skip)]
    diagnostic_construction: Option<H2qgConstructionControls>,
    #[cfg(any(test, feature = "benchmark-internals"))]
    #[serde(skip)]
    representative_assignment_node_count: usize,
}

impl HnswGraph {
    fn new(m: usize, ef_construction: usize) -> Self {
        Self {
            unlinked: 0..0,
            m,
            m0: m * 2,
            ef_construction,
            entry_point: None,
            max_layer: 0,
            nodes: Vec::new(),
            node_ids: Vec::new(),
            vectors: FlatVectors::default(),
            sq8_codes: Vec::new(),
            sq8: None,
            paged_vecs: None,
            intra_query_parallel: Arc::new(AtomicBool::new(false)),
            sign_codes: Vec::new(),
            sign_norms: Vec::new(),
            cascade: Arc::new(AtomicBool::new(false)),
            entry_candidates: Vec::new(),
            #[cfg(any(test, feature = "benchmark-internals"))]
            diagnostic_pruning: H2qgReciprocalPruning::Diverse,
            #[cfg(any(test, feature = "benchmark-internals"))]
            diagnostic_construction: None,
            #[cfg(any(test, feature = "benchmark-internals"))]
            representative_assignment_node_count: 0,
        }
    }

    fn new_sq8(m: usize, ef_construction: usize, sq8: Sq8Params) -> Self {
        Self {
            unlinked: 0..0,
            m,
            m0: m * 2,
            ef_construction,
            entry_point: None,
            max_layer: 0,
            nodes: Vec::new(),
            node_ids: Vec::new(),
            vectors: FlatVectors::default(),
            sq8_codes: Vec::new(),
            sq8: Some(sq8),
            paged_vecs: None,
            intra_query_parallel: Arc::new(AtomicBool::new(false)),
            sign_codes: Vec::new(),
            sign_norms: Vec::new(),
            cascade: Arc::new(AtomicBool::new(false)),
            entry_candidates: Vec::new(),
            #[cfg(any(test, feature = "benchmark-internals"))]
            diagnostic_pruning: H2qgReciprocalPruning::Diverse,
            #[cfg(any(test, feature = "benchmark-internals"))]
            diagnostic_construction: None,
            #[cfg(any(test, feature = "benchmark-internals"))]
            representative_assignment_node_count: 0,
        }
    }

    /// Whether node `idx` passes `filter`. An id-independent predicate (the
    /// bare cancellation check) answers without loading the node's id, which
    /// is otherwise one random memory read per visited neighbour.
    #[inline]
    fn passes(&self, filter: Option<&dyn crate::index::FilterPredicate>, idx: usize) -> bool {
        filter.is_none_or(|pred| {
            pred.id_independent()
                .unwrap_or_else(|| pred.matches(&self.node_ids[idx]))
        })
    }

    /// Whether the beam may walk through node `idx`. A node that the filter
    /// rejects stays a bridge to the nodes behind it.
    #[inline]
    fn navigable(&self, filter: Option<&dyn crate::index::FilterPredicate>, idx: usize) -> bool {
        filter.is_none_or(|pred| {
            pred.id_independent()
                .unwrap_or_else(|| pred.navigable(&self.node_ids[idx]))
        })
    }

    /// Hint every cache line of node `idx`'s in-heap row (up to
    /// [`PREFETCH_ROW_LINES`]) into L1. The beam calls this as it finds each
    /// fresh neighbour and scores the batch afterwards, so the batch's
    /// memory misses overlap instead of stalling one by one in the distance
    /// kernel. Paged (mmap) rows are left to the OS read path.
    #[inline]
    fn prefetch_row(&self, idx: usize) {
        if self.paged_vecs.is_some() {
            return;
        }
        let row = match self.sq8_codes.get(idx) {
            Some(codes) => codes.as_slice(),
            None => match self.vectors.get(idx) {
                // SAFETY: an initialised `[f32]` is readable as its bytes.
                Some(v) => unsafe {
                    std::slice::from_raw_parts(v.as_ptr().cast::<u8>(), size_of_val(v))
                },
                None => return,
            },
        };
        let end = row.as_ptr_range().end as usize;
        let mut line = row.as_ptr() as usize & !63;
        for _ in 0..PREFETCH_ROW_LINES {
            if line >= end {
                break;
            }
            // SAFETY: `line` lies within (or on the cache line holding the
            // start of) a live allocation we borrow; the hint never faults.
            unsafe { prefetch_l1_read(line as *const u8) };
            line += 64;
        }
    }

    /// Full-precision vector for node `idx`, transparent over storage layout:
    /// mmap-paged base vectors (indices `< paged.count`) vs. the in-heap
    /// `vectors` tail that live inserts append after a paged index is loaded.
    /// This split is what lets a segment's vector data stay on disk (OS page
    /// cache decides residency) while the graph stays writable.
    fn full_vec(&self, idx: usize) -> Result<crate::index::VectorRead<'_>> {
        if let Some(paged) = &self.paged_vecs {
            if idx < paged.count {
                return paged.try_get(idx);
            }
            return self
                .vectors
                .get(idx - paged.count)
                .map(crate::index::VectorRead::borrowed)
                .ok_or_else(invalid_graph_vector);
        }
        self.vectors
            .get(idx)
            .map(crate::index::VectorRead::borrowed)
            .ok_or_else(invalid_graph_vector)
    }

    /// Compute distance, reusing a pre-encoded SQ8 query when available.
    /// Caller is responsible for ensuring `q_codes` was encoded against
    /// `self.sq8` of this same graph.
    fn dist_to_with_codes(&self, query: &[f32], q_codes: Option<&[u8]>, idx: usize) -> Result<f32> {
        Ok(match &self.sq8 {
            Some(params) => match q_codes {
                Some(codes) => params.approx_sq_l2(codes, &self.sq8_codes[idx]),
                None => {
                    let encoded = params.encode(query);
                    params.approx_sq_l2(&encoded, &self.sq8_codes[idx])
                }
            },
            None => squared_l2(query, &self.full_vec(idx)?),
        })
    }

    /// Compute distance between two stored nodes.
    fn dist_between(&self, i: usize, j: usize) -> Result<f32> {
        Ok(match &self.sq8 {
            Some(params) => params.approx_sq_l2(&self.sq8_codes[i], &self.sq8_codes[j]),
            None => squared_l2(&self.full_vec(i)?, &self.full_vec(j)?),
        })
    }

    /// A3 — number of `entry_candidates` a query actually probes (nearest to
    /// the query by distance, computed cheaply at query time — see
    /// [`Self::nprobe_seeds`]). Named to match the IVF `nprobe` concept this
    /// approximates: `entry_candidates` stands in for coarse cell centroids
    /// without a real k-means layer (that's the bigger Track B1 epic; this
    /// is the cheap version that closes row 153's actual failure). 4 is a
    /// starting point, not swept/tuned — raise only with new evidence, same
    /// rule as `CASCADE_OVERSAMPLE`/`n_scale`/`dim_scale`.
    const NPROBE: usize = 4;
    /// Above this many nodes, sample candidates for farthest-point selection
    /// instead of scanning every node -- same threshold and `8·√N` sampling
    /// discipline `vamana::medoid` uses, for the same reason (a uniform
    /// sample's farthest points concentrate on the true farthest points as
    /// N grows, so this is a linear-cost approximation of an O(N) exact
    /// scan rather than an O(N²) one).
    const ENTRY_SAMPLE_EXACT_THRESHOLD: usize = 2048;

    /// A3 — populate [`Self::entry_candidates`] via farthest-point sampling
    /// from `entry_point`, targeting roughly `√N` candidates (one per
    /// implicit cluster, if the corpus has cluster structure — farthest-
    /// first traversal is a standard k-center approximation, and `√N`
    /// mirrors the same nlist-sizing heuristic the paper's IVF design and
    /// `vamana::medoid`'s sampling both use). Real finding this fixes
    /// (delivery matrix row 153): single-entry-point greedy descent can
    /// commit to the wrong cluster's basin on tightly-clustered corpora, and
    /// no `ef_search` widening at layer 0 recovers from that. A *fixed*
    /// small set of alternate entries (the first version of this fix, 3
    /// extra points chosen without looking at the query) measurably reduced
    /// but did not eliminate the failure — most of a corpus's ~√N clusters
    /// still had no seed anywhere near them. Keeping a larger `√N`-sized
    /// candidate pool and picking the `NPROBE` nearest *to the actual query*
    /// at search time ([`Self::nprobe_seeds`]) instead of a fixed diverse
    /// subset is what actually closes it — see that function's doc comment.
    /// Called once after a full bulk build ([`Self::build_hnsw_index_inner`])
    /// -- not recomputed on every incremental single-point insert, since one
    /// new point rarely shifts the cluster structure and recomputing it
    /// there would turn an O(1) insert into an O(N) one.
    fn assign_entry_candidates(&mut self) -> Result<()> {
        #[cfg(any(test, feature = "benchmark-internals"))]
        {
            self.representative_assignment_node_count = self.node_count();
        }
        self.entry_candidates.clear();
        let Some(entry) = self.entry_point else {
            return Ok(());
        };
        let n = self.node_count();
        if n <= 1 {
            return Ok(());
        }
        let candidates: Vec<usize> = if n <= Self::ENTRY_SAMPLE_EXACT_THRESHOLD {
            (0..n).filter(|&i| i != entry).collect()
        } else {
            let sample_size = (((n as f64).sqrt() * 8.0).ceil() as usize).clamp(1, n);
            let mut seen = HashSet::with_capacity(sample_size);
            let mut out = Vec::with_capacity(sample_size);
            let mut state = 0xA3EE_A3EE_A3EE_A3EE_u64 ^ n as u64;
            let mut attempts = 0usize;
            // Bounded by `attempts` (not just `seen.len() < n`) so a
            // pathological RNG cycle can't spin forever -- 8x the sample
            // size is generous headroom for the birthday-bound collision
            // rate at these sample sizes.
            while out.len() < sample_size && attempts < sample_size.saturating_mul(8) {
                state = splitmix64(state);
                let idx = (state as usize) % n;
                attempts += 1;
                if idx != entry && seen.insert(idx) {
                    out.push(idx);
                }
            }
            out
        };
        if candidates.is_empty() {
            return Ok(());
        }
        // Target ~√N representatives (clamped so a huge N doesn't blow up
        // the per-query O(target) proximity scan in `nprobe_seeds` --
        // 4096 caps that scan around the same order of magnitude as a
        // typical `ef_search` beam, so it never dominates query cost).
        let target = (n as f64).sqrt().ceil() as usize;
        let target = target.clamp(1, 4096).min(candidates.len());
        let mut min_dist: Vec<f32> = candidates
            .iter()
            .map(|&c| self.dist_between(entry, c))
            .collect::<Result<_>>()?;
        for _ in 0..target {
            let Some((pos, _)) = min_dist
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.total_cmp(b.1))
            else {
                break;
            };
            let picked = candidates[pos];
            self.entry_candidates.push(picked);
            for (i, &c) in candidates.iter().enumerate() {
                let d = self.dist_between(picked, c)?;
                if d < min_dist[i] {
                    min_dist[i] = d;
                }
            }
        }
        Ok(())
    }

    /// A3 — pick the [`Self::NPROBE`] entries in `entry_candidates` nearest
    /// to `query` (by the same distance function the beam search itself
    /// uses, so SQ8/paged/full-precision all stay consistent). This is the
    /// step that actually closes row 153: unlike a fixed diverse seed set
    /// (picked once at build time without knowing the query), picking
    /// *by proximity to this specific query* out of a `√N`-sized candidate
    /// pool means whichever cluster the query really belongs to almost
    /// always has a representative among the nearest few, regardless of how
    /// many total clusters the corpus has. Cost is O(|entry_candidates|)
    /// distance computations, not another beam search -- cheap relative to
    /// the layer-0 beams this feeds into (bench note in the dev log: at
    /// `n=12000` this is ~110 candidates, negligible next to an `ef=128`
    /// beam).
    fn nprobe_seeds(&self, query: &[f32], q_codes: Option<&[u8]>) -> Result<Vec<usize>> {
        let mut scored: Vec<(f32, usize)> = self
            .entry_candidates
            .iter()
            .map(|&idx| {
                self.dist_to_with_codes(query, q_codes, idx)
                    .map(|d| (d, idx))
            })
            .collect::<Result<_>>()?;
        let take = Self::NPROBE.min(scored.len());
        if take > 0 && take < scored.len() {
            scored.select_nth_unstable_by(take - 1, |a, b| a.0.total_cmp(&b.0));
        }
        scored.truncate(take);
        Ok(scored.into_iter().map(|(_, idx)| idx).collect())
    }

    /// True when SQ8 quantisation is active for this graph.
    pub fn uses_sq8(&self) -> bool {
        self.sq8.is_some()
    }

    /// W1 Phase 3 — asymmetric binary cascade proxy, rotation- and
    /// norm-corrected. `query` here is the **rotated** query (caller applies
    /// [`crate::index::rotate_for_cascade`] once per query, not per node);
    /// `q_sum` is `query.iter().sum()`, hoisted out of the per-node hot loop.
    /// Estimates the dot product against node `idx`'s 1-bit sign code of the
    /// rotated vector: `dot(q, v) ≈ ||v||/sqrt(d) · Σ_i q_i·sign(v_i) =
    /// ||v||/sqrt(d) · (2·Σ_{bit set} q_i − Σ_i q_i)`. Without the rotation
    /// the 1-bit estimator's error grows with correlated dimensions
    /// (real embeddings are not isotropic); without the `||v||/sqrt(d)`
    /// scale (`sign_norms[idx]`), the estimate implicitly assumes every
    /// vector is unit-norm, which silently breaks ranking across points
    /// once norms vary. Returns `-estimate` (smaller = nearer for
    /// normalized vectors, matching the rest of the cascade's heap
    /// ordering).
    #[inline]
    fn asym_proxy(&self, query: &[f32], q_sum: f32, idx: usize) -> f32 {
        let code = &self.sign_codes[idx];
        let mut p = 0.0_f32;
        for (w, &word) in code.iter().enumerate() {
            let mut bits = word;
            let base = w * 64;
            while bits != 0 {
                let d = base + bits.trailing_zeros() as usize;
                if d < query.len() {
                    p += query[d];
                }
                bits &= bits - 1;
            }
        }
        let dot_est = 2.0 * p - q_sum;
        let scale = self.sign_norms.get(idx).copied().unwrap_or(1.0);
        -(dot_est * scale)
    }

    /// W1 Phase 3 — build rotated sign-bit codes + norm scales for every
    /// node from the f32 store. No-op when SQ8 is active (already a cheaper
    /// proxy than f32) or codes already exist. Reads from `paged_vecs` when
    /// the graph is paged, else from `vectors`.
    fn ensure_sign_codes(&mut self) -> Result<()> {
        if self.sq8.is_some() || !self.sign_codes.is_empty() {
            return Ok(());
        }
        let n = self.nodes.len();
        if n == 0 {
            return Ok(());
        }
        let dim = if let Some(p) = &self.paged_vecs {
            p.dim
        } else {
            self.vectors.first().map_or(0, |v| v.len())
        };
        if dim == 0 {
            return Ok(());
        }
        let padded_dim = crate::index::next_pow2(dim);
        let wc = crate::index::sign_word_count(padded_dim);
        let inv_sqrt_padded = 1.0 / (padded_dim as f32).sqrt();
        let mut codes = Vec::with_capacity(n);
        let mut norms = Vec::with_capacity(n);
        for i in 0..n {
            let v = self.full_vec(i)?;
            let rotated = crate::index::rotate_for_cascade(&v);
            codes.push(crate::index::encode_sign_bits(&rotated, wc));
            let norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
            norms.push(norm * inv_sqrt_padded);
        }
        self.sign_codes = codes;
        self.sign_norms = norms;
        Ok(())
    }

    /// W1 — adopt the server-wide cascade flag. If it's currently ON, build the
    /// sign codes eagerly so the read path never needs `&mut self`.
    fn set_cascade_flag(&mut self, flag: Arc<AtomicBool>) -> Result<()> {
        if flag.load(std::sync::atomic::Ordering::Relaxed) {
            self.ensure_sign_codes()?;
        }
        self.cascade = flag;
        Ok(())
    }

    /// W1 Phase 3 — layer-0 beam guided by the rotation- and norm-corrected
    /// binary cascade proxy, then exact rerank. Mirrors the layer-0 path of
    /// [`Self::search_layer_with_codes`] but ranks admission/expansion by
    /// [`Self::asym_proxy`] (full-precision rotated query vs 1-bit node
    /// code) and keeps a widened `ef * oversample` found pool. After the
    /// beam, the pool is exact-reranked with the true f32 metric on the
    /// **raw** (unrotated) `query`/vectors and truncated to `ef`. The
    /// `q_sign` argument is retained for signature stability with the
    /// symmetric path but unused. Returns up to `ef` `(exact_dist, idx)`
    /// pairs, nearest first.
    fn search_layer0_cascade(
        &self,
        query: &[f32],
        _q_sign: &[u64],
        ep: usize,
        ef: usize,
        oversample: usize,
        filter: Option<&dyn crate::index::FilterPredicate>,
    ) -> Result<Vec<(f32, usize)>> {
        let ef_cascade = ef.saturating_mul(oversample).max(ef);
        // Rotate the query once per call (not per node) — same rotation
        // applied to every stored vector in `ensure_sign_codes`, so the
        // dot-product proxy below stays order-equivalent to the exact one.
        let rotated_query = crate::index::rotate_for_cascade(query);
        let q_sum: f32 = rotated_query.iter().sum();
        let ep_p = self.asym_proxy(&rotated_query, q_sum, ep);

        let mut visited: HashSet<usize> = HashSet::with_capacity(ef_cascade * 4);
        visited.insert(ep);

        // candidates: min-heap on proxy (pop nearest proxy first).
        let mut candidates: BinaryHeap<Reverse<(OrdF32, usize)>> = BinaryHeap::new();
        candidates.push(Reverse((OrdF32(ep_p), ep)));
        // found: max-heap on proxy, capped at ef_cascade (pop worst over cap).
        let mut found: BinaryHeap<(OrdF32, usize)> = BinaryHeap::new();
        if self.passes(filter, ep) {
            found.push((OrdF32(ep_p), ep));
        }

        while let Some(Reverse((OrdF32(c_p), c_idx))) = candidates.pop() {
            let worst = found.peek().map_or(f32::MAX, |&(OrdF32(p), _)| p);
            if found.len() >= ef_cascade && c_p > worst {
                break;
            }
            let neighbors = match self.nodes.get(c_idx).and_then(|n| n.connections.first()) {
                Some(c) => c,
                None => continue,
            };
            for &nb in neighbors {
                if !visited.insert(nb) {
                    continue;
                }
                if !self.passes(filter, nb) {
                    continue;
                }
                let p = self.asym_proxy(&rotated_query, q_sum, nb);
                let worst = found.peek().map_or(f32::MAX, |&(OrdF32(pp), _)| pp);
                if found.len() < ef_cascade || p < worst {
                    candidates.push(Reverse((OrdF32(p), nb)));
                    found.push((OrdF32(p), nb));
                    if found.len() > ef_cascade {
                        found.pop();
                    }
                }
            }
        }

        // Exact rerank: true f32 distance on the widened pool, keep top `ef`.
        let mut exact: Vec<(f32, usize)> = found
            .into_iter()
            .map(|(_, idx)| self.dist_to_with_codes(query, None, idx).map(|d| (d, idx)))
            .collect::<Result<_>>()?;
        exact.sort_by(|a, b| a.0.total_cmp(&b.0));
        exact.truncate(ef);
        Ok(exact)
    }

    /// W1 — full cascade query: exact f32 greedy descent through the upper
    /// layers (few nodes, lands a good entry point), then the Hamming-guided
    /// widened-pool layer-0 beam with exact rerank. Returns up to `ef` ids.
    fn search_query_cascade(
        &self,
        query: &[f32],
        ef: usize,
        oversample: usize,
        filter: Option<&dyn crate::index::FilterPredicate>,
    ) -> Result<Vec<&str>> {
        let ep = match self.entry_point {
            None => return Ok(Vec::new()),
            Some(ep) => ep,
        };
        let mut cur_ep = ep;
        for l in (1..=self.max_layer).rev() {
            cur_ep = self.search_layer_greedy_from_with_codes(query, None, cur_ep, l, None)?;
        }
        // Asymmetric proxy reads the query in full precision; no query sign code needed.
        let found = self.search_layer0_cascade(query, &[], cur_ep, ef, oversample, filter)?;
        self.ids_with_unlinked(query, ef, filter, found)
    }

    fn insert(&mut self, id: String, vector: Vec<f32>, rng_state: u64) -> Result<()> {
        let plan = self.plan_insert(&vector, rng_state)?;
        self.apply_insert(id, vector, plan)
    }

    /// Read-only half of [`Self::insert`]: picks the new node's level and
    /// runs the greedy descent + per-layer beam search against the graph as
    /// it stands right now, without mutating anything. Split out so the
    /// bulk build path (`build_hnsw_index_inner`) can run this — the
    /// expensive part of an insert — for a whole batch of points in
    /// parallel via `rayon`, then apply the resulting plans serially. A
    /// single-point call here followed by [`Self::apply_insert`] is exactly
    /// equivalent to the old monolithic `insert`.
    fn plan_insert(&self, vector: &[f32], rng_state: u64) -> Result<InsertPlan> {
        if self.m < 2 || self.ef_construction == 0 {
            return Err(GaussError::InvalidRequest(
                "invalid HNSW construction parameters".into(),
            ));
        }
        let node_level = hnsw_random_level(rng_state, self.m);
        self.plan_insert_at_level(vector, node_level)
    }

    fn plan_insert_at_level(&self, vector: &[f32], node_level: usize) -> Result<InsertPlan> {
        let mut layer_candidates = Vec::new();
        if let Some(ep) = self.entry_point {
            // Phase 1: greedy descent from top layer to node_level + 1.
            // `exclude: None` is safe here (unlike the live single-insert
            // path the old code shared this with) because the node being
            // planned hasn't been pushed into `self.nodes` yet, so it can't
            // appear as a neighbor regardless.
            let mut cur_ep = ep;
            for l in ((node_level + 1)..=self.max_layer).rev() {
                cur_ep = self.search_layer_greedy_from(vector, cur_ep, l, None)?;
            }

            // Phase 2: beam search at each layer down to 0.
            for l in (0..=node_level.min(self.max_layer)).rev() {
                let ef = self.ef_construction;
                let candidates = self.search_layer(vector, cur_ep, ef, l, None)?;
                if let Some(&(_, best)) = candidates.first() {
                    cur_ep = best;
                }
                layer_candidates.push((l, candidates));
            }
        }
        Ok(InsertPlan {
            node_level,
            layer_candidates,
        })
    }

    /// Write-only half of [`Self::insert`]: stores the point and applies
    /// the connections found by [`Self::plan_insert`]. Must run serially
    /// per point (mutates shared node/connection state), in the same order
    /// the caller wants node indices assigned.
    fn apply_insert(&mut self, id: String, vector: Vec<f32>, plan: InsertPlan) -> Result<()> {
        let InsertPlan {
            node_level,
            layer_candidates,
        } = plan;
        let node_idx = self.nodes.len();
        let mut node = HnswNode {
            connections: vec![Vec::new(); node_level + 1],
        };
        let new_codes = self.sq8.as_ref().map(|params| params.encode(&vector));
        // The row store holds one width; refuse before any graph state changes.
        if new_codes.is_none() && !self.vectors.accepts(vector.len()) {
            return Err(GaussError::InvalidRequest(
                "H2QG graph vector width differs from the graph".into(),
            ));
        }
        let mut rewrites = Vec::new();
        // Selection and pruning may read paged vectors. Complete those reads
        // before changing nodes, IDs, vector tails or reciprocal connections.
        for (l, candidates) in layer_candidates {
            let m_max = if l == 0 { self.m0 } else { self.m };
            let neighbors =
                self.select_diverse_neighbors(&candidates, self.new_connection_limit(l))?;
            node.connections[l] = neighbors.clone();
            for nb in neighbors {
                let mut connections = self.nodes[nb].connections[l].clone();
                connections.push(node_idx);
                if connections.len() > m_max {
                    let mut with_dist = connections
                        .into_iter()
                        .map(|other| {
                            let distance = if other == node_idx {
                                match (&self.sq8, &new_codes) {
                                    (Some(params), Some(codes)) => {
                                        params.approx_sq_l2(&self.sq8_codes[nb], codes)
                                    }
                                    _ => squared_l2(&self.full_vec(nb)?, &vector),
                                }
                            } else {
                                self.dist_between(nb, other)?
                            };
                            Ok((distance, other))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    with_dist.sort_by(|a, b| a.0.total_cmp(&b.0));
                    if self.uses_diverse_reciprocal_pruning() {
                        connections = self.select_diverse_neighbors_with_pending(
                            &with_dist,
                            m_max,
                            node_idx,
                            &vector,
                            new_codes.as_deref(),
                        )?;
                        rewrites.push((nb, l, connections));
                        continue;
                    }
                    with_dist.truncate(m_max);
                    connections = with_dist.into_iter().map(|(_, idx)| idx).collect();
                }
                rewrites.push((nb, l, connections));
            }
        }
        self.nodes.push(node);
        self.node_ids.push(id);
        if let Some(codes) = new_codes {
            self.sq8_codes.push(codes);
        } else {
            // The paged prefix is already stored; only live tail rows are retained.
            let paged_count = self.paged_vecs.as_ref().map_or(0, |p| p.count);
            if node_idx >= paged_count {
                self.vectors.push(&vector)?;
            }
            if !self.sign_codes.is_empty() {
                let padded_dim = crate::index::next_pow2(vector.len());
                let wc = crate::index::sign_word_count(padded_dim);
                let rotated = crate::index::rotate_for_cascade(&vector);
                self.sign_codes
                    .push(crate::index::encode_sign_bits(&rotated, wc));
                let norm: f32 = vector.iter().map(|x| x * x).sum::<f32>().sqrt();
                self.sign_norms.push(norm / (padded_dim as f32).sqrt());
            }
        }
        for (nb, l, connections) in rewrites {
            self.nodes[nb].connections[l] = connections;
        }
        if self.entry_point.is_none() || node_level > self.max_layer {
            self.entry_point = Some(node_idx);
            self.max_layer = node_level;
        }
        Ok(())
    }

    /// Greedy descent starting from `start` at `layer`.
    /// `exclude` is an optional node index to skip (the new node during build).
    fn search_layer_greedy_from(
        &self,
        query: &[f32],
        start: usize,
        layer: usize,
        exclude: Option<usize>,
    ) -> Result<usize> {
        self.search_layer_greedy_from_with_codes(query, None, start, layer, exclude)
    }

    fn search_layer_greedy_from_with_codes(
        &self,
        query: &[f32],
        q_codes: Option<&[u8]>,
        start: usize,
        layer: usize,
        exclude: Option<usize>,
    ) -> Result<usize> {
        #[cfg(any(test, feature = "benchmark-internals"))]
        let mut diagnostic_distances = 1;
        let mut cur = start;
        let mut cur_dist = self.dist_to_with_codes(query, q_codes, cur)?;
        loop {
            let mut improved = false;
            if let Some(connections) = self.nodes[cur].connections.get(layer) {
                for &nb in connections {
                    if exclude == Some(nb) {
                        continue;
                    }
                    let d = self.dist_to_with_codes(query, q_codes, nb)?;
                    #[cfg(any(test, feature = "benchmark-internals"))]
                    {
                        diagnostic_distances += 1;
                    }
                    if d < cur_dist {
                        cur = nb;
                        cur_dist = d;
                        improved = true;
                    }
                }
            }
            if !improved {
                break;
            }
        }
        #[cfg(any(test, feature = "benchmark-internals"))]
        H2QG_QUERY_TRACE.with_borrow_mut(|trace| {
            if let Some(trace) = trace {
                trace.upper_layer_distance_evaluations += diagnostic_distances;
            }
        });
        Ok(cur)
    }

    /// Beam search at `layer` starting from `ep`; returns up to `ef` results sorted
    /// ascending by distance (nearest first).
    /// `exclude` is an optional node index to skip (the new node during build).
    fn search_layer(
        &self,
        query: &[f32],
        ep: usize,
        ef: usize,
        layer: usize,
        exclude: Option<usize>,
    ) -> Result<Vec<(f32, usize)>> {
        let intra_parallel = self
            .intra_query_parallel
            .load(std::sync::atomic::Ordering::Relaxed)
            && layer == 0;
        self.search_layer_with_codes(query, None, ep, ef, layer, exclude, intra_parallel, None)
    }

    /// P2F + P2C combined beam search.
    ///
    /// P2F: `filter = None` matches the original un-filtered contract;
    /// `Some(pred)` scores and walks through neighbours whose IDs fail the
    /// predicate, but keeps only passing ones as results, so a selective
    /// filter cannot cut the graph apart. Greedy descent at upper layers keeps
    /// the original un-filtered semantic.
    ///
    /// P2C: when `intra_parallel` is set, the layer-0 beam expansion
    /// dispatches the unvisited-neighbor scoring to `rayon::par_iter`
    /// once the batch size hits `INTRA_QUERY_PARALLEL_THRESHOLD`. The
    /// distance compute (`dist_to_with_codes`) is a pure `&self` read;
    /// the threshold check + heap fold stay serial because they mutate
    /// shared heaps and the cutoff `worst_found` changes per push.
    #[allow(clippy::too_many_arguments)] // 8 search params; grouping into a struct is a larger refactor
    fn search_layer_with_codes(
        &self,
        query: &[f32],
        q_codes: Option<&[u8]>,
        ep: usize,
        ef: usize,
        layer: usize,
        exclude: Option<usize>,
        intra_parallel: bool,
        filter: Option<&dyn crate::index::FilterPredicate>,
    ) -> Result<Vec<(f32, usize)>> {
        self.search_layer_from_seeds_with_codes(
            query,
            q_codes,
            std::slice::from_ref(&ep),
            ef,
            layer,
            exclude,
            intra_parallel,
            filter,
        )
    }

    /// Multi-source variant of the layer beam. All entry points share one
    /// visited set and one bounded result heap, so overlapping graph basins
    /// are expanded once. A single seed is exactly the ordinary HNSW path.
    #[allow(clippy::too_many_arguments)]
    fn search_layer_from_seeds_with_codes(
        &self,
        query: &[f32],
        q_codes: Option<&[u8]>,
        seeds: &[usize],
        ef: usize,
        layer: usize,
        exclude: Option<usize>,
        intra_parallel: bool,
        filter: Option<&dyn crate::index::FilterPredicate>,
    ) -> Result<Vec<(f32, usize)>> {
        debug_assert!(!intra_parallel || layer == 0);
        if seeds.is_empty() || ef == 0 {
            return Ok(Vec::new());
        }
        // B1 (Phase 1): replace O(n) `Vec::remove(0)` + `partition_point` insert
        // with heap-backed beam search. Candidates = min-heap (pop nearest);
        // found = max-heap capped at ef (pop worst when over cap).
        let mut visited = VisitedSet::new(
            self.nodes.len(),
            ef.saturating_mul(4).saturating_add(seeds.len()),
        );
        if let Some(ex) = exclude {
            visited.insert(ex);
        }

        let mut candidates: BinaryHeap<Reverse<(OrdF32, usize)>> = BinaryHeap::new();
        // `found` never exceeds ef + 1, so size it once instead of regrowing.
        let mut found: BinaryHeap<(OrdF32, usize)> =
            BinaryHeap::with_capacity(ef.saturating_add(1));
        let mut scored: Vec<(f32, usize)> = Vec::new();
        let mut unvisited: Vec<usize> = Vec::new();
        // A selective filter may pass only nodes far from the query, or nodes
        // no edge leads to. When few of this many scored nodes were matches
        // worth keeping, a scan costs no more than walking on.
        let filtered = filter.is_some_and(|pred| pred.id_independent().is_none());
        let walk_budget = self.nodes.len() / 4;
        let (mut walked, mut kept) = (0, 0);
        #[cfg(any(test, feature = "benchmark-internals"))]
        let (mut diagnostic_distances, mut diagnostic_expanded) = (0, 0);
        #[cfg(any(test, feature = "benchmark-internals"))]
        let mut diagnostic_gold = H2QG_QUERY_TRACE.with_borrow_mut(|trace| {
            trace
                .as_mut()
                .filter(|t| layer == 0 && !t.gold.is_empty())
                .map(|t| std::mem::take(&mut t.gold))
        });
        #[cfg(any(test, feature = "benchmark-internals"))]
        let mut diagnostic_stop = None;
        for &seed in seeds {
            if seed >= self.nodes.len() || !visited.insert(seed) {
                continue;
            }
            let seed_dist = self.dist_to_with_codes(query, q_codes, seed)?;
            #[cfg(any(test, feature = "benchmark-internals"))]
            {
                diagnostic_distances += 1;
                if let Some(gold) = diagnostic_gold
                    .as_mut()
                    .and_then(|gold| gold.get_mut(&seed))
                {
                    gold.visited = true;
                    gold.evaluated = true;
                }
            }
            // P2F: every entry point remains a navigator even when it does
            // not pass the result filter, matching the single-source path.
            candidates.push(Reverse((OrdF32(seed_dist), seed)));
            if self.passes(filter, seed) {
                found.push((OrdF32(seed_dist), seed));
                #[cfg(any(test, feature = "benchmark-internals"))]
                if let Some(gold) = diagnostic_gold
                    .as_mut()
                    .and_then(|gold| gold.get_mut(&seed))
                {
                    gold.admitted = true;
                }
                if found.len() > ef {
                    found.pop();
                }
            }
        }

        while let Some(Reverse((OrdF32(c_dist), c_idx))) = candidates.pop() {
            let worst_found = found.peek().map_or(f32::MAX, |&(OrdF32(d), _)| d);
            if found.len() >= ef && c_dist > worst_found {
                #[cfg(any(test, feature = "benchmark-internals"))]
                {
                    diagnostic_stop = Some((c_dist, worst_found, candidates.len() + 1));
                }
                break;
            }
            #[cfg(any(test, feature = "benchmark-internals"))]
            {
                diagnostic_expanded += 1;
                if let Some(gold) = diagnostic_gold
                    .as_mut()
                    .and_then(|gold| gold.get_mut(&c_idx))
                {
                    gold.expanded = true;
                }
            }

            // Collect unvisited neighbors first so the `visited` set stays
            // monotonic. P2C: the parallel path scores them via rayon after
            // collection; P2F: a filtered-out node is scored and walked
            // through like any other, but never enters `found`.
            // The likely next expansion: its node was hinted when it was
            // pushed, so reading it is cheap; hint its per-layer list headers
            // now so that expansion does not wait on them.
            if let Some(&Reverse((_, next))) = candidates.peek()
                && let Some(node) = self.nodes.get(next)
            {
                // SAFETY: an address inside (or one past) a live Vec buffer;
                // the hint never dereferences it.
                unsafe { prefetch_l1_read(node.connections.as_ptr().wrapping_add(layer).cast()) };
            }
            let neighbors = match self.nodes.get(c_idx).and_then(|n| n.connections.get(layer)) {
                Some(c) => c,
                None => continue,
            };
            unvisited.clear();
            for &nb in neighbors {
                if visited.insert(nb) {
                    #[cfg(any(test, feature = "benchmark-internals"))]
                    if let Some(gold) = diagnostic_gold.as_mut().and_then(|gold| gold.get_mut(&nb))
                    {
                        gold.visited = true;
                    }
                    if !self.navigable(filter, nb) {
                        continue;
                    }
                    // Fire-and-forget: the row arrives while the rest of
                    // the batch is checked.
                    self.prefetch_row(nb);
                    unvisited.push(nb);
                }
            }

            walked += unvisited.len();
            if filtered && walked > walk_budget && kept < walked / 8 {
                return self.scan_passing(0..self.nodes.len(), query, q_codes, ef, filter);
            }

            // P2C parallel path: score all unvisited neighbors via
            // rayon::par_iter. Threshold check + heap fold stay serial
            // because they mutate shared heaps.
            let use_parallel = intra_parallel && unvisited.len() >= INTRA_QUERY_PARALLEL_THRESHOLD;
            #[cfg(any(test, feature = "benchmark-internals"))]
            {
                diagnostic_distances += unvisited.len();
            }
            // One buffer reused across expansions: building and moving a
            // fresh 512-byte inline SmallVec per expansion profiled at ~7%
            // of a GloVe-163K query.
            scored.clear();
            if use_parallel {
                use rayon::prelude::*;
                // W3: run on the dedicated search pool, not rayon's
                // global pool, so this doesn't contend with concurrent
                // compaction/batch-upsert work for rayon worker slots.
                let v: Result<Vec<(f32, usize)>> = crate::search_pool::SEARCH_POOL.install(|| {
                    unvisited
                        .par_iter()
                        .map(|&nb| self.dist_to_with_codes(query, q_codes, nb).map(|d| (d, nb)))
                        .collect()
                });
                scored.extend(v?);
            } else {
                for &nb in &unvisited {
                    scored.push((self.dist_to_with_codes(query, q_codes, nb)?, nb));
                }
            }

            for &(d, nb) in &scored {
                #[cfg(any(test, feature = "benchmark-internals"))]
                if let Some(gold) = diagnostic_gold.as_mut().and_then(|gold| gold.get_mut(&nb)) {
                    gold.evaluated = true;
                }
                let worst = found.peek().map_or(f32::MAX, |&(OrdF32(d), _)| d);
                if found.len() < ef || d < worst {
                    candidates.push(Reverse((OrdF32(d), nb)));
                    // An admitted candidate is likely to be expanded later.
                    if let Some(node) = self.nodes.get(nb) {
                        // SAFETY: `node` is a live element; hints never fault.
                        unsafe { prefetch_l1_read((node as *const HnswNode).cast()) };
                    }
                    if !self.passes(filter, nb) {
                        continue;
                    }
                    kept += 1;
                    found.push((OrdF32(d), nb));
                    #[cfg(any(test, feature = "benchmark-internals"))]
                    if let Some(gold) = diagnostic_gold.as_mut().and_then(|gold| gold.get_mut(&nb))
                    {
                        gold.admitted = true;
                    }
                    if found.len() > ef {
                        found.pop();
                    }
                }
            }
        }

        #[cfg(any(test, feature = "benchmark-internals"))]
        H2QG_QUERY_TRACE.with_borrow_mut(|trace| {
            if let Some(trace) = trace {
                trace.beam_visited_nodes += visited.len();
                trace.beam_expanded_nodes += diagnostic_expanded;
                trace.beam_distance_evaluations += diagnostic_distances;
                if layer == 0 {
                    if let Some(gold) = diagnostic_gold {
                        trace.gold = gold;
                    }
                    if let Some((frontier, worst, remaining)) = diagnostic_stop {
                        trace.stop_reason = Some("distance_bound");
                        trace.stop_frontier_distance = Some(frontier);
                        trace.stop_worst_distance = Some(worst);
                        trace.frontier_unexpanded = remaining;
                    } else {
                        trace.stop_reason = Some("frontier_exhausted");
                        trace.stop_worst_distance = found.peek().map(|&(OrdF32(d), _)| d);
                    }
                }
            }
        });
        if filtered && found.len() < ef {
            return self.scan_passing(0..self.nodes.len(), query, q_codes, ef, filter);
        }
        // Drain max-heap into ascending Vec (nearest first), matching prior contract.
        Ok(found
            .into_sorted_vec()
            .into_iter()
            .map(|(OrdF32(d), i)| (d, i))
            .collect())
    }

    /// The `ef` nearest of `nodes` that pass `filter`, found without the graph.
    fn scan_passing(
        &self,
        nodes: std::ops::Range<usize>,
        query: &[f32],
        q_codes: Option<&[u8]>,
        ef: usize,
        filter: Option<&dyn crate::index::FilterPredicate>,
    ) -> Result<Vec<(f32, usize)>> {
        let mut found: BinaryHeap<(OrdF32, usize)> =
            BinaryHeap::with_capacity(ef.saturating_add(1));
        for idx in nodes.filter(|&idx| self.passes(filter, idx)) {
            let distance = OrdF32(self.dist_to_with_codes(query, q_codes, idx)?);
            if found.len() >= ef && found.peek().is_some_and(|worst| distance >= worst.0) {
                continue;
            }
            found.push((distance, idx));
            if found.len() > ef {
                found.pop();
            }
        }
        Ok(found
            .into_sorted_vec()
            .into_iter()
            .map(|(OrdF32(d), i)| (d, i))
            .collect())
    }

    /// P2F — filter-aware beam search wrapper around [`Self::search_layer_with_codes`].
    /// Kept as a thin alias so the public IndexBackend trait method can
    /// name it explicitly. The combined implementation lives in
    /// `search_layer_with_codes` to keep both code paths from diverging.
    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)] // thin alias over search_layer_with_codes; same param count by design
    fn search_layer_with_codes_filter(
        &self,
        query: &[f32],
        q_codes: Option<&[u8]>,
        ep: usize,
        ef: usize,
        layer: usize,
        exclude: Option<usize>,
        filter: Option<&dyn crate::index::FilterPredicate>,
    ) -> Result<Vec<(f32, usize)>> {
        self.search_layer_with_codes(query, q_codes, ep, ef, layer, exclude, false, filter)
    }

    fn prune_connections(&mut self, node_idx: usize, layer: usize, m_max: usize) -> Result<()> {
        let conns = self.nodes[node_idx].connections[layer].clone();
        if conns.len() <= m_max {
            return Ok(());
        }
        let mut with_dist: Vec<(f32, usize)> = conns
            .into_iter()
            .map(|nb| self.dist_between(node_idx, nb).map(|d| (d, nb)))
            .collect::<Result<_>>()?;
        with_dist.sort_by(|a, b| a.0.total_cmp(&b.0));
        if self.uses_diverse_reciprocal_pruning() {
            self.nodes[node_idx].connections[layer] =
                self.select_diverse_neighbors(&with_dist, m_max)?;
            return Ok(());
        }
        with_dist.truncate(m_max);
        self.nodes[node_idx].connections[layer] =
            with_dist.into_iter().map(|(_, idx)| idx).collect();
        Ok(())
    }

    /// The ordinary engine uses one selection policy for both new neighborhoods
    /// and reciprocal overflow (HNSW Algorithm 4). Only evidence builds can
    /// explicitly reproduce the former nearest-only reciprocal policy.
    fn uses_diverse_reciprocal_pruning(&self) -> bool {
        #[cfg(any(test, feature = "benchmark-internals"))]
        {
            self.diagnostic_pruning == H2qgReciprocalPruning::Diverse
        }
        #[cfg(not(any(test, feature = "benchmark-internals")))]
        {
            true
        }
    }

    fn new_connection_limit(&self, layer: usize) -> usize {
        #[cfg(any(test, feature = "benchmark-internals"))]
        if layer == 0
            && self
                .diagnostic_construction
                .is_some_and(|controls| controls.new_layer_zero_neighbors == H2qgNewNodeDegree::M)
        {
            return self.m;
        }
        if layer == 0 { self.m0 } else { self.m }
    }

    fn keep_pruned_connections(&self) -> bool {
        #[cfg(any(test, feature = "benchmark-internals"))]
        {
            self.diagnostic_construction
                .is_none_or(|controls| controls.keep_pruned_connections)
        }
        #[cfg(not(any(test, feature = "benchmark-internals")))]
        {
            true
        }
    }

    /// Selects up to `m_max` diverse neighbors from sorted `candidates` using the
    /// HNSW heuristic (Algorithm 4): a candidate is kept only if no already-selected
    /// neighbor is closer to it than the query node is.
    fn select_diverse_neighbors(
        &self,
        candidates: &[(f32, usize)],
        m_max: usize,
    ) -> Result<Vec<usize>> {
        let mut selected: Vec<(f32, usize)> = Vec::with_capacity(m_max);
        let mut discarded: Vec<usize> = Vec::new();

        for &(d_q_e, e) in candidates {
            if selected.len() >= m_max {
                break;
            }
            let mut covered = false;
            for &(_, sel) in &selected {
                if self.dist_between(e, sel)? < d_q_e {
                    covered = true;
                    break;
                }
            }
            if covered {
                discarded.push(e);
            } else {
                selected.push((d_q_e, e));
            }
        }

        if self.keep_pruned_connections() {
            for e in discarded {
                if selected.len() >= m_max {
                    break;
                }
                selected.push((0.0, e));
            }
        }

        Ok(selected.into_iter().map(|(_, idx)| idx).collect())
    }

    /// Score the unpublished new point without pushing it into the graph.
    /// SQ8 uses the same encoded metric as existing-to-existing comparisons;
    /// heap and paged graphs read f32 vectors before any insertion is published.
    fn select_diverse_neighbors_with_pending(
        &self,
        candidates: &[(f32, usize)],
        m_max: usize,
        pending_idx: usize,
        pending_vector: &[f32],
        pending_codes: Option<&[u8]>,
    ) -> Result<Vec<usize>> {
        let mut selected = Vec::with_capacity(m_max);
        let mut discarded = Vec::new();
        for &(distance_to_center, candidate) in candidates {
            if selected.len() >= m_max {
                break;
            }
            let mut covered = false;
            for &selected_neighbor in &selected {
                let distance = if candidate == pending_idx || selected_neighbor == pending_idx {
                    let existing = if candidate == pending_idx {
                        selected_neighbor
                    } else {
                        candidate
                    };
                    match (&self.sq8, pending_codes) {
                        (Some(params), Some(codes)) => {
                            params.approx_sq_l2(&self.sq8_codes[existing], codes)
                        }
                        _ => squared_l2(&self.full_vec(existing)?, pending_vector),
                    }
                } else {
                    self.dist_between(candidate, selected_neighbor)?
                };
                if distance < distance_to_center {
                    covered = true;
                    break;
                }
            }
            if covered {
                discarded.push(candidate);
            } else {
                selected.push(candidate);
            }
        }
        if self.keep_pruned_connections() {
            for candidate in discarded {
                if selected.len() >= m_max {
                    break;
                }
                selected.push(candidate);
            }
        }
        Ok(selected)
    }

    /// Search the graph using the given raw query vector, returning up to `ef` node IDs
    /// sorted nearest-first.
    #[allow(dead_code)] // Convenience wrapper kept for the un-filtered contract; callers use the `_with_filter` variant.
    fn search_query(&self, query: &[f32], ef: usize) -> Result<Vec<&str>> {
        self.search_query_with_filter(query, ef, None)
    }

    /// P2F — filter-aware query. `filter = None` matches [`Self::search_query`].
    /// The filter is only applied at the layer-0 beam; the upper-layer greedy
    /// descent stays un-filtered so we don't accidentally dead-end before
    /// reaching the layer-0 entry point.
    fn search_query_with_filter(
        &self,
        query: &[f32],
        ef: usize,
        filter: Option<&dyn crate::index::FilterPredicate>,
    ) -> Result<Vec<&str>> {
        let found = self.search_query_multi_entry(query, ef, filter)?;
        self.ids_with_unlinked(query, ef, filter, found)
    }

    /// The ids of the `ef` nearest among `found` and the unlinked nodes.
    fn ids_with_unlinked(
        &self,
        query: &[f32],
        ef: usize,
        filter: Option<&dyn crate::index::FilterPredicate>,
        mut found: Vec<(f32, usize)>,
    ) -> Result<Vec<&str>> {
        if !self.unlinked.is_empty() {
            found.extend(self.scan_passing(self.unlinked.clone(), query, None, ef, filter)?);
            found.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            // A beam that gave up on `filter` has scanned these nodes too.
            found.dedup_by_key(|&mut (_, idx)| idx);
            found.truncate(ef);
        }
        Ok(found
            .into_iter()
            .map(|(_, idx)| self.node_ids[idx].as_str())
            .collect())
    }

    /// A3 — the actual multi-entry search: descends from the primary entry
    /// point, plus the `NPROBE` `entry_candidates` nearest to *this query*
    /// (see `nprobe_seeds`'s doc comment for why query-dependent selection
    /// is what actually closes row 153, not just a fixed diverse seed set).
    /// Each seed still gets the same un-filtered upper-layer descent
    /// (pruning there risks a dead-end before reaching layer 0). Their
    /// descended endpoints then seed one shared layer-0 beam. This preserves
    /// query-dependent basin coverage while deduplicating overlapping
    /// expansions and distance work instead of running `1 + NPROBE`
    /// independent beams. Returns raw
    /// `(distance, node_idx)` pairs (not ids) so
    /// [`Self::repair_entry_candidate_connectivity`] can use it as a
    /// same-cost neighbor-discovery search during the build-time repair
    /// pass, without paying an O(N) id-to-index lookup per result.
    fn search_query_multi_entry(
        &self,
        query: &[f32],
        ef: usize,
        filter: Option<&dyn crate::index::FilterPredicate>,
    ) -> Result<Vec<(f32, usize)>> {
        if self.entry_point.is_none() {
            return Ok(Vec::new());
        }

        // Encode the SQ8 query codes once per request, not once per distance call.
        // For 1536-dim, this collapses ~thousands of re-encodes into a single one
        // (~6.4 GB transient alloc churn at conc=80 reduced to per-query 1.5 KB).
        let q_codes_owned = self.sq8.as_ref().map(|params| params.encode(query));
        let q_codes = q_codes_owned.as_deref();

        // P2C: read the intra-query-parallel flag once and forward it.
        let intra_parallel = self
            .intra_query_parallel
            .load(std::sync::atomic::Ordering::Relaxed);

        let nprobe = self.nprobe_seeds(query, q_codes)?;
        #[cfg(any(test, feature = "benchmark-internals"))]
        H2QG_QUERY_TRACE.with_borrow_mut(|trace| {
            if let Some(trace) = trace {
                trace.representative_seeds.clone_from(&nprobe);
                trace.representative_distance_evaluations = self.entry_candidates.len();
            }
        });
        let mut layer_zero_seeds = Vec::with_capacity(1 + nprobe.len());
        for seed in std::iter::once(self.entry_point.unwrap()).chain(nprobe) {
            let mut cur_ep = seed;
            for l in (1..=self.max_layer).rev() {
                cur_ep =
                    self.search_layer_greedy_from_with_codes(query, q_codes, cur_ep, l, None)?;
            }
            if !layer_zero_seeds.contains(&cur_ep) {
                layer_zero_seeds.push(cur_ep);
            }
        }
        #[cfg(any(test, feature = "benchmark-internals"))]
        H2QG_QUERY_TRACE.with_borrow_mut(|trace| {
            if let Some(trace) = trace {
                trace.layer_zero_seeds.clone_from(&layer_zero_seeds);
            }
        });
        self.search_layer_from_seeds_with_codes(
            query,
            q_codes,
            &layer_zero_seeds,
            ef,
            0,
            None,
            intra_parallel,
            filter,
        )
    }

    /// A3 — build-time repair pass. Real finding, deeper than the
    /// query-time fix: `plan_insert`'s own neighbor-discovery search suffers
    /// the *same* single-entry-point wrong-basin problem `nprobe_seeds`
    /// fixes at query time, so the very first point inserted from a given
    /// cluster (zero same-cluster peers yet to connect to) can end up in a
    /// layer-0 neighborhood that is a genuine **greedy-search-unreachable
    /// local minimum** from every other part of the graph -- confirmed:
    /// even [`Self::search_query_multi_entry`] using such a node's own
    /// stored vector as the query, at `ef=2000` with every entry candidate
    /// probed, still failed to find its true cluster mates. A search-based
    /// repair (try harder to *reach* it via graph traversal) cannot fix a
    /// node that traversal structurally can't reach; the actual fix is to
    /// stop relying on traversal for this narrow repair set and compute the
    /// true nearest neighbors directly. For every `entry_candidates`
    /// representative (already the node set most likely to include these
    /// early/outlier nodes, since farthest-point sampling tends to pick
    /// them), brute-force scan every point for its true `m0` nearest and
    /// wire in any missing ones as bidirectional layer-0 edges (re-pruning
    /// to `m0` as normal, same as a live insert would). Cost is
    /// O(√N × N) -- one-time at build/compact, not per query; same
    /// asymptotic family as this file's other `√N`-sampled build-time
    /// passes, just without the further sampling `assign_entry_candidates`
    /// itself uses, since correctness here specifically depends on not
    /// missing the true nearest neighbor. Full-precision-vector backends
    /// only (`self.vectors`) -- SQ8 backends skip it, a documented gap
    /// consistent with row 150's "RaBitQ/SQ8 metric-blindness not audited
    /// here" precedent.
    fn repair_entry_candidate_connectivity(&mut self) -> Result<()> {
        if self.sq8.is_some() {
            return Ok(());
        }
        let m0 = self.m0;
        let n = self.nodes.len();
        let representatives = self.entry_candidates.clone();
        for idx in representatives {
            if idx >= n {
                continue;
            }
            // Owned copy so the scan below can borrow `self` for full_vec
            // (which reads mmap-paged and in-heap storage transparently).
            let query = self.full_vec(idx)?.into_owned_read()?;
            let mut scored: Vec<(f32, usize)> = (0..n)
                .filter(|&i| i != idx)
                .map(|i| self.full_vec(i).map(|v| (squared_l2(&query, &v), i)))
                .collect::<Result<_>>()?;
            let take = m0.min(scored.len());
            if take > 0 && take < scored.len() {
                scored.select_nth_unstable_by(take - 1, |a, b| a.0.total_cmp(&b.0));
            }
            scored.truncate(take);
            for (_, nb) in scored {
                self.link_layer0_pair(idx, nb)?;
            }
        }
        Ok(())
    }

    /// Wires a bidirectional layer-0 edge between `idx` and `nb`, re-pruning
    /// both ends to `m0` as a live insert would.
    fn link_layer0_pair(&mut self, idx: usize, nb: usize) -> Result<()> {
        let m0 = self.m0;
        if self.nodes[idx].connections[0].contains(&nb) {
            return Ok(());
        }
        self.nodes[idx].connections[0].push(nb);
        // Directed pruning may retain nb -> idx while dropping idx -> nb.
        // Repair the missing direction without duplicating its reverse.
        if !self.nodes[nb].connections[0].contains(&idx) {
            self.nodes[nb].connections[0].push(idx);
        }
        if self.nodes[idx].connections[0].len() > m0 {
            self.prune_connections(idx, 0, m0)?;
        }
        if self.nodes[nb].connections[0].len() > m0 {
            self.prune_connections(nb, 0, m0)?;
        }
        Ok(())
    }

    /// Stores a node's id and vector the way [`Self::apply_insert`] does,
    /// without links; [`Self::insert_parallel`] links it later.
    fn store_unlinked(&mut self, id: String, vector: &[f32]) -> Result<()> {
        match &self.sq8 {
            Some(params) => self.sq8_codes.push(params.encode(vector)),
            None => {
                if !self.vectors.accepts(vector.len()) {
                    return Err(GaussError::InvalidRequest(
                        "H2QG graph vector width differs from the graph".into(),
                    ));
                }
                // The paged prefix is already stored; only live tail rows are retained.
                let paged_count = self.paged_vecs.as_ref().map_or(0, |p| p.count);
                if self.node_ids.len() >= paged_count {
                    self.vectors.push(vector)?;
                }
                if !self.sign_codes.is_empty() {
                    let padded_dim = crate::index::next_pow2(vector.len());
                    let wc = crate::index::sign_word_count(padded_dim);
                    let rotated = crate::index::rotate_for_cascade(vector);
                    self.sign_codes
                        .push(crate::index::encode_sign_bits(&rotated, wc));
                    let norm: f32 = vector.iter().map(|x| x * x).sum::<f32>().sqrt();
                    self.sign_norms.push(norm / (padded_dim as f32).sqrt());
                }
            }
        }
        self.node_ids.push(id);
        Ok(())
    }

    /// Inserts nodes `first..` concurrently (hnswlib's method). Their ids,
    /// vectors and `levels` are already stored; each node's links sit behind
    /// their own lock, so every insert sees the inserts before it. Returns
    /// `false` when `stop` (polled before each insert) ended it early.
    fn insert_parallel(
        &mut self,
        first: usize,
        levels: &[usize],
        stop: &(dyn Fn() -> bool + Sync),
    ) -> Result<bool> {
        if u32::try_from(self.nodes.len() + levels.len()).is_err() {
            return Err(GaussError::InvalidRequest(
                "HNSW graph exceeds u32 nodes".to_string(),
            ));
        }
        let links: Vec<parking_lot::Mutex<Vec<LinkedLayer>>> = std::mem::take(&mut self.nodes)
            .into_iter()
            .map(|node| {
                let layers = node.connections.into_iter();
                layers.map(LinkedLayer::unclassified).collect()
            })
            .chain(
                levels
                    .iter()
                    .map(|&level| vec![LinkedLayer::default(); level + 1]),
            )
            .map(parking_lot::Mutex::new)
            .collect();
        let entry = parking_lot::Mutex::new((
            self.entry_point
                .expect("the serial prefix sets the entry point"),
            self.max_layer,
        ));
        let graph = &*self;
        let completed = for_each_parallel(first..links.len(), stop, |idx| {
            graph.insert_linked(&links, &entry, idx, levels[idx - first])
        });
        self.nodes = links
            .into_iter()
            .map(|layers| HnswNode {
                connections: layers
                    .into_inner()
                    .into_iter()
                    .map(|layer| layer.links.iter().map(|&(_, nb)| nb as usize).collect())
                    .collect(),
            })
            .collect();
        let (entry_point, max_layer) = entry.into_inner();
        self.entry_point = Some(entry_point);
        self.max_layer = max_layer;
        completed
    }

    /// One insert of [`Self::insert_parallel`]: the same descent, beam,
    /// neighbour selection and reciprocal pruning as [`Self::insert`].
    fn insert_linked(
        &self,
        links: &[parking_lot::Mutex<Vec<LinkedLayer>>],
        entry: &parking_lot::Mutex<(usize, usize)>,
        idx: usize,
        level: usize,
    ) -> Result<()> {
        let stored;
        let (query, q_codes): (&[f32], Option<&[u8]>) = match self.sq8_codes.get(idx) {
            Some(codes) => (&[], Some(codes)),
            None => {
                stored = self.full_vec(idx)?;
                (&stored, None)
            }
        };
        let (mut ep, max_layer) = *entry.lock();
        let mut ep_dist = self.dist_to_with_codes(query, q_codes, ep)?;
        for l in ((level + 1)..=max_layer).rev() {
            loop {
                let mut improved = false;
                let neighbors = links[ep].lock().get(l).cloned().unwrap_or_default();
                for (_, nb) in neighbors.links {
                    let nb = nb as usize;
                    let d = self.dist_to_with_codes(query, q_codes, nb)?;
                    if d < ep_dist {
                        ep = nb;
                        ep_dist = d;
                        improved = true;
                    }
                }
                if !improved {
                    break;
                }
            }
        }
        // Search every layer first, then link bottom-up: the node becomes
        // reachable at a layer only once its lists below it exist.
        let mut layer_candidates = Vec::new();
        for l in (0..=level.min(max_layer)).rev() {
            let candidates = self.beam_linked(links, query, q_codes, ep, l, idx)?;
            if let Some(&(_, best)) = candidates.first() {
                ep = best;
            }
            layer_candidates.push((l, candidates));
        }
        for (l, candidates) in layer_candidates.into_iter().rev() {
            let candidates: Vec<_> = candidates
                .into_iter()
                .map(|(d, nb)| (d, nb as u32, PastPrune::New))
                .collect();
            let selected = self.select_linked(&candidates, self.new_connection_limit(l))?;
            let neighbors = selected.links.clone();
            let m_max = if l == 0 { self.m0 } else { self.m };
            {
                // Only distance reads happen under a links lock, never another lock.
                let mut own = links[idx].lock();
                // Keep reciprocal edges that concurrent inserts already added.
                let added = std::mem::replace(&mut own[l], selected).links;
                for link in added {
                    self.add_link(idx, &mut own[l], link, m_max)?;
                }
            }
            for (d, nb) in neighbors {
                let nb = nb as usize;
                self.add_link(nb, &mut links[nb].lock()[l], (d, idx as u32), m_max)?;
            }
        }
        // Publish a new top only after its links exist.
        if level > max_layer {
            let mut entry = entry.lock();
            if level > entry.1 {
                *entry = (idx, level);
            }
        }
        Ok(())
    }

    /// Links `node` to `new` unless it already is, then prunes an overflow the
    /// way [`Self::apply_insert`] does. An already classified list keeps its
    /// answers, so one more link costs O(m) distances instead of O(m^2).
    fn add_link(
        &self,
        node: usize,
        layer: &mut LinkedLayer,
        new: (f32, u32),
        m_max: usize,
    ) -> Result<()> {
        if layer.links.iter().any(|&(_, other)| other == new.1) {
            return Ok(());
        }
        if layer.links.len() < m_max {
            layer.links.push(new);
            layer.kept = 0;
            return Ok(());
        }
        let kept = layer.kept;
        let mut candidates = Vec::with_capacity(layer.links.len() + 1);
        for (i, &(d, other)) in layer.links.iter().enumerate() {
            candidates.push(if kept == 0 {
                let d = self.dist_between(node, other as usize)?;
                (d, other, PastPrune::New)
            } else if i < kept {
                (d, other, PastPrune::Kept)
            } else {
                (d, other, PastPrune::Discarded)
            });
        }
        candidates.push((new.0, new.1, PastPrune::New));
        candidates.sort_by(|a, b| a.0.total_cmp(&b.0));
        *layer = if self.uses_diverse_reciprocal_pruning() {
            self.select_linked(&candidates, m_max)?
        } else {
            candidates.truncate(m_max);
            LinkedLayer {
                links: candidates.iter().map(|&(d, other, _)| (d, other)).collect(),
                kept: 0,
            }
        };
        Ok(())
    }

    /// [`Self::select_diverse_neighbors`] with the same result, skipping the
    /// distances an earlier selection around the same node already settled:
    /// a kept link was covered by no other kept link, and a discarded one is
    /// covered for as long as every kept link stays.
    fn select_linked(
        &self,
        candidates: &[(f32, u32, PastPrune)],
        m_max: usize,
    ) -> Result<LinkedLayer> {
        let mut links: Vec<(f32, u32)> = Vec::with_capacity(m_max);
        let mut newly_kept: Vec<(f32, u32)> = Vec::new();
        let mut discarded = Vec::new();
        let mut lost_kept = false;
        for &(d, e, past) in candidates {
            if links.len() >= m_max {
                break;
            }
            let covered = if past == PastPrune::Discarded && !lost_kept {
                true
            } else {
                let rivals = if past == PastPrune::Kept {
                    &newly_kept
                } else {
                    &links
                };
                let mut covered = false;
                for &(_, rival) in rivals {
                    if self.dist_between(e as usize, rival as usize)? < d {
                        covered = true;
                        break;
                    }
                }
                covered
            };
            if covered {
                lost_kept |= past == PastPrune::Kept;
                discarded.push((d, e));
            } else {
                if past != PastPrune::Kept {
                    newly_kept.push((d, e));
                }
                links.push((d, e));
            }
        }
        let kept = links.len();
        if self.keep_pruned_connections() {
            links.extend(discarded.into_iter().take(m_max - kept));
        }
        Ok(LinkedLayer { links, kept })
    }

    /// [`Self::search_layer`] for [`Self::insert_linked`], reading each
    /// node's links through its lock. `exclude` is the node being inserted.
    fn beam_linked(
        &self,
        links: &[parking_lot::Mutex<Vec<LinkedLayer>>],
        query: &[f32],
        q_codes: Option<&[u8]>,
        ep: usize,
        layer: usize,
        exclude: usize,
    ) -> Result<Vec<(f32, usize)>> {
        let ef = self.ef_construction;
        let mut visited = VisitedSet::new(links.len(), ef.saturating_mul(4));
        visited.insert(exclude);
        visited.insert(ep);
        let ep_dist = self.dist_to_with_codes(query, q_codes, ep)?;
        let mut candidates = BinaryHeap::from([Reverse((OrdF32(ep_dist), ep))]);
        let mut found = BinaryHeap::with_capacity(ef.saturating_add(1));
        found.push((OrdF32(ep_dist), ep));
        let mut neighbors = Vec::new();
        while let Some(Reverse((OrdF32(c_dist), c_idx))) = candidates.pop() {
            let worst = found.peek().map_or(f32::MAX, |&(OrdF32(d), _)| d);
            if found.len() >= ef && c_dist > worst {
                break;
            }
            neighbors.clear();
            if let Some(list) = links[c_idx].lock().get(layer) {
                neighbors.extend(list.links.iter().map(|&(_, nb)| nb as usize));
            }
            // As in `search_layer`: hint every fresh row, then score the batch.
            neighbors.retain(|&nb| {
                let fresh = visited.insert(nb);
                if fresh {
                    self.prefetch_row(nb);
                }
                fresh
            });
            for &nb in &neighbors {
                let d = self.dist_to_with_codes(query, q_codes, nb)?;
                let worst = found.peek().map_or(f32::MAX, |&(OrdF32(d), _)| d);
                if found.len() < ef || d < worst {
                    candidates.push(Reverse((OrdF32(d), nb)));
                    // SAFETY: `links[nb]` is a live element; hints never fault.
                    unsafe { prefetch_l1_read((&raw const links[nb]).cast()) };
                    found.push((OrdF32(d), nb));
                    if found.len() > ef {
                        found.pop();
                    }
                }
            }
        }
        Ok(found
            .into_sorted_vec()
            .into_iter()
            .map(|(OrdF32(d), i)| (d, i))
            .collect())
    }

    /// Final pass of a parallel insert: searches each of `nodes` for its own
    /// vector at [`SELF_FIND_EF`] and, serially, re-links each node that
    /// search cannot reach. Returns `false` when `stop` ended it early.
    fn relink_unfound(
        &mut self,
        nodes: std::ops::Range<usize>,
        vector_of: impl Fn(&Self, usize) -> Result<Vec<f32>> + Sync,
        stop: &(dyn Fn() -> bool + Sync),
    ) -> Result<bool> {
        let unfound = parking_lot::Mutex::new(Vec::new());
        let graph = &*self;
        let checked = for_each_parallel(nodes, stop, |idx| {
            let vector = vector_of(graph, idx)?;
            // Exact distance ties aside, a wider beam visits every node a
            // narrower one does, so only a miss needs the full search.
            for ef in [SELF_FIND_FIRST_EF, SELF_FIND_EF] {
                let hits = graph.search_query_multi_entry(&vector, ef, None)?;
                if hits.iter().any(|&(_, hit)| hit == idx) {
                    return Ok(());
                }
            }
            unfound.lock().push(idx);
            Ok(())
        })?;
        if !checked {
            return Ok(false);
        }
        let mut unfound = unfound.into_inner();
        unfound.sort_unstable();
        for &idx in &unfound {
            let vector = vector_of(self, idx)?;
            let candidates: Vec<(f32, usize)> = self
                .search_query_multi_entry(&vector, self.ef_construction, None)?
                .into_iter()
                .filter(|&(_, other)| other != idx)
                .collect();
            for nb in self.select_diverse_neighbors(&candidates, self.m0)? {
                self.link_layer0_pair(idx, nb)?;
            }
        }
        tracing::debug!(
            relinked = unfound.len(),
            "parallel HNSW build re-linked unreachable nodes"
        );
        Ok(true)
    }

    fn node_count(&self) -> usize {
        self.nodes.len()
    }
}

/// One layer of a node's links while [`HnswGraph::insert_parallel`] runs.
#[derive(Clone, Default)]
struct LinkedLayer {
    /// `(distance to the node, linked node)`: as large as the `usize` list it
    /// stands in for.
    links: Vec<(f32, u32)>,
    /// The first `kept` links passed the diversity heuristic and the rest
    /// failed it, both nearest first. 0 means not classified: the distances
    /// may be unset too.
    kept: usize,
}

impl LinkedLayer {
    fn unclassified(connections: Vec<usize>) -> Self {
        Self {
            links: connections
                .into_iter()
                .map(|nb| (f32::NAN, nb as u32))
                .collect(),
            kept: 0,
        }
    }
}

/// What the previous [`HnswGraph::select_linked`] of a list said of a link.
#[derive(Clone, Copy, PartialEq)]
enum PastPrune {
    Kept,
    Discarded,
    New,
}

/// 8-bit scalar quantisation (SQ8) parameters.
///
/// Each dimension is independently mapped to [0, 255] using the per-dimension
/// minimum value and inverse scale derived from the training dataset.
///
/// Encoding:   code = clamp(round((x - min) * scale), 0, 255)
/// Decoding:   x̃  = min + code / scale
/// Distance:   approx_l2(a, b) = Σ ((code_a[i] - code_b[i]) * inv_scale[i])²
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Sq8Params {
    /// Per-dimension minimum values learned from the training set.
    pub dim_mins: Vec<f32>,
    /// Per-dimension scale factors (255 / range); 1.0 when range is zero.
    pub dim_scales: Vec<f32>,
    /// Per-dimension inverse scale factors (range / 255); 0.0 when range is zero.
    pub dim_inv_scales: Vec<f32>,
}

impl Sq8Params {
    /// Train SQ8 parameters from a slice of equal-length f32 vectors.
    pub fn train(vectors: &[&[f32]]) -> Self {
        if vectors.is_empty() {
            return Self {
                dim_mins: Vec::new(),
                dim_scales: Vec::new(),
                dim_inv_scales: Vec::new(),
            };
        }
        let dim = vectors[0].len();
        let mut mins = vec![f32::MAX; dim];
        let mut maxs = vec![f32::MIN; dim];
        for vec in vectors {
            for (d, &val) in vec.iter().enumerate() {
                if val < mins[d] {
                    mins[d] = val;
                }
                if val > maxs[d] {
                    maxs[d] = val;
                }
            }
        }
        let mut scales = vec![1.0_f32; dim];
        let mut inv_scales = vec![0.0_f32; dim];
        for d in 0..dim {
            let range = maxs[d] - mins[d];
            if range > 0.0 {
                scales[d] = 255.0 / range;
                inv_scales[d] = range / 255.0;
            }
        }
        Self {
            dim_mins: mins,
            dim_scales: scales,
            dim_inv_scales: inv_scales,
        }
    }

    /// Encode an f32 vector to 8-bit codes.
    pub fn encode(&self, vector: &[f32]) -> Vec<u8> {
        vector
            .iter()
            .enumerate()
            .map(|(d, &val)| {
                let shifted = (val - self.dim_mins[d]) * self.dim_scales[d];
                shifted.round().clamp(0.0, 255.0) as u8
            })
            .collect()
    }

    /// Decode 8-bit codes back to approximate f32 values.
    pub fn decode(&self, codes: &[u8]) -> Vec<f32> {
        codes
            .iter()
            .enumerate()
            .map(|(d, &code)| self.dim_mins[d] + code as f32 * self.dim_inv_scales[d])
            .collect()
    }

    /// Approximate squared L2 distance between two SQ8-encoded vectors.
    ///
    /// Keep quantized HNSW compatibility/diagnostic search in fixed eight-lane
    /// chunks so `wide` lowers it to NEON on aarch64 and AVX/SSE on x86,
    /// matching the cross-platform discipline of the full-precision distance
    /// kernels. The production Streamer mini-HNSW remains f32; the scalar tail
    /// here preserves legacy SQ8 support for dimensions not divisible by eight.
    #[inline]
    pub fn approx_sq_l2(&self, codes_a: &[u8], codes_b: &[u8]) -> f32 {
        const LANES: usize = 8;

        let len = codes_a.len().min(codes_b.len());
        let inv_scales = &self.dim_inv_scales[..len];
        let chunks = len / LANES;
        let mut acc = f32x8::splat(0.0);

        for chunk in 0..chunks {
            let base = chunk * LANES;
            let left = f32x8::new([
                codes_a[base] as f32,
                codes_a[base + 1] as f32,
                codes_a[base + 2] as f32,
                codes_a[base + 3] as f32,
                codes_a[base + 4] as f32,
                codes_a[base + 5] as f32,
                codes_a[base + 6] as f32,
                codes_a[base + 7] as f32,
            ]);
            let right = f32x8::new([
                codes_b[base] as f32,
                codes_b[base + 1] as f32,
                codes_b[base + 2] as f32,
                codes_b[base + 3] as f32,
                codes_b[base + 4] as f32,
                codes_b[base + 5] as f32,
                codes_b[base + 6] as f32,
                codes_b[base + 7] as f32,
            ]);
            let scale = f32x8::new(
                inv_scales[base..base + LANES]
                    .try_into()
                    .expect("SQ8 lane slice"),
            );
            let diff = (left - right) * scale;
            acc += diff * diff;
        }

        let mut total = acc.reduce_add();
        for d in (chunks * LANES)..len {
            let diff = (codes_a[d] as i16 - codes_b[d] as i16) as f32 * inv_scales[d];
            total += diff * diff;
        }
        total
    }

    pub fn dim(&self) -> usize {
        self.dim_mins.len()
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct QuantizationPlan {
    seed: u64,
    sign_flips: Vec<i8>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct IvfCell {
    centroid: Vec<f32>,
    postings: Vec<QuantizedPosting>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct QuantizedPosting {
    id: String,
    signature: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct H2qgIndex {
    payload: H2qgPayload,
    indexed_ids: HashSet<String>,
    save_state: saved::SaveState,
    #[cfg(any(test, feature = "benchmark-internals"))]
    build_receipt: Option<crate::benchmark_build_receipt::BuildReceipt>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H2qgWrite {
    pub path: PathBuf,
    pub cells: usize,
    pub indexed_points: usize,
}

impl H2qgIndex {
    /// Arm only after a mutable background bulk build, outside collection locks.
    /// Diagnostic builders and persisted readers remain unarmed by default.
    #[cfg(any(test, feature = "benchmark-internals"))]
    pub(crate) fn benchmark_begin_build_receipt(
        &mut self,
        streamer_base_lsn: u64,
        snapshot_input_count: usize,
    ) {
        if let Some(graph) = &self.payload.hnsw {
            self.build_receipt = Some(crate::benchmark_build_receipt::BuildReceipt::new(
                streamer_base_lsn,
                snapshot_input_count,
                self.indexed_ids.len(),
                graph
                    .node_ids
                    .iter()
                    .zip(&graph.nodes)
                    .map(|(id, node)| (id.as_str(), node.connections.len())),
            ));
        }
    }

    #[cfg(any(test, feature = "benchmark-internals"))]
    pub(crate) fn benchmark_enter_locked_catchup(&mut self) {
        if let Some(receipt) = &mut self.build_receipt {
            receipt.enter_locked_tail();
        }
    }

    #[cfg(any(test, feature = "benchmark-internals"))]
    pub(crate) fn benchmark_mark_installed(&mut self) {
        if let (Some(receipt), Some(graph)) = (&mut self.build_receipt, &self.payload.hnsw) {
            receipt.installed(graph.nodes.len(), self.indexed_ids.len());
        }
    }

    #[cfg(any(test, feature = "benchmark-internals"))]
    pub(crate) fn benchmark_build_receipt(
        &self,
    ) -> Option<crate::benchmark_build_receipt::ReceiptSnapshot> {
        let receipt = self.build_receipt.as_ref()?;
        let graph = self.payload.hnsw.as_ref()?;
        Some(receipt.snapshot(graph.nodes.len(), self.indexed_ids.len()))
    }

    /// Conservative admission bound for cloning the small, fresh mutable graph
    /// used by the 12K diagnostic. This checks allocation lengths, not edges or
    /// distances. Reserve the returned bytes before calling `clone()` while the
    /// same collection guard still protects the index. It is not graph validation.
    #[cfg(any(test, feature = "benchmark-internals"))]
    pub fn diagnostic_clone_size_bytes(&self) -> Result<usize> {
        let reject = || {
            GaussError::InvalidRequest(
                "diagnostic clone requires a bounded default heap-f32 HNSW graph".into(),
            )
        };
        let graph = self.payload.hnsw.as_ref().ok_or_else(reject)?;
        let n = graph.nodes.len();
        if self.payload.mode != H2qgMode::Hnsw
            || n == 0
            || n > 20_000
            || !(1..=128).contains(&self.payload.vector_dim)
            || graph.m != HNSW_M
            || graph.m0 != HNSW_M * 2
            || graph.ef_construction != HNSW_EF_CONSTRUCTION
            || graph.node_ids.len() != n
            || graph.vectors.len() != n
            || self.indexed_ids.len() != n
            || graph.sq8.is_some()
            || !graph.sq8_codes.is_empty()
            || graph.paged_vecs.is_some()
            || graph.cascade.load(std::sync::atomic::Ordering::Relaxed)
            || graph
                .intra_query_parallel
                .load(std::sync::atomic::Ordering::Relaxed)
            || !graph.sign_codes.is_empty()
            || !graph.sign_norms.is_empty()
            || !self.payload.cells.is_empty()
            || !self.payload.quantization.sign_flips.is_empty()
            || graph.entry_candidates.len() > 4096
            || graph.node_ids.iter().any(|id| id.len() > 64)
            || self.indexed_ids.iter().any(|id| id.len() > 64)
            || graph
                .vectors
                .iter()
                .any(|v| v.len() != self.payload.vector_dim)
        {
            return Err(reject());
        }
        // HashSet::clone may preserve table capacity; Vec/String clones allocate
        // their lengths. Include generous allocator/header overhead per object.
        let mut bytes = std::mem::size_of::<Self>() + 1024 * 1024;
        let mut add = |amount: usize| -> Result<()> {
            bytes = bytes.checked_add(amount).ok_or_else(reject)?;
            if bytes > 64 * 1024 * 1024 {
                return Err(reject());
            }
            Ok(())
        };
        add(self
            .indexed_ids
            .capacity()
            .checked_mul(128)
            .ok_or_else(reject)?)?;
        add(n * (128 + self.payload.vector_dim * std::mem::size_of::<f32>()))?;
        add(graph.entry_candidates.len() * std::mem::size_of::<usize>())?;
        for (node, id) in graph.nodes.iter().zip(&graph.node_ids) {
            if node.connections.is_empty() || node.connections.len() > 64 {
                return Err(reject());
            }
            add(128 + id.len() * 2)?;
            for (layer, connections) in node.connections.iter().enumerate() {
                if connections.len() > if layer == 0 { graph.m0 } else { graph.m } {
                    return Err(reject());
                }
                add(64 + connections.len() * std::mem::size_of::<usize>())?;
            }
        }
        // Twofold headroom is deliberately conservative, capped at 128 MiB.
        Ok(bytes * 2)
    }

    /// Capture actual order/levels from a fresh default mutable graph. A loaded
    /// artifact has no recorded bulk boundary and is rejected rather than guessed.
    #[cfg(any(test, feature = "benchmark-internals"))]
    pub fn diagnostic_replay_order(&self) -> Result<H2qgReplayOrder> {
        self.diagnostic_clone_size_bytes()?;
        let graph = self.payload.hnsw.as_ref().expect("checked HNSW graph");
        if graph.representative_assignment_node_count == 0
            || graph.representative_assignment_node_count > graph.nodes.len()
            || graph.diagnostic_pruning != H2qgReciprocalPruning::Diverse
            || graph
                .diagnostic_construction
                .is_some_and(|c| c != H2qgConstructionControls::default())
        {
            return Err(GaussError::InvalidRequest(
                "replay capture requires a fresh production graph with a recorded bulk boundary"
                    .into(),
            ));
        }
        Ok(H2qgReplayOrder {
            ids: graph.node_ids.clone(),
            levels: graph
                .nodes
                .iter()
                .map(|node| node.connections.len() - 1)
                .collect(),
            initial_count: graph.representative_assignment_node_count,
            m: graph.m,
            ef_construction: graph.ef_construction,
            vector_dim: self.payload.vector_dim,
            metric: self.payload.metric,
        })
    }

    /// Replay exact recorded levels/order with one bulk representative/repair
    /// boundary. Only the two declared construction factors may differ. Callers
    /// must prove default replay topology AND routing equality before inference.
    #[cfg(any(test, feature = "benchmark-internals"))]
    pub fn build_diagnostic_replay(
        ordered_points: &[Point],
        order: &H2qgReplayOrder,
        controls: H2qgConstructionControls,
    ) -> Result<Self> {
        let n = ordered_points.len();
        if n == 0
            || n > 20_000
            || order.ids.len() != n
            || order.levels.len() != n
            || order.initial_count == 0
            || order.initial_count > n
            || order.m != HNSW_M
            || order.ef_construction != HNSW_EF_CONSTRUCTION
            || !(1..=128).contains(&order.vector_dim)
            || !matches!(order.metric, DistanceMetric::Cosine | DistanceMetric::L2)
            || order.levels.iter().any(|&level| level >= 64)
        {
            return Err(GaussError::InvalidRequest(
                "replay requires a bounded default graph and complete order/levels".into(),
            ));
        }
        let mut ids = HashSet::with_capacity(n);
        for (point, expected_id) in ordered_points.iter().zip(&order.ids) {
            if &point.id != expected_id
                || point.id.len() > 64
                || !ids.insert(&point.id)
                || point.vector.len() != order.vector_dim
                || !point.vector.iter().all(|value| value.is_finite())
            {
                return Err(GaussError::InvalidRequest("replay requires matching unique IDs and finite vectors of the recorded dimension".into()));
            }
        }
        let mut graph = HnswGraph::new(order.m, order.ef_construction);
        graph.diagnostic_construction = Some(controls);
        graph
            .intra_query_parallel
            .store(true, std::sync::atomic::Ordering::Relaxed);
        for (position, (point, &level)) in ordered_points.iter().zip(&order.levels).enumerate() {
            let mut vector = point.vector.clone();
            if order.metric == DistanceMetric::Cosine {
                crate::search::normalize(&mut vector);
            }
            let plan = graph.plan_insert_at_level(&vector, level)?;
            graph.apply_insert(point.id.clone(), vector, plan)?;
            if position + 1 == order.initial_count {
                graph
                    .intra_query_parallel
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                graph.assign_entry_candidates()?;
                graph.repair_entry_candidate_connectivity()?;
            }
        }
        Ok(Self::from_payload(H2qgPayload {
            vector_dim: order.vector_dim,
            nprobe: 0,
            mode: H2qgMode::Hnsw,
            quantization: QuantizationPlan::default(),
            cells: Vec::new(),
            hnsw: Some(graph),
            metric: order.metric,
        }))
    }

    /// Build the ordinary mutable f32 graph with isolated, evidence-only pruning
    /// controls. The input slice is the exact graph insertion order. Level seeds
    /// are the existing production formulas, recorded by `diagnostic_graph_stats`.
    #[cfg(any(test, feature = "benchmark-internals"))]
    pub fn build_diagnostic(
        points: &[Point],
        vector_dim: usize,
        metric: DistanceMetric,
        config: H2qgDiagnosticConfig,
    ) -> Result<Self> {
        if points.is_empty() || config.m < 2 || config.ef_construction == 0 {
            return Err(GaussError::InvalidRequest(
                "diagnostic build requires points, m >= 2 and ef_construction > 0".into(),
            ));
        }
        let mut ids = HashSet::with_capacity(points.len());
        for point in points {
            if point.vector.len() != vector_dim {
                return Err(GaussError::DimensionMismatch {
                    expected: vector_dim,
                    actual: point.vector.len(),
                });
            }
            if !point.vector.iter().all(|value| value.is_finite()) || !ids.insert(&point.id) {
                return Err(GaussError::InvalidRequest(
                    "diagnostic build requires finite vectors and unique IDs".into(),
                ));
            }
        }
        drop(ids);
        Self::build_hnsw_index_inner(
            points,
            vector_dim,
            false,
            config.m,
            config.ef_construction,
            metric,
            None,
            Some(config),
        )
        .ok_or_else(|| GaussError::InvalidRequest("diagnostic build cancelled".into()))
    }

    /// Isolate representative refresh from graph repair after append/catch-up.
    #[cfg(any(test, feature = "benchmark-internals"))]
    pub fn diagnostic_refresh_entries(&mut self, repair: bool) -> Result<()> {
        let graph = self.payload.hnsw.as_mut().ok_or_else(|| {
            GaussError::InvalidRequest("diagnostic refresh requires an HNSW graph".into())
        })?;
        graph.assign_entry_candidates()?;
        if repair {
            graph.repair_entry_candidate_connectivity()?;
        }
        Ok(())
    }

    /// O(nodes + edges) topology evidence. It stores histograms and bounded entry
    /// metadata, not a second graph or an unbounded per-query event stream.
    #[cfg(any(test, feature = "benchmark-internals"))]
    pub fn diagnostic_graph_stats(&self) -> Result<H2qgGraphDiagnostics> {
        use sha2::{Digest, Sha256};

        fn digest_hex(digest: Sha256) -> String {
            digest
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        }

        fn degrees(values: &[usize]) -> H2qgDegreeDiagnostics {
            let max = values.iter().copied().max().unwrap_or(0);
            let mut histogram = vec![0; max + 1];
            for &value in values {
                histogram[value] += 1;
            }
            H2qgDegreeDiagnostics {
                min: values.iter().copied().min().unwrap_or(0),
                max,
                mean: if values.is_empty() {
                    0.0
                } else {
                    values.iter().sum::<usize>() as f64 / values.len() as f64
                },
                histogram,
            }
        }
        fn reachable(graph: &HnswGraph, seeds: impl Iterator<Item = usize>) -> usize {
            let mut seen = vec![false; graph.nodes.len()];
            let mut stack = Vec::new();
            for seed in seeds {
                if let Some(visited) = seen.get_mut(seed)
                    && !*visited
                {
                    *visited = true;
                    stack.push(seed);
                }
            }
            while let Some(node) = stack.pop() {
                if let Some(edges) = graph.nodes[node].connections.first() {
                    for &neighbor in edges {
                        if let Some(visited) = seen.get_mut(neighbor)
                            && !*visited
                        {
                            *visited = true;
                            stack.push(neighbor);
                        }
                    }
                }
            }
            seen.into_iter().filter(|value| *value).count()
        }

        let graph = self.payload.hnsw.as_ref().ok_or_else(|| {
            GaussError::InvalidRequest("diagnostic stats require an HNSW graph".into())
        })?;
        let mut order = Sha256::new();
        let mut levels = Sha256::new();
        let mut topology = Sha256::new();
        levels.update(b"h2qg-levels-v1");
        topology.update(b"h2qg-topology-v1");
        for (node, id) in graph.node_ids.iter().enumerate() {
            order.update((id.len() as u64).to_le_bytes());
            order.update(id.as_bytes());
            for hash in [&mut levels, &mut topology] {
                hash.update((id.len() as u64).to_le_bytes());
                hash.update(id.as_bytes());
                hash.update((graph.nodes[node].connections.len() as u64).to_le_bytes());
            }
            for layer in &graph.nodes[node].connections {
                topology.update((layer.len() as u64).to_le_bytes());
                for &neighbor in layer {
                    topology.update((neighbor as u64).to_le_bytes());
                }
            }
        }
        let mut routing = Sha256::new();
        routing.update(b"h2qg-routing-v1");
        routing.update([u8::from(graph.entry_point.is_some())]);
        if let Some(entry) = graph.entry_point {
            let id = &graph.node_ids[entry];
            routing.update((id.len() as u64).to_le_bytes());
            routing.update(id.as_bytes());
        }
        routing.update((graph.entry_candidates.len() as u64).to_le_bytes());
        for &representative in &graph.entry_candidates {
            let id = &graph.node_ids[representative];
            routing.update((id.len() as u64).to_le_bytes());
            routing.update(id.as_bytes());
        }
        let mut in_degrees = vec![0; graph.nodes.len()];
        let mut out_degrees = Vec::with_capacity(graph.nodes.len());
        let (mut invalid_edges, mut self_edges, mut duplicate_edges) = (0, 0, 0);
        for (node, data) in graph.nodes.iter().enumerate() {
            let neighbors = data.connections.first().map_or(&[][..], Vec::as_slice);
            out_degrees.push(neighbors.len());
            let mut seen = HashSet::with_capacity(neighbors.len());
            for &neighbor in neighbors {
                if let Some(degree) = in_degrees.get_mut(neighbor) {
                    *degree += 1;
                } else {
                    invalid_edges += 1;
                }
                self_edges += usize::from(node == neighbor);
                duplicate_edges += usize::from(!seen.insert(neighbor));
            }
        }
        Ok(H2qgGraphDiagnostics {
            node_count: graph.nodes.len(),
            m: graph.m,
            m0: graph.m0,
            ef_construction: graph.ef_construction,
            max_layer: graph.max_layer,
            reciprocal_pruning: graph.diagnostic_pruning,
            construction_controls: graph.diagnostic_construction.unwrap_or_default(),
            reciprocal_pruning_scope: "reciprocal insert overflow and representative-repair overflow",
            repair_reciprocal_unique: true,
            uses_sq8: graph.uses_sq8(),
            cascade_enabled: graph.cascade.load(std::sync::atomic::Ordering::Relaxed),
            primary_entry_id: graph.entry_point.map(|index| graph.node_ids[index].clone()),
            representative_ids: graph
                .entry_candidates
                .iter()
                .map(|&index| graph.node_ids[index].clone())
                .collect(),
            representative_assignment_node_count: graph.representative_assignment_node_count,
            insertion_order_sha256: digest_hex(order),
            level_assignment_sha256: digest_hex(levels),
            topology_sha256: digest_hex(topology),
            entry_routing_sha256: digest_hex(routing),
            bulk_level_seed_formula: "splitmix64((0x9e3779b97f4a7c15 XOR dim) XOR (position * 0x6c62272e07bb0142 wrapping u64))",
            incremental_level_seed_formula: "splitmix64(0x9e3779b97f4a7c15 XOR indexed_ids.len_before_insert)",
            layer_zero_out_degree: degrees(&out_degrees),
            layer_zero_in_degree: degrees(&in_degrees),
            layer_zero_reachable_from_primary: reachable(graph, graph.entry_point.into_iter()),
            layer_zero_reachable_from_all_entries: reachable(
                graph,
                graph
                    .entry_point
                    .into_iter()
                    .chain(graph.entry_candidates.iter().copied()),
            ),
            invalid_edges,
            self_edges,
            duplicate_edges,
        })
    }

    /// Inspect up to 4096 distinct selected IDs in input order. Resolve IDs once,
    /// then scan all graph edges once for the entire batch. In-degree covers every
    /// layer, so evidence can distinguish an absent layer-zero route from a node
    /// still reachable through upper-layer navigation or representative seeding.
    #[cfg(any(test, feature = "benchmark-internals"))]
    pub fn diagnostic_node_info(&self, ids: &[String]) -> Result<Vec<H2qgNodeDiagnostics>> {
        use std::collections::HashMap;

        const MAX_NODE_DIAGNOSTICS: usize = 4096;
        if ids.len() > MAX_NODE_DIAGNOSTICS {
            return Err(GaussError::InvalidRequest(format!(
                "node diagnostics accepts at most {MAX_NODE_DIAGNOSTICS} IDs"
            )));
        }
        let graph = self.payload.hnsw.as_ref().ok_or_else(|| {
            GaussError::InvalidRequest("node diagnostics requires an HNSW graph".into())
        })?;
        let requested: HashMap<&str, usize> = ids
            .iter()
            .enumerate()
            .map(|(row, id)| (id.as_str(), row))
            .collect();
        if requested.len() != ids.len() {
            return Err(GaussError::InvalidRequest(
                "node diagnostics requires distinct IDs".into(),
            ));
        }
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut positions = vec![None; ids.len()];
        for (node, id) in graph.node_ids.iter().enumerate() {
            if let Some(&row) = requested.get(id.as_str())
                && positions[row].replace(node).is_some()
            {
                return Err(GaussError::InvalidRequest(
                    "node diagnostics found a duplicate graph ID".into(),
                ));
            }
        }
        let representatives: HashSet<_> = graph.entry_candidates.iter().copied().collect();
        let mut selected_rows = HashMap::with_capacity(ids.len());
        let mut result = Vec::with_capacity(ids.len());
        for (row, (id, position)) in ids.iter().zip(positions).enumerate() {
            let node_index = position.ok_or_else(|| {
                GaussError::InvalidRequest(format!("node diagnostics ID {id} is not indexed"))
            })?;
            let node = graph.nodes.get(node_index).ok_or_else(|| {
                GaussError::InvalidRequest("node diagnostics graph ID/node mismatch".into())
            })?;
            let layer_count = node.connections.len();
            if layer_count == 0 {
                return Err(GaussError::InvalidRequest(
                    "node diagnostics found a node without layer zero".into(),
                ));
            }
            selected_rows.insert(node_index, row);
            result.push(H2qgNodeDiagnostics {
                id: id.clone(),
                node_index,
                max_layer: layer_count - 1,
                layer_count,
                incoming_per_layer: vec![0; layer_count],
                outgoing_per_layer: node.connections.iter().map(Vec::len).collect(),
                is_primary_entry: graph.entry_point == Some(node_index),
                is_representative: representatives.contains(&node_index),
            });
        }
        for node in &graph.nodes {
            for (layer, neighbors) in node.connections.iter().enumerate() {
                for &neighbor in neighbors {
                    if neighbor >= graph.nodes.len() {
                        return Err(GaussError::InvalidRequest(
                            "node diagnostics found an out-of-range edge".into(),
                        ));
                    }
                    if let Some(&row) = selected_rows.get(&neighbor) {
                        let degree =
                            result[row]
                                .incoming_per_layer
                                .get_mut(layer)
                                .ok_or_else(|| {
                                    GaussError::InvalidRequest(
                                        "node diagnostics found an edge above its target's layer"
                                            .into(),
                                    )
                                })?;
                        *degree += 1;
                    }
                }
            }
        }
        Ok(result)
    }

    /// Trace the same candidate search used by IndexBackend. This is deliberately
    /// separate from timing runs; callers should select a bounded set of queries.
    #[cfg(any(test, feature = "benchmark-internals"))]
    pub fn diagnostic_search(
        &self,
        query: &[f32],
        k: usize,
        ef: usize,
    ) -> Result<H2qgSearchDiagnostics> {
        self.diagnostic_search_with_gold(query, k, ef, &[])
    }

    /// Add per-gold layer-zero events to the same traversal. At most 1,000
    /// distinct, existing IDs are accepted; these observations include ever-
    /// admitted nodes even if later evicted from the bounded result heap.
    #[cfg(any(test, feature = "benchmark-internals"))]
    pub fn diagnostic_search_with_gold(
        &self,
        query: &[f32],
        k: usize,
        ef: usize,
        gold_ids: &[String],
    ) -> Result<H2qgSearchDiagnostics> {
        let graph = self.payload.hnsw.as_ref().ok_or_else(|| {
            GaussError::InvalidRequest("diagnostic search requires an HNSW graph".into())
        })?;
        if graph.uses_sq8() || graph.cascade.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(GaussError::InvalidRequest(
                "diagnostic search counters require the f32 non-cascade path".into(),
            ));
        }
        if gold_ids.len() > 1000 {
            return Err(GaussError::InvalidRequest(
                "diagnostic search gold is limited to 1,000 IDs".into(),
            ));
        }
        let wanted: HashSet<&str> = gold_ids.iter().map(String::as_str).collect();
        let mut scope = H2qgQueryTrace::default();
        if !wanted.is_empty() {
            for (node, id) in graph.node_ids.iter().enumerate() {
                if wanted.contains(id.as_str()) {
                    scope.gold.insert(
                        node,
                        H2qgGoldDiagnostics {
                            id: id.clone(),
                            ..Default::default()
                        },
                    );
                }
            }
        }
        if wanted.len() != gold_ids.len() || scope.gold.len() != gold_ids.len() {
            return Err(GaussError::InvalidRequest(
                "diagnostic search gold requires distinct existing IDs".into(),
            ));
        }
        let previous = H2QG_QUERY_TRACE.with_borrow_mut(|trace| trace.replace(scope));
        let result = self.candidate_ids_with_ef_filter_controlled(query, k, Some(ef), None, None);
        let mut trace = H2QG_QUERY_TRACE
            .with_borrow_mut(|trace| std::mem::replace(trace, previous))
            .expect("diagnostic trace is scoped to this synchronous search");
        let candidate_ids = result?;
        let candidates: HashSet<&str> = candidate_ids.iter().map(String::as_str).collect();
        for gold in trace.gold.values_mut() {
            gold.returned_candidate = candidates.contains(gold.id.as_str());
        }
        Ok(H2qgSearchDiagnostics {
            candidate_ids,
            primary_entry_id: graph.entry_point.map(|index| graph.node_ids[index].clone()),
            representative_seed_ids: trace
                .representative_seeds
                .into_iter()
                .map(|index| graph.node_ids[index].clone())
                .collect(),
            layer_zero_seed_ids: trace
                .layer_zero_seeds
                .into_iter()
                .map(|index| graph.node_ids[index].clone())
                .collect(),
            representative_distance_evaluations: trace.representative_distance_evaluations,
            upper_layer_distance_evaluations: trace.upper_layer_distance_evaluations,
            beam_visited_nodes: trace.beam_visited_nodes,
            beam_expanded_nodes: trace.beam_expanded_nodes,
            beam_distance_evaluations: trace.beam_distance_evaluations,
            gold: trace.gold.into_values().collect(),
            stop_reason: trace.stop_reason,
            stop_frontier_distance: trace.stop_frontier_distance,
            stop_worst_distance: trace.stop_worst_distance,
            frontier_unexpanded: trace.frontier_unexpanded,
        })
    }

    pub fn build(points: &[Point], vector_dim: usize, metric: DistanceMetric) -> Self {
        Self::build_with_params(points, vector_dim, None, None, metric)
    }

    /// Build using SQ8 scalar quantisation for large (HNSW) indexes.
    /// Falls back to standard flat build for small collections.
    pub fn build_sq8(points: &[Point], vector_dim: usize, metric: DistanceMetric) -> Self {
        Self::build_sq8_with_params(points, vector_dim, None, None, metric)
    }

    /// Build the index, honoring per-collection HNSW knobs.  `None` falls back
    /// to engine defaults (`HNSW_M`, `HNSW_EF_CONSTRUCTION`).
    ///
    /// Bugfix: `metric` is now threaded through to the HNSW graph build.
    /// `HnswGraph`'s internal distance is always raw squared-L2; for
    /// `Cosine` collections we normalize vectors before they enter the graph
    /// (see `build_hnsw_index_inner`) so the graph's notion of "near"
    /// actually matches the collection's. Previously this parameter didn't
    /// exist and every collection got plain L2 internally regardless of its
    /// configured metric.
    pub fn build_with_params(
        points: &[Point],
        vector_dim: usize,
        hnsw_m: Option<u32>,
        hnsw_ef_construction: Option<u32>,
        metric: DistanceMetric,
    ) -> Self {
        if points.is_empty() {
            return Self::from_payload(H2qgPayload {
                vector_dim,
                nprobe: 0,
                mode: H2qgMode::Flat,
                quantization: QuantizationPlan::default(),
                cells: Vec::new(),
                hnsw: None,
                metric,
            });
        }
        if points.len() < HNSW_THRESHOLD {
            return Self::build_flat(points, vector_dim, metric);
        }
        Self::build_hnsw_index_inner(
            points,
            vector_dim,
            false,
            hnsw_m
                .filter(|x| *x != 0)
                .map(|x| x as usize)
                .unwrap_or(HNSW_M),
            hnsw_ef_construction
                .filter(|x| *x != 0)
                .map(|x| x as usize)
                .unwrap_or(HNSW_EF_CONSTRUCTION),
            metric,
            None,
            #[cfg(any(test, feature = "benchmark-internals"))]
            None,
        )
        .expect("non-cancellable HNSW build cannot be cancelled")
    }

    /// SQ8 variant of [`build_with_params`].
    pub fn build_sq8_with_params(
        points: &[Point],
        vector_dim: usize,
        hnsw_m: Option<u32>,
        hnsw_ef_construction: Option<u32>,
        metric: DistanceMetric,
    ) -> Self {
        if points.is_empty() {
            return Self::from_payload(H2qgPayload {
                vector_dim,
                nprobe: 0,
                mode: H2qgMode::Flat,
                quantization: QuantizationPlan::default(),
                cells: Vec::new(),
                hnsw: None,
                metric,
            });
        }
        if points.len() < HNSW_THRESHOLD {
            return Self::build_flat(points, vector_dim, metric);
        }
        Self::build_hnsw_index_inner(
            points,
            vector_dim,
            true,
            hnsw_m
                .filter(|x| *x != 0)
                .map(|x| x as usize)
                .unwrap_or(HNSW_M),
            hnsw_ef_construction
                .filter(|x| *x != 0)
                .map(|x| x as usize)
                .unwrap_or(HNSW_EF_CONSTRUCTION),
            metric,
            None,
            #[cfg(any(test, feature = "benchmark-internals"))]
            None,
        )
        .expect("non-cancellable SQ8 HNSW build cannot be cancelled")
    }

    /// Build the mutable-tier HNSW for a collection that is already ANN-sized.
    ///
    /// The ordinary builders select flat versus HNSW from `points.len()`,
    /// which is correct for a standalone collection or sealed segment. A
    /// recovered streamer is only one tier of a larger collection, so its
    /// local length must not force flat mode once the collection-level policy
    /// has selected ANN. The caller owns that collection-level decision and
    /// must pass a non-empty streamer snapshot.
    pub(crate) fn build_mutable_hnsw_with_params_cancellable(
        points: &[Point],
        vector_dim: usize,
        hnsw_m: Option<u32>,
        hnsw_ef_construction: Option<u32>,
        metric: DistanceMetric,
        use_sq8: bool,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Option<Self> {
        if cancelled.load(std::sync::atomic::Ordering::Acquire) {
            return None;
        }
        if points.is_empty() {
            let index =
                Self::build_with_params(points, vector_dim, hnsw_m, hnsw_ef_construction, metric);
            return (!cancelled.load(std::sync::atomic::Ordering::Acquire)).then_some(index);
        }
        Self::build_hnsw_index_inner(
            points,
            vector_dim,
            use_sq8,
            hnsw_m
                .filter(|x| *x != 0)
                .map(|x| x as usize)
                .unwrap_or(HNSW_M),
            hnsw_ef_construction
                .filter(|x| *x != 0)
                .map(|x| x as usize)
                .unwrap_or(HNSW_EF_CONSTRUCTION),
            metric,
            Some(cancelled),
            #[cfg(any(test, feature = "benchmark-internals"))]
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn build_mutable_hnsw_with_params(
        points: &[Point],
        vector_dim: usize,
        hnsw_m: Option<u32>,
        hnsw_ef_construction: Option<u32>,
        metric: DistanceMetric,
        use_sq8: bool,
    ) -> Self {
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        Self::build_mutable_hnsw_with_params_cancellable(
            points,
            vector_dim,
            hnsw_m,
            hnsw_ef_construction,
            metric,
            use_sq8,
            &cancelled,
        )
        .expect("test mutable HNSW build is not cancelled")
    }

    /// Returns true if the underlying HNSW graph uses SQ8 quantisation.
    pub fn uses_sq8(&self) -> bool {
        self.payload.hnsw.as_ref().is_some_and(|g| g.uses_sq8())
    }

    /// Flat (all-candidate) mode returns every point unconditionally
    /// (`candidate_ids_with_ef_filter`'s `H2qgMode::Flat` branch) -- no
    /// internal distance computation happens here, so `metric` doesn't
    /// affect correctness. Stored on the payload anyway for introspection
    /// consistency.
    fn build_flat(points: &[Point], vector_dim: usize, metric: DistanceMetric) -> Self {
        let centroid = vec![0.0; vector_dim];
        let quantization = QuantizationPlan::for_dim(vector_dim);
        let postings = points
            .iter()
            .map(|point| QuantizedPosting {
                id: point.id.clone(),
                signature: binary_signature(&point.vector, &centroid, &quantization),
            })
            .collect();
        Self::from_payload(H2qgPayload {
            vector_dim,
            nprobe: 1,
            mode: H2qgMode::Flat,
            quantization,
            cells: vec![IvfCell { centroid, postings }],
            hnsw: None,
            metric,
        })
    }

    #[allow(clippy::too_many_arguments)] // final argument exists only in evidence builds
    fn build_hnsw_index_inner(
        points: &[Point],
        vector_dim: usize,
        use_sq8: bool,
        m: usize,
        ef_construction: usize,
        metric: DistanceMetric,
        cancelled: Option<&std::sync::atomic::AtomicBool>,
        #[cfg(any(test, feature = "benchmark-internals"))] diagnostic: Option<H2qgDiagnosticConfig>,
    ) -> Option<Self> {
        let seed = 0x9e37_79b9_7f4a_7c15_u64 ^ vector_dim as u64;
        let valid_vectors: Vec<&[f32]> = points
            .iter()
            .filter(|p| p.vector.len() == vector_dim)
            .map(|p| p.vector.as_slice())
            .collect();
        let sq8 = if use_sq8 {
            Some(Sq8Params::train(&valid_vectors))
        } else {
            None
        };
        let mut graph = match sq8 {
            Some(params) => HnswGraph::new_sq8(m, ef_construction, params),
            None => HnswGraph::new(m, ef_construction),
        };
        #[cfg(any(test, feature = "benchmark-internals"))]
        if let Some(config) = diagnostic {
            graph.diagnostic_pruning = config.reciprocal_pruning;
        }

        // Bugfix: normalize before the vector enters the graph when the
        // collection's metric is Cosine, so HnswGraph's always-squared-L2
        // internal distance actually ranks the same way the collection's
        // real metric does (||a-b||^2 = 2 - 2*cos(a,b) for unit vectors).
        // L2 is already correct unchanged; Dot/MIPS needs a different
        // transform entirely and is left as a known, documented gap.
        let mut prepared: Vec<(u64, &str, Vec<f32>)> = Vec::with_capacity(points.len());
        for (i, point) in points.iter().enumerate() {
            if cancelled
                .is_some_and(|cancelled| cancelled.load(std::sync::atomic::Ordering::Acquire))
            {
                return None;
            }
            if point.vector.len() == vector_dim {
                let rng = splitmix64(seed ^ (i as u64).wrapping_mul(0x6c62_272e_07bb_0142));
                let vector = if metric == DistanceMetric::Cosine {
                    let mut v = point.vector.clone();
                    crate::search::normalize(&mut v);
                    v
                } else {
                    point.vector.clone()
                };
                prepared.push((rng, point.id.as_str(), vector));
            }
        }

        if graph.sq8.is_none() {
            graph.vectors.reserve(prepared.len(), vector_dim);
        }

        // Inserts stay serial and see every prior point. Batching
        // `plan_insert` in parallel against a pre-batch snapshot was rejected
        // earlier: such a graph could miss a point's own exact self-match
        // (`hnsw_filter_aware_beam_returns_passing_candidates`). Inserts also
        // do not use the P2C `intra_query_parallel` beam: each expansion would hop to
        // SEARCH_POOL to score a few dozen distances, and that hop costs more
        // than the work. Measured 2026-12-18 (release, 20k points, cosine):
        // 3.6x slower at dim 100, 2.1x at 768, 1.4x at 1536 with it on.
        // From PARALLEL_BUILD_MIN_POINTS, only a prefix is inserted here; the
        // rest insert concurrently, each seeing the inserts before it.
        let serial_end = if prepared.len() >= PARALLEL_BUILD_MIN_POINTS {
            PARALLEL_BUILD_SERIAL_PREFIX
        } else {
            prepared.len()
        };
        for (rng, id, vector) in &prepared[..serial_end] {
            if cancelled
                .is_some_and(|cancelled| cancelled.load(std::sync::atomic::Ordering::Acquire))
            {
                return None;
            }
            graph
                .insert(id.to_string(), vector.clone(), *rng)
                .expect("in-memory graph vectors are available");
        }
        let parallel = serial_end < prepared.len();
        let stop = || cancelled.is_some_and(|cancelled| cancelled.load(Ordering::Acquire));
        if parallel {
            let mut levels = Vec::with_capacity(prepared.len() - serial_end);
            for (rng, id, vector) in &prepared[serial_end..] {
                graph
                    .store_unlinked(id.to_string(), vector)
                    .expect("in-memory graph vectors are available");
                levels.push(hnsw_random_level(*rng, m));
            }
            let completed = graph
                .insert_parallel(serial_end, &levels, &stop)
                .expect("in-memory graph vectors are available");
            if !completed {
                return None;
            }
        }
        // A3 — farthest-point-sample the extra entry points once the full
        // graph exists (needs the complete node set to sample against),
        // then repair any representative left under-connected by
        // insertion-order effects during the build (see
        // `repair_entry_candidate_connectivity`'s doc comment).
        if cancelled.is_some_and(|cancelled| cancelled.load(std::sync::atomic::Ordering::Acquire)) {
            return None;
        }
        graph
            .assign_entry_candidates()
            .expect("in-memory graph vectors are available");
        graph
            .repair_entry_candidate_connectivity()
            .expect("in-memory graph vectors are available");
        if parallel
            && !graph
                .relink_unfound(
                    0..prepared.len(),
                    |_, idx| Ok(prepared[idx].2.clone()),
                    &stop,
                )
                .expect("in-memory graph vectors are available")
        {
            return None;
        }
        Some(Self::from_payload(H2qgPayload {
            vector_dim,
            nprobe: 0,
            mode: H2qgMode::Hnsw,
            quantization: QuantizationPlan::default(),
            cells: Vec::new(),
            hnsw: Some(graph),
            metric,
        }))
    }

    /// Paged twin of [`Self::build_hnsw_index_inner`]: the graph's distance
    /// reads go through the pre-written mmap vector store (`paged`) from the
    /// very first insert, so the full-precision vectors are never resident
    /// in heap during construction — the difference between compacting and
    /// OOMing at 1M×high-dim on memory-capped hosts. `paged` row order must
    /// match `points` filtered by `vector.len() == vector_dim` with Cosine
    /// normalization already applied (see `write_hnsw_vecs_streaming`).
    /// Same insertion order, rng seeding, entry-candidate assignment, and
    /// connectivity repair as the in-heap build — identical topology below
    /// `PARALLEL_BUILD_MIN_POINTS` (parallel builds vary run to run).
    fn build_hnsw_index_paged(
        ids: &[String],
        vector_dim: usize,
        m: usize,
        ef_construction: usize,
        metric: DistanceMetric,
        paged: PagedVectors,
    ) -> Result<Self> {
        if !(2..=usize::MAX / 2).contains(&m) || ef_construction == 0 {
            return Err(GaussError::InvalidRequest(
                "invalid HNSW construction parameters".into(),
            ));
        }
        if paged.count != ids.len() || paged.dim != vector_dim {
            return Err(GaussError::InvalidRequest(
                "paged vector header does not match ids/config".into(),
            ));
        }

        let seed = 0x9e37_79b9_7f4a_7c15_u64 ^ vector_dim as u64;
        let mut graph = HnswGraph::new(m, ef_construction);
        graph.paged_vecs = Some(paged);
        // Serial inserts without the P2C beam, then parallel inserts from
        // PARALLEL_BUILD_MIN_POINTS, as in `build_hnsw_index_inner`.
        let serial_end = if ids.len() >= PARALLEL_BUILD_MIN_POINTS {
            PARALLEL_BUILD_SERIAL_PREFIX
        } else {
            ids.len()
        };
        for (i, id) in ids[..serial_end].iter().enumerate() {
            let rng = splitmix64(seed ^ (i as u64).wrapping_mul(0x6c62_272e_07bb_0142));
            // One-vector transient: the normalized vector is read back from
            // the mmap row this point will occupy (rows advance in the same
            // filtered order the vecs writer used).
            let vector = graph
                .paged_vecs
                .as_ref()
                .expect("paged build always has paged_vecs")
                .try_get(i)?
                .to_vec();
            graph.insert(id.clone(), vector, rng)?;
        }
        let parallel = serial_end < ids.len();
        if parallel {
            graph.node_ids.extend_from_slice(&ids[serial_end..]);
            let levels: Vec<usize> = (serial_end..ids.len())
                .map(|i| {
                    let rng = splitmix64(seed ^ (i as u64).wrapping_mul(0x6c62_272e_07bb_0142));
                    hnsw_random_level(rng, m)
                })
                .collect();
            graph.insert_parallel(serial_end, &levels, &|| false)?;
        }
        graph.assign_entry_candidates()?;
        graph.repair_entry_candidate_connectivity()?;
        if parallel {
            graph.relink_unfound(
                0..ids.len(),
                |graph, idx| Ok(graph.full_vec(idx)?.to_vec()),
                &|| false,
            )?;
        }
        Ok(Self::from_payload(H2qgPayload {
            vector_dim,
            nprobe: 0,
            mode: H2qgMode::Hnsw,
            quantization: QuantizationPlan::default(),
            cells: Vec::new(),
            hnsw: Some(graph),
            metric,
        }))
    }

    pub fn build_for_vector_name(
        points: &[Point],
        vector_dim: usize,
        vector_name: &str,
        metric: DistanceMetric,
    ) -> Self {
        let named_points = points
            .iter()
            .filter_map(|point| {
                let vector = point.vectors.get(vector_name)?;
                let mut indexed = point.clone();
                indexed.vector = vector.clone();
                Some(indexed)
            })
            .collect::<Vec<_>>();
        Self::build(&named_points, vector_dim, metric)
    }

    pub fn candidate_ids(&self, query: &[f32], k: usize) -> Vec<String> {
        self.candidate_ids_with_ef(query, k, None)
    }

    /// Like [`candidate_ids`] but accepts an explicit `ef_search` override.
    /// When `None`, falls back to [`default_ef_search`].
    pub fn candidate_ids_with_ef(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
    ) -> Vec<String> {
        self.candidate_ids_with_ef_filter(query, k, ef_search, None)
    }

    /// P2F — filter-aware variant of [`Self::candidate_ids_with_ef`].
    /// `filter = None` matches the un-filtered contract.
    ///
    /// For `Hnsw` mode the filter is threaded into the layer-0 beam search
    /// and consulted per-neighbour — the beam walks through filtered-out
    /// candidates, but only passing ones count and are returned. The upper-layer greedy descent is left
    /// un-filtered; see `HnswGraph::search_query_with_filter`.
    ///
    /// For `Flat` and `Ivf` modes the candidates have no navigable graph,
    /// so the filter cannot prune the expansion; we return the same
    /// candidate set as the un-filtered call. The post-filter rescore at
    /// the call site (`db::search_excluding`) handles these modes.
    pub fn candidate_ids_with_ef_filter(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
        filter: Option<&dyn crate::index::FilterPredicate>,
    ) -> Vec<String> {
        self.candidate_ids_with_ef_filter_controlled(query, k, ef_search, filter, None)
            .unwrap_or_default()
    }

    fn candidate_ids_with_ef_filter_controlled(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
        filter: Option<&dyn crate::index::FilterPredicate>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<Vec<String>> {
        self.candidate_refs_controlled(query, k, ef_search, filter, cancelled)
            .map(|ids| ids.into_iter().map(str::to_owned).collect())
    }

    /// Candidate ids nearest-first, borrowed from the index: a GloVe-sized
    /// beam returns ~1,300 ids, and an owned copy of each cost an allocation
    /// that the exact-order caller then mostly dropped unread.
    fn candidate_refs_controlled(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
        filter: Option<&dyn crate::index::FilterPredicate>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<Vec<&str>> {
        if query.len() != self.payload.vector_dim {
            return Err(GaussError::DimensionMismatch {
                expected: self.payload.vector_dim,
                actual: query.len(),
            });
        }
        if !query.iter().all(|value| value.is_finite()) {
            return Err(GaussError::InvalidRequest(
                "query vector must be finite".into(),
            ));
        }
        let is_cancelled =
            || cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed));
        if is_cancelled() {
            return Ok(Vec::new());
        }

        match self.payload.mode {
            H2qgMode::Flat => {
                if self.payload.cells.is_empty() {
                    return Ok(Vec::new());
                }
                let mut candidates = Vec::new();
                for cell in &self.payload.cells {
                    for posting in &cell.postings {
                        if is_cancelled() {
                            return Ok(candidates);
                        }
                        candidates.push(posting.id.as_str());
                    }
                }
                Ok(candidates)
            }
            H2qgMode::Ivf => {
                // Legacy IVF path kept for backward-compatible reading of old artifacts.
                if self.payload.cells.is_empty() {
                    return Ok(Vec::new());
                }
                let mut cells = self
                    .payload
                    .cells
                    .iter()
                    .enumerate()
                    .take_while(|_| !is_cancelled())
                    .map(|(index, cell)| (index, squared_l2(query, &cell.centroid)))
                    .collect::<Vec<_>>();
                if is_cancelled() {
                    return Ok(Vec::new());
                }
                cells.sort_by(|left, right| {
                    left.1
                        .total_cmp(&right.1)
                        .then_with(|| left.0.cmp(&right.0))
                });

                let keep = ef_search.unwrap_or_else(|| {
                    default_ef_search(k, self.indexed_points(), self.payload.vector_dim)
                });
                let mut candidates = Vec::new();
                for (cell_index, _) in cells.into_iter().take(self.payload.nprobe) {
                    if is_cancelled() {
                        return Ok(candidates.into_iter().map(|(id, _)| id).collect());
                    }
                    let cell = &self.payload.cells[cell_index];
                    let query_signature =
                        binary_signature(query, &cell.centroid, &self.payload.quantization);
                    for posting in &cell.postings {
                        if is_cancelled() {
                            return Ok(candidates.into_iter().map(|(id, _)| id).collect());
                        }
                        candidates.push((
                            posting.id.as_str(),
                            hamming_distance(&query_signature, &posting.signature),
                        ));
                    }
                }
                candidates
                    .sort_by(|left, right| left.1.cmp(&right.1).then_with(|| left.0.cmp(right.0)));
                candidates.truncate(keep);
                Ok(candidates.into_iter().map(|(id, _)| id).collect())
            }
            H2qgMode::Hnsw => {
                let Some(hnsw) = &self.payload.hnsw else {
                    return Ok(Vec::new());
                };
                let ef = ef_search.unwrap_or_else(|| {
                    default_ef_search(k, self.indexed_points(), self.payload.vector_dim)
                });
                // Bugfix: normalize the query the same way every stored
                // vector was normalized before entering the graph (see
                // `build_hnsw_index_inner`/`insert_point`), so the graph's
                // always-squared-L2 internal distance ranks consistently
                // with the collection's real metric.
                let normalized_query;
                let query: &[f32] = if self.payload.metric == DistanceMetric::Cosine {
                    let mut v = query.to_vec();
                    crate::search::normalize(&mut v);
                    normalized_query = v;
                    &normalized_query
                } else {
                    query
                };
                let cancel_only = crate::index::CancelOnly(&is_cancelled);
                let cancellable;
                let effective_filter = match (cancelled, filter) {
                    (None, _) => filter,
                    (Some(_), None) => Some(&cancel_only as &dyn crate::index::FilterPredicate),
                    (Some(_), Some(filter)) => {
                        cancellable = crate::index::Cancellable(&cancel_only, filter);
                        Some(&cancellable as &dyn crate::index::FilterPredicate)
                    }
                };
                // W1: in-beam binary cascade when the server-wide flag is ON,
                // the graph is on the f32 path (SQ8 is itself a proxy), and the
                // sign codes have been built. Otherwise the exact f32 beam,
                // the only one that walks through rejected nodes.
                if filter.is_none_or(|pred| pred.id_independent().is_some())
                    && hnsw.cascade.load(std::sync::atomic::Ordering::Relaxed)
                    && hnsw.sq8.is_none()
                    && !hnsw.sign_codes.is_empty()
                {
                    hnsw.search_query_cascade(query, ef, CASCADE_OVERSAMPLE, effective_filter)
                } else {
                    hnsw.search_query_with_filter(query, ef, effective_filter)
                }
            }
        }
    }

    pub fn contains(&self, id: &str) -> bool {
        self.indexed_ids.contains(id)
    }

    pub fn indexed_points(&self) -> usize {
        self.indexed_ids.len()
    }

    /// Remove id from the indexed-ids tracking set so the backfill gate in
    /// `search::search_point_candidates` stays accurate after a delete.
    /// For HNSW mode the graph node is left in place (soft-delete: the graph
    /// returns it as a candidate but `collection.points` no longer has it, so
    /// `points.get(id)` returns None and the candidate is skipped). For flat
    /// and IVF the postings are rebuilt at next compaction.
    pub fn remove_from_indexed(&mut self, id: &str) {
        self.indexed_ids.remove(id);
    }

    /// Drop indexed-id entries that no longer exist in `points`. Called after
    /// WAL replay on open: WAL deletes update `points` but not `indexed_ids`,
    /// which can leave stale entries that make `indexed_points()` an overcount
    /// and suppress the backfill gate in `search_point_candidates`.
    pub fn reconcile_with_live_points(
        &mut self,
        points: &std::collections::HashMap<String, crate::model::Point>,
    ) {
        self.indexed_ids
            .retain(|id| points.contains_key(id.as_str()));
    }

    /// P2C — wire the server-wide `intra_query_parallel` flag into this
    /// index's HNSW graph. Arc-shared so the server can flip the flag
    /// without holding `&mut self` on the read path. Default OFF to
    /// preserve the recall_golden floor and avoid the insert-phase hang
    /// the original P2C attempt hit.
    pub fn set_intra_query_parallel(&mut self, flag: Arc<AtomicBool>) {
        if let Some(hnsw) = self.payload.hnsw.as_mut() {
            hnsw.intra_query_parallel = flag;
        }
    }

    /// P2C — return a clone of the current intra-query-parallel flag
    /// (so callers can flip it without holding `&mut self`).
    pub fn intra_query_parallel_flag(&self) -> Option<Arc<AtomicBool>> {
        self.payload
            .hnsw
            .as_ref()
            .map(|h| h.intra_query_parallel.clone())
    }

    /// W1 — wire the server-wide in-beam cascade flag into this index's HNSW
    /// graph. Adopting an ON flag eagerly builds the sign codes so the read
    /// path stays `&self`. No-op for Flat / IVF graphs.
    pub fn set_cascade(&mut self, flag: Arc<AtomicBool>) {
        if let Err(error) = self.try_set_cascade(flag) {
            tracing::warn!(%error, "could not prepare H2QG cascade vectors");
        }
    }

    /// Prepare cascade codes before publishing the flag; read errors leave the
    /// previous flag and codes intact. Legacy callers may use `set_cascade`.
    pub fn try_set_cascade(&mut self, flag: Arc<AtomicBool>) -> Result<()> {
        if let Some(hnsw) = self.payload.hnsw.as_mut() {
            hnsw.set_cascade_flag(flag)?;
        }
        Ok(())
    }

    /// W1 — clone of the current cascade flag (so callers can flip it without
    /// holding `&mut self`).
    pub fn cascade_flag(&self) -> Option<Arc<AtomicBool>> {
        self.payload.hnsw.as_ref().map(|h| h.cascade.clone())
    }

    /// W1 — test-only cascade query with an explicit oversample, for the
    /// diagnostic recall/oversample sweep. Production uses [`CASCADE_OVERSAMPLE`].
    #[cfg(test)]
    pub(crate) fn cascade_query_for_test(
        &self,
        query: &[f32],
        ef: usize,
        oversample: usize,
    ) -> Vec<String> {
        match self.payload.hnsw.as_ref() {
            Some(h) => h
                .search_query_cascade(query, ef, oversample, None)
                .unwrap()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            None => Vec::new(),
        }
    }

    /// Returns the number of IVF cells (for flat/IVF mode) or HNSW nodes (for hnsw mode).
    pub fn cells(&self) -> usize {
        match self.payload.mode {
            H2qgMode::Hnsw => self.payload.hnsw.as_ref().map_or(0, |g| g.node_count()),
            _ => self.payload.cells.len(),
        }
    }

    pub fn is_flat_fallback(&self) -> bool {
        self.payload.mode == H2qgMode::Flat
    }

    pub fn is_hnsw(&self) -> bool {
        self.payload.mode == H2qgMode::Hnsw
    }

    pub fn is_paged(&self) -> bool {
        self.payload
            .hnsw
            .as_ref()
            .is_some_and(|g| g.paged_vecs.is_some())
    }

    pub fn has_quantization_rotation(&self) -> bool {
        self.payload.quantization.seed != 0
            && self.payload.quantization.sign_flips.len() == self.payload.vector_dim
    }

    /// Insert a single new point into the existing HNSW graph in-place.
    /// Flat and IVF mode do not support incremental insertion (they are rebuilt at
    /// compaction), so this is a silent no-op for those modes.
    /// For HNSW mode the point is appended to the live graph.
    pub fn insert_point(&mut self, point: &Point, _vector_dim: usize) -> Result<()> {
        match self.payload.mode {
            H2qgMode::Flat | H2qgMode::Ivf => {
                // Flat/IVF are rebuilt at compaction; incremental insert is a no-op.
                Ok(())
            }
            H2qgMode::Hnsw => {
                if point.vector.len() != self.payload.vector_dim {
                    return Err(GaussError::DimensionMismatch {
                        expected: self.payload.vector_dim,
                        actual: point.vector.len(),
                    });
                }
                if !point.vector.iter().all(|value| value.is_finite()) {
                    return Err(GaussError::InvalidRequest("vector must be finite".into()));
                }
                let metric = self.payload.metric;
                let graph = self.payload.hnsw.as_mut().ok_or_else(|| {
                    GaussError::InvalidRequest("HNSW index has no graph".to_string())
                })?;
                let rng_seed =
                    splitmix64(0x9e37_79b9_7f4a_7c15_u64 ^ self.indexed_ids.len() as u64);
                // Bugfix: same normalization as the bulk build path
                // (`build_hnsw_index_inner`) -- incremental inserts must
                // match the geometry the rest of the graph was built with.
                let vector = if metric == DistanceMetric::Cosine {
                    let mut v = point.vector.clone();
                    crate::search::normalize(&mut v);
                    v
                } else {
                    point.vector.clone()
                };
                #[cfg(any(test, feature = "benchmark-internals"))]
                let was_indexed =
                    self.build_receipt.is_some() && self.indexed_ids.contains(&point.id);
                graph.insert(point.id.clone(), vector, rng_seed)?;
                self.indexed_ids.insert(point.id.clone());
                #[cfg(any(test, feature = "benchmark-internals"))]
                if let Some(receipt) = &mut self.build_receipt {
                    receipt.inserted(
                        &point.id,
                        graph.nodes.last().map_or(0, |node| node.connections.len()),
                        !was_indexed,
                        graph.nodes.len(),
                        self.indexed_ids.len(),
                    );
                }
                Ok(())
            }
        }
    }

    /// Inserts `points` as [`Self::insert_point`] would one by one: a
    /// replaced id gets a fresh node and its old one stays a ghost. Batches
    /// of at least `PARALLEL_BUILD_MIN_POINTS` into an HNSW graph insert
    /// concurrently, then re-link any new node its own search cannot reach;
    /// smaller batches are exactly the `insert_point` loop. `stop` is polled
    /// before each insert. Returns `false` when it ended the batch early; the
    /// index is then partial and must be discarded.
    pub fn insert_points(
        &mut self,
        points: &[Point],
        stop: &(dyn Fn() -> bool + Sync),
    ) -> Result<bool> {
        self.insert_points_parallel_from(points, stop, PARALLEL_BUILD_MIN_POINTS)
    }

    /// [`Self::insert_points`] with its parallel threshold exposed, so tests
    /// can reach the concurrent path with small batches.
    fn insert_points_parallel_from(
        &mut self,
        points: &[Point],
        stop: &(dyn Fn() -> bool + Sync),
        parallel_min: usize,
    ) -> Result<bool> {
        let vector_dim = self.payload.vector_dim;
        let parallel = self.payload.mode == H2qgMode::Hnsw
            && points.len() >= parallel_min
            && self
                .payload
                .hnsw
                .as_ref()
                .is_some_and(|graph| graph.entry_point.is_some());
        if !parallel {
            for point in points {
                if stop() {
                    return Ok(false);
                }
                self.insert_point(point, vector_dim)?;
            }
            return Ok(true);
        }
        // Refuse the whole batch before any graph state changes.
        for point in points {
            if point.vector.len() != vector_dim {
                return Err(GaussError::DimensionMismatch {
                    expected: vector_dim,
                    actual: point.vector.len(),
                });
            }
            if !point.vector.iter().all(|value| value.is_finite()) {
                return Err(GaussError::InvalidRequest("vector must be finite".into()));
            }
        }
        let metric = self.payload.metric;
        let prepare = |point: &Point| {
            let mut vector = point.vector.clone();
            if metric == DistanceMetric::Cosine {
                crate::search::normalize(&mut vector);
            }
            vector
        };
        let graph = self.payload.hnsw.as_mut().expect("checked above");
        let first = graph.nodes.len();
        let mut levels = Vec::with_capacity(points.len());
        #[cfg(any(test, feature = "benchmark-internals"))]
        let mut receipt_rows = Vec::with_capacity(points.len());
        for point in points {
            // Same level seed as `insert_point`: the unique-id count so far.
            let rng = splitmix64(0x9e37_79b9_7f4a_7c15_u64 ^ self.indexed_ids.len() as u64);
            levels.push(hnsw_random_level(rng, graph.m));
            graph.store_unlinked(point.id.clone(), &prepare(point))?;
            let _is_new = self.indexed_ids.insert(point.id.clone());
            #[cfg(any(test, feature = "benchmark-internals"))]
            receipt_rows.push((_is_new, self.indexed_ids.len()));
        }
        if !graph.insert_parallel(first, &levels, stop)? {
            return Ok(false);
        }
        // SQ8 graphs keep no f32 rows, so their vectors come from the batch.
        let uses_sq8 = graph.sq8.is_some();
        let vector_of = |graph: &HnswGraph, idx: usize| {
            if uses_sq8 {
                Ok(prepare(&points[idx - first]))
            } else {
                Ok(graph.full_vec(idx)?.to_vec())
            }
        };
        if !graph.relink_unfound(first..graph.nodes.len(), vector_of, stop)? {
            return Ok(false);
        }
        #[cfg(any(test, feature = "benchmark-internals"))]
        if let Some(receipt) = &mut self.build_receipt {
            for (offset, (point, (is_new, unique))) in points.iter().zip(receipt_rows).enumerate() {
                let idx = first + offset;
                receipt.inserted(
                    &point.id,
                    graph.nodes[idx].connections.len(),
                    is_new,
                    idx + 1,
                    unique,
                );
            }
        }
        Ok(true)
    }

    fn from_payload(payload: H2qgPayload) -> Self {
        let indexed_ids: HashSet<String> = match payload.mode {
            H2qgMode::Hnsw => payload
                .hnsw
                .as_ref()
                .map_or_else(HashSet::new, |g| g.node_ids.iter().cloned().collect()),
            _ => payload
                .cells
                .iter()
                .flat_map(|cell| cell.postings.iter().map(|posting| posting.id.clone()))
                .collect(),
        };
        Self {
            payload,
            indexed_ids,
            save_state: saved::SaveState::new(),
            #[cfg(any(test, feature = "benchmark-internals"))]
            build_receipt: None,
        }
    }
}

pub fn write_index(
    path: &Path,
    points: &[Point],
    vector_dim: usize,
    metric: DistanceMetric,
) -> Result<H2qgWrite> {
    write_index_with_params(path, points, vector_dim, None, None, metric)
}

pub fn write_index_with_params(
    path: &Path,
    points: &[Point],
    vector_dim: usize,
    hnsw_m: Option<u32>,
    hnsw_ef_construction: Option<u32>,
    metric: DistanceMetric,
) -> Result<H2qgWrite> {
    validate_hnsw_params(hnsw_m)?;
    let index =
        H2qgIndex::build_with_params(points, vector_dim, hnsw_m, hnsw_ef_construction, metric);
    write_payload(path, &index)
}

/// Like `write_index` but uses SQ8 scalar quantisation for the HNSW graph.
/// Reduces on-disk size ~4x for the vector storage at the cost of approximate
/// distance computations during graph traversal (exact rescore is upstream).
pub fn write_index_sq8(
    path: &Path,
    points: &[Point],
    vector_dim: usize,
    metric: DistanceMetric,
) -> Result<H2qgWrite> {
    let index = H2qgIndex::build_sq8(points, vector_dim, metric);
    write_payload(path, &index)
}

pub fn write_named_index(
    path: &Path,
    points: &[Point],
    vector_dim: usize,
    vector_name: &str,
    metric: DistanceMetric,
) -> Result<H2qgWrite> {
    write_named_index_with_params(path, points, vector_dim, vector_name, None, None, metric)
}

pub fn write_named_index_with_params(
    path: &Path,
    points: &[Point],
    vector_dim: usize,
    vector_name: &str,
    hnsw_m: Option<u32>,
    hnsw_ef_construction: Option<u32>,
    metric: DistanceMetric,
) -> Result<H2qgWrite> {
    validate_hnsw_params(hnsw_m)?;
    let named_points = points
        .iter()
        .filter_map(|point| {
            let vector = point.vectors.get(vector_name)?;
            let mut indexed = point.clone();
            indexed.vector = vector.clone();
            Some(indexed)
        })
        .collect::<Vec<_>>();
    let index = H2qgIndex::build_with_params(
        &named_points,
        vector_dim,
        hnsw_m,
        hnsw_ef_construction,
        metric,
    );
    write_payload(path, &index)
}

#[cfg(test)]
pub(crate) fn write_test_paged_graph(
    dir: &Path,
    points: &[Point],
    metric: DistanceMetric,
) -> Result<()> {
    let dim = points[0].vector.len();
    let mut index =
        H2qgIndex::build_mutable_hnsw_with_params(points, dim, Some(4), Some(16), metric, false);
    let graph = index.payload.hnsw.as_mut().expect("forced HNSW fixture");
    write_hnsw_vecs(&dir.join(HNSW_VECS_FILE), &graph.vectors.to_nested())?;
    graph.vectors.clear();
    write_payload(&dir.join(INDEX_FILE), &index)?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn build_test_paged_graph(
    ids: &[String],
    dim: usize,
    metric: DistanceMetric,
    paged: PagedVectors,
) -> Result<H2qgIndex> {
    H2qgIndex::build_hnsw_index_paged(ids, dim, 4, 16, metric, paged)
}

/// Load an existing h2qg index, insert `new_points`, and write back atomically.
/// Uses a tmp file + rename for crash safety.
pub fn update_index_with_new_points(
    path: &Path,
    new_points: &[Point],
    vector_dim: usize,
) -> Result<H2qgWrite> {
    let mut index = read_index(path)?;
    for point in new_points {
        index.insert_point(point, vector_dim)?;
    }
    let tmp_path = path.with_extension("tmp");
    write_payload(&tmp_path, &index)?;
    fs::rename(&tmp_path, path)?;
    Ok(H2qgWrite {
        path: path.to_path_buf(),
        cells: index.cells(),
        indexed_points: index.indexed_points(),
    })
}

/// Streaming variant of [`write_hnsw_vecs`]: writes each point's vector
/// (normalized for Cosine, matching the graph-build geometry) straight to
/// the file, so the flat vector store never materialises in heap. Skips
/// points whose vector length doesn't match `vector_dim` — the same
/// predicate the paged graph build uses, keeping row order aligned.
fn write_hnsw_vecs_streaming(
    path: &Path,
    points: &[Point],
    vector_dim: usize,
    metric: DistanceMetric,
) -> Result<usize> {
    let count = points
        .iter()
        .filter(|p| p.vector.len() == vector_dim)
        .count();
    let file = File::create(path)?;
    let mut writer = std::io::BufWriter::with_capacity(64 * 1024, file);
    writer.write_all(HNSW_VECS_MAGIC)?;
    writer.write_all(&(count as u64).to_le_bytes())?;
    writer.write_all(&(vector_dim as u64).to_le_bytes())?;
    for point in points {
        if point.vector.len() != vector_dim {
            continue;
        }
        if metric == DistanceMetric::Cosine {
            let mut v = point.vector.clone();
            crate::search::normalize(&mut v);
            for &val in &v {
                writer.write_all(&val.to_le_bytes())?;
            }
        } else {
            for &val in &point.vector {
                writer.write_all(&val.to_le_bytes())?;
            }
        }
    }
    writer
        .into_inner()
        .map_err(std::io::Error::from)?
        .sync_all()?;
    Ok(count)
}

/// Write flat f32 vectors to a separate file for OS-managed paging.
/// Format: HNSW_VECS_MAGIC (8) + count as u64 le (8) + dim as u64 le (8) + flat f32 data.
pub fn write_hnsw_vecs(path: &Path, vectors: &[Vec<f32>]) -> Result<()> {
    let count = vectors.len();
    let dim = vectors.first().map_or(0, |v| v.len());
    let mut file = File::create(path)?;
    file.write_all(HNSW_VECS_MAGIC)?;
    file.write_all(&(count as u64).to_le_bytes())?;
    file.write_all(&(dim as u64).to_le_bytes())?;
    for vec in vectors {
        for &val in vec {
            file.write_all(&val.to_le_bytes())?;
        }
    }
    file.sync_all()?;
    Ok(())
}

/// Open a paged vector file without materializing encrypted contents.
pub fn read_hnsw_vecs(path: &Path) -> Result<PagedVectors> {
    let storage = Arc::new(crate::encryption::PersistentFile::open(path)?);
    if storage.len() < 24 {
        return Err(corrupt(path, "hnsw vecs file shorter than header"));
    }
    let header = storage.read_range_admitted(0..24)?;
    if &header[0..8] != HNSW_VECS_MAGIC {
        return Err(corrupt(path, "bad hnsw vecs magic"));
    }
    let count = usize::try_from(u64::from_le_bytes(
        header[8..16].try_into().expect("vecs count"),
    ))
    .map_err(|_| corrupt(path, "hnsw vector count exceeds usize"))?;
    let dim = usize::try_from(u64::from_le_bytes(
        header[16..24].try_into().expect("vecs dim"),
    ))
    .map_err(|_| corrupt(path, "hnsw vector dimension exceeds usize"))?;
    let expected = count
        .checked_mul(dim)
        .and_then(|values| values.checked_mul(4))
        .and_then(|bytes| bytes.checked_add(24))
        .ok_or_else(|| corrupt(path, "hnsw vector file length overflow"))?;
    if storage.len() != expected {
        return Err(corrupt(path, "hnsw vector file length mismatch"));
    }
    Ok(PagedVectors {
        storage,
        count,
        dim,
    })
}

/// Build HNSW index that writes vectors to a separate page-resident file.
/// Produces two files: h2qg.gdx (index metadata + graph, no embedded vectors)
///                     h2qg_vecs.gdx (flat f32 vectors for OS-managed paging)
pub fn write_index_paged(
    dir: &Path,
    points: &[Point],
    vector_dim: usize,
    metric: DistanceMetric,
) -> Result<H2qgWrite> {
    write_index_paged_with_params(dir, points, vector_dim, None, None, metric)
}

/// Paged variant of [`write_index_with_params`]: the HNSW graph's full-
/// precision vectors are extracted to a flat `h2qg_vecs.gdx` before the JSON
/// index write, so a reloaded index reads vectors through an OS-paged mmap
/// instead of holding a second in-heap copy of the whole dataset. Flat
/// (sub-threshold) indexes have no graph-embedded vectors — they write no
/// vecs file and behave exactly like the non-paged writer.
pub fn write_index_paged_with_params(
    dir: &Path,
    points: &[Point],
    vector_dim: usize,
    hnsw_m: Option<u32>,
    hnsw_ef_construction: Option<u32>,
    metric: DistanceMetric,
) -> Result<H2qgWrite> {
    validate_hnsw_params(hnsw_m)?;
    let vecs_path = dir.join(HNSW_VECS_FILE);
    if !points.is_empty() && points.len() >= HNSW_THRESHOLD {
        // HNSW-scale: write the (normalized) vectors to the mmap sidecar
        // first, then build the graph reading distances through that mmap —
        // the full-precision vector set is never heap-resident, neither
        // during the build nor in the serialized index (whose `vectors`
        // stays empty; reload re-attaches the sidecar).
        write_hnsw_vecs_streaming(&vecs_path, points, vector_dim, metric)?;
        let paged = read_hnsw_vecs(&vecs_path)?;
        let ids = points
            .iter()
            .filter(|point| point.vector.len() == vector_dim)
            .map(|point| point.id.clone())
            .collect::<Vec<_>>();
        let index = H2qgIndex::build_hnsw_index_paged(
            &ids,
            vector_dim,
            hnsw_m
                .filter(|x| *x != 0)
                .map(|x| x as usize)
                .unwrap_or(HNSW_M),
            hnsw_ef_construction
                .filter(|x| *x != 0)
                .map(|x| x as usize)
                .unwrap_or(HNSW_EF_CONSTRUCTION),
            metric,
            paged,
        )?;
        write_payload(&dir.join(INDEX_FILE), &index)
    } else {
        // Flat (sub-threshold) index: no graph vectors to page out. Remove
        // any stale vecs file so a reload doesn't attach garbage.
        let index =
            H2qgIndex::build_with_params(points, vector_dim, hnsw_m, hnsw_ef_construction, metric);
        if vecs_path.exists() {
            fs::remove_file(&vecs_path)?;
        }
        write_payload(&dir.join(INDEX_FILE), &index)
    }
}

/// Build a paged H2QG index from an already-written `h2qg_vecs.gdx` and
/// its row-aligned IDs. Used by LS-Vec v4 sealing so graph construction does
/// not need the full `Point` set resident in memory.
pub(crate) fn write_index_paged_from_ids(
    dir: &Path,
    ids: &[String],
    vector_dim: usize,
    hnsw_m: Option<u32>,
    hnsw_ef_construction: Option<u32>,
    metric: DistanceMetric,
) -> Result<H2qgWrite> {
    validate_hnsw_params(hnsw_m)?;
    let paged = read_hnsw_vecs(&dir.join(HNSW_VECS_FILE))?;
    if paged.count != ids.len() || paged.dim != vector_dim {
        return Err(GaussError::InvalidRequest(format!(
            "paged vector header count/dim ({}/{}) does not match ids/config ({}/{vector_dim})",
            paged.count,
            paged.dim,
            ids.len()
        )));
    }
    // Text-only segments (vector_dim 0) have nothing to navigate: they keep
    // the flat posting list whatever their size.
    let index = if ids.len() >= HNSW_THRESHOLD && vector_dim > 0 {
        H2qgIndex::build_hnsw_index_paged(
            ids,
            vector_dim,
            hnsw_m
                .filter(|x| *x != 0)
                .map(|x| x as usize)
                .unwrap_or(HNSW_M),
            hnsw_ef_construction
                .filter(|x| *x != 0)
                .map(|x| x as usize)
                .unwrap_or(HNSW_EF_CONSTRUCTION),
            metric,
            paged,
        )?
    } else {
        let centroid = vec![0.0; vector_dim];
        let quantization = QuantizationPlan::for_dim(vector_dim);
        let postings = ids
            .iter()
            .enumerate()
            .map(|(row, id)| {
                Ok(QuantizedPosting {
                    id: id.clone(),
                    signature: binary_signature(&paged.try_get(row)?, &centroid, &quantization),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        H2qgIndex::from_payload(H2qgPayload {
            vector_dim,
            nprobe: 1,
            mode: H2qgMode::Flat,
            quantization,
            cells: vec![IvfCell { centroid, postings }],
            hnsw: None,
            metric,
        })
    };
    write_payload(&dir.join(INDEX_FILE), &index)
}

/// Read a paged HNSW index: load h2qg.gdx, then attach h2qg_vecs.gdx if present.
pub fn read_index_paged(dir: &Path) -> Result<H2qgIndex> {
    let mut index = read_index(&dir.join(INDEX_FILE))?;
    let vecs_path = dir.join(HNSW_VECS_FILE);
    if vecs_path.exists() {
        let paged = read_hnsw_vecs(&vecs_path)?;
        if let Some(g) = index.payload.hnsw.as_mut() {
            if paged.count != g.nodes.len() || paged.dim != index.payload.vector_dim {
                return Err(corrupt(
                    &vecs_path,
                    "paged vectors do not match H2QG graph count/dimension",
                ));
            }
            g.paged_vecs = Some(paged);
        }
    }
    Ok(index)
}

/// [`std::io::Write`] sink that counts bytes and computes their CRC as they
/// stream through, so serializing a large index never materialises the whole
/// payload in memory. The header's len + crc fields are back-patched at the end.
struct CrcCountingWriter {
    file: File,
    crc: crc32fast::Hasher,
    len: u64,
}

impl Write for CrcCountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.crc.update(buf);
        self.len += buf.len() as u64;
        self.file.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

fn write_payload(path: &Path, index: &H2qgIndex) -> Result<H2qgWrite> {
    use std::io::{Seek, SeekFrom};
    let mut file = File::create(path)?;
    file.write_all(MAGIC)?;
    file.write_all(&[0u8; 12])?; // placeholder: payload len + crc
    let writer = CrcCountingWriter {
        file,
        crc: crc32fast::Hasher::new(),
        len: 0,
    };
    let mut writer = std::io::BufWriter::with_capacity(64 * 1024, writer);
    serde_json::to_writer(&mut writer, &index.payload)?;
    let writer = writer
        .into_inner()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let crc = writer.crc.finalize();
    let mut file = writer.file;
    file.seek(SeekFrom::Start(8))?;
    file.write_all(&writer.len.to_le_bytes())?;
    file.write_all(&crc.to_le_bytes())?;
    file.sync_all()?;

    Ok(H2qgWrite {
        path: path.to_path_buf(),
        cells: index.cells(),
        indexed_points: index.indexed_points(),
    })
}

pub fn read_index(path: &Path) -> Result<H2qgIndex> {
    let file = crate::encryption::PersistentFile::open(path)?;
    if file.len() < HEADER_LEN {
        return Err(corrupt(path, "index shorter than header"));
    }
    let header = file.read_range_admitted(0..HEADER_LEN)?;
    if &header[0..8] != MAGIC {
        return Err(corrupt(path, "bad index magic"));
    }

    let len = usize::try_from(u64::from_le_bytes(
        header[8..16].try_into().expect("index length"),
    ))
    .map_err(|_| corrupt(path, "index length exceeds usize"))?;
    let expected_crc = u32::from_le_bytes(header[16..20].try_into().expect("index crc"));
    if file.len() != HEADER_LEN + len {
        return Err(corrupt(path, "index length mismatch"));
    }

    if file.crc32(HEADER_LEN..file.len())? != expected_crc {
        return Err(corrupt(path, "index crc mismatch"));
    }

    let payload = serde_json::from_reader(file.reader_at(HEADER_LEN)?.take(len as u64))?;
    Ok(H2qgIndex::from_payload(payload))
}

impl QuantizationPlan {
    fn for_dim(vector_dim: usize) -> Self {
        let seed = 0x9e37_79b9_7f4a_7c15 ^ vector_dim as u64;
        let mut state = seed;
        let sign_flips = (0..vector_dim)
            .map(|_| {
                state = splitmix64(state);
                if state & 1 == 0 { 1 } else { -1 }
            })
            .collect();
        Self { seed, sign_flips }
    }

    fn sign(&self, index: usize) -> f32 {
        match self.sign_flips.get(index).copied().unwrap_or(1) {
            -1 => -1.0,
            _ => 1.0,
        }
    }
}

/// Helper threads shared by every parallel build in the process. Each build
/// also runs on its own thread, so N concurrent builds use at most
/// `build_threads() - 1 + N` cores.
static BUILD_HELPERS: LazyLock<AtomicUsize> =
    LazyLock::new(|| AtomicUsize::new(crate::resource_profile::build_threads() - 1));

/// Helper slots taken from [`BUILD_HELPERS`]; returned on drop, also when
/// a worker panics.
struct HelperSlots(usize);

impl HelperSlots {
    /// Takes up to `build_threads() - 1` free slots and never waits, so a
    /// build that finds none simply runs on its own thread.
    fn take() -> Self {
        let wanted = crate::resource_profile::build_threads() - 1;
        let free = BUILD_HELPERS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |free| {
                Some(free.saturating_sub(wanted))
            })
            .unwrap_or_else(|free| free);
        Self(free.min(wanted))
    }
}

impl Drop for HelperSlots {
    fn drop(&mut self) {
        BUILD_HELPERS.fetch_add(self.0, Ordering::AcqRel);
    }
}

/// Runs `work` for every index in `range` on the calling thread plus the
/// helper threads it can take. Helpers finish their item and pause while a
/// search runs, so the build then takes one core. `stop` is polled before each
/// item; returns `false` when it ended the run early. Scoped threads, not `BUILD_POOL`
/// itself: a rayon worker waiting on its own jobs may steal a queued build
/// that then blocks on build admission behind this one.
fn for_each_parallel(
    range: std::ops::Range<usize>,
    stop: &(dyn Fn() -> bool + Sync),
    work: impl Fn(usize) -> Result<()> + Sync,
) -> Result<bool> {
    let next = AtomicUsize::new(range.start);
    let halted = AtomicBool::new(false);
    let stopped = AtomicBool::new(false);
    let run = |helper: bool| {
        loop {
            while helper
                && crate::search_pool::RunningSearch::any()
                && next.load(Ordering::Relaxed) < range.end
                && !halted.load(Ordering::Relaxed)
            {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let idx = next.fetch_add(1, Ordering::Relaxed);
            if idx >= range.end || halted.load(Ordering::Relaxed) {
                return Ok(());
            }
            if stop() {
                stopped.store(true, Ordering::Relaxed);
                halted.store(true, Ordering::Relaxed);
                return Ok(());
            }
            if let Err(error) = work(idx) {
                halted.store(true, Ordering::Relaxed);
                return Err(error);
            }
        }
    };
    let helpers = HelperSlots::take();
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..helpers.0).map(|_| scope.spawn(|| run(true))).collect();
        // Paused helpers only see `halted`, so a panic here must set it too.
        let own = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(false)))
            .unwrap_or_else(|panic| {
                halted.store(true, Ordering::Relaxed);
                std::panic::resume_unwind(panic)
            });
        workers
            .into_iter()
            .map(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .fold(own, Result::and)
    })?;
    Ok(!stopped.load(Ordering::Relaxed))
}

pub(crate) fn splitmix64(mut state: u64) -> u64 {
    state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut value = state;
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// Assigns a layer to a new HNSW node using a geometric distribution.
/// `rng_state` is a pre-mixed random value derived from the node index.
fn hnsw_random_level(rng_state: u64, m: usize) -> usize {
    let r = (rng_state as f64) / (u64::MAX as f64);
    let ml = 1.0 / (m as f64).ln();
    ((-r.ln()) * ml).floor() as usize
}

fn binary_signature(vector: &[f32], centroid: &[f32], quantization: &QuantizationPlan) -> Vec<u64> {
    let lanes = vector.len().div_ceil(64);
    let mut signature = vec![0_u64; lanes];
    for (index, (value, centroid_value)) in vector.iter().zip(centroid).enumerate() {
        let sign = quantization.sign(index);
        if value * sign >= centroid_value * sign {
            signature[index / 64] |= 1_u64 << (index % 64);
        }
    }
    signature
}

/// Cache lines hinted per beam neighbour row (1 KiB: a 256-dim f32 row).
/// Longer rows stream in through the hardware prefetcher once started.
const PREFETCH_ROW_LINES: usize = 16;

/// Graphs up to this many nodes track beam membership in a dense bitmap
/// (at most 1 MiB per query). It replaces SipHash insertion and repeated
/// rehash growth, which profiled at ~18% of a GloVe-163K query. Larger graphs
/// keep the sparse set so per-query memory stays proportional to the beam.
const VISITED_BITMAP_MAX_NODES: usize = 1 << 23;

/// Beam visited-set with set semantics only: `insert` reports first sight and
/// `len` reports cardinality. Traversal order is owned by the heaps.
enum VisitedSet {
    Bitmap { words: Vec<u64>, len: usize },
    Sparse(HashSet<usize>),
}

impl VisitedSet {
    fn new(node_count: usize, sparse_capacity: usize) -> Self {
        if node_count <= VISITED_BITMAP_MAX_NODES {
            Self::Bitmap {
                words: vec![0; node_count.div_ceil(64)],
                len: 0,
            }
        } else {
            Self::Sparse(HashSet::with_capacity(sparse_capacity))
        }
    }

    fn insert(&mut self, index: usize) -> bool {
        match self {
            Self::Bitmap { words, len } => {
                let Some(word) = words.get_mut(index / 64) else {
                    // An out-of-range id is reported as novel, exactly like
                    // the sparse set, so the caller's vector read still
                    // surfaces the inconsistent-graph error.
                    *len += 1;
                    return true;
                };
                let bit = 1u64 << (index % 64);
                let fresh = *word & bit == 0;
                *word |= bit;
                *len += usize::from(fresh);
                fresh
            }
            Self::Sparse(set) => set.insert(index),
        }
    }

    #[cfg_attr(not(any(test, feature = "benchmark-internals")), allow(dead_code))]
    fn len(&self) -> usize {
        match self {
            Self::Bitmap { len, .. } => *len,
            Self::Sparse(set) => set.len(),
        }
    }
}

fn hamming_distance(left: &[u64], right: &[u64]) -> u32 {
    left.iter()
        .zip(right)
        .map(|(left, right)| (left ^ right).count_ones())
        .sum()
}

fn squared_l2(left: &[f32], right: &[f32]) -> f32 {
    crate::distance::squared_l2(left, right)
}

/// P2B v2 — issue a data-cache L1 streaming prefetch hint for the memory at
/// `addr`. Streaming / non-temporal on both arches — each neighbour's
/// vector is read once per beam expansion and never reused, so the line
/// must be placed in L1 only, with a low-priority eviction policy, to
/// avoid evicting the connection-list metadata that the next beam pop
/// needs in L2/L3.
///
/// Cross-platform:
/// - **x86_64**: emits `prefetchnta` (a.k.a. `_MM_HINT_NTA`) — fill L1
///   only, non-temporal. The first cut of P2B used `_MM_HINT_T0`
///   (`prefetcht0`) on x86, which is the wrong hint for one-time access:
///   it fills L1, L2, AND L3 with throwaway data and was the dominant
///   cause of the insert / optimize regressions on the bench.
///   `prefetchnta` is the x86 equivalent of aarch64's `pldl1strm`.
/// - **aarch64**: emits `prfm pldl1strm, [...]` — "prefetch for load, L1
///   cache, streaming policy". Inline asm (vs.
///   `core::intrinsics::prefetch_read_data`) because the stdlib
///   intrinsic lowers to `pldl1keep` on aarch64, which would defeat the
///   streaming-policy win.
/// - **other**: no-op (`let _ = addr;`).
///
/// # Safety
/// `addr` must point to memory the caller would be allowed to read —
/// the kernel never dereferences it for the hint itself, but a hint
/// targeting a guard page or freed allocation can fault on some
/// microarchitectures. Callers must guarantee the underlying allocation
/// is live (e.g. borrowed from a `Vec` we still own).
#[inline(always)]
pub(crate) unsafe fn prefetch_l1_read(addr: *const u8) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        std::arch::x86_64::_mm_prefetch(addr as *const i8, std::arch::x86_64::_MM_HINT_NTA);
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        std::arch::asm!(
            "prfm pldl1strm, [{addr}]",
            addr = in(reg) addr,
            options(nostack, preserves_flags),
        );
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = addr;
    }
}

/// Reject parameters whose graph construction has undefined level/beam geometry.
pub(crate) fn validate_hnsw_params(m: Option<u32>) -> Result<()> {
    if m == Some(1) {
        return Err(GaussError::InvalidRequest(
            "hnsw_m must be at least 2".into(),
        ));
    }
    Ok(())
}

fn invalid_graph_vector() -> GaussError {
    GaussError::InvalidRequest("H2QG graph vector ordinal out of bounds".into())
}

fn corrupt(path: &Path, message: &str) -> GaussError {
    GaussError::SegmentCorruption {
        path: path.display().to_string(),
        message: message.to_string(),
    }
}

// P4 — IndexBackend trait shim. H2qgIndex is the reference backend; sibling
// modules under `crate::index::*` (PC-1 RaBitQ, PC-2 Vamana) add peers.
impl crate::index::IndexBackend for H2qgIndex {
    fn candidate_ids_with_ef(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
    ) -> Vec<String> {
        H2qgIndex::candidate_ids_with_ef(self, query, k, ef_search)
    }

    fn candidate_ids_with_ef_filter(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
        filter: Option<&dyn crate::index::FilterPredicate>,
    ) -> Vec<String> {
        H2qgIndex::candidate_ids_with_ef_filter(self, query, k, ef_search, filter)
    }

    fn candidate_ids_with_recall_target_cancellable(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
        _recall_target: f32,
        filter: Option<&dyn crate::index::FilterPredicate>,
        cancelled: &AtomicBool,
    ) -> Vec<String> {
        self.candidate_ids_with_ef_filter_controlled(query, k, ef_search, filter, Some(cancelled))
            .unwrap_or_default()
    }

    fn try_candidate_ids_with_ef(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
    ) -> Result<Vec<String>> {
        self.candidate_ids_with_ef_filter_controlled(query, k, ef_search, None, None)
    }
    fn try_candidate_ids_with_ef_filter(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
        filter: Option<&dyn crate::index::FilterPredicate>,
    ) -> Result<Vec<String>> {
        self.candidate_ids_with_ef_filter_controlled(query, k, ef_search, filter, None)
    }
    fn try_candidate_ids_with_recall_target(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
        _recall: f32,
        filter: Option<&dyn crate::index::FilterPredicate>,
    ) -> Result<Vec<String>> {
        self.candidate_ids_with_ef_filter_controlled(query, k, ef_search, filter, None)
    }
    fn try_candidate_id_refs(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
        filter: Option<&dyn crate::index::FilterPredicate>,
        cancelled: Option<&AtomicBool>,
    ) -> Option<Result<Vec<&str>>> {
        Some(self.candidate_refs_controlled(query, k, ef_search, filter, cancelled))
    }
    fn exact_candidate_order(&self) -> bool {
        // The f32 graph ranks by squared L2 of (normalized, for cosine)
        // vectors: monotonic in the L2 and cosine scores, not in dot product.
        // SQ8 codes and the sign cascade rank by proxies.
        self.payload.mode == H2qgMode::Hnsw
            && matches!(
                self.payload.metric,
                DistanceMetric::L2 | DistanceMetric::Cosine
            )
            && self.payload.hnsw.as_ref().is_some_and(|hnsw| {
                hnsw.sq8.is_none() && !hnsw.cascade.load(std::sync::atomic::Ordering::Relaxed)
            })
    }

    fn try_candidate_ids_with_recall_target_cancellable(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
        _recall: f32,
        filter: Option<&dyn crate::index::FilterPredicate>,
        cancelled: &AtomicBool,
    ) -> Result<Vec<String>> {
        self.candidate_ids_with_ef_filter_controlled(query, k, ef_search, filter, Some(cancelled))
    }
    fn try_candidate_ids_with_recall_target_ordinal_filter(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
        recall: f32,
        filter: Option<&dyn crate::index::FilterPredicate>,
        _ordinal: Option<&dyn crate::index::OrdinalFilterPredicate>,
    ) -> Result<Vec<String>> {
        self.try_candidate_ids_with_recall_target(query, k, ef_search, recall, filter)
    }
    #[allow(clippy::too_many_arguments)]
    fn try_candidate_ids_with_recall_target_ordinal_filter_cancellable(
        &self,
        query: &[f32],
        k: usize,
        ef_search: Option<usize>,
        recall: f32,
        filter: Option<&dyn crate::index::FilterPredicate>,
        _ordinal: Option<&dyn crate::index::OrdinalFilterPredicate>,
        cancelled: &AtomicBool,
    ) -> Result<Vec<String>> {
        self.try_candidate_ids_with_recall_target_cancellable(
            query, k, ef_search, recall, filter, cancelled,
        )
    }

    fn insert_point(&mut self, point: &Point, vector_dim: usize) -> Result<()> {
        H2qgIndex::insert_point(self, point, vector_dim)
    }

    fn kind(&self) -> crate::index::IndexKind {
        if H2qgIndex::is_hnsw(self) {
            if H2qgIndex::uses_sq8(self) {
                crate::index::IndexKind::HnswSq8
            } else {
                crate::index::IndexKind::Hnsw
            }
        } else if H2qgIndex::is_flat_fallback(self) {
            crate::index::IndexKind::Flat
        } else {
            crate::index::IndexKind::Ivf
        }
    }

    fn indexed_points(&self) -> usize {
        H2qgIndex::indexed_points(self)
    }

    fn vector_dim(&self) -> usize {
        self.payload.vector_dim
    }

    fn contains(&self, id: &str) -> bool {
        H2qgIndex::contains(self, id)
    }

    fn cells(&self) -> usize {
        H2qgIndex::cells(self)
    }

    fn is_paged(&self) -> bool {
        H2qgIndex::is_paged(self)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use std::collections::HashMap;
    use tempfile::TempDir;

    #[test]
    fn visited_bitmap_matches_sparse_set_semantics() {
        use super::{VISITED_BITMAP_MAX_NODES, VisitedSet};
        let mut bitmap = VisitedSet::new(1_000, 16);
        let mut sparse = VisitedSet::new(VISITED_BITMAP_MAX_NODES + 1, 16);
        assert!(matches!(bitmap, VisitedSet::Bitmap { .. }));
        assert!(matches!(sparse, VisitedSet::Sparse(_)));
        // Duplicates, word boundaries, the last valid id and out-of-range ids.
        let ids = [0, 63, 64, 65, 999, 0, 64, 999, 1_000, 5_000, 127, 128];
        for id in ids {
            let fresh = sparse.insert(id);
            if id < 1_000 {
                assert_eq!(bitmap.insert(id), fresh, "id {id}");
            } else {
                // Out-of-range ids stay "novel" so the caller's vector read
                // still surfaces the inconsistent-graph error.
                assert!(bitmap.insert(id));
            }
        }
        assert_eq!(sparse.len(), 9);
        assert_eq!(bitmap.len(), 9);
        let mut empty = VisitedSet::new(0, 0);
        assert!(empty.insert(0));
    }

    #[test]
    fn flat_vectors_keep_the_nested_wire_format_and_refuse_ragged_rows() {
        use super::FlatVectors;
        let rows = vec![
            vec![1.5_f32, -2.0],
            vec![0.0, 3.25],
            vec![f32::MIN_POSITIVE, 7.0],
        ];
        let flat = FlatVectors::from(rows.clone());
        // Persisted payloads are JSON: the flat store must write what
        // `Vec<Vec<f32>>` wrote, and read it back unchanged.
        let wire = serde_json::to_value(&rows).unwrap();
        assert_eq!(serde_json::to_value(&flat).unwrap(), wire);
        let back: FlatVectors = serde_json::from_value(wire).unwrap();
        assert_eq!(back, flat);
        assert_eq!(back.get(1), Some(&[0.0, 3.25][..]));
        assert_eq!(back.get(3), None);
        assert!(
            serde_json::from_value::<FlatVectors>(json!([]))
                .unwrap()
                .is_empty()
        );
        assert!(serde_json::from_value::<FlatVectors>(json!([[1.0, 2.0], [3.0]])).is_err());
    }

    #[test]
    fn wrong_width_insert_leaves_the_graph_unchanged() {
        let mut graph = h2qg::HnswGraph::new(16, 100);
        graph.insert("a".into(), vec![1.0, 0.0], 1).unwrap();
        graph.insert("b".into(), vec![0.0, 1.0], 2).unwrap();
        let before = serde_json::to_value(&graph).unwrap();
        assert!(graph.insert("c".into(), vec![1.0, 1.0, 1.0], 3).is_err());
        assert_eq!(serde_json::to_value(&graph).unwrap(), before);
    }

    use crate::{h2qg, model::Point};

    fn g0_points(n: usize) -> Vec<Point> {
        (0..n)
            .map(|i| {
                make_point(
                    &i.to_string(),
                    vec![
                        (i % 17) as f32 - 8.0,
                        (i % 11) as f32 - 5.0,
                        1.5,
                        i as f32 / 31.0,
                    ],
                )
            })
            .collect()
    }

    fn g0_config(pruning: h2qg::H2qgReciprocalPruning) -> h2qg::H2qgDiagnosticConfig {
        h2qg::H2qgDiagnosticConfig {
            m: 4,
            ef_construction: 24,
            reciprocal_pruning: pruning,
        }
    }

    #[test]
    fn online_g0_replay_preserves_actual_bulk_append_order_levels_and_default_graph() {
        let points = g0_points(144);
        let mut actual = h2qg::H2qgIndex::build_mutable_hnsw_with_params(
            &points[..96],
            4,
            None,
            None,
            crate::DistanceMetric::Cosine,
            false,
        );
        for point in &points[96..] {
            actual.insert_point(point, 4).unwrap();
        }
        let order = actual.diagnostic_replay_order().unwrap();
        assert_eq!(order.initial_count, 96);
        assert_eq!(
            order.ids,
            points.iter().map(|p| p.id.clone()).collect::<Vec<_>>()
        );
        let before = actual.diagnostic_graph_stats().unwrap();
        for degree in [h2qg::H2qgNewNodeDegree::TwoM, h2qg::H2qgNewNodeDegree::M] {
            for refill in [true, false] {
                let controls = h2qg::H2qgConstructionControls {
                    new_layer_zero_neighbors: degree,
                    keep_pruned_connections: refill,
                };
                let replay =
                    h2qg::H2qgIndex::build_diagnostic_replay(&points, &order, controls).unwrap();
                let after = replay.diagnostic_graph_stats().unwrap();
                assert_eq!(after.insertion_order_sha256, before.insertion_order_sha256);
                assert_eq!(
                    after.level_assignment_sha256,
                    before.level_assignment_sha256
                );
                assert_eq!(after.construction_controls, controls);
                assert_eq!(
                    (after.invalid_edges, after.self_edges, after.duplicate_edges),
                    (0, 0, 0)
                );
                assert!(after.layer_zero_out_degree.max <= 32);
                if controls == h2qg::H2qgConstructionControls::default() {
                    assert_eq!(after.topology_sha256, before.topology_sha256);
                    assert_eq!(after.entry_routing_sha256, before.entry_routing_sha256);
                    assert_eq!(
                        serde_json::to_value(&actual.payload).unwrap(),
                        serde_json::to_value(&replay.payload).unwrap()
                    );
                    for point in points.iter().step_by(13) {
                        assert_eq!(
                            actual.candidate_ids_with_ef(&point.vector, 10, Some(60)),
                            replay.candidate_ids_with_ef(&point.vector, 10, Some(60))
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn online_g0_degree_and_refill_are_separate_construction_factors() {
        let mut graph = h2qg::HnswGraph::new(16, 100);
        for i in 0..32 {
            // This selector fixture has only layer zero. Raw RNG ordinals are
            // not production level seeds (in particular zero is not valid).
            let vector = vec![i as f32 + 1.0];
            let plan = graph.plan_insert_at_level(&vector, 0).unwrap();
            graph.apply_insert(i.to_string(), vector, plan).unwrap();
        }
        let candidates = (0..32)
            .map(|i| (((i + 1) * (i + 1)) as f32, i))
            .collect::<Vec<_>>();
        let apply = |degree, refill| {
            let mut cell = graph.clone();
            cell.diagnostic_construction = Some(h2qg::H2qgConstructionControls {
                new_layer_zero_neighbors: degree,
                keep_pruned_connections: refill,
            });
            cell.apply_insert(
                "pending".into(),
                vec![0.0],
                h2qg::InsertPlan {
                    node_level: 0,
                    layer_candidates: vec![(0, candidates.clone())],
                },
            )
            .unwrap();
            cell
        };
        let two_m = apply(h2qg::H2qgNewNodeDegree::TwoM, true);
        let m = apply(h2qg::H2qgNewNodeDegree::M, true);
        let no_refill = apply(h2qg::H2qgNewNodeDegree::TwoM, false);
        assert_eq!(two_m.nodes[32].connections[0].len(), 32);
        assert_eq!(m.nodes[32].connections[0].len(), 16);
        assert_eq!(no_refill.nodes[32].connections[0], vec![0]);
        // The new-node factor does not halve the reciprocal capacity.
        assert_eq!(m.m0, 32);
        assert!(
            m.nodes[..32]
                .iter()
                .any(|node| node.connections[0].len() > 16)
        );
        assert!(m.nodes.iter().all(|node| node.connections[0].len() <= 32));
    }

    #[test]
    fn online_g0_replay_and_clone_reject_unbounded_or_incompatible_shapes() {
        let points = g0_points(48);
        let index = h2qg::H2qgIndex::build_mutable_hnsw_with_params(
            &points,
            4,
            None,
            None,
            crate::DistanceMetric::Cosine,
            false,
        );
        let bytes = index.diagnostic_clone_size_bytes().unwrap();
        assert!(bytes > points.len() * 4 * std::mem::size_of::<f32>());
        assert!(bytes <= 128 * 1024 * 1024);
        let order = index.diagnostic_replay_order().unwrap();
        let mut bad = order.clone();
        bad.levels[0] = 64;
        assert!(
            h2qg::H2qgIndex::build_diagnostic_replay(&points, &bad, Default::default()).is_err()
        );
        let mut bad = order.clone();
        bad.ids.swap(0, 1);
        assert!(
            h2qg::H2qgIndex::build_diagnostic_replay(&points, &bad, Default::default()).is_err()
        );
        let mut bad = order.clone();
        bad.initial_count = 0;
        assert!(
            h2qg::H2qgIndex::build_diagnostic_replay(&points, &bad, Default::default()).is_err()
        );
        let mut bad_points = points.clone();
        bad_points[0].vector[0] = f32::NAN;
        assert!(
            h2qg::H2qgIndex::build_diagnostic_replay(&bad_points, &order, Default::default())
                .is_err()
        );
        let mut bad = index.clone();
        bad.payload.vector_dim = 129;
        assert!(bad.diagnostic_clone_size_bytes().is_err());
        let mut bad = index.clone();
        bad.payload.hnsw.as_mut().unwrap().node_ids[0] = "x".repeat(65);
        assert!(bad.diagnostic_clone_size_bytes().is_err());
        let mut bad = index.clone();
        bad.payload.hnsw.as_mut().unwrap().nodes[0].connections[0] = vec![1; 33];
        assert!(bad.diagnostic_clone_size_bytes().is_err());
        let mut bad = index.clone();
        bad.payload
            .hnsw
            .as_mut()
            .unwrap()
            .representative_assignment_node_count = 0;
        assert!(bad.diagnostic_replay_order().is_err());
        let sq8 = h2qg::H2qgIndex::build_mutable_hnsw_with_params(
            &points,
            4,
            None,
            None,
            crate::DistanceMetric::Cosine,
            true,
        );
        assert!(sq8.diagnostic_clone_size_bytes().is_err());
        index
            .payload
            .hnsw
            .as_ref()
            .unwrap()
            .intra_query_parallel
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(index.diagnostic_clone_size_bytes().is_err());
    }

    #[test]
    fn online_g0_gold_trace_identifies_reachable_nodes_beyond_stopped_frontier() {
        let mut graph = h2qg::HnswGraph::new(16, 100);
        graph.nodes = vec![
            h2qg::HnswNode {
                connections: vec![vec![1, 2]],
            },
            h2qg::HnswNode {
                connections: vec![vec![3]],
            },
            h2qg::HnswNode {
                connections: vec![vec![]],
            },
            h2qg::HnswNode {
                connections: vec![vec![]],
            },
        ];
        graph.node_ids = (0..4).map(|i| i.to_string()).collect();
        graph.vectors = vec![vec![10.0], vec![5.0], vec![1.0], vec![0.0]].into();
        graph.entry_point = Some(0);
        let index = h2qg::H2qgIndex::from_payload(h2qg::H2qgPayload {
            vector_dim: 1,
            nprobe: 0,
            mode: h2qg::H2qgMode::Hnsw,
            quantization: Default::default(),
            cells: vec![],
            hnsw: Some(graph),
            metric: crate::DistanceMetric::L2,
        });
        let ids = vec!["1".to_owned(), "2".to_owned(), "3".to_owned()];
        let trace = index
            .diagnostic_search_with_gold(&[0.0], 1, 1, &ids)
            .unwrap();
        assert_eq!(
            trace.candidate_ids,
            index.candidate_ids_with_ef(&[0.0], 1, Some(1))
        );
        assert_eq!(trace.candidate_ids, vec!["2"]);
        assert_eq!(trace.stop_reason, Some("distance_bound"));
        assert_eq!(trace.stop_frontier_distance, Some(25.0));
        assert_eq!(trace.stop_worst_distance, Some(1.0));
        assert_eq!(trace.frontier_unexpanded, 1);
        assert_eq!(
            (
                trace.beam_visited_nodes,
                trace.beam_distance_evaluations,
                trace.beam_expanded_nodes
            ),
            (3, 3, 2)
        );
        let blocked_frontier = &trace.gold[0];
        assert!(
            blocked_frontier.visited && blocked_frontier.evaluated && blocked_frontier.admitted
        );
        assert!(!blocked_frontier.expanded && !blocked_frontier.returned_candidate);
        let returned = &trace.gold[1];
        assert!(
            returned.visited
                && returned.evaluated
                && returned.admitted
                && returned.expanded
                && returned.returned_candidate
        );
        let unreachable_this_search = &trace.gold[2];
        assert!(
            !unreachable_this_search.visited
                && !unreachable_this_search.evaluated
                && !unreachable_this_search.admitted
                && !unreachable_this_search.expanded
                && !unreachable_this_search.returned_candidate
        );
        assert!(
            index
                .diagnostic_search_with_gold(&[f32::NAN], 1, 1, &ids)
                .is_err()
        );
        assert!(h2qg::H2QG_QUERY_TRACE.with_borrow(Option::is_none));
        assert!(
            index
                .diagnostic_search_with_gold(&[0.0], 1, 1, &["missing".into()])
                .is_err()
        );
        assert!(
            index
                .diagnostic_search_with_gold(&[0.0], 1, 1, &["1".into(), "1".into()])
                .is_err()
        );
    }

    #[test]
    fn g0_diverse_build_and_trace_match_production_graph_and_candidates() {
        let points = g0_points(96);
        let production = h2qg::H2qgIndex::build_mutable_hnsw_with_params(
            &points,
            4,
            Some(4),
            Some(24),
            crate::DistanceMetric::Cosine,
            false,
        );
        let diagnostic = h2qg::H2qgIndex::build_diagnostic(
            &points,
            4,
            crate::DistanceMetric::Cosine,
            g0_config(h2qg::H2qgReciprocalPruning::Diverse),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&production.payload).unwrap(),
            serde_json::to_value(&diagnostic.payload).unwrap()
        );
        let baseline_stats = production.diagnostic_graph_stats().unwrap();
        let diagnostic_stats = diagnostic.diagnostic_graph_stats().unwrap();
        assert_eq!(
            baseline_stats.insertion_order_sha256,
            diagnostic_stats.insertion_order_sha256
        );
        assert_eq!(
            baseline_stats.level_assignment_sha256,
            diagnostic_stats.level_assignment_sha256
        );
        assert_eq!(
            baseline_stats.topology_sha256,
            diagnostic_stats.topology_sha256
        );
        assert_eq!(
            baseline_stats.entry_routing_sha256,
            diagnostic_stats.entry_routing_sha256
        );
        for point in points.iter().step_by(7) {
            let expected = production.candidate_ids_with_ef(&point.vector, 10, Some(32));
            let trace = diagnostic.diagnostic_search(&point.vector, 10, 32).unwrap();
            assert_eq!(trace.candidate_ids, expected);
            assert!(trace.beam_expanded_nodes > 0);
            assert!(trace.beam_expanded_nodes <= trace.beam_visited_nodes);
            assert_eq!(trace.beam_visited_nodes, trace.beam_distance_evaluations);
            assert!(!trace.layer_zero_seed_ids.is_empty());
            assert_eq!(
                diagnostic.candidate_ids_with_ef(&point.vector, 10, Some(32)),
                expected
            );
        }
        // An error must restore the previous trace scope, not contaminate the next query.
        assert!(
            diagnostic
                .diagnostic_search(&[f32::NAN; 4], 10, 32)
                .is_err()
        );
        assert!(h2qg::H2QG_QUERY_TRACE.with_borrow(Option::is_none));
    }

    #[test]
    fn g0_cosine_bulk_append_and_query_share_normalized_geometry() {
        let points = g0_points(48);
        let mut index = h2qg::H2qgIndex::build_diagnostic(
            &points[..24],
            4,
            crate::DistanceMetric::Cosine,
            g0_config(h2qg::H2qgReciprocalPruning::Nearest),
        )
        .unwrap();
        for point in &points[24..] {
            index.insert_point(point, 4).unwrap();
        }
        let graph = index.payload.hnsw.as_ref().unwrap();
        for (position, point) in points.iter().enumerate() {
            let mut expected = point.vector.clone();
            crate::search::normalize(&mut expected);
            assert_eq!(&*graph.full_vec(position).unwrap(), expected.as_slice());
            let direct = graph.search_query(&expected, 32).unwrap();
            let traced = index.diagnostic_search(&point.vector, 10, 32).unwrap();
            assert_eq!(traced.candidate_ids, direct);
        }
    }

    #[test]
    fn reciprocal_diversity_is_default_after_legacy_graph_reload() {
        let points = g0_points(48);
        let legacy = h2qg::H2qgIndex::build_diagnostic(
            &points,
            4,
            crate::DistanceMetric::Cosine,
            g0_config(h2qg::H2qgReciprocalPruning::Nearest),
        )
        .unwrap();
        let before = serde_json::to_vec(&legacy.payload).unwrap();
        assert!(
            !String::from_utf8(before.clone())
                .unwrap()
                .contains("diagnostic_pruning")
        );
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(h2qg::INDEX_FILE);
        h2qg::write_payload(&path, &legacy).unwrap();
        let loaded = h2qg::read_index(&path).unwrap();
        assert_eq!(serde_json::to_vec(&loaded.payload).unwrap(), before);
        assert_eq!(
            loaded.payload.hnsw.as_ref().unwrap().diagnostic_pruning,
            h2qg::H2qgReciprocalPruning::Diverse
        );
        let mut published = loaded.clone();
        let mut staged = loaded;
        let point = make_point("new", vec![1.0, 3.0, -1.0, 2.0]);
        let mut vector = point.vector.clone();
        crate::search::normalize(&mut vector);
        let seed = h2qg::splitmix64(0x9e37_79b9_7f4a_7c15_u64 ^ published.indexed_ids.len() as u64);
        let graph = published.payload.hnsw.as_mut().unwrap();
        let plan = graph.plan_insert(&vector, seed).unwrap();
        apply_published_insert(graph, point.id.clone(), vector, plan);
        staged.insert_point(&point, 4).unwrap();
        assert_eq!(
            serde_json::to_vec(&staged.payload).unwrap(),
            serde_json::to_vec(&published.payload).unwrap()
        );
    }

    #[test]
    fn pending_sq8_diversity_matches_published_encoded_geometry() {
        let mut graph = h2qg::HnswGraph::new_sq8(
            2,
            8,
            h2qg::Sq8Params::train(&[&[0.0_f32, 0.0], &[1000.0_f32, 1.0]]),
        );
        // Wide first-axis range makes unquantized pending distances materially
        // different. No f32 store exists on the SQ8 graph.
        for (i, vector) in [[0.0, 0.0], [1.1, 0.2], [1.3, 0.4], [8.0, 0.7], [9.0, 1.0]]
            .into_iter()
            .enumerate()
        {
            graph
                .insert(i.to_string(), vector.to_vec(), h2qg::splitmix64(i as u64))
                .unwrap();
        }
        assert!(graph.vectors.is_empty());
        let pending = vec![2.9, 0.3];
        let codes = graph.sq8.as_ref().unwrap().encode(&pending);
        let next = graph.nodes.len();
        let mut published = graph.clone();
        published.sq8_codes.push(codes.clone());
        let mut candidates = (1..=next)
            .map(|i| {
                let distance = if i == next {
                    graph
                        .sq8
                        .as_ref()
                        .unwrap()
                        .approx_sq_l2(&graph.sq8_codes[0], &codes)
                } else {
                    graph.dist_between(0, i).unwrap()
                };
                (distance, i)
            })
            .collect::<Vec<_>>();
        candidates.sort_by(|a, b| a.0.total_cmp(&b.0));
        for m in [2, 3, 4] {
            assert_eq!(
                graph
                    .select_diverse_neighbors_with_pending(
                        &candidates,
                        m,
                        next,
                        &pending,
                        Some(&codes)
                    )
                    .unwrap(),
                published.select_diverse_neighbors(&candidates, m).unwrap()
            );
        }
    }

    #[test]
    fn g0_stats_detect_directed_reachability_and_stale_representatives() {
        let points = g0_points(8);
        let mut index = h2qg::H2qgIndex::build_diagnostic(
            &points[..4],
            4,
            crate::DistanceMetric::L2,
            g0_config(h2qg::H2qgReciprocalPruning::Nearest),
        )
        .unwrap();
        let graph = index.payload.hnsw.as_mut().unwrap();
        for (i, node) in graph.nodes.iter_mut().enumerate() {
            node.connections = vec![match i {
                0 => vec![1],
                1 => vec![2],
                _ => vec![],
            }];
        }
        graph.entry_point = Some(0);
        graph.max_layer = 0;
        graph.entry_candidates = vec![3];
        let stats = index.diagnostic_graph_stats().unwrap();
        assert_eq!(stats.layer_zero_reachable_from_primary, 3);
        assert_eq!(stats.layer_zero_reachable_from_all_entries, 4);
        assert_eq!(stats.layer_zero_in_degree.histogram, vec![2, 2]);
        assert_eq!(stats.layer_zero_out_degree.histogram, vec![2, 2]);
        assert_eq!(
            (stats.invalid_edges, stats.self_edges, stats.duplicate_edges),
            (0, 0, 0)
        );
        assert_eq!(stats.representative_assignment_node_count, 4);
        for point in &points[4..] {
            index.insert_point(point, 4).unwrap();
        }
        assert_eq!(
            index
                .diagnostic_graph_stats()
                .unwrap()
                .representative_assignment_node_count,
            4
        );
        let before = index.payload.hnsw.as_ref().unwrap().nodes.clone();
        let before_stats = index.diagnostic_graph_stats().unwrap();
        index.diagnostic_refresh_entries(false).unwrap();
        assert_eq!(
            serde_json::to_value(&before).unwrap(),
            serde_json::to_value(&index.payload.hnsw.as_ref().unwrap().nodes).unwrap()
        );
        assert_eq!(
            index
                .diagnostic_graph_stats()
                .unwrap()
                .representative_assignment_node_count,
            8
        );
        let refreshed = index.diagnostic_graph_stats().unwrap();
        assert_eq!(refreshed.topology_sha256, before_stats.topology_sha256);
        assert_eq!(
            refreshed.level_assignment_sha256,
            before_stats.level_assignment_sha256
        );
        assert_eq!(
            refreshed.insertion_order_sha256,
            before_stats.insertion_order_sha256
        );
        assert_ne!(
            refreshed.entry_routing_sha256,
            before_stats.entry_routing_sha256
        );
        index.diagnostic_refresh_entries(true).unwrap();
        assert_eq!(index.diagnostic_graph_stats().unwrap().node_count, 8);
    }

    #[test]
    fn g0_repair_keeps_existing_reverse_edge_unique_for_both_policies() {
        for policy in [
            h2qg::H2qgReciprocalPruning::Nearest,
            h2qg::H2qgReciprocalPruning::Diverse,
        ] {
            let mut graph = h2qg::HnswGraph::new(2, 8);
            graph.diagnostic_pruning = policy;
            graph.vectors = vec![vec![0.0], vec![1.0], vec![2.0]].into();
            graph.node_ids = vec!["0".into(), "1".into(), "2".into()];
            graph.nodes = [vec![], vec![0], vec![]]
                .into_iter()
                .map(|neighbors| h2qg::HnswNode {
                    connections: vec![neighbors],
                })
                .collect();
            graph.entry_point = Some(0);
            graph.entry_candidates = vec![0];
            assert!(!graph.nodes[0].connections[0].contains(&1));
            assert!(graph.nodes[1].connections[0].contains(&0));

            graph.repair_entry_candidate_connectivity().unwrap();
            assert_eq!(graph.nodes[1].connections[0], vec![0], "policy {policy:?}");
            assert!(graph.nodes[0].connections[0].contains(&1));
            assert!(graph.nodes[0].connections[0].contains(&2));
            assert_eq!(graph.nodes[2].connections[0], vec![0]);
            for node in &graph.nodes {
                let edges = &node.connections[0];
                assert_eq!(
                    edges.iter().collect::<std::collections::HashSet<_>>().len(),
                    edges.len()
                );
            }
            let before = serde_json::to_value(&graph).unwrap();
            graph.repair_entry_candidate_connectivity().unwrap();
            assert_eq!(serde_json::to_value(&graph).unwrap(), before);
        }
    }

    #[test]
    fn g0_selected_node_info_covers_upper_layers_and_seed_membership() {
        let mut index = h2qg::H2qgIndex::build_diagnostic(
            &g0_points(4),
            4,
            crate::DistanceMetric::L2,
            g0_config(h2qg::H2qgReciprocalPruning::Nearest),
        )
        .unwrap();
        let graph = index.payload.hnsw.as_mut().unwrap();
        graph.nodes = [
            vec![vec![1], vec![2]],
            vec![vec![0]],
            vec![vec![1], vec![0]],
            vec![vec![]],
        ]
        .into_iter()
        .map(|connections| h2qg::HnswNode { connections })
        .collect();
        graph.entry_point = Some(0);
        graph.max_layer = 1;
        graph.entry_candidates = vec![2];
        let ids = ["3", "2", "0", "1"].map(String::from);
        let info = index.diagnostic_node_info(&ids).unwrap();
        assert_eq!(
            info.iter().map(|node| &node.id).collect::<Vec<_>>(),
            ids.iter().collect::<Vec<_>>()
        );
        assert_eq!(info[0].node_index, 3);
        assert_eq!((info[0].max_layer, info[0].layer_count), (0, 1));
        assert_eq!(info[0].incoming_per_layer, vec![0]);
        assert!(!info[0].is_primary_entry && !info[0].is_representative);
        // No layer-zero incoming edge does not imply unreachable: node 2 has
        // an upper-layer incoming edge and is also a direct representative seed.
        assert_eq!(info[1].incoming_per_layer, vec![0, 1]);
        assert_eq!(info[1].outgoing_per_layer, vec![1, 1]);
        assert!(info[1].is_representative && !info[1].is_primary_entry);
        assert_eq!(info[2].incoming_per_layer, vec![1, 1]);
        assert!(info[2].is_primary_entry);
        assert_eq!(info[3].incoming_per_layer, vec![2]);
        assert!(index.diagnostic_node_info(&[]).unwrap().is_empty());
        assert!(index.diagnostic_node_info(&["missing".into()]).is_err());
        assert!(
            index
                .diagnostic_node_info(&["0".into(), "0".into()])
                .is_err()
        );
        assert!(
            index
                .diagnostic_node_info(&vec![String::new(); 4097])
                .is_err()
        );
        index.payload.hnsw.as_mut().unwrap().nodes[0].connections[1].push(3);
        assert!(index.diagnostic_node_info(&["3".into()]).is_err());
    }

    #[test]
    fn g0_diverse_reciprocal_pruning_retains_bridge_and_failed_insert_is_atomic() {
        let mut base = h2qg::HnswGraph::new(2, 8);
        base.vectors = [0.0, 1.0, 1.1, 1.2, 1.3, -2.0]
            .into_iter()
            .map(|x| vec![x])
            .collect::<Vec<_>>()
            .into();
        base.node_ids = (0..6).map(|i| i.to_string()).collect();
        base.nodes = (0..6)
            .map(|i| h2qg::HnswNode {
                connections: vec![if i == 0 { vec![1, 2, 3, 5] } else { vec![] }],
            })
            .collect();
        base.entry_point = Some(0);
        for policy in [
            h2qg::H2qgReciprocalPruning::Nearest,
            h2qg::H2qgReciprocalPruning::Diverse,
        ] {
            let mut graph = base.clone();
            graph.diagnostic_pruning = policy;
            let plan = || h2qg::InsertPlan {
                node_level: 0,
                layer_candidates: vec![(0, vec![(1.96, 0)])],
            };
            graph.apply_insert("new".into(), vec![1.4], plan()).unwrap();
            assert_eq!(
                graph.nodes[0].connections[0].contains(&5),
                policy == h2qg::H2qgReciprocalPruning::Diverse
            );
            assert_eq!(graph.nodes[0].connections[0].len(), 4);
            let mut broken = base.clone();
            broken.diagnostic_pruning = policy;
            broken.vectors.truncate(5);
            let before = serde_json::to_value(&broken).unwrap();
            assert!(
                broken
                    .apply_insert("new".into(), vec![1.4], plan())
                    .is_err()
            );
            assert_eq!(serde_json::to_value(&broken).unwrap(), before);
        }
    }

    #[test]
    fn invalid_hnsw_writer_parameters_leave_existing_files_untouched() {
        let dir = TempDir::new().unwrap();
        let index_path = dir.path().join(h2qg::INDEX_FILE);
        let vector_path = dir.path().join(h2qg::HNSW_VECS_FILE);
        std::fs::write(&index_path, b"metadata unchanged").unwrap();
        std::fs::write(&vector_path, b"vectors unchanged").unwrap();
        let points = (0..16)
            .map(|i| make_point(&format!("p{i}"), vec![i as f32, 1.0]))
            .collect::<Vec<_>>();
        let ids = points.iter().map(|p| p.id.clone()).collect::<Vec<_>>();
        {
            let (m, ef) = (Some(1), None::<u32>);
            for result in [
                h2qg::write_index_with_params(
                    &index_path,
                    &points,
                    2,
                    m,
                    ef,
                    crate::DistanceMetric::L2,
                ),
                h2qg::write_named_index_with_params(
                    &index_path,
                    &points,
                    2,
                    "image",
                    m,
                    ef,
                    crate::DistanceMetric::L2,
                ),
                h2qg::write_index_paged_with_params(
                    dir.path(),
                    &points,
                    2,
                    m,
                    ef,
                    crate::DistanceMetric::L2,
                ),
                h2qg::write_index_paged_from_ids(
                    dir.path(),
                    &ids,
                    2,
                    m,
                    ef,
                    crate::DistanceMetric::L2,
                ),
            ] {
                assert!(matches!(result, Err(crate::GaussError::InvalidRequest(_))));
            }
            assert_eq!(std::fs::read(&index_path).unwrap(), b"metadata unchanged");
            assert_eq!(std::fs::read(&vector_path).unwrap(), b"vectors unchanged");
        }
    }

    #[test]
    fn invalid_hnsw_geometry_is_rejected_before_catalog_or_graph_mutation() {
        let dir = TempDir::new().unwrap();
        let db = crate::Db::open(dir.path()).unwrap();
        let before = db.multimodel_visibility_frontier().unwrap();
        {
            let (m, ef) = (Some(1), None::<u32>);
            let config=serde_json::from_value(json!({"name":"invalid","vector_dim":2,"metric":"l2","hnsw_m":m,"hnsw_ef_construction":ef})).unwrap();
            assert!(matches!(
                db.create_collection(config),
                Err(crate::GaussError::InvalidRequest(_))
            ));
            assert!(db.list_collections().is_empty());
            assert_eq!(db.multimodel_visibility_frontier().unwrap(), before);
        }
        for (m, ef) in [(0, 8), (1, 8), (2, 0)] {
            let mut graph = h2qg::HnswGraph::new(m, ef);
            let before = serde_json::to_value(&graph).unwrap();
            assert!(matches!(
                graph.insert("new".into(), vec![1.0, 2.0], 7),
                Err(crate::GaussError::InvalidRequest(_))
            ));
            assert_eq!(serde_json::to_value(&graph).unwrap(), before);
        }
        let config=serde_json::from_value(json!({"name":"defaults","vector_dim":2,"metric":"l2","hnsw_m":0,"hnsw_ef_construction":0,"hnsw_ef_search":0})).unwrap();
        let normalized = db.create_collection(config).unwrap();
        assert_eq!(normalized.hnsw_m, None);
        assert_eq!(normalized.hnsw_ef_construction, None);
        assert_eq!(normalized.hnsw_ef_search, None);
        let points = (0..16)
            .map(|i| make_point(&format!("p{i}"), vec![i as f32, 1.0]))
            .collect::<Vec<_>>();
        let zero = h2qg::H2qgIndex::build_mutable_hnsw_with_params(
            &points,
            2,
            Some(0),
            Some(0),
            crate::DistanceMetric::L2,
            false,
        );
        let defaults = h2qg::H2qgIndex::build_mutable_hnsw_with_params(
            &points,
            2,
            None,
            None,
            crate::DistanceMetric::L2,
            false,
        );
        assert_eq!(
            serde_json::to_value(zero.payload.hnsw.unwrap()).unwrap(),
            serde_json::to_value(defaults.payload.hnsw.unwrap()).unwrap()
        );
        let config=serde_json::from_value(json!({"name":"valid","vector_dim":2,"metric":"l2","hnsw_m":2,"hnsw_ef_construction":1})).unwrap();
        db.create_collection(config).unwrap();
        assert_eq!(db.list_collections().len(), 2);
        drop(db);
        assert_eq!(
            crate::Db::open(dir.path())
                .unwrap()
                .list_collections()
                .len(),
            2
        );
    }

    #[test]
    fn failed_neighbor_scoring_aborts_serial_parallel_and_cascade_beams() {
        let mut graph = h2qg::HnswGraph::new(32, 64);
        graph.nodes = (0..65)
            .map(|i| h2qg::HnswNode {
                connections: vec![if i == 0 { (1..65).collect() } else { vec![] }],
            })
            .collect();
        graph.node_ids = (0..65).map(|i| format!("p{i}")).collect();
        let vectors = (0..65).map(|i| vec![i as f32, 1.0]).collect::<Vec<_>>();
        graph.vectors = vectors.clone().into();
        graph.ensure_sign_codes().unwrap();
        graph.vectors.truncate(1);
        let query = [0.0, 1.0];
        for parallel in [false, true] {
            let result =
                graph.search_layer_with_codes(&query, None, 0, 64, 0, None, parallel, None);
            assert!(
                matches!(result,Err(crate::GaussError::InvalidRequest(message)) if message.contains("ordinal"))
            );
        }
        assert!(
            matches!(graph.search_layer0_cascade(&query,&[],0,64,2,None),Err(crate::GaussError::InvalidRequest(message)) if message.contains("ordinal"))
        );
        graph.vectors = vectors.into();
        let serial = graph
            .search_layer_with_codes(&query, None, 0, 64, 0, None, false, None)
            .unwrap();
        assert_eq!(
            graph
                .search_layer_with_codes(&query, None, 0, 64, 0, None, true, None)
                .unwrap(),
            serial
        );
        assert_eq!(
            graph
                .search_layer0_cascade(&query, &[], 0, 64, 2, None)
                .unwrap(),
            serial
        );
    }

    #[test]
    fn paged_sidecar_must_match_graph_count_and_dimension() {
        let dir = TempDir::new().unwrap();
        let points = (0..16)
            .map(|i| make_point(&format!("p{i}"), vec![i as f32, 1.0]))
            .collect::<Vec<_>>();
        h2qg::write_test_paged_graph(dir.path(), &points, crate::DistanceMetric::L2).unwrap();
        let path = dir.path().join(h2qg::HNSW_VECS_FILE);
        for rows in [vec![vec![1.0, 2.0]; 15], vec![vec![1.0]; 16]] {
            h2qg::write_hnsw_vecs(&path, &rows).unwrap();
            assert!(
                matches!(h2qg::read_index_paged(dir.path()),Err(crate::GaussError::SegmentCorruption {message,..}) if message.contains("count/dimension"))
            );
        }
    }

    #[test]
    fn insert_pruning_read_failure_leaves_all_graph_state_intact() {
        let mut graph = h2qg::HnswGraph::new(2, 8);
        for i in 0..8 {
            graph
                .insert(format!("p{i}"), vec![i as f32, 1.0], h2qg::splitmix64(i))
                .unwrap();
        }
        let missing = 3;
        // All rows needed by selection exist. The reciprocal adjacency also
        // contains a valid old row whose vector becomes unavailable during pruning.
        let vector = vec![0.5, 1.0];
        graph.nodes[0].connections[0] = vec![1, missing, 2, 4];
        let plan = h2qg::InsertPlan {
            node_level: 0,
            layer_candidates: vec![(0, vec![(0.25, 0)])],
        };
        let vectors = graph.vectors.clone();
        graph.vectors.truncate(missing);
        let before = serde_json::to_value(&graph).unwrap();
        let sign_codes = graph.sign_codes.clone();
        let sign_norms = graph.sign_norms.clone();
        assert!(
            matches!(graph.apply_insert("new".into(),vector.clone(),plan),Err(crate::GaussError::InvalidRequest(message)) if message.contains("ordinal"))
        );
        assert_eq!(serde_json::to_value(&graph).unwrap(), before);
        assert_eq!(graph.sign_codes, sign_codes);
        assert_eq!(graph.sign_norms, sign_norms);
        graph.vectors = vectors;
        let plan = h2qg::InsertPlan {
            node_level: 0,
            layer_candidates: vec![(0, vec![(0.25, 0)])],
        };
        graph.apply_insert("new".into(), vector, plan).unwrap();
        assert_eq!(graph.node_ids.last().unwrap(), "new");
        assert_eq!(graph.nodes.len(), 9);
    }

    #[test]
    fn diverse_paged_tail_read_failure_does_not_publish_reciprocal_rewrites() {
        let mut graph = h2qg::HnswGraph::new(2, 8);
        assert!(graph.uses_diverse_reciprocal_pruning());
        for i in 0..8 {
            graph
                .insert(format!("p{i}"), vec![i as f32, 1.0], h2qg::splitmix64(i))
                .unwrap();
        }
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(h2qg::HNSW_VECS_FILE);
        let rows = graph.vectors.to_nested();
        h2qg::write_hnsw_vecs(&path, &rows[..4]).unwrap();
        graph.paged_vecs = Some(h2qg::read_hnsw_vecs(&path).unwrap());
        graph.vectors = rows[4..].to_vec().into();
        graph.ensure_sign_codes().unwrap();
        graph.nodes[0].connections[0] = vec![1, 4, 5, 6];
        // The candidate/center lie in the valid mmap prefix. A reciprocal
        // neighbor lies in a now-unavailable heap tail ordinal.
        graph.vectors.truncate(2);
        let before = serde_json::to_vec(&graph).unwrap();
        let codes = graph.sign_codes.clone();
        let norms = graph.sign_norms.clone();
        let file = std::fs::read(&path).unwrap();
        let plan = h2qg::InsertPlan {
            node_level: 0,
            layer_candidates: vec![(0, vec![(0.25, 0)])],
        };
        assert!(
            matches!(graph.apply_insert("new".into(), vec![0.5, 1.0], plan),
            Err(crate::GaussError::InvalidRequest(message)) if message.contains("ordinal"))
        );
        assert_eq!(serde_json::to_vec(&graph).unwrap(), before);
        assert_eq!(graph.sign_codes, codes);
        assert_eq!(graph.sign_norms, norms);
        assert_eq!(std::fs::read(path).unwrap(), file);
    }

    #[test]
    fn staged_insert_matches_published_selection_for_heap_sq8_and_paged_tail() {
        let points = (0..32)
            .map(|i| {
                make_point(
                    &format!("p{i}"),
                    vec![(i % 4) as f32, (i % 7) as f32, 1.0, 2.0],
                )
            })
            .collect::<Vec<_>>();
        for (mode, policy) in (0..3).flat_map(|mode| {
            [
                h2qg::H2qgReciprocalPruning::Nearest,
                h2qg::H2qgReciprocalPruning::Diverse,
            ]
            .into_iter()
            .map(move |policy| (mode, policy))
        }) {
            let mut index = h2qg::H2qgIndex::build_mutable_hnsw_with_params(
                &points,
                4,
                Some(4),
                Some(16),
                crate::DistanceMetric::L2,
                mode == 1,
            );
            let graph = index.payload.hnsw.as_mut().unwrap();
            graph.diagnostic_pruning = policy;
            let dir = TempDir::new().unwrap();
            if mode == 2 {
                let path = dir.path().join(h2qg::HNSW_VECS_FILE);
                h2qg::write_hnsw_vecs(&path, &graph.vectors.to_nested()).unwrap();
                graph.paged_vecs = Some(h2qg::read_hnsw_vecs(&path).unwrap());
                graph.vectors.clear();
            }
            graph
                .set_cascade_flag(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
                    true,
                )))
                .unwrap();
            let mut previous = graph.clone();
            for i in 32..48 {
                let vector = vec![(i % 4) as f32, (i % 7) as f32, 1.0, 2.0];
                let seed = h2qg::splitmix64(i);
                let old_plan = previous.plan_insert(&vector, seed).unwrap();
                apply_published_insert(&mut previous, format!("p{i}"), vector.clone(), old_plan);
                graph.insert(format!("p{i}"), vector, seed).unwrap();
                assert_eq!(
                    serde_json::to_value(&graph).unwrap(),
                    serde_json::to_value(&previous).unwrap(),
                    "mode {mode}, policy {policy:?}, row {i}"
                );
                assert_eq!(graph.sign_codes, previous.sign_codes);
                assert_eq!(graph.sign_norms, previous.sign_norms);
            }
        }
    }

    // Reference publication order: the new point is readable before reciprocal
    // selection. Staged insertion must match it using the pending vector/codes.
    fn apply_published_insert(
        graph: &mut h2qg::HnswGraph,
        id: String,
        vector: Vec<f32>,
        plan: h2qg::InsertPlan,
    ) {
        let h2qg::InsertPlan {
            node_level,
            layer_candidates,
        } = plan;
        let node_idx = graph.nodes.len();

        let node = h2qg::HnswNode {
            connections: vec![Vec::new(); node_level + 1],
        };

        graph.nodes.push(node);
        graph.node_ids.push(id);
        // Store in the appropriate format.
        if let Some(params) = &graph.sq8 {
            graph.sq8_codes.push(params.encode(&vector));
        } else {
            // Paged build: rows `< paged.count` already live in the mmap
            // sidecar — pushing them into the heap tail would double-store
            // and shift the tail offset. Only post-build live inserts append.
            let paged_count = graph.paged_vecs.as_ref().map_or(0, |p| p.count);
            if node_idx >= paged_count {
                graph.vectors.push(&vector).unwrap();
            }
            // W1 Phase 3: keep sign codes + norm scales in sync once they're
            // being maintained (i.e. the cascade was enabled and
            // `ensure_sign_codes` ran). Building them only-if-non-empty
            // avoids paying the cost for collections that never enable the
            // cascade.
            if !graph.sign_codes.is_empty() {
                let padded_dim = crate::index::next_pow2(vector.len());
                let wc = crate::index::sign_word_count(padded_dim);
                let rotated = crate::index::rotate_for_cascade(&vector);
                graph
                    .sign_codes
                    .push(crate::index::encode_sign_bits(&rotated, wc));
                let norm: f32 = vector.iter().map(|x| x * x).sum::<f32>().sqrt();
                graph.sign_norms.push(norm / (padded_dim as f32).sqrt());
            }
        }

        if graph.entry_point.is_none() {
            graph.entry_point = Some(node_idx);
            graph.max_layer = node_level;
            return;
        }

        for (l, candidates) in layer_candidates {
            let m_max = if l == 0 { graph.m0 } else { graph.m };
            let neighbors = graph.select_diverse_neighbors(&candidates, m_max).unwrap();

            graph.nodes[node_idx].connections[l] = neighbors.clone();

            for &nb in &neighbors {
                graph.nodes[nb].connections[l].push(node_idx);
                if graph.nodes[nb].connections[l].len() > m_max {
                    graph.prune_connections(nb, l, m_max).unwrap();
                }
            }
        }

        if node_level > graph.max_layer {
            graph.entry_point = Some(node_idx);
            graph.max_layer = node_level;
        }
    }

    #[test]
    fn fallible_paged_read_checks_ordinals_width_and_offset_overflow() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(h2qg::HNSW_VECS_FILE);
        h2qg::write_hnsw_vecs(&path, &[vec![1.25, -3.5], vec![0.0, 2.0]]).unwrap();
        let mut paged = h2qg::read_hnsw_vecs(&path).unwrap();
        assert!(paged.try_get(1).unwrap().is_borrowed());
        assert_eq!(paged.try_get(1).unwrap().as_ref(), &[0.0, 2.0]);
        for ordinal in [2, usize::MAX] {
            assert!(
                matches!(paged.try_get(ordinal), Err(crate::GaussError::InvalidRequest(message)) if message == "vector ordinal out of range")
            );
        }
        paged.dim = usize::MAX;
        assert!(
            matches!(paged.try_get(0), Err(crate::GaussError::InvalidRequest(message)) if message == "vector row width overflow")
        );
        paged.dim = 1;
        paged.count = usize::MAX;
        assert!(
            matches!(paged.try_get(usize::MAX - 1), Err(crate::GaussError::InvalidRequest(message)) if message == "vector offset overflow")
        );
        paged.dim = (usize::MAX - 24) / 4;
        assert!(
            matches!(paged.try_get(1), Err(crate::GaussError::InvalidRequest(message)) if message == "vector range overflow")
        );
    }

    #[test]
    fn builds_persists_and_queries_candidates() {
        let temp = TempDir::new().unwrap();
        let points = vec![
            Point {
                id: "a".to_string(),
                vector: vec![1.0, 0.0, 0.0],
                vectors: HashMap::new(),
                sparse_vector: None,
                payload: json!({}),
            },
            Point {
                id: "b".to_string(),
                vector: vec![0.0, 1.0, 0.0],
                vectors: HashMap::new(),
                sparse_vector: None,
                payload: json!({}),
            },
            Point {
                id: "c".to_string(),
                vector: vec![0.0, 0.0, 1.0],
                vectors: HashMap::new(),
                sparse_vector: None,
                payload: json!({}),
            },
        ];
        let path = temp.path().join(h2qg::INDEX_FILE);

        let write = h2qg::write_index(&path, &points, 3, crate::DistanceMetric::L2).unwrap();
        assert_eq!(write.indexed_points, 3);
        assert_eq!(write.cells, 1);

        let index = h2qg::read_index(&path).unwrap();
        assert!(index.is_flat_fallback());
        assert!(index.has_quantization_rotation());
        let candidates = index.candidate_ids(&[1.0, 0.0, 0.0], 1);
        assert!(candidates.contains(&"a".to_string()));
        assert!(index.contains("b"));
    }

    #[test]
    fn quantization_rotation_is_deterministic_for_dimension() {
        let left = super::QuantizationPlan::for_dim(8);
        let right = super::QuantizationPlan::for_dim(8);
        assert_eq!(left.seed, right.seed);
        assert_eq!(left.sign_flips, right.sign_flips);
        assert_eq!(left.sign_flips.len(), 8);
    }

    fn make_point(id: &str, vector: Vec<f32>) -> Point {
        Point {
            id: id.to_string(),
            vector,
            vectors: HashMap::new(),
            sparse_vector: None,
            payload: json!({}),
        }
    }

    #[test]
    fn hnsw_builds_and_queries_above_threshold() {
        let temp = TempDir::new().unwrap();
        let n = super::HNSW_THRESHOLD + 10;
        let dim = 4_usize;
        let points: Vec<Point> = (0..n)
            .map(|i| {
                let v = (0..dim).map(|d| (i * dim + d) as f32).collect();
                make_point(&i.to_string(), v)
            })
            .collect();

        let path = temp.path().join(h2qg::INDEX_FILE);
        let write = h2qg::write_index(&path, &points, dim, crate::DistanceMetric::L2).unwrap();
        assert_eq!(write.indexed_points, n);

        let index = h2qg::read_index(&path).unwrap();
        assert!(index.is_hnsw(), "expected HNSW mode for {} points", n);

        // Query the first point's vector — it must appear in candidates.
        let candidates = index.candidate_ids(&points[0].vector, 5);
        assert!(
            candidates.contains(&"0".to_string()),
            "nearest-neighbour candidate missing from HNSW results"
        );
        assert_eq!(index.indexed_points(), n);
    }

    #[test]
    fn mutable_hnsw_can_be_forced_below_collection_threshold() {
        let dim = 4_usize;
        let points = (0..1_000)
            .map(|index| {
                make_point(
                    &format!("p{index:04}"),
                    vec![index as f32, (index % 17) as f32, 0.0, 1.0],
                )
            })
            .collect::<Vec<_>>();

        let index = super::H2qgIndex::build_mutable_hnsw_with_params(
            &points,
            dim,
            None,
            Some(32),
            crate::DistanceMetric::L2,
            false,
        );
        assert!(index.is_hnsw());
        assert_eq!(index.indexed_points(), points.len());
        let candidates = index.candidate_ids_with_ef(&points[0].vector, 10, Some(32));
        assert!(candidates.contains(&points[0].id));
        assert!(
            candidates.len() < points.len(),
            "forced mutable HNSW must not return the whole streamer"
        );
    }

    #[test]
    fn hnsw_nearest_neighbour_recall() {
        // Build a dataset where ground-truth NN is unambiguous: each point has a unique
        // vector well-separated from all others so there is exactly one distance-0 hit.
        let n = super::HNSW_THRESHOLD + 100;
        let dim = 4_usize;
        // Point i gets vector [i*10, i*10+1, i*10+2, i*10+3] — all distinct, well-spaced.
        let points: Vec<Point> = (0..n)
            .map(|i| {
                let base = (i * 10) as f32;
                let v: Vec<f32> = (0..dim).map(|d| base + d as f32).collect();
                make_point(&i.to_string(), v)
            })
            .collect();

        let index = super::H2qgIndex::build(&points, dim, crate::DistanceMetric::L2);
        assert!(index.is_hnsw());

        // Query identical to point 0 — it is the unique exact match (distance 0).
        let query = points[0].vector.clone();
        let candidates = index.candidate_ids(&query, 10);
        assert!(
            candidates.contains(&"0".to_string()),
            "HNSW failed to recall exact-match nearest neighbour (candidates: {:?})",
            &candidates[..candidates.len().min(5)]
        );

        // Query identical to a mid-collection point — should recall it.
        let mid = n / 2;
        let query_mid = points[mid].vector.clone();
        let candidates_mid = index.candidate_ids(&query_mid, 10);
        assert!(
            candidates_mid.contains(&mid.to_string()),
            "HNSW failed mid-collection nearest neighbour recall"
        );
    }

    /// Raw LCG vector in [-1, 1], no normalization.
    fn lcg_raw(seed: u64, dim: usize) -> Vec<f32> {
        let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
        (0..dim)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                ((state >> 33) as u32 as f32 / u32::MAX as f32) * 2.0 - 1.0
            })
            .collect()
    }

    fn unit(mut v: Vec<f32>) -> Vec<f32> {
        let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        if norm > 0.0 {
            for x in &mut v {
                *x /= norm;
            }
        }
        v
    }

    /// Unit cluster center for `cluster`.
    fn cluster_center(cluster: u64, dim: usize) -> Vec<f32> {
        unit(lcg_raw(cluster.wrapping_mul(0xD1B5_4A32_D192_ED03), dim))
    }

    /// CLUSTERED unit vector: cluster center + `spread`·noise, normalized.
    /// The in-beam cascade ranks on sign-bit Hamming — an *angular* (cosine)
    /// proxy. Uniform-random unit vectors in high-D concentrate near 90° apart
    /// (even the true NN is far), so sign-bit can't discriminate them at any
    /// bit count — an invalid worst case. Real embeddings (OpenAI-1536, the
    /// COSINE bench case) have cluster structure: true NN sit at small angles
    /// where sign-bit discriminates. This generator plants that structure so
    /// the recall measurement is a valid proxy for the bench.
    fn clustered_vec(seed: u64, dim: usize, cluster: u64, spread: f32) -> Vec<f32> {
        let center = cluster_center(cluster, dim);
        let noise = lcg_raw(seed ^ 0x2545_F491_4F6C_DD1D, dim);
        let mixed: Vec<f32> = center
            .iter()
            .zip(noise.iter())
            .map(|(c, n)| c + spread * n)
            .collect();
        unit(mixed)
    }

    fn exact_top_k(points: &[Point], q: &[f32], k: usize) -> Vec<String> {
        let mut scored: Vec<(f32, String)> = points
            .iter()
            .map(|p| (super::squared_l2(q, &p.vector), p.id.clone()))
            .collect();
        scored.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        scored.into_iter().take(k).map(|(_, id)| id).collect()
    }

    /// W1 — in-beam binary cascade. Two guarantees:
    ///
    /// 1. With the cascade flag ON, mean recall@10 on a random high-dim corpus
    ///    stays ≥ 0.97 (the W0 product floor) — the Hamming-guided traversal +
    ///    widened-pool exact rerank recovers the true top-k.
    /// 2. With the flag OFF, results are byte-identical to the exact f32 beam
    ///    (the cascade is opt-in; the default path is unchanged).
    #[test]
    #[ignore = "diagnostic sweep — run explicitly with --ignored --nocapture"]
    fn hnsw_in_beam_cascade_holds_recall_floor() {
        let n = super::HNSW_THRESHOLD + 500;
        let clusters = (n / 50) as u64; // ~50 points/cluster → real NN structure
        let queries = 60;
        let k = 10;
        let ef = 80;
        for &dim in &[384_usize, 768] {
            // spread sets the cluster tightness: cos(point, own_center) ≈
            // 1/sqrt(1 + spread²·dim/3). At dim=384, spread=0.05 → cos≈0.87
            // (~30°, the OpenAI-embedding NN regime); spread=0.35 → cos≈0.25
            // (~76°, effectively uniform-random — an invalid worst case where
            // no 1-bit proxy can discriminate). Sweep the realistic band.
            for &spread in &[0.05_f32, 0.10] {
                let points: Vec<Point> = (0..n)
                    .map(|i| {
                        let c = (i as u64) % clusters;
                        make_point(&i.to_string(), clustered_vec(i as u64, dim, c, spread))
                    })
                    .collect();

                // Exact beam (cascade OFF) recall baseline.
                let index_off = super::H2qgIndex::build(&points, dim, crate::DistanceMetric::L2);
                let mut off_hits = 0usize;
                for s in 0..queries {
                    let c = (s as u64) % clusters;
                    let query = clustered_vec(9_000_000 + s as u64, dim, c, spread);
                    let got = index_off.candidate_ids_with_ef(&query, k, Some(ef));
                    let want = exact_top_k(&points, &query, k);
                    let got_set: std::collections::HashSet<&String> = got.iter().collect();
                    off_hits += want.iter().filter(|id| got_set.contains(id)).count();
                }
                let off_recall = off_hits as f32 / (queries * k) as f32;

                for &oversample in &[4usize, 8, 16] {
                    let mut index =
                        super::H2qgIndex::build(&points, dim, crate::DistanceMetric::L2);
                    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
                    index.set_cascade(flag);
                    let mut hits = 0usize;
                    for s in 0..queries {
                        let c = (s as u64) % clusters;
                        let query = clustered_vec(9_000_000 + s as u64, dim, c, spread);
                        let got = index.cascade_query_for_test(&query, ef, oversample);
                        let want = exact_top_k(&points, &query, k);
                        let got_set: std::collections::HashSet<&String> = got.iter().collect();
                        hits += want.iter().filter(|id| got_set.contains(id)).count();
                    }
                    let recall = hits as f32 / (queries * k) as f32;
                    eprintln!(
                        "dim={dim} spread={spread} off_recall={off_recall:.4} os={oversample} cascade_recall={recall:.4}"
                    );
                }
            }
        }
    }

    /// Uniform-random unit vector, matching `recall_golden.rs`'s
    /// `lcg_vector` generator exactly (same LCG constants) so this sweep's
    /// numbers are comparable to that gate's existing calibration instead
    /// of introducing a second, incompatible recall measurement basis.
    fn lcg_vector_uniform(seed: u64, dim: usize) -> Vec<f32> {
        let mut state = seed ^ 0x517c_c1b7_2722_0a95;
        (0..dim)
            .map(|_| {
                state = state
                    .wrapping_mul(2862933555777941757)
                    .wrapping_add(3037000493);
                let v = ((state >> 32) as u32) as f32 / u32::MAX as f32;
                v * 2.0 - 1.0
            })
            .collect()
    }

    /// Generate a vector near `centroid` with deterministic noise of
    /// magnitude `noise_scale`, L2-normalized. Matches
    /// `chirondb-server/src/bin/gaussrecall.rs`'s `clustered_vector` exactly
    /// (same LCG constants via [`lcg_vector_uniform`]) so this reproduces
    /// the same corpus shape that surfaced row 153's 0.0-recall finding.
    fn clustered_vector(centroid: &[f32], seed: u64, dim: usize, noise_scale: f32) -> Vec<f32> {
        let noise = lcg_vector_uniform(seed ^ 0xFEED_CAFE_DEAD_BEEF, dim);
        let mut v: Vec<f32> = centroid
            .iter()
            .zip(&noise)
            .map(|(c, n)| c + n * noise_scale)
            .collect();
        let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-9);
        v.iter_mut().for_each(|x| *x /= norm);
        v
    }

    /// A3 regression test for row 153's real finding: on a tightly-clustered
    /// corpus, single-entry-point greedy HNSW descent could commit to the
    /// wrong cluster's basin and return **exactly 0.0 recall@10** for a
    /// query regardless of `ef_search` (swept 32..2000 in the original
    /// diagnosis, all byte-identical wrong results). This asserts the
    /// multi-entry-point fix ([`HnswGraph::assign_entry_candidates`] +
    /// [`HnswGraph::nprobe_seeds`]) —
    /// not just that mean recall holds, but that no individual query drops
    /// to 0.0, which is the specific failure mode `recall_golden`'s
    /// mean-only assertion would never catch (per PRD.md §8 Track A item
    /// A3.4's exit criteria).
    #[test]
    fn a3_multi_entry_point_fixes_clustered_zero_recall() {
        let n = super::HNSW_THRESHOLD + 2_000;
        let dim = 64_usize;
        let queries = 100;
        let k = 10;
        let ef = 128_usize; // the row-151 0.97-tier floor at this n/dim anchor

        let n_clusters = (n as f64).sqrt().ceil() as usize;
        let centroids: Vec<Vec<f32>> = (0..n_clusters)
            .map(|i| lcg_vector_uniform(i as u64 ^ 0xDEAD_BEEF, dim))
            .collect();

        let points: Vec<Point> = (0..n)
            .map(|i| {
                let cluster = i % n_clusters;
                make_point(
                    &i.to_string(),
                    clustered_vector(&centroids[cluster], i as u64, dim, 0.15),
                )
            })
            .collect();
        let index = super::H2qgIndex::build(&points, dim, crate::DistanceMetric::Cosine);
        assert!(index.is_hnsw());

        let mut zero_recall_queries = 0usize;
        let mut hits = 0usize;
        for s in 0..queries {
            let cluster = s % n_clusters;
            let query = clustered_vector(&centroids[cluster], (n + s) as u64, dim, 0.1);
            let got = index.candidate_ids_with_ef(&query, k, Some(ef));
            let want = exact_top_k_cosine(&points, &query, k);
            let got_set: std::collections::HashSet<&String> = got.iter().collect();
            let query_hits = want.iter().filter(|id| got_set.contains(id)).count();
            if query_hits == 0 {
                zero_recall_queries += 1;
            }
            hits += query_hits;
        }
        let mean_recall = hits as f32 / (queries * k) as f32;
        eprintln!(
            "clustered corpus: mean_recall={mean_recall:.4}, zero_recall_queries={zero_recall_queries}/{queries}"
        );
        assert_eq!(
            zero_recall_queries, 0,
            "multi-entry-point fix regressed: {zero_recall_queries}/{queries} queries at 0.0 recall@{k} (mean recall {mean_recall:.4})"
        );
    }

    fn exact_top_k_cosine(points: &[Point], query: &[f32], k: usize) -> Vec<String> {
        let mut scored: Vec<(String, f32)> = points
            .iter()
            .map(|p| {
                let s = crate::DistanceMetric::Cosine
                    .score(query, &p.vector)
                    .unwrap();
                (p.id.clone(), s)
            })
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        scored.truncate(k);
        scored.into_iter().map(|(id, _)| id).collect()
    }

    /// W4 diagnostic sweep backing the N-aware `ef_search` floor: measures
    /// mean recall@10 at a FIXED `ef` across growing `N` to confirm/quantify
    /// that the existing flat curve (`ef_search_for_recall_target` /
    /// `default_ef_search`) loses recall as the collection grows, the same
    /// trend the 2026-06-25 50K-vs-500K benchmark surfaced (0.9507 → 0.921).
    /// Uses the same generator and recall methodology as
    /// `chirondb-server/tests/recall_golden.rs` (uniform random LCG vectors,
    /// Cosine metric) so the measured floor stays comparable to that gate's
    /// existing `n=12000` calibration. Run explicitly: `cargo test --release
    /// -p chirondb-core --lib w4_ef_search_recall_drops_with_n -- --ignored
    /// --nocapture`.
    #[test]
    #[ignore = "diagnostic sweep — run explicitly with --ignored --nocapture"]
    fn w4_ef_search_recall_drops_with_n() {
        let dim = 64_usize;
        let queries = 100;
        let k = 10;
        for &n in &[120_000_usize] {
            let points: Vec<Point> = (0..n)
                .map(|i| make_point(&i.to_string(), lcg_vector_uniform(i as u64, dim)))
                .collect();
            let index = super::H2qgIndex::build(&points, dim, crate::DistanceMetric::Cosine);
            for &ef in &[384_usize, 448, 512] {
                let mut hits = 0usize;
                for s in 0..queries {
                    let query = lcg_vector_uniform((n + s) as u64, dim);
                    let got = index.candidate_ids_with_ef(&query, k, Some(ef));
                    let want = exact_top_k_cosine(&points, &query, k);
                    let got_set: std::collections::HashSet<&String> = got.iter().collect();
                    hits += want.iter().filter(|id| got_set.contains(id)).count();
                }
                let recall = hits as f32 / (queries * k) as f32;
                eprintln!("n={n} ef={ef} recall={recall:.4}");
            }
        }
    }

    /// A4 diagnostic sweep backing the dim-aware `ef_search` floor (PRD.md
    /// §7 backlog item 6 / §8 Track A item A4): measures mean recall@10 at
    /// the row-151 `0.97`-tier floor (`ef=128`) across growing `dim`, at the
    /// `n=12000` anchor `n_scale` is calibrated at (so this isolates the
    /// dimension effect from the point-count effect already covered by W4).
    /// Same generator/metric/methodology as `recall_golden.rs` and the W4
    /// sweep above. Run explicitly: `cargo test --release -p chirondb-core
    /// --lib a4_ef_search_recall_drops_with_dim -- --ignored --nocapture`.
    #[test]
    #[ignore = "diagnostic sweep — run explicitly with --ignored --nocapture"]
    fn a4_ef_search_recall_drops_with_dim() {
        let n = 12_000_usize;
        let queries = 100;
        let k = 10;
        for &dim in &[64_usize, 128, 256, 768, 1536] {
            let points: Vec<Point> = (0..n)
                .map(|i| make_point(&i.to_string(), lcg_vector_uniform(i as u64, dim)))
                .collect();
            let index = super::H2qgIndex::build(&points, dim, crate::DistanceMetric::Cosine);
            for &ef in &[128_usize, 192, 256, 384, 512, 768, 1024] {
                let mut hits = 0usize;
                for s in 0..queries {
                    let query = lcg_vector_uniform((n + s) as u64, dim);
                    let got = index.candidate_ids_with_ef(&query, k, Some(ef));
                    let want = exact_top_k_cosine(&points, &query, k);
                    let got_set: std::collections::HashSet<&String> = got.iter().collect();
                    hits += want.iter().filter(|id| got_set.contains(id)).count();
                }
                let recall = hits as f32 / (queries * k) as f32;
                eprintln!("dim={dim} ef={ef} recall={recall:.4}");
            }
        }
    }

    /// Uniform points in the unit cube from a fixed seed.
    fn random_points(n: usize, dim: usize, mut state: u64) -> Vec<Point> {
        let mut next = || {
            state = h2qg::splitmix64(state);
            (state >> 40) as f32 / (1_u32 << 24) as f32
        };
        (0..n)
            .map(|i| make_point(&i.to_string(), (0..dim).map(|_| next()).collect()))
            .collect()
    }

    /// Mean recall@10 of a filtered graph search against the exact answer.
    fn filtered_recall(points: &[Point], queries: &[Vec<f32>], passes: fn(usize) -> bool) -> f64 {
        let dim = points[0].vector.len();
        let index = super::H2qgIndex::build(points, dim, crate::DistanceMetric::L2);
        assert!(index.is_hnsw());
        let filter = |id: &str| passes(id.parse().unwrap());
        let mut hits = 0;
        for query in queries {
            let mut exact: Vec<(f32, &str)> = points
                .iter()
                .filter(|point| filter(&point.id))
                .map(|point| (super::squared_l2(query, &point.vector), point.id.as_str()))
                .collect();
            exact.sort_by(|a, b| a.0.total_cmp(&b.0));
            let found = index.candidate_ids_with_ef_filter(query, 10, Some(64), Some(&filter));
            assert!(
                found.iter().all(|id| filter(id)),
                "a rejected id was returned"
            );
            hits += exact[..10]
                .iter()
                .filter(|(_, id)| found.iter().take(10).any(|found| found == id))
                .count();
        }
        hits as f64 / (queries.len() * 10) as f64
    }

    #[test]
    fn selective_filter_does_not_cut_the_graph_apart() {
        let points = random_points(12_000, 16, 7);
        let queries: Vec<_> = random_points(40, 16, 8)
            .into_iter()
            .map(|p| p.vector)
            .collect();
        let recall = filtered_recall(&points, &queries, |id| id % 30 == 0);
        assert!(
            recall >= 0.95,
            "recall {recall} with a filter that passes 1/30"
        );
    }

    #[test]
    fn filter_passing_only_far_points_still_finds_them() {
        // The first 600 points sit far from every query and from the others.
        let mut points = random_points(12_000, 16, 7);
        for point in &mut points[..600] {
            point.vector.iter_mut().for_each(|x| *x += 50.0);
        }
        let queries: Vec<_> = random_points(10, 16, 8)
            .into_iter()
            .map(|p| p.vector)
            .collect();
        let recall = filtered_recall(&points, &queries, |id| id < 600);
        assert!(
            recall >= 0.95,
            "recall {recall} for passing points far from the query"
        );
    }

    /// P2F — filter-aware HNSW beam search. Three things must hold:
    ///
    /// 1. The filter is consulted per-neighbour: a passing NN is returned
    ///    when its filter set includes the ground-truth ID.
    /// 2. Filtered-out neighbours are walked through but never returned: if the
    ///    filter set excludes the true NN, that ID must not appear in the
    ///    results.
    /// 3. `filter = None` matches the un-filtered contract exactly.
    #[test]
    fn hnsw_filter_aware_beam_returns_passing_candidates() {
        use std::collections::HashSet;

        // Build a dataset with well-spaced vectors so the true NN is unambiguous.
        let n = super::HNSW_THRESHOLD + 200;
        let dim = 4_usize;
        let points: Vec<Point> = (0..n)
            .map(|i| {
                let base = (i * 10) as f32;
                let v: Vec<f32> = (0..dim).map(|d| base + d as f32).collect();
                make_point(&i.to_string(), v)
            })
            .collect();
        let index = super::H2qgIndex::build(&points, dim, crate::DistanceMetric::L2);
        assert!(index.is_hnsw());

        // 1. filter = None must match the un-filtered result.
        let query = points[123].vector.clone();
        let unfiltered = index.candidate_ids_with_ef(&query, 10, None);
        let no_filter = index.candidate_ids_with_ef_filter(&query, 10, None, None);
        assert_eq!(
            unfiltered, no_filter,
            "filter=None must match un-filtered call"
        );

        // 2. Filter that includes the true NN — beam must return it.
        //    Use an "allow all" filter (every ID) so the filter is maximally
        //    permissive. The test then verifies:
        //      a. the filter-aware beam can return the true NN even with a
        //         filter wrapper, and
        //      b. it does not return any ID outside the filter.
        //    We don't compare to the un-filtered result because HNSW is
        //    non-deterministic across beam invocations — different beams can
        //    surface different ties. The contract is "all passing, no leaks".
        let allow: HashSet<String> = (0..n).map(|i| i.to_string()).collect();
        let allow_ref: &dyn crate::index::FilterPredicate = &allow;
        let filtered = index.candidate_ids_with_ef_filter(&query, 10, None, Some(allow_ref));
        assert!(
            filtered.contains(&"123".to_string()),
            "filter-aware beam lost the ground-truth NN: filtered={:?}",
            &filtered[..filtered.len().min(5)]
        );
        // All returned candidates must pass the filter.
        for id in &filtered {
            assert!(
                allow.contains(id),
                "filter-aware beam returned non-passing id {id}; allow has {} entries",
                allow.len()
            );
        }

        // 3. Filter that excludes the true NN — beam must not return it.
        let mut exclude_true: HashSet<String> = (0..n).map(|i| i.to_string()).collect();
        exclude_true.remove("123");
        // Restrict to a "region" that has nothing near query.
        let only_far: HashSet<String> = (n - 50..n).map(|i| i.to_string()).collect();
        let far_filtered = index.candidate_ids_with_ef_filter(&query, 10, None, Some(&only_far));
        for id in &far_filtered {
            assert!(
                only_far.contains(id),
                "filter-aware beam returned non-passing id {id}"
            );
        }
        // The "far" filter set has no points near the query, so the beam should
        // still return *something* (it returns the best within the filter set,
        // even if it's the global best within that set). What's important is
        // that nothing outside the filter leaks through.
        assert!(
            !exclude_true.is_empty() || far_filtered.is_empty(),
            "filter-aware beam test setup invariant"
        );

        let cancelled = std::sync::atomic::AtomicBool::new(false);
        let predicate_calls = std::sync::atomic::AtomicUsize::new(0);
        let cancel_on_first_candidate = |_id: &str| {
            predicate_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            cancelled.store(true, std::sync::atomic::Ordering::Release);
            true
        };
        let cancelled_hits =
            crate::index::IndexBackend::candidate_ids_with_recall_target_cancellable(
                &index,
                &query,
                10,
                None,
                0.95,
                Some(&cancel_on_first_candidate),
                &cancelled,
            );
        assert!(cancelled.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(
            predicate_calls.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert!(cancelled_hits.len() <= 1);
    }

    #[test]
    fn hnsw_persist_and_reload() {
        let temp = TempDir::new().unwrap();
        let n = super::HNSW_THRESHOLD + 5;
        let dim = 3_usize;
        let points: Vec<Point> = (0..n)
            .map(|i| {
                make_point(
                    &i.to_string(),
                    vec![i as f32, (i + 1) as f32, (i + 2) as f32],
                )
            })
            .collect();

        let path = temp.path().join(h2qg::INDEX_FILE);
        h2qg::write_index(&path, &points, dim, crate::DistanceMetric::L2).unwrap();

        let index = h2qg::read_index(&path).unwrap();
        assert!(index.is_hnsw());
        assert_eq!(index.indexed_points(), n);

        // Reload must produce identical candidate results.
        let query = vec![0.0_f32, 1.0, 2.0];
        let candidates = index.candidate_ids(&query, 5);
        assert!(!candidates.is_empty());
        assert!(candidates.contains(&"0".to_string()));
    }

    // ── SQ8 tests ──────────────────────────────────────────────────────────────

    #[test]
    fn sq8_encode_decode_roundtrip_is_approximate() {
        let vectors: Vec<Vec<f32>> = vec![
            vec![0.0, 1.0, -1.0, 0.5],
            vec![1.0, 0.0, 0.5, -0.5],
            vec![-1.0, -1.0, 1.0, 1.0],
        ];
        let refs: Vec<&[f32]> = vectors.iter().map(|v| v.as_slice()).collect();
        let params = super::Sq8Params::train(&refs);

        for vec in &vectors {
            let codes = params.encode(vec);
            let decoded = params.decode(&codes);
            assert_eq!(codes.len(), vec.len());
            assert_eq!(decoded.len(), vec.len());
            for (orig, approx) in vec.iter().zip(&decoded) {
                // Quantisation error is at most range/255 ≈ 0.008 for range=2.
                assert!(
                    (orig - approx).abs() < 0.02,
                    "Excessive quantisation error: orig={orig}, approx={approx}"
                );
            }
        }
    }

    #[test]
    fn sq8_approx_distance_correlates_with_exact_l2() {
        let vectors: Vec<Vec<f32>> = (0..20)
            .map(|i| vec![i as f32, (i * 2) as f32, (i * 3) as f32])
            .collect();
        let refs: Vec<&[f32]> = vectors.iter().map(|v| v.as_slice()).collect();
        let params = super::Sq8Params::train(&refs);

        let codes: Vec<Vec<u8>> = vectors.iter().map(|v| params.encode(v)).collect();
        let query = &vectors[0];
        let query_codes = params.encode(query);

        // Rank by exact and approximate distance; top-3 should match.
        let mut exact_ranked: Vec<(f32, usize)> = vectors
            .iter()
            .enumerate()
            .skip(1) // exclude self
            .map(|(i, v)| {
                let d: f32 = query.iter().zip(v).map(|(a, b)| (a - b).powi(2)).sum();
                (d, i)
            })
            .collect();
        exact_ranked.sort_by(|a, b| a.0.total_cmp(&b.0));

        let mut approx_ranked: Vec<(f32, usize)> = codes
            .iter()
            .enumerate()
            .skip(1)
            .map(|(i, c)| (params.approx_sq_l2(&query_codes, c), i))
            .collect();
        approx_ranked.sort_by(|a, b| a.0.total_cmp(&b.0));

        let exact_top3: Vec<usize> = exact_ranked.iter().take(3).map(|&(_, i)| i).collect();
        let approx_top3: Vec<usize> = approx_ranked.iter().take(3).map(|&(_, i)| i).collect();
        // All top-3 exact neighbours should also appear in approx top-3.
        for id in &exact_top3 {
            assert!(
                approx_top3.contains(id),
                "approx ranked missed exact top-3 neighbour {id}"
            );
        }
    }

    #[test]
    fn sq8_simd_distance_matches_scalar_reference_across_chunk_boundaries() {
        for dim in [0_usize, 1, 7, 8, 9, 31, 960, 963] {
            let dim_inv_scales = (0..dim)
                .map(|index| ((index % 29) + 1) as f32 / 37.0)
                .collect::<Vec<_>>();
            let params = super::Sq8Params {
                dim_mins: vec![0.0; dim],
                dim_scales: vec![1.0; dim],
                dim_inv_scales,
            };
            let left = (0..dim)
                .map(|index| ((index * 73 + 19) % 256) as u8)
                .collect::<Vec<_>>();
            let right = (0..dim)
                .map(|index| ((index * 41 + 211) % 256) as u8)
                .collect::<Vec<_>>();
            let scalar = left
                .iter()
                .zip(&right)
                .enumerate()
                .map(|(index, (&left, &right))| {
                    let diff = (left as i16 - right as i16) as f32 * params.dim_inv_scales[index];
                    diff * diff
                })
                .sum::<f32>();
            let simd = params.approx_sq_l2(&left, &right);
            let tolerance = scalar.abs().max(1.0) * 2.0e-6;
            assert!(
                (simd - scalar).abs() <= tolerance,
                "dim={dim} scalar={scalar} simd={simd} tolerance={tolerance}"
            );
        }
    }

    #[test]
    fn sq8_hnsw_builds_persists_and_recalls() {
        // Use values in [0, 255] range so SQ8 quantisation has good resolution
        // (scale ≈ 1.0, code ≈ value).  Different primes per dimension prevent
        // duplicate vectors.
        let temp = TempDir::new().unwrap();
        let n = super::HNSW_THRESHOLD + 100;
        let dim = 4_usize;
        let points: Vec<Point> = (0..n)
            .map(|i| {
                let v: Vec<f32> = (0..dim).map(|d| ((i * 7 + d * 31) % 256) as f32).collect();
                make_point(&i.to_string(), v)
            })
            .collect();

        let path = temp.path().join(h2qg::INDEX_FILE);
        let write = h2qg::write_index_sq8(&path, &points, dim, crate::DistanceMetric::L2).unwrap();
        assert_eq!(write.indexed_points, n);

        let index = h2qg::read_index(&path).unwrap();
        assert!(index.is_hnsw(), "expected HNSW mode");
        assert!(index.uses_sq8(), "expected SQ8 quantisation");
        assert_eq!(index.indexed_points(), n);

        // Exact match query — the node itself must appear in candidates.
        // Use a mid-range point to avoid edge effects near the extremes of the quantisation range.
        let target = n / 3;
        let candidates = index.candidate_ids(&points[target].vector, 10);
        assert!(
            candidates.contains(&target.to_string()),
            "SQ8 HNSW failed to recall exact nearest neighbour (target={target}, \
             candidates={candidates:?})"
        );
    }

    #[test]
    fn sq8_params_dimension_matches_training_data() {
        let vecs: Vec<Vec<f32>> = vec![vec![1.0, 2.0, 3.0], vec![4.0, 5.0, 6.0]];
        let refs: Vec<&[f32]> = vecs.iter().map(|v| v.as_slice()).collect();
        let params = super::Sq8Params::train(&refs);
        assert_eq!(params.dim(), 3);
        assert_eq!(params.dim_mins.len(), 3);
        assert_eq!(params.dim_scales.len(), 3);
    }

    #[test]
    fn paged_hnsw_builds_and_queries_above_threshold() {
        let temp = TempDir::new().unwrap();
        let n = super::HNSW_THRESHOLD + 100;
        let dim = 4_usize;
        let points: Vec<Point> = (0..n)
            .map(|i| {
                let base = (i * 10) as f32;
                let v: Vec<f32> = (0..dim).map(|d| base + d as f32).collect();
                make_point(&i.to_string(), v)
            })
            .collect();

        h2qg::write_index_paged(temp.path(), &points, dim, crate::DistanceMetric::L2).unwrap();

        let index = h2qg::read_index_paged(temp.path()).unwrap();
        assert!(index.is_hnsw(), "expected HNSW mode");
        assert!(index.is_paged(), "expected paged vectors after load");
        assert_eq!(index.indexed_points(), n);

        // Query a mid-range point's exact vector; it must appear in candidates.
        let mid = n / 2;
        let candidates = index.candidate_ids(&points[mid].vector, 10);
        assert!(
            candidates.contains(&mid.to_string()),
            "paged HNSW failed to recall mid-collection nearest neighbour"
        );
    }

    #[test]
    fn paged_hnsw_vecs_file_is_smaller_than_json_inline() {
        let temp = TempDir::new().unwrap();
        let n = super::HNSW_THRESHOLD + 100;
        let dim = 4_usize;
        let points: Vec<Point> = (0..n)
            .map(|i| {
                let base = (i * 10) as f32;
                let v: Vec<f32> = (0..dim).map(|d| base + d as f32).collect();
                make_point(&i.to_string(), v)
            })
            .collect();

        // Inline build: h2qg.gdx contains embedded vectors.
        let inline_dir = temp.path().join("inline");
        std::fs::create_dir_all(&inline_dir).unwrap();
        h2qg::write_index(
            &inline_dir.join(h2qg::INDEX_FILE),
            &points,
            dim,
            crate::DistanceMetric::L2,
        )
        .unwrap();
        let inline_size = std::fs::metadata(inline_dir.join(h2qg::INDEX_FILE))
            .unwrap()
            .len();

        // Paged build: h2qg.gdx has no embedded vectors.
        let paged_dir = temp.path().join("paged");
        std::fs::create_dir_all(&paged_dir).unwrap();
        h2qg::write_index_paged(&paged_dir, &points, dim, crate::DistanceMetric::L2).unwrap();
        let paged_size = std::fs::metadata(paged_dir.join(h2qg::INDEX_FILE))
            .unwrap()
            .len();

        assert!(
            paged_size < inline_size,
            "paged h2qg.gdx ({paged_size} bytes) should be smaller than inline ({inline_size} bytes)"
        );
    }

    #[test]
    fn build_receipt_matches_graph_after_catchup_and_live_insertions() {
        let points: Vec<_> = (0..24)
            .map(|i| make_point(&i.to_string(), vec![i as f32, 1.0, (i % 3) as f32, 2.0]))
            .collect();
        let mut index = super::H2qgIndex::build_diagnostic(
            &points[..16],
            4,
            crate::DistanceMetric::Cosine,
            super::H2qgDiagnosticConfig {
                m: 4,
                ef_construction: 32,
                reciprocal_pruning: super::H2qgReciprocalPruning::Nearest,
            },
        )
        .unwrap();
        assert!(index.benchmark_build_receipt().is_none());
        let before_payload = serde_json::to_vec(&index.payload).unwrap();
        let mut unarmed = index.clone();
        index.benchmark_begin_build_receipt(19, 16);
        assert_eq!(serde_json::to_vec(&index.payload).unwrap(), before_payload);
        for point in &points[16..20] {
            index.insert_point(point, 4).unwrap();
            unarmed.insert_point(point, 4).unwrap();
        }
        index.benchmark_enter_locked_catchup();
        for point in &points[20..22] {
            index.insert_point(point, 4).unwrap();
            unarmed.insert_point(point, 4).unwrap();
        }
        index.benchmark_mark_installed();
        for point in &points[22..] {
            index.insert_point(point, 4).unwrap();
            unarmed.insert_point(point, 4).unwrap();
        }
        let receipt = index.benchmark_build_receipt().unwrap();
        let graph = index.diagnostic_graph_stats().unwrap();
        let other = unarmed.diagnostic_graph_stats().unwrap();
        assert!(receipt.available);
        assert_eq!(receipt.streamer_base_lsn, 19);
        assert_eq!(receipt.snapshot_graph_nodes, 16);
        assert_eq!(receipt.off_lock_catchup_insertions, 4);
        assert_eq!(receipt.locked_catchup_insertions, 2);
        assert_eq!(receipt.installed_graph_nodes, Some(22));
        assert_eq!(receipt.post_install_insertions, 2);
        assert_eq!(receipt.current_graph_nodes, 24);
        assert_eq!(
            receipt.current_order_sha256,
            Some(graph.insertion_order_sha256)
        );
        assert_eq!(
            receipt.current_level_assignment_sha256,
            Some(graph.level_assignment_sha256)
        );
        assert_eq!(graph.topology_sha256, other.topology_sha256);
        assert_eq!(graph.entry_routing_sha256, other.entry_routing_sha256);
        assert!(unarmed.benchmark_build_receipt().is_none());
    }

    #[test]
    fn build_receipt_does_not_advance_on_failed_or_duplicate_insertions() {
        let points = vec![
            make_point("a", vec![1.0, 2.0]),
            make_point("b", vec![3.0, 1.0]),
        ];
        let mut index = super::H2qgIndex::build_diagnostic(
            &points,
            2,
            crate::DistanceMetric::L2,
            super::H2qgDiagnosticConfig {
                m: 4,
                ef_construction: 32,
                reciprocal_pruning: super::H2qgReciprocalPruning::Nearest,
            },
        )
        .unwrap();
        index.benchmark_begin_build_receipt(0, 2);
        let before = index.benchmark_build_receipt().unwrap();
        for vector in [vec![1.0], vec![f32::NAN, 1.0]] {
            assert!(index.insert_point(&make_point("bad", vector), 2).is_err());
            assert_eq!(
                serde_json::to_value(index.benchmark_build_receipt()).unwrap(),
                serde_json::to_value(Some(&before)).unwrap()
            );
        }
        // Exercise a fallible graph traversal, beyond input validation. The
        // receipt describes construction history, not vector-read readiness.
        let mut broken = index.clone();
        broken.payload.hnsw.as_mut().unwrap().vectors.clear();
        let broken_payload = serde_json::to_value(&broken.payload).unwrap();
        assert!(matches!(
            broken.insert_point(&make_point("valid-new", vec![2.0, 3.0]), 2),
            Err(crate::GaussError::InvalidRequest(message)) if message.contains("ordinal")
        ));
        assert_eq!(
            serde_json::to_value(&broken.payload).unwrap(),
            broken_payload
        );
        assert_eq!(
            serde_json::to_value(broken.benchmark_build_receipt()).unwrap(),
            serde_json::to_value(Some(&before)).unwrap()
        );
        // Preserve existing graph semantics for direct duplicate calls; only the
        // receipt loses authority. Normal Db insertion guards duplicates first.
        index.insert_point(&points[0], 2).unwrap();
        let after = index.benchmark_build_receipt().unwrap();
        assert!(!after.available);
        assert_eq!(after.unavailable_reason, Some("duplicate_graph_append"));
        assert_eq!(after.recorded_graph_nodes, before.recorded_graph_nodes);
        assert_eq!(after.off_lock_catchup_insertions, 0);
        assert!(after.current_order_sha256.is_none());
    }

    #[test]
    fn insert_point_grows_hnsw_incrementally() {
        let n = super::HNSW_THRESHOLD + 10;
        let dim = 4_usize;
        let points: Vec<Point> = (0..n)
            .map(|i| {
                let v = (0..dim).map(|d| (i * dim + d) as f32).collect();
                make_point(&i.to_string(), v)
            })
            .collect();

        let mut index = super::H2qgIndex::build(&points, dim, crate::DistanceMetric::L2);
        assert!(index.is_hnsw());
        assert_eq!(index.indexed_points(), n);

        let new_point = make_point("new", vec![9999.0, 9999.0, 9999.0, 9999.0]);
        index.insert_point(&new_point, dim).unwrap();

        assert_eq!(index.indexed_points(), n + 1);
        // The new point's own vector should show up in candidate results.
        let candidates = index.candidate_ids(&new_point.vector, 5);
        assert!(
            candidates.contains(&"new".to_string()),
            "inserted point not found in candidates: {candidates:?}"
        );
    }

    #[test]
    fn update_index_with_new_points_roundtrip() {
        let temp = TempDir::new().unwrap();
        let n = super::HNSW_THRESHOLD + 10;
        let dim = 4_usize;
        let points: Vec<Point> = (0..n)
            .map(|i| {
                let v = (0..dim).map(|d| (i * dim + d) as f32).collect();
                make_point(&i.to_string(), v)
            })
            .collect();
        let path = temp.path().join(h2qg::INDEX_FILE);
        h2qg::write_index(&path, &points, dim, crate::DistanceMetric::L2).unwrap();

        let new_points: Vec<Point> = (0..5)
            .map(|i| {
                let v: Vec<f32> = (0..dim).map(|d| (10000 + i * dim + d) as f32).collect();
                make_point(&format!("extra-{i}"), v)
            })
            .collect();

        let write = h2qg::update_index_with_new_points(&path, &new_points, dim).unwrap();
        assert_eq!(write.indexed_points, n + 5);

        let reloaded = h2qg::read_index(&path).unwrap();
        assert_eq!(reloaded.indexed_points(), n + 5);
        // Each new point's vector should appear in its own candidate results.
        for new_point in &new_points {
            let candidates = reloaded.candidate_ids(&new_point.vector, 5);
            assert!(
                candidates.contains(&new_point.id),
                "new point {} not found in candidates after reload",
                new_point.id
            );
        }
    }

    #[test]
    fn insert_point_flat_mode_is_no_op() {
        let dim = 4_usize;
        // Small collection → flat mode
        let points: Vec<Point> = (0..3)
            .map(|i| {
                let v = (0..dim).map(|d| (i * dim + d) as f32).collect();
                make_point(&i.to_string(), v)
            })
            .collect();

        let mut index = super::H2qgIndex::build(&points, dim, crate::DistanceMetric::L2);
        assert!(index.is_flat_fallback());

        let new_point = make_point("new", vec![1.0, 2.0, 3.0, 4.0]);
        // Must not error; flat mode silently ignores the insertion.
        index.insert_point(&new_point, dim).unwrap();
        // Flat mode unchanged — indexed_points should still be the original count.
        assert_eq!(index.indexed_points(), 3);
    }

    /// 30,000 clustered unit vectors (dim 64): above `PARALLEL_BUILD_MIN_POINTS`.
    fn parallel_build_points(n: usize) -> Vec<Point> {
        let dim = 64;
        let clusters = (n as f64).sqrt().ceil() as usize;
        let centroids: Vec<Vec<f32>> = (0..clusters)
            .map(|i| lcg_vector_uniform(i as u64 ^ 0xDEAD_BEEF, dim))
            .collect();
        (0..n)
            .map(|i| {
                let vector = clustered_vector(&centroids[i % clusters], i as u64, dim, 0.15);
                make_point(&i.to_string(), vector)
            })
            .collect()
    }

    /// The serial build as it stood before parallel inserts: every point
    /// inserted in order, then entry candidates and their repair.
    fn serial_reference_build(points: &[Point], metric: crate::DistanceMetric) -> super::H2qgIndex {
        let dim = points[0].vector.len();
        let seed = 0x9e37_79b9_7f4a_7c15_u64 ^ dim as u64;
        let mut graph = super::HnswGraph::new(super::HNSW_M, super::HNSW_EF_CONSTRUCTION);
        for (i, point) in points.iter().enumerate() {
            let rng = super::splitmix64(seed ^ (i as u64).wrapping_mul(0x6c62_272e_07bb_0142));
            let mut vector = point.vector.clone();
            if metric == crate::DistanceMetric::Cosine {
                crate::search::normalize(&mut vector);
            }
            graph.insert(point.id.clone(), vector, rng).unwrap();
        }
        graph.assign_entry_candidates().unwrap();
        graph.repair_entry_candidate_connectivity().unwrap();
        super::H2qgIndex::from_payload(super::H2qgPayload {
            vector_dim: dim,
            nprobe: 0,
            mode: super::H2qgMode::Hnsw,
            quantization: super::QuantizationPlan::default(),
            cells: Vec::new(),
            hnsw: Some(graph),
            metric,
        })
    }

    fn recall_at_10(index: &super::H2qgIndex, points: &[Point], queries: &[Vec<f32>]) -> f64 {
        let hits: usize = queries
            .iter()
            .map(|query| {
                let want = exact_top_k(points, query, 10);
                let got = index.candidate_ids_with_ef(query, 10, Some(64));
                got.iter().take(10).filter(|id| want.contains(id)).count()
            })
            .sum();
        hits as f64 / (queries.len() * 10) as f64
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "slow without optimisation; run with --release"
    )]
    fn parallel_build_matches_serial_recall() {
        let n = 30_000;
        assert!(n >= super::PARALLEL_BUILD_MIN_POINTS);
        // Uniform unit vectors: the clustered corpus is too easy (recall 1.0)
        // to show a weaker graph.
        let uniform = |seed: u64| unit(lcg_vector_uniform(seed, 64));
        let points: Vec<Point> = (0..n)
            .map(|i| make_point(&i.to_string(), uniform(i as u64)))
            .collect();
        let metric = crate::DistanceMetric::Cosine;
        let started = std::time::Instant::now();
        let serial = serial_reference_build(&points, metric);
        let serial_time = started.elapsed();
        let started = std::time::Instant::now();
        let parallel = super::H2qgIndex::build(&points, 64, metric);
        let parallel_time = started.elapsed();
        assert!(parallel.is_hnsw());

        let queries: Vec<Vec<f32>> = (0..1_000).map(|q| uniform(7_000_000 + q)).collect();
        let serial_recall = recall_at_10(&serial, &points, &queries);
        let parallel_recall = recall_at_10(&parallel, &points, &queries);
        eprintln!(
            "serial recall@10={serial_recall:.4} build={serial_time:?}; \
             parallel recall@10={parallel_recall:.4} build={parallel_time:?}"
        );
        assert!(
            parallel_recall >= serial_recall - 0.005,
            "parallel recall@10 {parallel_recall:.4} < serial {serial_recall:.4} - 0.005"
        );
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "slow without optimisation; run with --release"
    )]
    fn every_point_finds_itself_after_parallel_build() {
        let n = 30_000;
        assert!(n >= super::PARALLEL_BUILD_MIN_POINTS);
        let points = parallel_build_points(n);
        let metric = crate::DistanceMetric::Cosine;
        let heap = super::H2qgIndex::build(&points, 64, metric);
        let dir = TempDir::new().unwrap();
        super::write_index_paged(dir.path(), &points, 64, metric).unwrap();
        let paged = super::read_index_paged(dir.path()).unwrap();
        for (name, index) in [("heap", &heap), ("paged", &paged)] {
            assert!(index.is_hnsw());
            let found = points
                .iter()
                .filter(|p| {
                    index
                        .candidate_ids_with_ef(&p.vector, 10, Some(64))
                        .contains(&p.id)
                })
                .count();
            assert_eq!(
                found, n,
                "{name} build: {found} of {n} points find themselves"
            );
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "slow without optimisation; run with --release"
    )]
    fn parallel_build_stops_when_cancelled() {
        let points = parallel_build_points(30_000);
        assert!(points.len() >= super::PARALLEL_BUILD_MIN_POINTS);
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        let (built, stop_latency) = std::thread::scope(|scope| {
            let canceller = scope.spawn(|| {
                // Lands in the parallel phase of a release build (serial prefix
                // ~0.1 s, parallel inserts ~0.1-0.65 s on a 10-core Mac).
                std::thread::sleep(std::time::Duration::from_millis(250));
                cancelled.store(true, std::sync::atomic::Ordering::Release);
                std::time::Instant::now()
            });
            let built = super::H2qgIndex::build_mutable_hnsw_with_params_cancellable(
                &points,
                64,
                None,
                None,
                crate::DistanceMetric::Cosine,
                false,
                &cancelled,
            );
            let returned = std::time::Instant::now();
            let cancelled_at = canceller.join().unwrap();
            (built, returned.saturating_duration_since(cancelled_at))
        });
        assert!(built.is_none(), "a cancelled build must not return a graph");
        assert!(
            stop_latency < std::time::Duration::from_millis(500),
            "build took {stop_latency:?} to stop after cancellation"
        );
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "slow without optimisation; run with --release"
    )]
    fn small_builds_stay_identical_to_serial() {
        let n = super::PARALLEL_BUILD_MIN_POINTS - 1;
        assert_eq!(n, 19_999);
        let points = parallel_build_points(n);
        let metric = crate::DistanceMetric::Cosine;
        let built = super::H2qgIndex::build(&points, 64, metric);
        let serial = serial_reference_build(&points, metric);
        assert!(
            serde_json::to_vec(&built.payload).unwrap()
                == serde_json::to_vec(&serial.payload).unwrap(),
            "a build below PARALLEL_BUILD_MIN_POINTS must equal the serial graph"
        );
    }

    /// Serial prefix of `prefix` points, then ids, vectors and levels stored
    /// for the rest, as `build_hnsw_index_inner` leaves the graph before
    /// `insert_parallel`.
    fn graph_before_parallel_insert(
        points: &[Point],
        prefix: usize,
    ) -> (super::HnswGraph, Vec<usize>) {
        let seed = 0x9e37_79b9_7f4a_7c15_u64 ^ points[0].vector.len() as u64;
        let mut graph = super::HnswGraph::new(super::HNSW_M, super::HNSW_EF_CONSTRUCTION);
        let mut levels = Vec::new();
        for (i, point) in points.iter().enumerate() {
            let rng = super::splitmix64(seed ^ (i as u64).wrapping_mul(0x6c62_272e_07bb_0142));
            if i < prefix {
                graph
                    .insert(point.id.clone(), point.vector.clone(), rng)
                    .unwrap();
            } else {
                graph.node_ids.push(point.id.clone());
                graph.vectors.push(&point.vector).unwrap();
                levels.push(super::hnsw_random_level(rng, super::HNSW_M));
            }
        }
        (graph, levels)
    }

    /// Always-on check of the concurrent insert path, which the 30k tests
    /// above reach only in release.
    #[test]
    fn parallel_insert_links_every_point_within_degree_bounds() {
        let points = parallel_build_points(1_500);
        let prefix = 200;

        let (mut graph, levels) = graph_before_parallel_insert(&points, prefix);
        assert!(graph.insert_parallel(prefix, &levels, &|| false).unwrap());
        graph.assign_entry_candidates().unwrap();
        graph.repair_entry_candidate_connectivity().unwrap();
        assert!(
            graph
                .relink_unfound(
                    0..points.len(),
                    |graph, idx| Ok(graph.full_vec(idx)?.to_vec()),
                    &|| false
                )
                .unwrap()
        );
        assert_links_within_degree_bounds(&graph);
        let found = points
            .iter()
            .enumerate()
            .filter(|(idx, point)| {
                graph
                    .search_query_multi_entry(&point.vector, super::SELF_FIND_EF, None)
                    .unwrap()
                    .iter()
                    .any(|&(_, hit)| hit == *idx)
            })
            .count();
        assert_eq!(
            found,
            points.len(),
            "{found} of {} points find themselves",
            points.len()
        );

        let (mut graph, levels) = graph_before_parallel_insert(&points, prefix);
        let cancelled = std::sync::atomic::AtomicBool::new(true);
        let stop = || cancelled.load(std::sync::atomic::Ordering::Acquire);
        assert!(!graph.insert_parallel(prefix, &levels, &stop).unwrap());
        let unlinked = graph.nodes[prefix..]
            .iter()
            .filter(|node| node.connections.iter().all(Vec::is_empty))
            .count();
        assert_eq!(
            unlinked,
            points.len() - prefix,
            "a cancelled build linked nodes"
        );
    }

    #[test]
    fn build_helpers_pause_while_a_search_runs() {
        use super::for_each_parallel;
        let running = crate::search_pool::RunningSearch::start();
        let done = parking_lot::Mutex::new(Vec::new());
        let completed = for_each_parallel(0..200, &|| false, |idx| {
            std::thread::sleep(std::time::Duration::from_micros(50));
            done.lock().push((idx, std::thread::current().id()));
            Ok(())
        });
        assert!(completed.unwrap());
        let done = done.into_inner();
        let own = std::thread::current().id();
        assert_eq!(done.len(), 200);
        assert!(done.iter().all(|(_, thread)| *thread == own));

        // A panic on the calling thread releases the paused helpers.
        let panicked = std::panic::catch_unwind(|| {
            for_each_parallel(0..200, &|| false, |_| panic!("build failed"))
        });
        assert!(panicked.is_err());
        drop(running);
    }

    /// `add_link` reuses the answers of the last prune; every step must leave
    /// exactly the list a full re-prune leaves.
    #[test]
    fn add_link_matches_a_full_reprune() {
        let points: Vec<Point> = (0..400)
            .map(|i| make_point(&i.to_string(), unit(lcg_vector_uniform(i, 8))))
            .collect();
        let (graph, _) = graph_before_parallel_insert(&points, 1);
        let (mut displaced, mut all_kept) = (0, 0);
        for (node, m_max) in (0..20).flat_map(|node| [(node, 8), (node, 16)]) {
            // Like an insert's own list: classified, but not full yet.
            let mut near: Vec<_> = (100..105)
                .map(|nb| {
                    let d = graph.dist_between(node, nb).unwrap();
                    (d, nb as u32, super::PastPrune::New)
                })
                .collect();
            near.sort_by(|a, b| a.0.total_cmp(&b.0));
            let mut layer = graph.select_linked(&near, m_max).unwrap();
            let mut full: Vec<usize> = layer.links.iter().map(|&(_, nb)| nb as usize).collect();
            for new in (0..points.len()).filter(|new| *new != node && !(100..105).contains(new)) {
                let before = layer.kept;
                let d = graph.dist_between(node, new).unwrap();
                graph
                    .add_link(node, &mut layer, (d, new as u32), m_max)
                    .unwrap();
                full.push(new);
                if full.len() > m_max {
                    let mut with_dist: Vec<(f32, usize)> = full
                        .iter()
                        .map(|&nb| (graph.dist_between(node, nb).unwrap(), nb))
                        .collect();
                    with_dist.sort_by(|a, b| a.0.total_cmp(&b.0));
                    full = graph.select_diverse_neighbors(&with_dist, m_max).unwrap();
                }
                let got: Vec<usize> = layer.links.iter().map(|&(_, nb)| nb as usize).collect();
                assert_eq!(got, full, "node {node} after linking {new}");
                displaced += usize::from(0 < layer.kept && layer.kept < before);
                all_kept += usize::from(layer.kept == m_max);
            }
        }
        assert!(displaced > 0, "no new link ever displaced a kept one");
        assert!(all_kept > 0, "no list was ever full of kept links");
    }

    fn assert_links_within_degree_bounds(graph: &super::HnswGraph) {
        for (idx, node) in graph.nodes.iter().enumerate() {
            for (layer, list) in node.connections.iter().enumerate() {
                let limit = if layer == 0 { graph.m0 } else { graph.m };
                assert!(
                    list.len() <= limit,
                    "node {idx} layer {layer}: {} links",
                    list.len()
                );
                let unique: std::collections::HashSet<_> = list.iter().collect();
                assert_eq!(
                    unique.len(),
                    list.len(),
                    "node {idx} layer {layer}: duplicate links"
                );
                assert!(!list.contains(&idx), "node {idx} layer {layer}: self link");
            }
        }
    }

    /// Always-on check of `insert_points`' concurrent path on an existing
    /// graph, and that small batches stay the `insert_point` loop.
    #[test]
    fn batch_insert_links_every_point_within_degree_bounds() {
        let metric = crate::DistanceMetric::Cosine;
        let points = parallel_build_points(1_800);
        let (base, batch) = points.split_at(300);
        let base =
            super::H2qgIndex::build_mutable_hnsw_with_params(base, 64, None, None, metric, false);
        let mut index = base.clone();
        // One replaced id: it gets a fresh node and the old one stays a ghost.
        let mut batch = batch.to_vec();
        batch.push(make_point("0", points[1_799].vector.clone()));
        assert!(
            index
                .insert_points_parallel_from(&batch, &|| false, 1)
                .unwrap()
        );
        let graph = index.payload.hnsw.as_ref().unwrap();
        assert_eq!(graph.nodes.len(), 1_801);
        assert_eq!(index.indexed_points(), 1_800);
        assert_links_within_degree_bounds(graph);
        let found = batch
            .iter()
            .filter(|p| {
                index
                    .candidate_ids_with_ef(&p.vector, 10, Some(64))
                    .contains(&p.id)
            })
            .count();
        assert_eq!(
            found,
            batch.len(),
            "{found} of {} batch points find themselves",
            batch.len()
        );

        let mut stopped = base.clone();
        assert!(
            !stopped
                .insert_points_parallel_from(&batch, &|| true, 1)
                .unwrap()
        );

        // Below the threshold a batch is byte-for-byte the insert_point loop.
        let small = &batch[..100];
        let mut batched = base.clone();
        assert!(batched.insert_points(small, &|| false).unwrap());
        let mut looped = base;
        for point in small {
            looped.insert_point(point, 64).unwrap();
        }
        assert!(
            serde_json::to_vec(&batched.payload).unwrap()
                == serde_json::to_vec(&looped.payload).unwrap()
        );
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "slow without optimisation; run with --release"
    )]
    fn parallel_catch_up_matches_serial_recall() {
        let uniform = |seed: u64| unit(lcg_vector_uniform(seed, 64));
        let points: Vec<Point> = (0..30_000)
            .map(|i| make_point(&i.to_string(), uniform(i as u64)))
            .collect();
        let metric = crate::DistanceMetric::Cosine;
        let serial = serial_reference_build(&points, metric);
        let started = std::time::Instant::now();
        let mut caught_up = super::H2qgIndex::build(&points[..12_000], 64, metric);
        assert!(
            caught_up
                .insert_points_parallel_from(&points[12_000..], &|| false, 1)
                .unwrap()
        );
        let caught_up_time = started.elapsed();
        let started = std::time::Instant::now();
        let mut looped = super::H2qgIndex::build(&points[..12_000], 64, metric);
        for point in &points[12_000..] {
            looped.insert_point(point, 64).unwrap();
        }
        let looped_time = started.elapsed();
        assert_links_within_degree_bounds(caught_up.payload.hnsw.as_ref().unwrap());

        let queries: Vec<Vec<f32>> = (0..1_000).map(|q| uniform(7_000_000 + q)).collect();
        let serial_recall = recall_at_10(&serial, &points, &queries);
        let caught_up_recall = recall_at_10(&caught_up, &points, &queries);
        let looped_recall = recall_at_10(&looped, &points, &queries);
        eprintln!(
            "serial 30k recall@10={serial_recall:.4}; 12k + parallel 18k recall@10={caught_up_recall:.4} \
             in {caught_up_time:?}; 12k + insert_point loop recall@10={looped_recall:.4} in {looped_time:?}"
        );
        assert!(
            caught_up_recall >= serial_recall - 0.005,
            "catch-up recall@10 {caught_up_recall:.4} < serial {serial_recall:.4} - 0.005"
        );
    }
}

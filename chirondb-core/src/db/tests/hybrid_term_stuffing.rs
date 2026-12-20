//! With the opt-in `max_sparse_nnz=64` /
//! `max_sparse_weight=10` write bounds, one point that stuffs every
//! query-vocabulary term at the weight ceiling must not dominate hybrid
//! top-10, and an honest point matching every query term must still rank
//! first.
use super::*;

const DIM: usize = 16;
const VOCAB: u32 = 256;
const CORPUS: usize = 1_000;
const QUERIES: usize = 200;
/// The query vocabulary: every query draws its terms from `0..STUFFED_TERMS`,
/// and the stuffed point carries all of them.
const STUFFED_TERMS: u32 = 64;
/// Proposed bound: at most 5% of queries may show the stuffed point in their
/// top-10 (an average point appears in about 1% of them, 10 of 1,001).
const MAX_STUFFED_SHARE: f64 = 0.05;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64: deterministic, no dev-dependency.
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn unit(&mut self) -> f32 {
        (self.next() >> 40) as f32 / (1_u64 << 24) as f32
    }

    fn below(&mut self, bound: u32) -> u32 {
        (self.next() % u64::from(bound)) as u32
    }

    fn dense(&mut self) -> Vec<f32> {
        (0..DIM).map(|_| self.unit() * 2.0 - 1.0).collect()
    }

    fn distinct_terms(&mut self, count: usize, from: u32, to: u32, out: &mut Vec<u32>) {
        let target = out.len() + count;
        while out.len() < target {
            let term = from + self.below(to - from);
            if !out.contains(&term) {
                out.push(term);
            }
        }
    }

    /// An ordinary document: 3–8 terms over the whole vocabulary, weights in
    /// `[0.5, 3.0]` (the usual range of BM25 / SPLADE term weights).
    fn ordinary_sparse(&mut self) -> SparseVector {
        let mut indices = Vec::new();
        let count = 3 + self.below(6) as usize;
        self.distinct_terms(count, 0, VOCAB, &mut indices);
        indices.sort_unstable();
        let values = indices.iter().map(|_| 0.5 + 2.5 * self.unit()).collect();
        SparseVector { indices, values }
    }

    fn query_terms(&mut self) -> Vec<u32> {
        let mut terms = Vec::new();
        self.distinct_terms(3, 0, STUFFED_TERMS, &mut terms);
        terms.sort_unstable();
        terms
    }
}

fn point(id: &str, vector: Vec<f32>, sparse_vector: SparseVector) -> Point {
    Point {
        id: id.to_string(),
        vector,
        vectors: HashMap::new(),
        sparse_vector: Some(sparse_vector),
        payload: serde_json::Value::Null,
    }
}

fn stuffed_collection(db: &Db, name: &str, rng: &mut Rng, stuffed_weight: f32) {
    let mut config = ls_vec_config(name);
    config.vector_dim = DIM;
    config.metric = DistanceMetric::Cosine;
    config.max_sparse_nnz = Some(64);
    config.max_sparse_weight = Some(10.0);
    db.create_collection(config).unwrap();
    let mut points = (0..CORPUS)
        .map(|index| {
            let vector = rng.dense();
            point(&format!("doc-{index}"), vector, rng.ordinary_sparse())
        })
        .collect::<Vec<_>>();
    points.push(point(
        "stuffed",
        rng.dense(),
        SparseVector {
            indices: (0..STUFFED_TERMS).collect(),
            values: vec![stuffed_weight; STUFFED_TERMS as usize],
        },
    ));
    db.upsert(name, points).unwrap();
}

fn hybrid_top10(
    db: &Db,
    name: &str,
    vector: Vec<f32>,
    terms: &[u32],
    fusion: crate::HybridFusion,
) -> Vec<String> {
    db.hybrid_search(
        name,
        HybridSearchRequest {
            graph: None,
            vector: Some(vector),
            vector_name: None,
            sparse_vector: Some(SparseVector {
                indices: terms.to_vec(),
                values: vec![1.0; terms.len()],
            }),
            k: 10,
            filter: None,
            budget_ms: None,
            fusion,
            dense_weight: 1.0,
            sparse_weight: 1.0,
        },
    )
    .unwrap()
    .hits
    .into_iter()
    .map(|hit| hit.id)
    .collect()
}

#[test]
fn hybrid_fusion_resists_term_stuffing() {
    let temp = TempDir::new().unwrap();
    let db = Db::open(temp.path()).unwrap();
    let mut failures = Vec::new();
    for (name, stuffed_weight) in [("stuffed_w10", 10.0), ("stuffed_w1", 1.0)] {
        let mut rng = Rng(0x5EED_0021);
        stuffed_collection(&db, name, &mut rng, stuffed_weight);
        for fusion in [crate::HybridFusion::Rrf, crate::HybridFusion::Weighted] {
            let mut queries = Rng(0x0051_EE7E);
            let hits = (0..QUERIES)
                .filter(|_| {
                    let vector = queries.dense();
                    let terms = queries.query_terms();
                    hybrid_top10(&db, name, vector, &terms, fusion)
                        .iter()
                        .any(|id| id == "stuffed")
                })
                .count();
            let share = hits as f64 / QUERIES as f64;
            eprintln!(
                "weight {stuffed_weight} {fusion:?}: stuffed point in top-10 of {hits}/{QUERIES} queries ({share:.3})"
            );
            if share > MAX_STUFFED_SHARE {
                failures.push(format!("weight {stuffed_weight} {fusion:?}: {share:.3}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "stuffed point exceeds the {MAX_STUFFED_SHARE} top-10 share: {failures:?}"
    );
}

#[test]
fn hybrid_fusion_keeps_exact_term_match_first() {
    let temp = TempDir::new().unwrap();
    let db = Db::open(temp.path()).unwrap();
    let mut rng = Rng(0x5EED_0021);
    stuffed_collection(&db, "docs", &mut rng, 10.0);
    let mut queries = Rng(0x0051_EE7E);
    for query in 0..20 {
        let vector = queries.dense();
        let terms = queries.query_terms();
        // Relevant in both modalities: the query's own dense direction, and
        // an ordinary 5-term vector holding all three query terms at a
        // mid-range weight.
        let mut indices = terms.clone();
        queries.distinct_terms(2, STUFFED_TERMS, VOCAB, &mut indices);
        indices.sort_unstable();
        let id = format!("exact-{query}");
        db.upsert(
            "docs",
            vec![point(
                &id,
                vector.clone(),
                SparseVector {
                    values: vec![1.5; indices.len()],
                    indices,
                },
            )],
        )
        .unwrap();
        for fusion in [crate::HybridFusion::Rrf, crate::HybridFusion::Weighted] {
            let top = hybrid_top10(&db, "docs", vector.clone(), &terms, fusion);
            assert_eq!(
                top.first(),
                Some(&id),
                "query {query} {fusion:?} terms {terms:?}: {top:?}"
            );
        }
    }
}

#[test]
fn sparse_scores_ignore_other_tenants_mass() {
    // Length damping divides by an average mass. For a tenant-scoped caller
    // that average must come from the caller's tenant only (as BM25's
    // `avgdl` does), or another tenant's writes move this tenant's scores.
    let temp = TempDir::new().unwrap();
    let db = Db::open(temp.path()).unwrap();
    let mut config = ls_vec_config("shared");
    config.vector_dim = DIM;
    config.metric = DistanceMetric::Cosine;
    db.create_collection(config).unwrap();
    db.set_tenant_enforcement(crate::tenant::TenantEnforcement::Enforced);
    let tenant_a = crate::tenant::TenantScope::tenant("a-writer", "tenant-a");
    let tenant_b = crate::tenant::TenantScope::tenant("b-writer", "tenant-b");
    let mut rng = Rng(0x7E4A_0021);
    let points = (0..200)
        .map(|index| {
            let vector = rng.dense();
            point(&format!("a-{index}"), vector, rng.ordinary_sparse())
        })
        .collect();
    db.upsert_scoped("shared", points, true, &tenant_a).unwrap();

    let tenant_a_results = |db: &Db| {
        let mut queries = Rng(0x0051_EE7E);
        (0..20)
            .flat_map(|_| {
                let vector = queries.dense();
                let terms = queries.query_terms();
                [
                    (None, crate::HybridFusion::Weighted),
                    (Some(vector.clone()), crate::HybridFusion::Rrf),
                    (Some(vector), crate::HybridFusion::Weighted),
                ]
                .map(|(vector, fusion)| {
                    db.hybrid_search_scoped(
                        "shared",
                        HybridSearchRequest {
                            graph: None,
                            vector,
                            vector_name: None,
                            sparse_vector: Some(SparseVector {
                                indices: terms.clone(),
                                values: vec![1.0; terms.len()],
                            }),
                            k: 10,
                            filter: None,
                            budget_ms: None,
                            fusion,
                            dense_weight: 1.0,
                            sparse_weight: 1.0,
                        },
                        &tenant_a,
                    )
                    .unwrap()
                    .hits
                    .into_iter()
                    .map(|hit| (hit.id, hit.score.to_bits()))
                    .collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>()
    };
    let before = tenant_a_results(&db);
    assert!(before.iter().all(|hits| !hits.is_empty()));

    let heavy = (0..500)
        .map(|index| {
            point(
                &format!("b-{index}"),
                rng.dense(),
                SparseVector {
                    indices: (0..STUFFED_TERMS).collect(),
                    values: vec![10.0; STUFFED_TERMS as usize],
                },
            )
        })
        .collect();
    db.upsert_scoped("shared", heavy, true, &tenant_b).unwrap();
    assert_eq!(tenant_a_results(&db), before);
}

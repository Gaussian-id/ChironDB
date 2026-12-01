//! BEIR nDCG@10 for BM25 text search under each collection text analyzer.
//!
//! Point `BEIR_DIR` at a BEIR task directory holding `corpus.jsonl`,
//! `queries.jsonl` and `qrels.tsv` (or `qrels/test.tsv`), then run
//! `BEIR_DIR=... cargo test --release -p chirondb-core --test beir_text_analyzer -- --ignored --nocapture`.
//! Documents index `title + " " + text`, as Anserini's flat BM25 baseline does.
use chirondb_core::{
    Db, TenantScope,
    model::{CollectionConfig, Point, TextAnalyzer, TextHybridSearchRequest},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io::BufRead,
    path::{Path, PathBuf},
    time::Instant,
};

fn lines(path: &Path) -> Vec<Value> {
    std::io::BufReader::new(std::fs::File::open(path).unwrap())
        .lines()
        .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
        .collect()
}

fn qrels(dir: &Path) -> HashMap<String, HashMap<String, u32>> {
    let path = [dir.join("qrels.tsv"), dir.join("qrels").join("test.tsv")]
        .into_iter()
        .find(|path| path.exists())
        .expect("qrels.tsv or qrels/test.tsv");
    let mut judged = HashMap::<String, HashMap<String, u32>>::new();
    for line in std::fs::read_to_string(path).unwrap().lines().skip(1) {
        let mut fields = line.split('\t');
        let (Some(query), Some(doc), Some(score)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        judged
            .entry(query.to_string())
            .or_default()
            .insert(doc.to_string(), score.trim().parse().unwrap());
    }
    judged
}

fn ndcg_at_10(ranked: &[String], relevant: &HashMap<String, u32>) -> f64 {
    let gain = |grade: u32| 2f64.powi(grade as i32) - 1.0;
    let dcg: f64 = ranked
        .iter()
        .take(10)
        .enumerate()
        .map(|(rank, id)| gain(*relevant.get(id).unwrap_or(&0)) / ((rank + 2) as f64).log2())
        .sum();
    let mut ideal = relevant.values().copied().collect::<Vec<_>>();
    ideal.sort_unstable_by(|left, right| right.cmp(left));
    let idcg: f64 = ideal
        .iter()
        .take(10)
        .enumerate()
        .map(|(rank, grade)| gain(*grade) / ((rank + 2) as f64).log2())
        .sum();
    if idcg == 0.0 { 0.0 } else { dcg / idcg }
}

#[test]
#[ignore = "needs BEIR_DIR with a downloaded BEIR task"]
fn beir_ndcg_at_10_by_text_analyzer() {
    let dir = PathBuf::from(std::env::var_os("BEIR_DIR").expect("BEIR_DIR"));
    let corpus = lines(&dir.join("corpus.jsonl"));
    let queries = lines(&dir.join("queries.jsonl"));
    let judged = qrels(&dir);
    let root = tempfile::tempdir().unwrap();
    let db = Db::open(root.path()).unwrap();
    for analyzer in [TextAnalyzer::Standard, TextAnalyzer::English] {
        let name = analyzer.as_str();
        let config: CollectionConfig =
            serde_json::from_value(json!({"name": name, "vector_dim": 0, "text_analyzer": name}))
                .unwrap();
        db.create_collection(config).unwrap();
        let started = Instant::now();
        for batch in corpus.chunks(500) {
            let points = batch
                .iter()
                .map(|doc| -> Point {
                    let text = format!(
                        "{} {}",
                        doc["title"].as_str().unwrap_or(""),
                        doc["text"].as_str().unwrap_or("")
                    );
                    serde_json::from_value(json!({
                        "id": doc["_id"].as_str().unwrap(),
                        "vector": [],
                        "payload": {"text": text}
                    }))
                    .unwrap()
                })
                .collect();
            db.upsert(name, points).unwrap();
        }
        let indexed = started.elapsed();
        let mut total = 0.0;
        let mut evaluated = 0;
        let mut latencies = Vec::new();
        for query in &queries {
            let id = query["_id"].as_str().unwrap();
            let Some(relevant) = judged.get(id) else {
                continue;
            };
            let begin = Instant::now();
            let response = db
                .text_hybrid_search_scoped(
                    name,
                    TextHybridSearchRequest {
                        vector: Vec::new(),
                        query: query["text"].as_str().unwrap().chars().take(2000).collect(),
                        text_field: "text".into(),
                        k: 10,
                        filter: None,
                        budget_ms: None,
                    },
                    &TenantScope::system(),
                )
                .unwrap();
            latencies.push(begin.elapsed());
            let ranked = response
                .hits
                .into_iter()
                .map(|hit| hit.id)
                .collect::<Vec<_>>();
            total += ndcg_at_10(&ranked, relevant);
            evaluated += 1;
        }
        latencies.sort();
        let p95 = latencies[(latencies.len() * 95 / 100).saturating_sub(1)];
        println!(
            "BEIR {} analyzer={name}: nDCG@10={:.4} over {evaluated} queries, {} docs, index {:?}, query p95 {:?}",
            dir.file_name().unwrap().to_string_lossy(),
            total / evaluated as f64,
            corpus.len(),
            indexed,
            p95,
        );
    }
}

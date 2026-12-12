use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use rla_core::{AnalyzeOptions, LogSource, analyze_bytes, for_each_line_fast, for_each_line_safe};

fn build_benchmark_corpus() -> Vec<u8> {
    let sample_block = "\
api-1  | 2026-12-12T06:00:00Z INFO GET /healthz 200 OK\n\
api-1  | 2026-12-12T06:00:01Z INFO server listening on 0.0.0.0:8080\n\
api-1  | 2026-12-12T06:00:02Z ERROR bind failed: address already in use\n\
db-1   | 2026-12-12T06:00:03Z INFO database system is ready to accept connections\n\
worker | 2026-12-12T06:00:04Z WARN connection refused dialing redis:6379\n\
worker | 2026-12-12T06:00:05Z INFO GET /readyz 200 OK\n";

    let target_bytes = 4 * 1024 * 1024;
    let mut corpus = Vec::with_capacity(target_bytes + sample_block.len());
    while corpus.len() < target_bytes {
        corpus.extend_from_slice(sample_block.as_bytes());
    }
    corpus
}

fn bench_line_scanners(c: &mut Criterion) {
    let corpus = build_benchmark_corpus();
    let mut group = c.benchmark_group("line_scanner");
    group.throughput(Throughput::Bytes(corpus.len() as u64));

    group.bench_function("safe_per_line_utf8", |b| {
        b.iter(|| {
            let mut count = 0usize;
            for_each_line_safe(black_box(&corpus), |line| {
                count = count.wrapping_add(line.len());
            });
            black_box(count)
        });
    });

    group.bench_function("unsafe_simdutf8_bulk", |b| {
        b.iter(|| {
            let mut count = 0usize;
            for_each_line_fast(black_box(&corpus), |line| {
                count = count.wrapping_add(line.len());
            });
            black_box(count)
        });
    });

    group.finish();
}

fn bench_engine_throughput(c: &mut Criterion) {
    let corpus = build_benchmark_corpus();
    let mut group = c.benchmark_group("analyze_bytes");
    group.throughput(Throughput::Bytes(corpus.len() as u64));

    let single_opts = AnalyzeOptions {
        source: LogSource::Docker,
        threads: Some(1),
        ..AnalyzeOptions::default()
    };
    group.bench_function("single_thread", |b| {
        b.iter(|| black_box(analyze_bytes(black_box(&corpus), &single_opts)));
    });

    let multi_opts = AnalyzeOptions {
        source: LogSource::Docker,
        threads: None,
        ..AnalyzeOptions::default()
    };
    group.bench_function("multi_thread_rayon", |b| {
        b.iter(|| black_box(analyze_bytes(black_box(&corpus), &multi_opts)));
    });

    group.finish();
}

criterion_group!(benches, bench_line_scanners, bench_engine_throughput);
criterion_main!(benches);

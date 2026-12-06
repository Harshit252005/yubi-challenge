import os
import time
from concurrent.futures import ProcessPoolExecutor
from typing import List, Tuple
import numpy as np
from voice_audit.invariants import InvariantVerifier
from voice_audit.models import AuditResult, CallTranscript

_VERIFIER = InvariantVerifier()


def _audit_chunk(chunk: List[CallTranscript]) -> List[AuditResult]:
    results: List[AuditResult] = []
    for call in chunk:
        t0 = time.perf_counter_ns()
        violations = _VERIFIER.evaluate_transcript(call)
        elapsed_us = (time.perf_counter_ns() - t0) / 1_000.0
        results.append(
            AuditResult(
                call_id=call.call_id,
                passed=(len(violations) == 0),
                violations=violations,
                latency_us=elapsed_us,
            )
        )
    return results


class DistributedAuditEngine:
    def __init__(self, workers: int | None = None):
        self.workers = workers or max(1, min(os.cpu_count() or 1, 8))

    def audit_batch(self, transcripts: List[CallTranscript]) -> Tuple[List[AuditResult], dict]:
        t_start = time.perf_counter()
        n = len(transcripts)
        if n == 0:
            return [], {}
        chunk_size = max(1, n // (self.workers * 4))
        chunks = [transcripts[i : i + chunk_size] for i in range(0, n, chunk_size)]
        all_results: List[AuditResult] = []
        if self.workers == 1 or n < 500:
            for ch in chunks:
                all_results.extend(_audit_chunk(ch))
        else:
            with ProcessPoolExecutor(max_workers=self.workers) as pool:
                for res_chunk in pool.map(_audit_chunk, chunks):
                    all_results.extend(res_chunk)

        total_sec = time.perf_counter() - t_start
        latencies = np.array([r.latency_us for r in all_results], dtype=np.float64)
        violation_counts: dict[str, int] = {}
        flagged_calls = 0
        for r in all_results:
            if not r.passed:
                flagged_calls += 1
            for v in r.violations:
                violation_counts[v.invariant.value] = violation_counts.get(v.invariant.value, 0) + 1

        metrics = {
            "total_calls_audited": n,
            "flagged_calls": flagged_calls,
            "pass_rate_pct": round(((n - flagged_calls) / n) * 100.0, 3),
            "wall_time_sec": round(total_sec, 4),
            "throughput_calls_per_sec": round(n / max(total_sec, 1e-9), 1),
            "latency_p50_us": round(float(np.percentile(latencies, 50)), 2),
            "latency_p95_us": round(float(np.percentile(latencies, 95)), 2),
            "latency_p99_us": round(float(np.percentile(latencies, 99)), 2),
            "violations_by_invariant": violation_counts,
        }
        return all_results, metrics
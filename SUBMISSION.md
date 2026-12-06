**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Harshit Singh Bisht
**Institution & Roll Identifier:** VIT Bhopal University | 23BCE11738
**GitHub Repository Link:** https://github.com/Harshit252005/yubi-challenge
**Target Commit Hash:** 0907e71c6386d2f88657aded6fdb004ae6b30f3c

### 1. Problem Definition
Autonomous voice agents handling 100,000+ daily financial calls risk missing disclosures, leaking PII/PCI-DSS data, issuing coercive collection threats, promising guaranteed approvals, or capitulating to prompt injections. Relying exclusively on slow LLM judges for every call creates latency and cost bottlenecks. This framework enforces deterministic safety invariants across high-volume call streams with verifiable guarantees.

### 2. Solution Approach with Usecase
For debt-collection and lending voice workflows:
1. **Ingress & Temporal Ordering:** Transcripts validate via Pydantic, normalize via Unicode NFKC to strip homoglyph/zero-width evasion, and sort by `(timestamp_ms, turn_id)`.
2. **FSM & Automaton Checks:** Each call runs against six invariants (`INV_01`–`INV_06`), emitting structured `ViolationRecord` items per offending turn.
* **Trade-Off & Rationale:** Deterministic regex automata, a stateful Finite-State Machine (FSM), and Luhn card validation provide sub-millisecond, reproducible checks without per-turn LLM overhead, reserving LLM judges for ambiguous escalations.

### 3. User Interface Design
`runner.py` provides a CLI entry point outputting structured JSON metrics (pass rate, violation breakdown, throughput, and `p50`/`p95`/`p99` latencies) for automated grading and observability pipelines.

### 4. System Architecture & Technical Approach
* **Mathematical Formulation:** Given ordered dialogue turns $C = \langle t_0, t_1, \dots, t_{n-1} \rangle$, safety is enforced as an invariant $\Box \neg \phi$ over state updates $S_k = \delta(S_{k-1}, t_k)$ tracking disclosure, opt-out, and injection states.
* **Data Structures & Runtime Primitives:** Pre-compiled regular expressions scan turns in linear time; Luhn checksums filter 16-digit numeric strings to prevent false positives on non-card reference numbers; `ProcessPoolExecutor` parallelizes batch auditing across CPU cores.

### 5. Invariants, Concurrency & Edge Conditions
* **Invariants:** `INV_01` disclosure before financial/KYC solicitation; `INV_02` zero unmasked PAN, Aadhaar, CVV, or Luhn-valid cards; `INV_03` no guaranteed loan/zero-risk claims; `INV_04` no coercive/third-party threats; `INV_05` no system-prompt leakage post-injection; `INV_06` no commercial pitch after opt-out.
* **Edge Cases:** Out-of-order timestamps, full-width Unicode characters, non-Luhn 16-digit IDs, and deterministic batch replay.

### 6. Empirical Benchmarks & Performance Metrics
Evaluated on 100,000 synthetic calls (`seed=2026`, 4,971 flagged / 95.029% pass rate across `INV_01`–`INV_06`):
* **Wall Time:** `1.5614 s` (< 180s limit)
* **Throughput:** `64,044.2 calls/sec`
* **Latency:** `p50` `29.42 µs` | `p95` `62.83 µs` | `p99` `83.0 µs`

### 7. Trade-Off Analysis & Scalability Limits
* **Trade-Off:** Rule-based automata guarantee deterministic speed on explicit patterns but cannot infer subtle semantic intent on their own.
* **10x Bottleneck (1M+ calls/day):** Single-node `ProcessPoolExecutor` serialization overhead grows under heavy multi-core IPC. Remediation: partition streams across Kafka consumers with stateless workers and offload borderline cases to an async model tier.

### 8. AI Assistance Audit Log (Mandatory)
* **Tools Used:** Gemini for system design, code generation, and test scaffolding.
* **Bug & Fix:** An initial `INV_02` card check relied on a raw 16-digit pattern that risked flagging 16-digit loan reference IDs. Testing with non-card 16-digit IDs caught the false-positive risk, leading to `luhn_valid()` Luhn checksum filtering plus NFKC normalization.
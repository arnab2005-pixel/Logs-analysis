# Logs-analysis (`sec`)

A low-latency, zero-allocation-hot-path Windows security log ingestion and streaming anomaly detection engine written in **C++20**.

At the hardware level, low-latency C++ is governed by **how bytes move from RAM into the CPU's L1 cache**. General-purpose log pipelines stall on scattered heap allocations (`new`/`malloc`), string parsing, XML/JSON deserialization, and mutex contention. `sec` eliminates these bottlenecks by splitting execution into a **lock-free, cache-line-aligned integer hot path** and an **asynchronous cold path** pinned across dedicated CPU cores.

---

## Table of Contents

1. [System Design & Architecture](#1-system-design--architecture)
2. [Thread Topology & Core Pinning](#2-thread-topology--core-pinning)
3. [Memory Layout & Cache-Line Engineering](#3-memory-layout--cache-line-engineering)
4. [Hot-Path vs. Cold-Path Data Separation](#4-hot-path-vs-cold-path-data-separation)
5. [Algorithms & Detection Engine](#5-algorithms--detection-engine)
   - [5.1 xxHash64 & SplitMix64 (`mix64`)](#51-xxhash64--splitmix64-mix64)
   - [5.2 O(1) Rule Dispatch & Wildcard Matching](#52-o1-rule-dispatch--wildcard-matching)
   - [5.3 Bounded Open-Addressing Logon Session State Machine](#53-bounded-open-addressing-logon-session-state-machine)
   - [5.4 Windowed Correlation Detector](#54-windowed-correlation-detector)
   - [5.5 EWMA + Welford Online Z-Score Burst Detector](#55-ewma--welford-online-z-score-burst-detector)
   - [5.6 Count-Min Sketch Novelty Filter](#56-count-min-sketch-novelty-filter)
   - [5.7 BinXML EventID Scanner (EVTX)](#57-binxml-eventid-scanner-evtx)
   - [5.8 Batched Async Staging & Rate-Limited Mirroring](#58-batched-async-staging--rate-limited-mirroring)
6. [Module & File Reference](#6-module--file-reference)
7. [Build & Usage](#7-build--usage)

---

## 1. System Design & Architecture

The pipeline is structured as three decoupled stages connected by **wait-free/lock-free Single-Producer Single-Consumer (SPSC) ring buffers** and a **64 MiB circular byte arena**:

```mermaid
flowchart TB
    %% ── External Sources ──
    subgraph SRC["0. Windows Event & Benchmark Sources"]
        direction LR
        S_ETW["Live ETW Providers<br/>(Kernel-Process & Security-Auditing)<br/>Session: SecRTSession"]
        S_EVTX["Offline .evtx Files<br/>(4 KB Header + 64 KB ElfChnk BinXML)"]
        S_BENCH["Synthetic Benchmark Generator<br/>(1,000,000 Events + QPC Timestamps)"]
    end

    %% ── Core 0: Ingestion & Normalization ──
    subgraph ING["Stage 1 — Ingestion & Normalization (Core 0, Pinned)"]
        direction TB
        I_ETW["EtwIngestor (etw_ingest.cpp)<br/>StartTraceW / EnableTraceEx2 / ProcessTrace<br/>PEVENT_RECORD callback"]
        I_EVTX["EvtxMmapReader (evtx_mmap.cpp)<br/>CreateFileMappingW + MapViewOfFile<br/>Zero-copy std::span&lt;const std::byte&gt;"]
        I_BENCH["Benchmark Loop (main.cpp)<br/>6 sample EventIDs + mix64 entity hashes"]

        EXTRACT["Fast Binary Extractor<br/>Reads Timestamp, PID, TID, EventID,<br/>ProviderID, Opcode; scans BinXML / UserData"]
        HASH["xxHash64 / mix64<br/>Variable-length token / BinXML -> uint64_t entity_hash"]
        ARENA[("ColdPathArena (cold_arena.hpp)<br/>64 MiB Circular Byte Buffer<br/>8-byte aligned slices -> uint64_t raw_payload_ref")]
        PACK["Pack NormalizedEvent<br/>(alignas(64), 64 B, trivially copyable)"]
    end

    %% ── Transport 1 ──
    subgraph LFT1["Lock-Free Transport 1"]
        RB1[["SpscRingBuffer&lt;NormalizedEvent, 65536&gt;<br/>4 MiB flat array | Cache-line isolated head/tail/drops<br/>memory_order_release / memory_order_acquire"]]
    end

    %% ── Core 1: Anomaly Detection Engine ──
    subgraph DET["Stage 2 — Anomaly Detection Engine (Core 1, Pinned)"]
        direction TB
        SPIN["Busy-Spin Consumer (_mm_pause)<br/>Single 64-byte L1 Cache-Line Fetch"]

        LOGON["LogonSessionTable (logon_table.hpp)<br/>16,384-slot Open-Addressing Hash Map<br/>Tracks 4624, 4634, 4647, 4672, 4776<br/>12h TTL + 32-probe LRU eviction"]

        DISP{"O(1) RuleBucket[65536]<br/>Lookup by event_id"}

        SIGMA["Sigma Rule Matcher<br/>(provider, status, logon_type, entity_hash)<br/>Suppresses duplicate 4624 noise"]
        CORR["Correlation Table (8,192 slots)<br/>Per-(rule_id, entity_hash) sliding window<br/>16-probe + expired-window eviction"]
        EWMA["EWMA + Welford Z-Score<br/>65,536 per-EventID per-second trackers<br/>alpha=0.1, z >= 4.0 HIGH, z >= 7.0 CRITICAL"]
        CMS["CountMinSketch (4 x 4,096 uint32_t)<br/>Novelty filter after 1,000-event warmup<br/>Alerts on cms_count == 1"]

        DECIDE{"Alert Triggered?"}
    end

    %% ── Transport 2 ──
    subgraph LFT2["Lock-Free Transport 2"]
        RB2[["SpscRingBuffer&lt;AlertRecord, 16384&gt;<br/>1 MiB flat array | 64 B AlertRecord slots"]]
    end

    %% ── Core 2: Cold-Path Async Sink ──
    subgraph SINK["Stage 3 — Asynchronous Cold Sink (Core 2, Pinned)"]
        direction TB
        POP["Drain alert_ring (Sleep(1) when idle)"]
        ENRICH["Cold-Path Enricher (cold_sink.cpp)<br/>1. Arena lookup via raw_payload_ref<br/>2. JSON-escape user / ip / cmd<br/>3. Map NTSTATUS hex -> text"]
        STAGE["64 KB Staging Buffer (RAM)<br/>Flush at >= 48 KB OR >= 100 ms"]
        OUT_FILE[/"Primary Sink: WriteFile()<br/>alerts.jsonl"/]
        MIRROR{"Severity >= HIGH<br/>AND <= 20 lines/s?"}
        OUT_TERM[/"Console Output (WriteConsoleA)<br/>Throttled Alerts + 1s [TELEMETRY]"/]
    end

    %% ── Connections ──
    S_ETW --> I_ETW --> EXTRACT
    S_EVTX --> I_EVTX --> EXTRACT
    S_BENCH --> I_BENCH --> PACK

    EXTRACT --> HASH --> PACK
    EXTRACT -. "Strings (user/ip/cmd)" .-> ARENA
    ARENA -. "uint64_t offset" .-> PACK
    PACK -->|"try_push (release)"| RB1

    RB1 -->|"try_pop (acquire)"| SPIN
    SPIN --> LOGON
    SPIN --> DISP
    LOGON -->|"is_duplicate_noise"| SIGMA

    DISP --> SIGMA
    DISP --> CORR
    SPIN --> EWMA
    SPIN --> CMS

    SIGMA --> DECIDE
    CORR --> DECIDE
    EWMA --> DECIDE
    CMS --> DECIDE

    DECIDE -->|"No (dropped)"| SPIN
    DECIDE -->|"Yes (AlertRecord)"| RB2

    RB2 --> POP --> ENRICH --> STAGE --> OUT_FILE
    ENRICH --> MIRROR -->|"Yes"| OUT_TERM
    POP -->|"Every 1,000 ms"| OUT_TERM

    %% ── Styling ──
    classDef hot fill:#2b1a1a,stroke:#e05252,stroke-width:2px,color:#f5e6e6;
    classDef queue fill:#1a2733,stroke:#4da6ff,stroke-width:2px,color:#e6f2ff;
    classDef cold fill:#1a2b22,stroke:#47b881,stroke-width:2px,color:#e6f5ed;
    classDef decision fill:#2e2618,stroke:#e0a84d,stroke-width:2px,color:#fff5e0;

    class I_ETW,I_EVTX,I_BENCH,EXTRACT,HASH,PACK,SPIN,LOGON,SIGMA,CORR,EWMA,CMS hot;
    class RB1,RB2,ARENA queue;
    class POP,ENRICH,STAGE,OUT_FILE,OUT_TERM cold;
    class DISP,DECIDE,MIRROR decision;
```

### Design Principles

| Principle | Implementation in `sec` |
|---|---|
| **Zero Heap Allocations on Hot Path** | All ring buffers (`65,536` events, `16,384` alerts), hash tables (`LogonSessionTable`, `CorrelationSlot[]`, `EwmaWelfordState[]`), `RuleBucket[65536]`, `CountMinSketch`, and `ColdPathArena` (`64 MiB`) are allocated once at startup. |
| **Zero Locks / Zero Mutexes** | Inter-thread communication uses `SpscRingBuffer` with `std::memory_order_acquire` / `std::memory_order_release` atomics and `ColdPathArena` with atomic `write_pos_`. |
| **Cache-Line Alignment (`64 B`)** | `NormalizedEvent`, `AlertRecord`, `SpscRingBuffer` atomics (`head_`, `tail_`, `drops_`), `ColdPathArena::write_pos_`, and `TelemetryCounters` are all `alignas(64)`. |
| **Backpressure & Bounded Memory** | ETW callbacks drop events rather than blocking the kernel buffer; EVTX/Benchmark spin with `YieldProcessor()` / `_mm_pause()`. All tables are fixed-size with deterministic eviction. |

---

## 2. Thread Topology & Core Pinning

`src/main.cpp` pins each stage to a dedicated hardware thread via `SetThreadAffinityMask(GetCurrentThread(), 1ULL << (core_index % 64))`:

| Thread | Core | Role | Wait Strategy | Shutdown Signal |
|---|---|---|---|---|
| **Producer** | Core `0` | Runs `EtwIngestor::start_and_run()`, `EvtxMmapReader::process_all()`, or `--benchmark` generator. | Blocking OS callback (`ProcessTrace`) or sequential mmap scan. | `Ctrl+C` / `Ctrl+Break` / `Ctrl+Close` sets `stop_ingest` (`memory_order_release`). |
| **Detector** | Core `1` | Pops `NormalizedEvent` from `event_ring`, runs `AnomalyEngine::process_event()`, updates `TelemetryCounters` every `1,024` events. | Busy-spin with `_mm_pause()` when `event_ring` is empty. | `stop_detector` set after producer finishes; drains remaining events before exit. |
| **Cold Sink** | Core `2` | Pops `AlertRecord` from `alert_ring`, resolves arena strings, formats JSONL, batches disk writes, mirrors high-severity alerts and telemetry. | Drains `alert_ring` completely, then `Sleep(1)` when idle. | `stop_sink` set after `detector_thread.join()`; flushes staging buffer before closing file. |

---

## 3. Memory Layout & Cache-Line Engineering

Modern x86-64 CPUs fetch memory in fixed **64-byte cache lines**. Both transport structs in `include/types.hpp` are ordered largest-to-smallest (8B → 4B → 2B → 1B) with explicit tail padding and compile-time `static_assert` checks (`sizeof == 64`, `alignof == 64`, `std::is_trivially_copyable_v`).

### `NormalizedEvent` (64 Bytes, `alignas(64)`)

| Byte Offset | Field | Type | Size | Purpose |
|---|---|---|---|---|
| `0 – 7` | `timestamp_100ns` | `uint64_t` | 8 B | Windows `FILETIME` (100-nanosecond intervals since 1601-01-01) |
| `8 – 15` | `logon_id` | `uint64_t` | 8 B | Correlates `4624` (Logon) with `4634`/`4647` (Logoff) & `4672`/`4776` |
| `16 – 23` | `entity_hash` | `uint64_t` | 8 B | 64-bit `xxhash64` (or `mix64`) of username / token / BinXML payload |
| `24 – 31` | `raw_payload_ref` | `uint64_t` | 8 B | Byte offset into `ColdPathArena` (or QPC start ticks in `--benchmark`) |
| `32 – 35` | `pid` | `uint32_t` | 4 B | Process ID (or `child_pid` for Kernel-Process, `rec_id` low 32 bits for EVTX) |
| `36 – 39` | `tid` | `uint32_t` | 4 B | Thread ID |
| `40 – 43` | `status_code` | `uint32_t` | 4 B | `NTSTATUS` code (e.g., `0xC000006A` wrong password) |
| `44 – 45` | `event_id` | `uint16_t` | 2 B | Windows Event ID (e.g., `4624`, `4625`, `4688`, `7045`) |
| `46 – 47` | `provider_id` | `uint16_t` | 2 B | Mapped provider (`1` = Security-Auditing, `2` = Kernel-Process, `0` = Other) |
| `48` | `logon_type` | `uint8_t` | 1 B | Windows Logon Type (e.g., `10` = RemoteInteractive / RDP) |
| `49` | `opcode` | `uint8_t` | 1 B | ETW event opcode |
| `50` | `source` | `uint8_t` | 1 B | `SourceType`: `0` = `ETW`, `1` = `EVTX`, `2` = `FlatLog` |
| `51 – 63` | `_pad[13]` | `uint8_t[13]` | 13 B | Explicit tail padding to 64 bytes |

### `AlertRecord` (64 Bytes, `alignas(64)`)

| Byte Offset | Field | Type | Size | Purpose |
|---|---|---|---|---|
| `0 – 31` | `timestamp_100ns`, `logon_id`, `entity_hash`, `raw_payload_ref` | `uint64_t[4]` | 32 B | Carried over from `NormalizedEvent` |
| `32 – 47` | `pid`, `tid`, `status_code`, `rule_id` | `uint32_t[4]` | 16 B | Process/status context + triggered `rule_id` (`8001` EWMA, `9001` Novelty) |
| `48 – 51` | `anomaly_score` | `float` | 4 B | `1.0` (Sigma/Novelty), event count (Correlation), or Z-score (EWMA) |
| `52 – 55` | `event_id`, `provider_id` | `uint16_t[2]` | 4 B | Event & provider identifiers |
| `56 – 59` | `logon_type`, `source`, `severity`, `detector_type` | `uint8_t[4]` | 4 B | `Severity` (`INFO..CRITICAL`), `DetectorType` (`SIGMA..NOVELTY`) |
| `60 – 63` | `_pad[4]` | `uint8_t[4]` | 4 B | Explicit tail padding to 64 bytes |

### `SpscRingBuffer<T, Capacity>`

- **Power-of-two capacity** enforced at compile time (`(Capacity & (Capacity - 1)) == 0`), replacing integer division with bitwise `& (Capacity - 1)`.
- **False-sharing prevention:** `head_`, `tail_`, and `drops_` each reside on their own `alignas(64)` cache line so Core 0 writing `head_` never invalidates Core 1's cache line holding `tail_`.
- **Memory ordering:**
  - `try_push`: loads `head_` (`relaxed`), checks `tail_` (`acquire`), writes `buffer_[head]`, stores `next` into `head_` (`release`).
  - `try_pop`: loads `tail_` (`relaxed`), checks `head_` (`acquire`), reads `buffer_[tail]`, stores `(tail + 1) & mask` into `tail_` (`release`).

---

## 4. Hot-Path vs. Cold-Path Data Separation

Variable-length strings (`user`, `ip`, `cmd`) cannot live inside a fixed 64-byte struct without heap pointers and cache misses. `sec` separates them at ingestion time:

1. **Hot Path (`NormalizedEvent`):** Ingestion hashes the extracted token into `entity_hash` (`uint64_t`). `AnomalyEngine` operates exclusively on 64-bit/32-bit/16-bit integers.
2. **Cold-Path Arena (`ColdPathArena`):** Simultaneously, `push_fields(user, ip, cmd)` writes an 8-byte `ArenaSliceHeader` (`user_len`, `ip_len`, `cmd_len`, `flags = 1`) followed by the truncated strings (`user <= 512 B`, `ip <= 128 B`, `cmd <= 4096 B`) into a pre-allocated **64 MiB** circular byte buffer, 8-byte aligned.
   - **Wrap-around:** If `offset + aligned_bytes > capacity_`, the writer advances `pos` to the next 64 MiB boundary (`offset = 0`) and publishes `write_pos_` with `memory_order_release`.
   - **Lock-free validation on read:** `ColdSink` calls `read_fields(raw_payload_ref, ...)` only for the small fraction of events that trigger alerts. It verifies `ref < current_write`, `(current_write - ref) <= capacity_` (detecting overwrite wrap-around), `hdr.flags == 1`, and slice bounds before returning zero-copy `std::string_view`s.

---

## 5. Algorithms & Detection Engine

### 5.1 xxHash64 & SplitMix64 (`mix64`)

Implemented in `include/hash.hpp` with zero external dependencies:

- **`xxhash64(input, len, seed)`**:
  - For `len >= 32`: initializes 4 independent 64-bit accumulators $(v_1, v_2, v_3, v_4)$ using primes $P_1 \dots P_5$ and processes 32-byte stripes in parallel (`rotl64(v_i + read64(p) * P_2, 31) * P_1`), then merges lanes (`rotl64(v_1,1) + rotl64(v_2,7) + rotl64(v_3,12) + rotl64(v_4,18)`).
  - Processes remaining 8-byte, 4-byte, and 1-byte tails, followed by a 3-step xorshift-multiply avalanche finalizer (`>> 33`, `>> 29`, `>> 32`).
  - **Complexity:** $O(L)$ time, $O(1)$ stack space.
- **`mix64(x)`**:
  - SplitMix64 finalizer (`x ^= x >> 30; x *= 0xbf58476d1ce4e5b9; x ^= x >> 27; x *= 0x94d049bb133111eb; x ^= x >> 31`) used for uniform hash-table indexing in `LogonSessionTable`, `CountMinSketch`, and `CorrelationSlot[]`.

---

### 5.2 O(1) Rule Dispatch & Wildcard Matching

Implemented in `AnomalyEngine` (`include/anomaly_engine.hpp`) and configured via `rules/default_rules.json`:

- **Data Structure:** A flat `RuleBucket[65536]` array indexed directly by `uint16_t event_id`. Each bucket holds up to `kMaxRulesPerEventId = 8` `CompiledRule` entries.
- **Lookup:** $O(1)$ array index `rule_table_[ev.event_id]`, followed by a tiny bounded loop ($\le 8$ iterations) checking wildcard-capable predicates:
  - `provider_id == 0xFFFF` or matches `ev.provider_id`
  - `status_code == 0xFFFFFFFF` or matches `ev.status_code`
  - `logon_type == 0xFF` or matches `ev.logon_type`
  - `entity_hash_match == 0` or matches `ev.entity_hash`
- **Noise Suppression:** If a Sigma rule matches `4624` (Logon) and `LogonSessionTable` flags `is_duplicate_noise == true`, the duplicate alert is suppressed.

---

### 5.3 Bounded Open-Addressing Logon Session State Machine

Implemented in `LogonSessionTable` (`include/logon_table.hpp`):

- **Capacity & Probing:** `kCapacity = 16,384` slots, indexed by `mix64(ev.logon_id) & (kCapacity - 1)` with bounded linear probing (`kMaxProbe = 32`).
- **Tracked Events:** `4624` (Logon), `4634` / `4647` (Logoff), `4672` (Special Privileges Assigned), `4776` (NTLM Credential Validation).
- **Slot Lifecycle (3-state FSM):**
  - `state == 0` (Empty): stops probe early and marks `first_free`.
  - `state == 1` (Active): if `ev.timestamp_100ns - slot.last_ts_100ns > 12 hours` (`kTtl100ns`), lazily expires slot to `state = 2` and decrements `active_count_`.
  - `state == 2` (Closed / Tombstone): reusable slot (`first_free`).
- **State Transitions on Match (`slot.logon_id == ev.logon_id`):**
  - `4624`: sets `res.is_duplicate_noise = true` (prevents redundant logon alerts).
  - `4672`: sets `slot.privileged = 1`.
  - `4776`: sets `slot.ntlm_checked = 1`.
  - `4634` / `4647`: computes `duration_100ns = ev.timestamp_100ns - slot.start_ts_100ns`, sets `res.session_closed = true`, transitions slot to `state = 2`.
- **Eviction:** If no empty/expired slot is found within `32` probes, evicts the slot with the smallest `last_ts_100ns` (`oldest_idx`) in the probe window.
- **Complexity:** $O(1)$ worst-case bounded time ($\le 32$ probes).

---

### 5.4 Windowed Correlation Detector

Implemented in `AnomalyEngine::update_correlation` (`include/anomaly_engine.hpp`) for rules with `type == "correlation"` or `threshold > 1` (e.g., Rule `1002`: Brute Force Failed Logon Burst — `5` `4625` events within `60` seconds):

- **Table:** `8,192` `CorrelationSlot` entries indexed by `mix64(ev.entity_hash ^ (rule_id << 32)) & 8191`, linear probe up to `16` slots.
- **Algorithm:**
  1. Probe up to `16` slots for `(rule_id, entity_hash)`. Track any slot whose window has expired (`ev.timestamp_100ns - slot.window_start_100ns > r.window_100ns`) as an eviction candidate.
  2. On match:
     - If within window (`<= r.window_100ns`), increment `slot.count`.
     - Otherwise, reset `slot.window_start_100ns = ev.timestamp_100ns`, `slot.count = 1`, `slot.last_alert_100ns = 0`.
  3. **Alert Deduplication:** If `slot.count >= r.threshold` and `slot.last_alert_100ns != slot.window_start_100ns`, set `slot.last_alert_100ns = slot.window_start_100ns` and emit an alert (at most once per window).
  4. If probe window is full without a match, evict the expired candidate (or `start` slot) and initialize `count = 1`.

---

### 5.5 EWMA + Welford Online Z-Score Burst Detector

Implemented in `AnomalyEngine::update_ewma_welford` (`include/anomaly_engine.hpp`) to detect sudden volumetric spikes per `EventID` without storing historical time-series arrays:

- **State:** `EwmaWelfordState[65536]` (one per `uint16_t event_id`).
- **Algorithm (per 1-second bucket, `sec = timestamp_100ns / 10,000,000`):**
  1. While `sec == st.last_sec`, increment `st.current_sec_count`.
  2. On second rollover, let $r = \text{current\_sec\_count}$ and increment $n = \text{sample\_count}$:
     - If $n = 1$: initialize $\text{EWMA} = r$, $\mu = r$, $M_2 = 0$.
     - If $n > 1$:
       $$\text{EWMA} \leftarrow \alpha \cdot r + (1 - \alpha) \cdot \text{EWMA} \quad (\alpha = 0.1)$$
       $$\delta = r - \mu, \quad \mu \leftarrow \mu + \frac{\delta}{n}, \quad \delta_2 = r - \mu, \quad M_2 \leftarrow M_2 + \delta \cdot \delta_2$$
  3. After warm-up ($n \ge 10$):
     $$\sigma = \sqrt{\frac{M_2}{n - 1}}$$
     If $\sigma > 0.5$, compute the Z-score:
     $$z = \frac{r - \mu}{\sigma}$$
  4. **Alert Thresholds (`rule_id = 8001`, `DetectorType::EWMA_ZSCORE`):**
     - $z \ge 7.0 \implies$ `CRITICAL`
     - $z \ge 4.0 \implies$ `HIGH`
- **Complexity:** $O(1)$ time and $O(1)$ memory per `EventID`.

---

### 5.6 Count-Min Sketch Novelty Filter

Implemented in `CountMinSketch` (`include/anomaly_engine.hpp`) to flag never-before-seen `(entity_hash, event_id, logon_type)` tuples in fixed memory:

- **Dimensions:** $d = 4$ hash rows $\times$ $w = 4,096$ `uint32_t` counters (`64 KB` total).
- **Composite Key:**
  $$\text{key} = \text{entity\_hash} \oplus (\text{event\_id} \ll 32) \oplus (\text{logon\_type} \ll 48)$$
- **Update & Query (`insert_and_query`):**
  - For each row $r \in \{0, 1, 2, 3\}$ with distinct 64-bit salt `kSeeds[r]`:
    $$\text{col}_r = \text{mix64}(\text{key} \oplus \text{kSeeds}[r]) \ \& \ 4095$$
    Increment `table[r][col_r]` (saturating at `UINT32_MAX`) and track $\hat{c} = \min_{r} \text{table}[r][\text{col}_r]$.
- **Trigger Condition:** Once `total_events_ > 1000` (warm-up complete), if $\hat{c} == 1$ and `event_id` is security-relevant (`4624, 4625, 4672, 4688, 4776, 7045`), emit `NOVELTY` (`rule_id = 9001`, `Severity::LOW`).
- **Complexity:** $O(d) = O(1)$ (4 hashes/increments per event).

---

### 5.7 BinXML EventID Scanner (EVTX)

Implemented in `EvtxMmapReader` (`src/evtx_mmap.cpp`):

- Validates the 4,096-byte `ElfFile\0` header and iterates 65,536-byte `ElfChnk\0` chunks up to `free_space_off` (chunk offset `48`).
- Walks variable-length records starting at chunk offset `512`, validating magic `0x00002A2A`, extracting `rec_id`, `timestamp_100ns`, and the BinXML payload span.
- **`scan_binxml_event_id`:** Scans the BinXML byte span for the `0x06 0x00` value-type marker followed by a 16-bit integer in `[1, 65000]`, avoiding full BinXML DOM/XML reconstruction on the hot path.

---

### 5.8 Batched Async Staging & Rate-Limited Mirroring

Implemented in `ColdSink` (`src/cold_sink.cpp`):

- **JSONL Staging:** Formats alerts into a `65,536`-byte (`64 KB`) RAM staging buffer and issues a single `WriteFile()` syscall when `staging_len >= 49,152` (`48 KB`) **or** `100 ms` have elapsed since the last flush.
- **NTSTATUS Mapping:** Translates common Windows authentication status codes (`0xC0000064` `STATUS_NO_SUCH_USER`, `0xC000006A` `STATUS_WRONG_PASSWORD`, `0xC000006D` `STATUS_LOGON_FAILURE`, `0xC0000234` `STATUS_ACCOUNT_LOCKED_OUT`, etc.) to human-readable strings.
- **Console Rate Limiting:** Mirrors `HIGH` and `CRITICAL` alerts to `WriteConsoleA` / `WriteFile` capped at `20` lines per 1-second tumbling window (`kMaxConsoleLinesPerSec = 20`) to prevent console I/O from stalling the sink.
- **Rolling Telemetry:** Emits `[TELEMETRY] Events/s | Drops | Alerts | Queue Depth | P99 ns` every `1,000 ms`.

---

## 6. Module & File Reference

| File | Responsibility |
|---|---|
| [`CMakeLists.txt`](CMakeLists.txt) | C++20 CMake build configuration (`sec` executable, links `advapi32`, `tdh`, `kernel32`) |
| [`include/types.hpp`](include/types.hpp) | Cache-line-aligned `NormalizedEvent` (64 B), `AlertRecord` (64 B), and enums |
| [`include/spsc_ring_buffer.hpp`](include/spsc_ring_buffer.hpp) | Lock-free power-of-two SPSC ring buffer with isolated `head_`/`tail_`/`drops_` |
| [`include/hash.hpp`](include/hash.hpp) | Inline `xxhash64` and SplitMix64 `mix64` |
| [`include/cold_arena.hpp`](include/cold_arena.hpp) | 64 MiB circular byte arena for out-of-band raw strings (`user`, `ip`, `cmd`) |
| [`include/logon_table.hpp`](include/logon_table.hpp) | 16,384-slot bounded open-addressing Windows logon session state tracker |
| [`include/anomaly_engine.hpp`](include/anomaly_engine.hpp) | `AnomalyEngine`, `CountMinSketch`, `EwmaWelfordState`, `CorrelationSlot`, JSON rule loader |
| [`include/etw_ingest.hpp`](include/etw_ingest.hpp), [`src/etw_ingest.cpp`](src/etw_ingest.cpp) | Real-time ETW trace session (`SecRTSession`) for Kernel-Process & Security-Auditing |
| [`include/evtx_mmap.hpp`](include/evtx_mmap.hpp), [`src/evtx_mmap.cpp`](src/evtx_mmap.cpp) | Memory-mapped `.evtx` chunk/record parser & BinXML EventID scanner |
| [`include/cold_sink.hpp`](include/cold_sink.hpp), [`src/cold_sink.cpp`](src/cold_sink.cpp) | Async JSONL staging sink, `NTSTATUS` enrichment, console rate limiter, telemetry |
| [`src/main.cpp`](src/main.cpp) | CLI parsing, 3-core thread pinning, `--benchmark` QPC harness, graceful shutdown |
| [`rules/default_rules.json`](rules/default_rules.json) | Default Sigma and correlation rules (`1001`–`1006`) |

---

## 7. Build & Usage

### Prerequisites
- Windows (Win32 API, ETW, TDH)
- CMake `>= 3.24`
- C++20 compiler (MSVC / Clang / MinGW)

### Build

```powershell
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

### Run Modes

```powershell
# 1. Synthetic 1,000,000-event throughput & QPC latency benchmark (p50 / p99 / p99.9)
.\build\Release\sec.exe --benchmark --rules rules\default_rules.json --out alerts.jsonl

# 2. Offline memory-mapped .evtx analysis
.\build\Release\sec.exe --evtx C:\Windows\System32\winevt\Logs\Security.evtx --rules rules\default_rules.json --out alerts.jsonl

# 3. Live ETW real-time monitoring (requires elevated Administrator terminal)
.\build\Release\sec.exe --live --rules rules\default_rules.json --out alerts.jsonl
```

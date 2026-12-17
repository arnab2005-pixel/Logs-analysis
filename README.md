# Logs-analysis
At the hardware level, low-latency C++ is mostly about **how bytes move from RAM into your CPU's L1 cache**. Normal software is slow not because the CPU can't do math fast enough, but because the CPU spends most of its time stalled, waiting for scattered memory fetches and heap allocations (`new`/`malloc`).

Here is what is actually happening in memory and on the CPU across the two input boundaries.

## 1. Boundary 1: What Windows Hands You (Messy, Temporary Memory)

When an event happens on Windows, the OS gives your ingestion thread a pointer to raw, variable-sized bytes:

* **In ETW (**`PEVENT_RECORD`**):** Windows allocates an internal kernel buffer, writes the event into it, and calls your callback function with a pointer (`PEVENT_RECORD`). **You do not own this memory.** The instant your callback returns, Windows is free to overwrite that buffer with the next event.

* **In&#x20;**`.evtx`**&#x20;(**`std::span<const std::byte>`**):** `MapViewOfFile` maps the fileaw on disk directly into your process's virtual address space. You get a raw pointer to 64 KB chunks of binary XML (BinXML)—no `std::ifstream` copying, no XML text strings.

* **In&#x20;**`.log`**&#x20;files (**`std::span<const char>`**):** You pre-allocate a raw `char` array, hand its address to Windows via `ReadFile`, and Windows DMA-writes the bytes straight into your array.

**The problem:** You cannot pass these raw pointers straight to your anomaly detector because they have different formats, variable lengths, and (for ETW) expire immediately. You need to copy the essential data out as fast as possible.

## 2. Boundary 2: Why We Pack It Into a 64-Byte Struct

Modern x86-64 CPUs **never read a single byte from RAM**. Whenever you read a variable, the memory controller fetches a fixed **64-byte block** called a **cache line** and loads it into the CPU's L1 cache (which takes ~1 nanosecond to read, compared to ~100 nanoseconds for main RAM).

Look at what happens in memory with `NormalizedEvent`:

|                 |                                    |          |                                                     |
| --------------- | ---------------------------------- | -------- | --------------------------------------------------- |
| **Byte Offset** | **Field**                          | **Size** | **Purpose**                                         |
| `0 – 7`         | `timestamp_100ns`                  | 8 B      | Exact event time as a single integer                |
| `8 – 15`        | `logon_id`                         | 8 B      | Key to link `4624` (Logon) with `4634` (Logoff)     |
| `16 – 23`       | `entity_hash`                      | 8 B      | 64-bit hash of username / IP / log template         |
| `24 – 31`       | `raw_payload_ref`                  | 8 B      | Offset into the cold-path buffer (for strings)      |
| `32 – 43`       | `pid`, `tid`, `status_code`        | 12 B     | Three 4-byte integers packed back-to-back           |
| `44 – 47`       | `event_id`, `provider_id`          | 4 B      | Two 2-byte integers                                 |
| `48 – 50`       | `logon_type`, `opcode`, `source`   | 3 B      | Three 1-byte flags/enums                            |
| `51 – 63`       | Padding (`_pad[5]` + 8 B tail pad) | 13 B     | Pads total size to exactly 64 bytes (`alignas(64)`) |

_(Note: fields are intentionally ordered largest-to-smallest—8B, 4B, 2B, 1B—so the compiler doesn't waste space inserting alignment gaps between fields. With _`alignas(64)`_, the remaining 13 bytes at the end can be declared as _`_pad[13]`_ so the struct is cleanly 64 bytes with no implicit compiler tail padding.)_

### Three Low-Level Guarantees This Gives You

1. **One Cache-Line Fetch (**`alignas(64)`**):** Because the struct starts on a 64-byte memory boundary and is 64 bytes long, the entire event lives inside **one single cache line**. When the detector thread reads `event.event_id`, the CPU automatically pulls all the other fields (`timestamp`, `pid`, `logon_id`, `entity_hash`) into L1 cache for free in the same fetch. Without `alignas(64)`, a struct could straddle two cache lines, doubling memory fetches.

2. **Zero Heap Allocations (**`std::is_trivially_copyable_v`**):** If you put a `std::string username` inside this struct, every event would trigger a `malloc` on the heap (which acquires an internal OS lock and can take microseconds) and store a pointer to some random address in RAM. When the detector reads `username`, the CPU suffers a **cache miss** chasing that pointer. By keeping only fixed integers, the ring buffer is just a flat contiguous array (`NormalizedEvent buffer[65536]`) allocated **once** at startup. Copying an event into the ring buffer compiles down to just two or four CPU vector instructions (`vmovdqa` / `memcpy`).

3. **No False Sharing:** In a ring buffer, the ingestion thread writes to `buffer[head]` while the detector thread reads from `buffer[tail]`. Because every slot is 64-byte aligned, two adjacent events never share the same cache line—preventing two CPU cores from fighting over ownership of the same 64-byte block.

## 3. The String Trick: Hot Path vs. Cold Path

Logs contain variable-length strings (usernames, file paths, command lines). You still need them if an attack happens, so how do you avoid putting them in the 64-byte struct?

You split the data into two parallel lanes:

1. **Hot Path (Every Event):** While reading the raw Windows buffer, the ingestion thread hashes the string (e.g., `"Administrator"` -> `0x8F3A19C044B210E1`) using a fast hash like xxHash64 and puts that 8-byte integer into `entity_hash`.

2. **Cold-Path Arena (Raw Bytes Storage):** Simultaneously, if you want to preserve the raw text, you append the raw bytes into a separate, large circular byte buffer (an arena) and store its starting index in `raw_payload_ref`.

3. **Detection (Integers Only):** The anomaly detector never touches strings. Checking if a user is rare or bursting is just integer math and hash-table lookups on `entity_hash` and `event_id`—taking **tens of nanoseconds**.

4. **Alerting (0.01% of Events):** Only when an anomaly actually fires does the detector hand `raw_payload_ref` to a slow background thread, which goes to the cold-path arena, reads the original strings, formats the human-readable alert, and writes it to disk.

## 4. End-to-End Trace of a Single Event

Follow one Windows `4624` (Logon) event through the machine:

1. **Kernel fires event:** Windows writes raw binary bytes for Event `4624` into a kernel trace buffer and invokes your ETW callback on **Core 1**.

2. **Extract & Pack:** Core 1 reads `EventId`, `ProcessId`, `TimeStamp`, and `TargetLogonId` directly from raw memory offsets, hashes the username into `entity_hash`, and writes the 64-byte `NormalizedEvent` into `ring_buffer[write_idx]`.

3. **Atomic Publish:** Core 1 executes `write_idx.store(next, std::memory_order_release)`—no mutex, no OS sleep. Callback returns to Windows in ~100 nanoseconds.

4. **Consume & Detect:** **Core 2** (spinning on `ring_buffer`) sees `write_idx` advance, loads `ring_buffer[read_idx]` into its L1 cache in a single 64-byte fetch, updates its logon hash table and EWMA rate counter, and advances `read_idx`.

5. **Cold-Path Alert (Only if anomalous):** If the Z-score spikes or the `(entity_hash, logon_type)` pair is unseen, Core 2 drops a lightweight alert struct into a second queue for **Core 3** to resolve strings and log the alert.

```mermaid
flowchart TB
    %% ── External Sources ──
    subgraph SRC["0. Windows Event & Log Sources"]
        direction LR
        S_ETW["Live Kernel & User Providers<br/>(ETW In-Memory Buffers)"]
        S_EVTX["Offline .evtx Files<br/>(64 KB BinXML Chunks)"]
        S_LOG["Flat Text .log Files<br/>(Async File Handles)"]
    end

    %% ── Layer 1 & 3: Ingestion & Normalization ──
    subgraph ING["Layer 1 & 3 — Ingestion & Binary Normalization (Core 1, Pinned)"]
        direction TB
        I_ETW["ETW Real-Time Callback<br/>(PEVENT_RECORD Pointer)<br/>Must return immediately"]
        I_EVTX["Memory-Mapped Parser<br/>(CreateFileMapping / MapViewOfFile)<br/>Zero-copy std::span&lt;const std::byte&gt;"]
        I_LOG["IOCP + OVERLAPPED ReadFile<br/>(ReadDirectoryChangesW)<br/>Pre-allocated char buffers"]

        EXTRACT["Fast Binary Extractor (No XML / No TDH)<br/>Reads: FILETIME, PID, TID, EventID,<br/>ProviderID, NTSTATUS, LogonID, Opcode"]
        HASH["Fast Non-Crypto Hash<br/>(xxHash64 / xxHash3)<br/>Username / IP / Log Template -> uint64_t"]
        PACK["Pack into NormalizedEvent<br/>(alignas(64), trivially copyable, 0 malloc)"]

        ARENA[("Cold-Path Circular Byte Arena<br/>(Pre-allocated Raw String Storage)<br/>Returns uint64_t raw_payload_ref")]
    end

    %% ── Layer 2: Lock-Free Transport ──
    subgraph LFT["Layer 2 — Lock-Free Transport (Shared RAM, Zero Mutex)"]
        direction LR
        RB1[["SPSC / MPSC Ring Buffer<br/>NormalizedEvent[65536] (64B slots)<br/>std::atomic write_idx (memory_order_release)<br/>std::atomic read_idx (memory_order_acquire)"]]
    end

    %% ── Layer 4: Anomaly Detection Engine ──
    subgraph DET["Layer 4 — Two-Tier Anomaly Engine (Core 2, Pinned)"]
        direction TB
        SPIN["Busy-Spin Consumer (_mm_pause)<br/>Single 64-byte L1 Cache-Line Fetch"]
        DISP{"O(1) EventID<br/>Dispatch Table"}

        subgraph CORR["Stateful Correlation (WELA-Style Domain Logic)"]
            LOGON_MAP[("Bounded Open-Addressing Hash Map<br/>Key: TargetLogonId (uint64_t)<br/>Tracks: 4624, 4634, 4647, 4672, 4776<br/>TTL / LRU Eviction -> Noise Reduction")]
        end

        subgraph T1["Tier 1: Deterministic & Streaming Stats (ns - us)"]
            EWMA["Burst / Rate Detector<br/>(EWMA + Welford Online Z-Score)"]
            CMS["Rarity / Novelty Filter<br/>(Count-Min Sketch / Bloom Filter)"]
            FSM["Sequence Validator<br/>(Markov Transition Table / FSM)"]
        end

        subgraph T2["Tier 2: Optional Online ML (sub-ms)"]
            HST["Half-Space Trees<br/>(Streaming Isolation Forest on flat arrays)"]
        end

        DECIDE{"Anomaly Triggered?<br/>(Score > Threshold OR<br/>Unseen Tuple OR Bad Transition)"}
    end

    %% ── Secondary Alert Queue ──
    subgraph AQ["Alert Queue (Lock-Free Hand-Off)"]
        RB2[["Low-Priority Alert Ring Buffer<br/>Lightweight AlertRecord (event metadata +<br/>severity + score + raw_payload_ref)"]]
    end

    %% ── Layer 5: Cold-Path Async Sink ──
    subgraph SINK["Layer 5 — Asynchronous Output Sinks (Core 3, Cold Path)"]
        direction TB
        ENRICH["Cold-Path Enricher<br/>1. Lookup raw bytes via raw_payload_ref<br/>2. Resolve schemas (TdhGetEventInformation)<br/>3. Map NTSTATUS hex -> text (Config tables)"]
        FMT["Format JSONL Record<br/>Append to 64 KB Staging Buffer (RAM)"]
        FLUSH{"Flush Condition Met?<br/>Buffer >= 48-64 KB<br/>OR Timer >= 100 ms"}

        OUT_FILE[/"Primary Sink: Batched Disk File<br/>Single WriteFile() syscall -> alerts.jsonl"/]
        OUT_PIPE[/"Optional Sink: Local Named Pipe<br/>\\.\pipe\anomaly_stream -> GUI / Web UI"/]

        SEV{"Severity >= HIGH<br/>AND Rate <= 20 lines/sec?"}
        OUT_TERM[/"Secondary Sink: Windows Console<br/>Throttled WriteConsoleA() summary"/]
        STAT["1-Second Rolling Telemetry<br/>(Events/s | Drops | Anomalies | Queue Depth)"]
    end

    %% ── Connections ──
    S_ETW --> I_ETW
    S_EVTX --> I_EVTX
    S_LOG --> I_LOG

    I_ETW --> EXTRACT
    I_EVTX --> EXTRACT
    I_LOG --> EXTRACT

    EXTRACT --> HASH
    EXTRACT -. "Variable-length strings<br/>(CommandLine, User, Path)" .-> ARENA
    ARENA -. "uint64_t offset" .-> PACK
    HASH --> PACK
    PACK -->|"Single memcpy / vmovdqa<br/>+ atomic release"| RB1

    RB1 -->|"atomic acquire"| SPIN
    SPIN --> DISP

    DISP -->|"4624 / 4634 / 4647 / 4672 / 4776"| LOGON_MAP
    DISP -->|"All Event IDs"| EWMA
    DISP -->|"All Event IDs"| CMS
    DISP -->|"State Events"| FSM
    LOGON_MAP -->|"Elapsed time &<br/>session features"| T2
    DISP -->|"Feature vector"| HST

    EWMA --> DECIDE
    CMS --> DECIDE
    FSM --> DECIDE
    HST --> DECIDE
    LOGON_MAP -->|"Orphan / Suspicious<br/>Logon"| DECIDE

    DECIDE -->|"No (~99.9% dropped)"| SPIN
    DECIDE -->|"Yes (AlertRecord)"| RB2

    RB2 --> ENRICH
    ARENA -. "Read ONLY on alert" .-> ENRICH
    ENRICH --> FMT
    FMT --> FLUSH
    FLUSH -->|"Yes"| OUT_FILE
    FLUSH -->|"Yes (Optional)"| OUT_PIPE

    FMT --> SEV
    SEV -->|"Yes"| OUT_TERM
    STAT --> OUT_TERM

    %% ── Styling ──
    classDef hot fill:#2b1a1a,stroke:#e05252,stroke-width:2px,color:#f5e6e6;
    classDef queue fill:#1a2733,stroke:#4da6ff,stroke-width:2px,color:#e6f2ff;
    classDef cold fill:#1a2b22,stroke:#47b881,stroke-width:2px,color:#e6f5ed;
    classDef decision fill:#2e2618,stroke:#e0a84d,stroke-width:2px,color:#fff5e0;

    class I_ETW,I_EVTX,I_LOG,EXTRACT,HASH,PACK,SPIN,EWMA,CMS,FSM,HST,LOGON_MAP hot;
    class RB1,RB2,ARENA queue;
    class ENRICH,FMT,OUT_FILE,OUT_PIPE,OUT_TERM,STAT cold;
    class DISP,DECIDE,FLUSH,SEV decision;
```

## 4. End-to-End Latency Breakdown (Streaming)

|                                          |                  |                                                       |
| ---------------------------------------- | ---------------- | ----------------------------------------------------- |
| **Stage**                                | **Latency**      | **Notes**                                             |
| OS Event Dispatch (`EvtSubscribe`)       | ~100 µs – 1 ms   | In-memory IPC from the EventLog service (`wevtsvc`).  |
| Binary Property Extraction (`EvtRender`) | ~100 ns          | Using `EvtCreateRenderContext` (`EVT_VARIANT` array). |
| Anomaly Check                            | ~100 ns          | Your custom C++ rule/threshold check.                 |
| Full XML Render (Anomalies Only)         | ~5 µs            | Only runs on the rare events that match.              |
| UI / Console Output                      | ~0.5 ms – 2 ms   | Async write to console or IPC pipe to GUI.            |
| **Total Time to Screen**                 | **~1 ms – 4 ms** | **Per anomaly, in real time.**                        |

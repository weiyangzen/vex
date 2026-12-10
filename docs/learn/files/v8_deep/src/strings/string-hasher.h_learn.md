# `src/strings/string-hasher.h` — V8 Deep Learn Note (`depth=why`)

- **Upstream Repository**: `https://github.com/v8/v8`
- **Pinned Commit SHA**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Primary Source**: `src/strings/string-hasher.h` (paired with `src/strings/string-hasher-inl.h`, `src/numbers/hash-seed.h`, `src/objects/name.h`, `src/objects/string.h`)
- **Scope**: DoS-resistant seeded `rapidhash`, encoding-invariant 1-byte/2-byte SIMD canonicalization, inline array/integer-index bit-packing, bijective seeded array-index scrambling, non-zero hash sentinels, and trivial length hashing.

## What

`src/strings/string-hasher.h` declares V8's string hashing interface (`StringHasher`, `RunningStringHasher`, `SeededStringHasher`, `StringEquals`, and `detail::IsOnly8BitSIMD`), which packs a string's hash and index classification into a single 32-bit `Name::raw_hash_field`. It combines four invariants in one pass: (1) per-Isolate seeded `rapidhash` keyed by a 64-bit seed and three 64-bit secrets in `ReadOnlyRoots::hash_seed()` to defeat hash-flooding DoS; (2) encoding-invariant hashing so 2-byte UTF-16 strings whose code units all fit in Latin-1 (`<= 0xFF`) produce the exact same hash as 1-byte strings while signaling `out_one_byte_content` for single-pass internalization narrowing; (3) inline ECMAScript array-index (`0..2^32 - 2`) and 64-bit integer-index (`< 2^53`) recognition with bijective 3-round seeded scrambling (`V8_ENABLE_SEEDED_ARRAY_INDEX_HASH`); and (4) bounded latency via length-only `GetTrivialHash` above `String::kMaxHashCalcLength` (`16383`) plus a non-zero sentinel (`kZeroHash = 27`).

## How

- Hash general strings with per-Isolate seeded `rapidhash(chars, length, seed.seed(), seed.secret())` using a 64-bit startup/flag seed and three 64-bit derived secrets stored in `HashSeed::Data`, masking to 30 `Name::Hash::HashBits` and substituting `StringHasher::kZeroHash = 27` whenever the masked hash is `0` so zero remains reserved as an uncomputed/internal sentinel — evidence: `src/strings/string-hasher.h:50-53,73-76`, `src/strings/string-hasher-inl.h:31-38,55-84,370-374`, `src/numbers/hash-seed.h:42-49`, and `src/objects/name.h:193-198`
- Guarantee identical hashes for 1-byte and Latin-1-only 2-byte strings by checking `detail::IsOnly8Bit` (scalar loop for `len <= 16`, `detail::IsOnly8BitSIMD` for `len > 16`), routing 1-byte-compatible 2-byte strings through `detail::HashConvertingTo8Bit`, and propagating `out_one_byte_content` so internalization narrows 2-byte inputs without rescanning — evidence: `src/strings/string-hasher.h:22-26,46-53` and `src/strings/string-hasher-inl.h:27-29,40-76`
- Parse canonical base-10 array indices (`"0"` or `[1-9][0-9]*`, rejecting leading zeros like `"01"`) inside `HashSequentialString` via `TryParseArrayIndex` (using `uint64_t` on 64-bit hosts to eliminate mul overflow, or `index + 1 < kMinValidValue + 1` wrap detection on 32-bit hosts) and pack `[2-bit kIntegerIndex | 24-bit ArrayIndexValue | 6-bit ArrayIndexLength]` (`kMaxCachedArrayIndexLength = 7`, since `10^7 < 2^24`) — evidence: `src/strings/string-hasher.h:55-68`, `src/strings/string-hasher-inl.h:111-131,193-261,306-319`, and `src/objects/name.h:157-240`
- Defend cached array-index hashes against hash-flooding DoS under `V8_ENABLE_SEEDED_ARRAY_INDEX_HASH` via a 3-round bijective xorshift-multiply permutation (`SeedArrayIndexValue`: `x ^= x >> 12; x = (x * m_i) & 0xFFFFFF` using odd `m1, m2, m3` derived from `HashSeed::Data::secrets`) with exact O(1) inversion (`UnseedArrayIndexValue`) via precomputed modular inverses `m1_inv, m2_inv, m3_inv` mod `2^24` (valid because `kArrayIndexHashShift = 12 >= 24/2` makes `x ^= x >> 12` an involution) — evidence: `src/strings/string-hasher.h:63-71,86-112`, `src/strings/string-hasher-inl.h:133-189`, `src/numbers/hash-seed.h:50-58`, and `src/objects/name.h:176-187`
- Handle 64-bit ECMAScript integer indices (`[2^32 - 1, 2^53 - 1]`) after `TryParseArrayIndex` returns `kOverflow`: `TryParseIntegerIndex` computes `GetUsableRapidHash` tagged `kIntegerIndex`, and whenever the resulting bits accidentally satisfy `Name::ContainsCachedArrayIndex(hash)`, patches in `(kMaxCachedArrayIndexLength + 1) << ArrayIndexLengthBits::kShift` so the integer-index hash can never spoof a cached 24-bit array index — evidence: `src/strings/string-hasher-inl.h:265-290,324-351`
- Short-circuit strings with `length > String::kMaxHashCalcLength` (`16383`) directly to `GetTrivialHash(length)` (storing `length` itself as the hash, checked by `static_assert(String::kMaxLength <= Name::Hash::HashBits::kMax)`), and keep Jenkins one-at-a-time `RunningStringHasher` solely for incremental character-by-character edge cases — evidence: `src/strings/string-hasher.h:28-39,78`, `src/strings/string-hasher-inl.h:88-109,361-366`, and `src/objects/string.h:563`

## Why

### Per-Isolate Seeded `rapidhash` + Precomputed Secrets Over Unseeded Fixed Hash Functions
- driver: Public-facing JS runtimes hash untrusted HTTP headers, JSON property keys, and map keys directly into open-addressed hash tables (`StringTable`, `NameDictionary`); unseeded hashes (FNV-1a, Jenkins, Murmur3 with fixed seeds) allow offline precomputation of thousands of colliding keys, turning `O(N)` insertion into `O(N^2)` CPU DoS.
- alternatives: Unseeded FNV-1a/Murmur3 or cryptographic SHA-256/SipHash-2-4 on every identifier — worse: unseeded hashes are trivially DoS-able, whereas full cryptographic hashes regress short-string property lookup and internalization throughput.
- tradeoff: Requires storing per-Isolate randomized `HashSeed::Data` (seed + 3 secrets + optional 6 array-index multipliers/inverses) in read-only roots and threading `HashSeed` through hashing call sites (with `--hash-seed` override for deterministic replay/snapshots).
- significance: Exposes a direct security gap in VURO's `InternPool` (`platform/frontend/src/intern.rs`) and runtime map hashing, which currently use unseeded FNV-1a.
- level: V (`src/strings/string-hasher.h:50-53,116-121`, `src/strings/string-hasher-inl.h:55-84`, `src/numbers/hash-seed.h:42-59`)

### Bijective 3-Round Xorshift-Multiply Array-Index Scrambling (`V8_ENABLE_SEEDED_ARRAY_INDEX_HASH`)
- driver: Packing raw numeric array indices directly into `Name::raw_hash_field` allowed attackers to craft numeric string keys (`"0"`, `"1024"`, `"2048"`, ...) that trivially collided in power-of-two hash tables while V8 still needed O(1) index recovery without re-parsing decimal strings.
- alternatives: Leaving array-index hashes unseeded or discarding cached index recovery and hashing decimal keys with `rapidhash` — worse: unseeded indices permit numeric-key hash-flooding DoS, while non-invertible hashing forces decimal re-parsing on every `obj["123"]` element access.
- tradeoff: Adds 3 multiply-and-xorshift steps on encode/decode and 24 bytes of precomputed odd multipliers + modular inverses mod `2^24` in `HashSeed::Data`, strictly preserving bijectivity across all `2^24` cached indices.
- significance: Demonstrates a clean, formally verifiable algebraic design (invertible Feistel/ARX bijection mod `2^k`) whenever a runtime wants both DoS-resistant hash dispersion and zero-parse payload recovery in a compact handle/hash word.
- level: V (`src/strings/string-hasher.h:63-71,86-112`, `src/strings/string-hasher-inl.h:133-189`, `src/numbers/hash-seed.h:50-58`)

### Single-Pass SIMD `IsOnly8Bit` + Encoding-Invariant Hashing
- driver: ECMAScript mandates that `"abc"` encoded as 1-byte Latin-1 and `"abc"` encoded as 2-byte UTF-16 are identical strings with identical hashes; scanning 2-byte strings once for hashing and a second time during internalization to decide narrowing doubles memory bandwidth.
- alternatives: Always hashing raw code-unit bytes (breaking 1-byte/2-byte equality) or widening 1-byte strings to UTF-16 during hashing — worse: widening halves hashing speed for ASCII-dominant JS workloads, while separate scans waste cache bandwidth.
- tradeoff: Adds a branchy `len <= 16` scalar vs `IsOnly8BitSIMD` check plus `HashConvertingTo8Bit` conversion helper for 2-byte inputs.
- significance: Reinforces VURO's native UTF-8 decision (`DECIDE`: single canonical UTF-8 byte representation): VURO deletes V8's entire 1-byte/2-byte `IsOnly8BitSIMD` + `HashConvertingTo8Bit` duality completely while still needing word-wide SIMD seeded hashing.
- level: V (`src/strings/string-hasher.h:22-26,46-53`, `src/strings/string-hasher-inl.h:40-76`)

### Length-Only `GetTrivialHash` Above `kMaxHashCalcLength` (`16383`) and Non-Zero `kZeroHash`
- driver: Hashing multi-megabyte strings linearly on every hash-table probe causes latency spikes, and V8 stores `0` in `Name::raw_hash_field` to mean "hash not yet computed" (plus reserving zero for internal properties).
- alternatives: Hashing full strings unconditionally or using a separate boolean `has_hash` bit — worse: full hashing stalls on huge strings, while a separate bit shrinks available hash entropy or widens object headers.
- tradeoff: `GetTrivialHash(length)` deliberately collapses all strings longer than `16383` chars of equal length into the same hash bucket—an explicit latency-vs-collision-DoS tradeoff if an attacker supplies thousands of distinct `>16 KiB` keys of identical length!
- significance: Warns VURO not to blindly copy `GetTrivialHash`: for DoS-safe long-string hashing, sample seeded fixed-size head+mid+tail windows plus length (O(1) bounded work without trivial equal-length collisions).
- level: V (`src/strings/string-hasher.h:73-78`, `src/strings/string-hasher-inl.h:31-38,101-109,361-366`, `src/objects/string.h:563`)

## VURO Gap & Lean 4 Obligations

### Concrete Non-API Gaps Discovered in VURO
- **Unseeded hash-flooding DoS in `InternPool` (`platform/frontend/src/intern.rs:90-106`)**: `hash_bytes` uses fixed-seed FNV-1a (`0xcbf29ce484222325` / `0x100000001b3`) finalized by fixed Murmur3 `hash_u64`; attackers supplying crafted source identifiers or untrusted JSON/HTTP keys can force worst-case collisions into a single shard (`NUM_SHARDS = 64`), degrading `O(1)` lookup to `O(N^2)`.
- **Unseeded `Fnv1a64` in codecs (`targets/cpu_io/codecs/src/lib.rs:55-75`)**: Suitable strictly for deterministic benchmark checksums (`W3`), but VURO lacks a dedicated per-process randomly seeded table hasher (`rapidhash` / `SipHash-1-3` / keyed `BLAKE3`) with an explicit `--hash-seed` / `DST` deterministic override for simulation replay.
- **Byte-at-a-time hashing & unbounded long-string cost (`platform/frontend/src/intern.rs:91-96`)**: `hash_bytes` hashes one byte per loop iteration with no 64-bit word mixing and no bounded-latency strategy for huge strings (which must use seeded head+mid+tail+length sampling rather than V8's equal-length-colliding `GetTrivialHash`).
- **Missing non-zero hash sentinel discipline**: Any VURO hash table storing compact 32-bit/64-bit cached hashes alongside empty/tombstone states must enforce a non-zero remap (analogous to `kZeroHash = 27`) so `0` can never alias an uninitialized slot.

### Lean 4 Proof Obligations (`formal/Specs/StringHasherProps.lean`)
- `SeedArrayIndex_Bijection`: For all odd `m1, m2, m3 : BitVec 24` with `m_i * m_i_inv = 1` (mod `2^24`) and `kShift = 12`, `unseed (seed x) = x` and `seed (unseed y) = y` for every `x, y : BitVec 24` (proving `x ^^^ (x >>> 12)` is an involution and odd multiplication is invertible mod `2^24`).
- `UsableHash_NonZero_And_Bounded`: For all seeds `k` and byte slices `s`, `convertRawHashToUsableHash (rawHash k s) ≠ 0` and `< 2^30`.
- `IntegerIndex_DisjointFromCachedArrayIndex`: For every 64-bit integer index `n ∈ [2^32 - 1, 2^53 - 1]`, the patched `raw_hash_field` never satisfies `containsCachedArrayIndex`, preventing cache confusion with 24-bit array indices.
- `TryParseArrayIndex_CanonicalDecimal`: `tryParseArrayIndex s = some idx` iff `s` is canonical base-10 (`"0"` or `[1-9][0-9]*`, zero leading zeros, no 32-bit wrap overflow) with `idx < 2^32 - 1`.

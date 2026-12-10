# `src/json/json-parser.h` — V8 Deep Learn Note (`depth=why`)

- **Upstream Repository**: `https://github.com/v8/v8`
- **Pinned Commit SHA**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Primary Source**: `src/json/json-parser.h` (paired with `src/json/json-parser.cc`, `src/json/json-common-inl.h`)
- **Scope**: Dual-width SIMD JSON parser, hybrid recursive/iterative stack-overflow DoS guard, GC-safe cursor pinning, strict control-char/escape/surrogate/number validation, map-feedback key matching, and bounded internalization.

## What

`src/json/json-parser.h` declares V8's specialized ECMAScript JSON parser (`JsonParser<uint8_t>` and `JsonParser<uint16_t>`) together with its zero-copy token descriptors (`JsonString`, `JsonProperty`), register-pinned scanner cursor (`LocalCursor<Char>`), explicit continuation stack (`JsonContinuation`, `JsonContinuations`), and reviver walker (`JsonParseInternalizer`). It solves a sharp dual problem: achieving near-SIMD-memory-bandwidth parsing on normal JSON payloads via speculative recursion, map-feedback key matching, and 9-digit Smi fast paths, while defending a moving-GC managed runtime against adversarial inputs (deeply nested stack-overflow payloads, raw control characters, malformed escapes/numbers, string-table flooding, and GC pointer invalidation).

## How

- Represent scanned strings lazily in `JsonString` via `(start_|index_, length_, needs_conversion_:1, internalize_:1, has_escape_:1, is_index_:1)` and make `GetKeyChars` return an empty vector whenever `key.has_escape()` is true so map-transition byte-compare fast paths never compare raw escaped source bytes against decoded property names — evidence: `src/json/json-parser.h:29-98,596-604`
- Pin `JsonParser::cursor_` in a CPU register inside hot loops via non-escaping `LocalCursor<Char>` (SROA avoids `-fno-strict-aliasing` and cold-bailout stores), bracketing every GC/cold call with `SuspendScope` (`Flush()`/`Reload()`) and registering `UpdatePointersCallback` as a `GCEpilogueCallback` whenever `chars_may_relocate_` is true — evidence: `src/json/json-parser.h:207-324,705-723,761-769` and `src/json/json-parser.cc:434-450,652-664`
- Prevent deeply nested JSON stack-overflow DoS without paying heap-stack overhead on normal inputs by checking `StackLimitCheck::HasOverflowed()` at the start of `ParseJsonObject` and `ParseJsonArray` and switching seamlessly to the iterative heap-backed `ParseJsonValue<false>()` state machine (`JsonContinuations`, bit-packing 2-bit `TypeField` + 30-bit `IndexField`), while guarding reviver recursion with `STACK_CHECK_VALUE` — evidence: `src/json/json-parser.h:354-463,643-649` and `src/json/json-parser.cc:378-382,1438-1444,1499-1505,1618-1744`
- Scan strings using Highway SIMD (`hw::CappedTag<Char, 16 / sizeof(Char)>`) and a 256-entry `character_json_scan_flags` bitfield table (`EscapeKindField`, `MayTerminateStringField`, `NumberContinuationField`), unconditionally rejecting unescaped control characters `< 0x20` (`kJsonParseBadControlCharacter`), rejecting any backslash escape outside `"`, `\`, `/`, `b`, `f`, `n`, `r`, `t`, `u` (`kJsonParseBadEscapedCharacter`), and validating exact 4-hex-digit `\uXXXX` via `ScanUnicodeCharacter()` (`kJsonParseBadUnicodeEscape`) — evidence: `src/json/json-parser.h:589-595` and `src/json/json-parser.cc:81-139,718-726,2267-2407`
- Track the bitwise OR `bits` of decoded code units across `ScanJsonString` so 2-byte inputs containing only Latin-1 (`<= 0xFF`) narrow to `SeqOneByteString` while 1-byte inputs with `\u0100..` widen to `SeqTwoByteString`, and enforce `SBXCHECK_GE(length, 2)` in `DecodeString` before writing UTF-16 surrogate pairs (while preserving ECMAScript's WTF-16 acceptance of lone `\uD800..\uDFFF` code units) — evidence: `src/json/json-parser.h:608-615` and `src/json/json-parser.cc:2180-2190,2241-2257,2286-2353,2383-2388`
- Enforce strict RFC 8259 / ECMA-262 number grammar via three tiers: `-0` → `-0.0` (double) vs `0` → `Smi(0)` and up to 9 digits via SWAR `ScanUpTo8MoreDecimalDigits` (`static_assert(Smi::IsValid(±999'999'999))`), general fractional/exponent parsing via `fast_float::from_chars_advanced(..., chars_format::json)`, and cold `ReparseJsonDoubleForError` rejecting leading zeros (`01`), trailing `.`, bare `-`, missing exponent digits, or `1e1e`, followed by top-level `EXPECT_NEXT(EOS)` — evidence: `src/json/json-parser.h:616-638` and `src/json/json-parser.cc:150-170,675-677,1934-2083`
- Accelerate repeated object layouts via map-feedback key matching (`ParseFastJsonObjectProperties` / `ParseUnknownJsonObjectProperties` / `FastKeyMatch`), gating the fast path on `DescriptorArray::FastIterableState::kJsonFast` (direct 1-byte, `length <= kMaxFastJsonKeyLength = String::kMaxLength - 4`, unescaped, enumerable data fields), while bounding heuristic internalization of short non-key strings (`length < 10`) by `remaining_heuristic_internalizations_` to block string-table bloat DoS — evidence: `src/json/json-parser.h:650-666,770-772`, `src/json/json-common-inl.h:100-136`, and `src/json/json-parser.cc:414-415,1099-1112,1268-1434,2135-2178`
- Pre-size inline `SmallVector` scratch buffers (`element_stack_<128>`, `property_stack_<32>`, `double_elements_<64>`, `smi_elements_<64>`, ~2.5 KiB total) inside the non-recursively instantiated `JsonParser` so numeric arrays stay unboxed without per-element `HeapNumber` allocations, and isolate `CheckRawJson` / `ParseRawJson` for strict single-primitive raw JSON checks — evidence: `src/json/json-parser.h:336-339,752-760` and `src/json/json-parser.cc:975-1015,1515-1589`

## Why

### Hybrid C++ Recursion + Heap-Backed `JsonContinuations` Fallback on `StackLimitCheck`
- driver: Untrusted JSON with tens of thousands of nested `[` or `{` triggers fatal C++ stack overflow in pure recursive-descent parsers, whereas pure iterative parsers pay extra state-machine dispatch and continuation-vector traffic on 99.9% of shallow inputs.
- alternatives: Pure recursion with a fixed low depth cap (e.g., 512) or pure iterative parsing — worse: a low cap rejects valid deep ECMAScript inputs (`JSON.parse` spec imposes no small fixed limit), while pure iteration slows down common flat/shallow payloads.
- tradeoff: Duplicates parsing control flow across `ParseJsonValueRecursive` (`ParseJsonObject`/`ParseJsonArray`) and `ParseJsonValue<should_track_json_source>` (`JsonContinuations`), requiring careful `HandleScope` teardown (`PopAndEscape` vs `CloseAndEscape`).
- significance: Highlights a critical security defect in VURO's recursive `skip_json_value`, proving VURO must enforce either an explicit depth cap or an iterative work-stack for untrusted network JSON.
- level: V (`src/json/json-parser.h:354-463,643-649`, `src/json/json-parser.cc:1438-1444,1499-1505,1618-1744`)

### `LocalCursor<Char>` Register Pinning + `GCEpilogueCallback` Pointer Relocation
- driver: Storing `cursor_` as a member of `this` under `-fno-strict-aliasing` forces Clang to spill and reload `this->cursor_` around every cold bailout and stack push, destroying tight inner-loop throughput; yet caching raw `SeqString` pointers across allocations causes UAF when GC compacts the string.
- alternatives: Indexing by `uint32_t offset` on every character load or pinning the source string in non-moving memory — worse: base+offset addressing increases register pressure and arithmetic per byte, and copying/pinning large JSON strings adds extra O(N) memory traffic.
- tradeoff: Requires strict `V8_NODISCARD` discipline (`SuspendScope` before any GC-capable call) and explicit `AddGCEpilogueCallback`/`RemoveGCEpilogueCallback` lifecycle management.
- significance: Demonstrates why VURO's zero-GC slice/Arena architecture (`&[u8]` never moves!) can achieve V8's `LocalCursor` register speed natively without `GCEpilogueCallback` or `SuspendScope` complexity.
- level: V (`src/json/json-parser.h:207-324,705-723,761-769`, `src/json/json-parser.cc:434-450`)

### 9-Digit SWAR Smi Fast Path + `fast_float::chars_format::json` + Cold Error Reparser
- driver: Most JSON numbers are small integers (`<= 9` digits), while general decimals demand exact IEEE-754 round-to-nearest-even (`fast_float`) and precise ECMAScript syntax error diagnostics (`kJsonParseNoNumberAfterMinusSign`, `kJsonParseUnterminatedFractionalNumber`, `kJsonParseExponentPartMissingNumber`).
- alternatives: Routing every number through `fast_float` or implementing full IEEE-754 decimal conversion inline — worse: invoking general float parsing on small integers hurts latency, while rejecting `fast_float` risks Eisel-Lemire/Clinger rounding bugs on boundary decimals.
- tradeoff: Adds a cold `V8_NOINLINE ReparseJsonDoubleForError` pass when `fast_float` reports `invalid_argument` or stops before a second `'e'`/`'E'` (`"1e1e"`), keeping error-message precision off the hot path.
- significance: Exposes exact boundary cases (`-0` vs `0`, leading zeros, `1e1e`, trailing `.`, 10-digit Smi overflow) that VURO's `simd_scan.rs` / `json_schema.rs` currently mishandle.
- level: V (`src/json/json-parser.h:616-638`, `src/json/json-parser.cc:150-170,1934-2083`)

### Bounded Heuristic Internalization + `DescriptorArray::FastIterableState` Key Guards
- driver: Unbounded internalization of arbitrary JSON string values allows attackers to flood the global `StringTable` (memory + GC pause DoS), while unchecked map-feedback key matching on escaped, two-byte, or non-enumerable descriptors causes semantic corruption.
- alternatives: Internalizing every parsed string or never internalizing non-key strings — worse: internalizing all strings enables OOM/table-thrash DoS, while never internalizing misses high-frequency enum/tag value deduplication.
- tradeoff: Introduces per-parse budget `remaining_heuristic_internalizations_` (`length < 10`, 1-byte only; beyond budget, read-only `TryLookupKey` reuse) and tri-state `FastIterableState` (`kUnknown` → `kJsonFast`/`kJsonSlow`) bookkeeping.
- significance: Directly guides VURO's schema-specialized `json_schema.rs` fast path (`try_parse_record_canonical`) and `InternPool` DoS protection boundaries.
- level: V (`src/json/json-parser.h:650-666,770-772`, `src/json/json-common-inl.h:100-136`, `src/json/json-parser.cc:1268-1434,2135-2178`)

## VURO Gap & Lean 4 Obligations

### Concrete Non-API Gaps Discovered in VURO
- **Unbounded recursion stack-overflow DoS (`targets/cpu_io/codecs/src/json_schema.rs:119-158`)**: `skip_json_value` recurses directly on `{` and `[` with zero nesting-depth counter and no explicit work-stack; an adversarial `{"x":[[[[...` unknown field crashes VURO via native stack overflow.
- **Escape, lone-surrogate, and UTF-8 validation bypass (`targets/cpu_io/codecs/src/json_schema.rs:105-117`)**: `parse_json_str` skips `\` via blind `p += 2` without validating escape characters (accepts illegal `\x`/`\0` and even `\` followed by a control byte `< 0x20`), never validates `\uXXXX` hex digits, does **not** decode surrogate pairs or reject **lone UTF-16 surrogates** (`\uD800..\uDFFF`, illegal in RFC 8259 UTF-8 / Rust `str`), and does not validate UTF-8 on non-ASCII string bytes.
- **Number grammar, overflow, and silent truncation (`targets/cpu_io/codecs/src/json_schema.rs:58-72,151-155,172-186`)**: `parse_u64_inline` uses unchecked `val * 10 + d` (panics in debug / silently wraps in release) and accepts illegal leading zeros (`007`); `skip_json_value` accepts malformed `--..ee++` as a valid number; `parse_record_general` silently truncates `u64 as u32`, `i64 as i32`, and `u64 as u8`.
- **Trailing garbage & key-escape bypass**: `json_schema.rs` must enforce strict `EOS` after trailing whitespace, decode escaped keys before matching schema field names (or reject escaped keys in fast path as V8 does via `GetKeyChars`), and enforce deterministic duplicate-key policy + max key/depth limits.

### Lean 4 Proof Obligations (`formal/Specs/JsonParserSafety.lean`)
- `JsonParser_DepthBounded_Total`: For any byte slice `bs` and cap `MAX_DEPTH`, the iterative/depth-guarded parser terminates in `O(|bs|)` steps with stack depth `≤ MAX_DEPTH` and returns `Err(DepthExceeded)` whenever bracket/brace nesting exceeds `MAX_DEPTH`.
- `JsonString_StrictEscapes_And_ValidUtf8`: Every accepted JSON string contains zero raw bytes `< 0x20`, only RFC 8259 escapes (`\" \\ \/ \b \f \n \r \t \uXXXX`), valid UTF-8 source bytes, and rejects lone UTF-16 surrogates (`\uD800..\uDFFF` unpaired) while transcoding valid pairs to U+10000..U+10FFFF.
- `JsonNumber_RFC8259_NoSilentOverflow`: Every accepted number matches `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`; integer schema fields (`u8`/`u32`/`i32`/`u64`) reject out-of-range values with `Err(IntOverflow)` instead of wrapping/truncating.
- `JsonParse_ConsumesToEOS`: `parseJson bs = ok v` implies all remaining bytes after `v` belong strictly to `{0x20, 0x09, 0x0A, 0x0D}` until `bs.size`.

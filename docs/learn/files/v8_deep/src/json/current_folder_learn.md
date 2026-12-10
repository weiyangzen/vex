# `src/json/` — V8 Folder Architecture Learn Note (`depth=why`)

- **Upstream Repository**: `https://github.com/v8/v8`
- **Pinned Commit SHA**: `b280bda3e54ee506b401232b0e874aa23267fe8c`
- **Folder Inventory** (7 files): `json-common-inl.h` (142 LOC), `json-parser.h` (782 LOC), `json-parser.cc` (2,459 LOC), `json-stringifier.h` (19 LOC), `json-stringifier.cc` (3,613 LOC), `DIR_METADATA`, `OWNERS`.
- **Scope**: End-to-end JSON security, encoding, performance, and DoS-defense architecture spanning parsing (`JSON.parse`, `JSON.rawJSON`), shared SWAR escape invariants, and serialization (`JSON.stringify`).

## What

V8's `src/json/` subsystem forms a tightly coupled, symmetric dual-tier codec for ECMAScript JSON (`JSON.parse`, `JSON.rawJSON`, `JSON.stringify`). It factors common fast-key and SWAR escape predicates into `json-common-inl.h`, pairs them with a dual-width (`uint8_t`/`uint16_t`) Highway-SIMD `JsonParser` (`json-parser.h`/`.cc`) that degrades from C++ recursion to a heap-backed `JsonContinuations` state machine under deep nesting, and mirrors that with a speculative `FastJsonStringifier<Char>` (`json-stringifier.h`/`.cc`) that starts in 1-byte mode, promotes mid-stream to 2-byte (`ResumeFrom`) on non-Latin-1 output, or falls back to the general `JsonStringifier` on replacers, gaps, getters, proxies, or cycles. Together, the folder codifies every non-trivial JSON edge case: control-character rejection, UTF-16 lone-surrogate asymmetry, exact IEEE-754 number boundaries, cycle/stack/length DoS caps, and map-feedback key caching.

## How

- Centralize JSON escaping and fast-key invariants in `json-common-inl.h` using `DoNotEscapeFlagTable` (256-byte lookup rejecting `< 0x20`, `0x22 '"'`, `0x5C '\\'`), a 4-lane SWAR `NeedsEscape<SrcChar, PackedT>` detector that also flags UTF-16 surrogates `0xD800..0xDFFF` when `sizeof(SrcChar) == 2`, and `IsFastKey` requiring direct 1-byte strings of `length <= kMaxFastJsonKeyLength = String::kMaxLength - 4` — evidence: `src/json/json-common-inl.h:21-136`
- Share `DescriptorArray::FastIterableState` (`kUnknown` / `kJsonFast` / `kJsonSlow`) across both `JsonParser` (`ParseFastJsonObjectProperties`/`ParseUnknownJsonObjectProperties`) and `FastJsonStringifier` (`SerializeObjectKey`) so validated unescaped 1-byte field keys skip per-character escape checks on both deserialization and serialization — evidence: `src/json/json-parser.cc:1268-1434`, `src/json/json-common-inl.h:123-136`, and `src/json/json-stringifier.cc:2365-2494`
- Enforce asymmetric UTF-16 lone-surrogate compliance across the parse/stringify boundary: `JsonParser::ScanJsonString`/`DecodeString` accepts arbitrary 4-hex `\uXXXX` code units per ECMA-262 WTF-16 string rules (guarded by `SBXCHECK_GE(length, 2)` for surrogate pairs), whereas `JsonStringifier` explicitly inspects `0xD800..0xDFFF` pairs and escapes every lone leading (`0xD800..0xDBFF` without following `0xDC00..0xDFFF`) or lone trailing (`0xDC00..0xDFFF`) surrogate as `\udxxx` per ES2019 well-formed `JSON.stringify` — evidence: `src/json/json-parser.cc:718-726,2241-2257,2375-2389` and `src/json/json-stringifier.cc:1475-1540`
- Guard both directions against stack-overflow, cycle, and output-size DoS: `JsonParser` checks `StackLimitCheck` before recursive object/array descent and falls back to heap-backed `JsonContinuations`, while `JsonStringifier` tracks recursion with `stack_nesting_level_` (`> 10` switches to `need_stack_` cycle checking), runs `StackLimitCheck` (`isolate_->StackOverflow()` + `HandleInterrupts()`), caps circular-error snippets at `kMaxPrintedStringLength = 1000`, and rejects outputs exceeding `String::kMaxLength` (`NewInvalidStringLengthError`) — evidence: `src/json/json-parser.cc:1438-1444,1499-1505,1618-1744` and `src/json/json-stringifier.cc:150-154,554,712-864,3553-3575`
- Dispatch `JsonStringify` optimistically to `FastJsonStringifier<uint8_t>` whenever `CanUseFastStringifier(replacer, gap)` holds, promoting dynamically to `FastJsonStringifier<base::uc16>` via `ResumeFrom` on `kChangeEncoding` or falling back to general `JsonStringifier` on `SLOW_PATH` (side-effectful getters, proxies, custom `toJSON`, cycles) — evidence: `src/json/json-stringifier.h:13-16` and `src/json/json-stringifier.cc:2129-2195,3550-3610`
- Enforce single-value end-of-stream soundness and exact decimal round-tripping: `JsonParser::ParseJson` requires `EXPECT_NEXT(JsonToken::EOS)` after the root value and combines 9-digit SWAR Smis with `fast_float::chars_format::json`, while `FastJsonStringifier::SerializeSmi`/`SerializeDouble` delegates to `conversions.h`'s `IntToStringView`/`DoubleToStringView` (Dragonbox) — evidence: `src/json/json-parser.cc:667-682,1934-2083` and `src/json/json-stringifier.cc:2335-2363`

## Why

### Shared `json-common-inl.h` SWAR Escape & Fast-Key Contract Across Parser and Stringifier
- driver: Historically, parser and stringifier maintained separate escape tables and key-eligibility checks (`StringDoesNotContainEscapeCharacters`), risking subtle divergence whenever `FastIterableState::kJsonFast` cached on a `DescriptorArray` by `JSON.parse` was consumed by `JSON.stringify` (or vice versa).
- alternatives: Duplicating escape logic in `json-parser.cc` and `json-stringifier.cc` or disabling cross-codec `FastIterableState` sharing — worse: duplication causes security/correctness drift (e.g., forgetting surrogate bits or `kMaxFastJsonKeyLength = String::kMaxLength - 4`), while disabling sharing forfeits fast-path throughput on parse→mutate→stringify pipelines.
- tradeoff: Forces `JsonParser::ParseUnknownJsonObjectProperties` to verify stringifier-oriented criteria (enumerable, data field, 1-byte, unescaped, length bound) before marking a `DescriptorArray` `kJsonFast`.
- significance: Models the exact single-source-of-truth design VURO should enforce in `targets/cpu_io/codecs/` so SIMD structural scanning, schema parsing, and serialization share one verified RFC 8259 escape/UTF-8 predicate table.
- level: V (`src/json/json-common-inl.h:20-136`, `src/json/json-parser.cc:1366-1409`)

### Symmetric Speculative Fast Path + Cold General Fallback in Both `JsonParser` and `JsonStringifier`
- driver: Real-world JSON traffic is overwhelmingly shallow, ASCII/1-byte, cycle-free, and schema-repetitive, yet ECMAScript demands full correctness on 2-byte Unicode, arbitrary nesting depth, revivers, getters, proxies, and cyclic graphs.
- alternatives: One monolithic general-purpose implementation handling all dynamic/encoding/reviver hooks inline — worse: branches on every token/character destroy SIMD/SWAR throughput and bloat hot instruction cache lines.
- tradeoff: Substantially increases code volume (`json-parser.cc` 2,459 LOC + `json-stringifier.cc` 3,613 LOC) and requires meticulous transition boundaries (`StackLimitCheck` → `ParseJsonValue<false>()`, `kChangeEncoding` → `ResumeFrom`, `SLOW_PATH` → `JsonStringifier`).
- significance: Directly validates VURO's two-tier codec pattern (`try_parse_record_canonical` fast path + general fallback in `json_schema.rs`), while proving the general fallback MUST still enforce every security invariant (depth cap, escape/UTF-8/number validation, overflow rejection).
- level: V (`src/json/json-parser.cc:1268-1505,1618-1744`, `src/json/json-stringifier.cc:2129-2195,3550-3610`)

### Asymmetric Lone-Surrogate Semantics Between `JSON.parse` (WTF-16) and `JSON.stringify` (Well-Formed UTF-8)
- driver: ECMAScript strings are arbitrary sequences of 16-bit code units (so `JSON.parse('"\uD800"')` cannot reject lone surrogates without breaking JS compatibility), yet emitting raw lone surrogates from `JSON.stringify` produces ill-formed UTF-8 rejected by network peers and RFC 8259 §8.1.
- alternatives: Rejecting lone surrogates in `JSON.parse` or emitting raw unpaired surrogates in `JSON.stringify` — worse: the former violates ECMA-262, while the latter breaks ES2019 well-formed JSON interoperability across UTF-8 systems.
- tradeoff: Adds surrogate-pair lookahead (`0xD800..0xDBFF` followed by `0xDC00..0xDFFF`) inside `json-stringifier.cc` and `NeedsEscape`'s `0xD800..0xDFFF` SWAR mask in `json-common-inl.h`.
- significance: Clarifies a crucial semantic boundary for VURO's native UTF-8 strings (`Str`) and `MIG-002` V8 differential testing: VURO JSON parsing MUST reject lone UTF-16 surrogates (RFC 8259 strict UTF-8) by default, and explicitly document/gate any JS-compat WTF-8 bridge mode.
- level: V (`src/json/json-common-inl.h:44-49,71-78`, `src/json/json-parser.cc:2241-2257`, `src/json/json-stringifier.cc:1481-1529`)

### Explicit Resource/DoS Ceilings on Nesting, Output Length, and Error Messages
- driver: Malicious JSON payloads weaponize stack depth (`[[[[...`), exponential expansion during escaping (`6x` per control char → `String::kMaxLength` overflow), and massive circular object keys in error construction to crash or OOM servers.
- alternatives: Relying on OS stack-guard segfaults or unbounded string builders — worse: crashes the process cleanly (DoS) or triggers heap/integer overflows (`length << 3` in `EscapedLengthIfCurrentPartFits`).
- tradeoff: Introduces defensive guards (`StackLimitCheck`, `kMaxPartLength <= (String::kMaxLength >> 3)`, `kMaxPrintedStringLength = 1000`, `remaining_heuristic_internalizations_`) across both parser and stringifier.
- significance: Sets the mandatory non-API security checklist for VURO's zero-copy Arena JSON codec before handling untrusted `W3` HTTP/JSON traffic.
- level: V (`src/json/json-parser.cc:414-415,1440-1444`, `src/json/json-stringifier.cc:150-154,712-864,3553-3575`)

## VURO Gap & Lean 4 Obligations

### Unified `src/json/` → `targets/cpu_io/codecs/` Gap Checklist
- **Shared escape/UTF-8 validator missing (`targets/cpu_io/codecs/src/simd_scan.rs`, `json_schema.rs`)**: `scan_json_block64` (`simd_scan.rs:49-118`) computes structural/quote/backslash/whitespace masks but omits a SIMD `< 0x20` control-character mask and does not unify string-escape/UTF-8 validation between parser and serializer.
- **Parser DoS & compliance gaps (`json_schema.rs:58-194`)**: Unbounded recursion in `skip_json_value` (stack-overflow DoS), unvalidated escapes/lone surrogates/UTF-8 in `parse_json_str`, unchecked `parse_u64_inline` overflow and leading-zero acceptance, permissive `--..ee++` skip-number scan, and silent integer narrowing (`u64 as u32`/`u8`).
- **Serializer precision & escaping gaps (`simd_scan.rs:647-671`, `json_schema.rs`)**: `write_f64_fast` lacks Dragonbox round-trip formatting and overflows/double-rounds large floats; general JSON string serialization must enforce the `DoNotEscape` table (`< 0x20`, `"`, `\`) with overflow-checked `6x` worst-case output capacity (`len <= max_buf / 6`).

### Lean 4 Proof Obligations (`formal/Specs/JsonCodecRoundTrip.lean`)
- `JsonCodec_WellFormedUtf8_RoundTrip`: For every valid VURO JSON value `v` (finite IEEE-754 numbers excluding `-0.0` or preserving `-0.0` canonically, valid UTF-8 strings, nesting depth `≤ MAX_DEPTH`), `parseJson (stringifyJson v) = ok v`.
- `JsonEscape_NoRawControlOrQuote`: For every valid UTF-8 string `s`, `escapeJsonString s` emits valid UTF-8 containing no unescaped byte `< 0x20`, no unescaped `"` or `\`, and length `≤ 6 * s.utf8ByteSize + 2` (checked without arithmetic overflow).
- `JsonStructuralMask_Soundness`: SIMD `scan_json_block64` (`AVX-512`/`AVX2`/`NEON`) bit-for-bit equals the scalar reference specification across `struct_mask`, `quote_mask`, `backslash_mask`, `whitespace_mask`, and the added `control_lt_0x20_mask` for all 64-byte blocks.

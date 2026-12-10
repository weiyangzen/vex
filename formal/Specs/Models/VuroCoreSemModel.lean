/-!
# VURO Finite-Width Model 5 — `VuroCoreSemModel` (Gaps G07, G08, G09, G11 + AoS/SoA)

Core data, numeric, security-parsing, and columnar semantics:
1. Finite 64-bit 12-width `TypedArray` bounds/alignment validation (zero `UInt64`
   wraparound) and exact IEEE-754 `toUint8Clamp` (G07).
2. Total UB-free numerics: bit-exact `doubleToInt32` (mod `2^32`), `checkedDivI64`
   rejecting `INT64_MIN / -1` and `/ 0`, masked shifts `y &&& (w - 1)`, signed-zero
   `-0.0` preservation (`(-0.0) + (+0.0) = +0.0`), and NaN non-reflexivity (G08).
3. Iterative bounded-depth RFC 8259 JSON security parser state machine rejecting
   depth overflow, raw `< 0x20` control bytes, illegal escapes, lone UTF-16
   surrogates, leading zeros, and trailing garbage (G09).
4. Seeded string hash with non-zero sentinel `kZeroHash = 27` (G11).
5. AoS vs SoA columnar transform roundtrip, update, and reduction equivalence.
-/

namespace Specs.Models.VuroCoreSemModel

/-! ### 1. 12-Width TypedArray Bounds/Alignment & IEEE-754 `F64Bits` (G07) -/

/-- All 12 ECMA-262 / V8 TypedArray element widths (including `f16` and `u8Clamped`). -/
inductive TypedArrayKind where
  | u8        : TypedArrayKind
  | u8Clamped : TypedArrayKind
  | i8        : TypedArrayKind
  | u16       : TypedArrayKind
  | i16       : TypedArrayKind
  | u32       : TypedArrayKind
  | i32       : TypedArrayKind
  | f16       : TypedArrayKind
  | f32       : TypedArrayKind
  | f64       : TypedArrayKind
  | i64       : TypedArrayKind
  | u64       : TypedArrayKind
  deriving Repr, DecidableEq

/-- Element byte width for each `TypedArrayKind` (`1`, `2`, `4`, or `8`). -/
def elemWidth : TypedArrayKind → UInt64
  | .u8 | .u8Clamped | .i8 => 1
  | .u16 | .i16 | .f16     => 2
  | .u32 | .i32 | .f32     => 4
  | .f64 | .i64 | .u64     => 8

/-- Validation outcome for a TypedArray view over a backing buffer. -/
inductive TypedArrayOutcome where
  | okValid        : TypedArrayOutcome
  | errMisaligned  : TypedArrayOutcome
  | errOutOfBounds : TypedArrayOutcome
  deriving Repr, DecidableEq

/-- Overflow-safe 64-bit release-mode TypedArray alignment and bounds check. -/
def validateTypedArrayView
    (kind : TypedArrayKind) (byteOffset length bufLen : UInt64) : TypedArrayOutcome :=
  let w := elemWidth kind
  if byteOffset % w != 0 then
    .errMisaligned
  else if byteOffset > bufLen then
    .errOutOfBounds
  else if length > (bufLen - byteOffset) / w then
    .errOutOfBounds
  else
    .okValid

/-- Exact IEEE-754 binary64 bit pattern (kernel-reducible, zero opaque float primitives). -/
structure F64Bits where
  bits : UInt64
  deriving Repr, DecidableEq

def F64Bits.posZero : F64Bits := ⟨0x0000000000000000⟩
def F64Bits.negZero : F64Bits := ⟨0x8000000000000000⟩
def F64Bits.qNaN    : F64Bits := ⟨0x7FF8000000000000⟩
def F64Bits.posInf  : F64Bits := ⟨0x7FF0000000000000⟩
def F64Bits.negInf  : F64Bits := ⟨0xFFF0000000000000⟩

def F64Bits.signBit (x : F64Bits) : Bool := (x.bits >>> 63) != 0
def F64Bits.expBits (x : F64Bits) : Nat := ((x.bits >>> 52) &&& 0x7FF).toNat
def F64Bits.fracBits (x : F64Bits) : Nat := (x.bits &&& 0x000FFFFFFFFFFFFF).toNat

def F64Bits.isNaN (x : F64Bits) : Bool := x.expBits == 2047 && x.fracBits != 0
def F64Bits.isInf (x : F64Bits) : Bool := x.expBits == 2047 && x.fracBits == 0
def F64Bits.isZero (x : F64Bits) : Bool := x.expBits == 0 && x.fracBits == 0
def F64Bits.isNegZero (x : F64Bits) : Bool := x.bits == F64Bits.negZero.bits

/-- IEEE-754 equality (`NaN != NaN`, `-0.0 == +0.0`). -/
def F64Bits.ieeeEq (a b : F64Bits) : Bool :=
  if a.isNaN || b.isNaN then false
  else if a.isZero && b.isZero then true
  else a.bits == b.bits

/-- IEEE-754 `x + (+0.0)` under round-to-nearest-even: flips `-0.0` to `+0.0`. -/
def F64Bits.addPosZero (x : F64Bits) : F64Bits :=
  if x.isNegZero then F64Bits.posZero else x

/-- Exact ECMA-262 / V8 `ToUint8Clamp` (ties-to-even rounding, `[0, 255]` clamp, `NaN -> 0`). -/
def toUint8Clamp (x : F64Bits) : UInt8 :=
  let exp := x.expBits
  let frac := x.fracBits
  if exp == 2047 && frac != 0 then 0          -- NaN -> 0
  else if x.signBit then 0                     -- -Inf, negative, -0.0 -> 0
  else if exp == 0 then 0                      -- +0.0 or subnormal (< 0.5) -> 0
  else if exp >= 1031 then 255                 -- +Inf or >= 256.0 -> 255
  else if exp < 1022 then 0                    -- 0 < x < 0.5 -> 0
  else if exp == 1022 then                     -- 0.5 <= x < 1.0 (0.5 ties to even 0)
    if frac == 0 then 0 else 1
  else
    -- `1023 <= exp <= 1030`: value in `[1.0, 256.0)`.
    let k := exp - 1023
    let sig := (1 <<< 52) + frac
    let shift := 52 - k
    let intPart := sig >>> shift
    let rem := sig &&& ((1 <<< shift) - 1)
    let half := 1 <<< (shift - 1)
    if intPart >= 255 then 255
    else if rem < half then UInt8.ofNat intPart
    else if rem > half then UInt8.ofNat (intPart + 1)
    else UInt8.ofNat (if intPart % 2 == 1 then intPart + 1 else intPart)

/-! ### 2. Total UB-Free Numerics (G08) -/

/-- Exact ECMA-262 / V8 `DoubleToInt32` (total, mod `2^32`, `0` on NaN/±Inf/±0/`|x|<1`/`|x|>=2^84`). -/
def doubleToInt32 (x : F64Bits) : Int32 :=
  let exp := x.expBits
  let frac := x.fracBits
  if exp == 0 || exp == 2047 || exp < 1023 || exp >= 1107 then
    0
  else
    let sig := (1 <<< 52) + frac
    let k := exp - 1023
    let magMod :=
      if k <= 52 then
        (sig >>> (52 - k)) % (2 ^ 32)
      else
        ((sig % (2 ^ 32)) <<< (k - 52)) % (2 ^ 32)
    let u32 :=
      if x.signBit then UInt32.ofNat ((2 ^ 32 - magMod) % (2 ^ 32))
      else UInt32.ofNat magMod
    u32.toInt32

/-- Checked 64-bit signed division result. -/
inductive DivI64Result where
  | ok (q : Int64) : DivI64Result
  | errDivByZero   : DivI64Result
  | errOverflow    : DivI64Result
  deriving Repr, DecidableEq

/-- Total UB-free signed 64-bit truncating division rejecting `/ 0` and `INT64_MIN / -1`. -/
def checkedDivI64 (a b : Int64) : DivI64Result :=
  if b == 0 then .errDivByZero
  else if a == Int64.minValue && b == -1 then .errOverflow
  else .ok (a / b)

/-- Valid fixed bit-widths for masked shifts. -/
inductive ShiftWidth where
  | w8  : ShiftWidth
  | w16 : ShiftWidth
  | w32 : ShiftWidth
  | w64 : ShiftWidth
  deriving Repr, DecidableEq

def ShiftWidth.bits : ShiftWidth → UInt64
  | .w8  => 8
  | .w16 => 16
  | .w32 => 32
  | .w64 => 64

/-- Total shift-count masking `y &&& (w - 1)` eliminating hardware/LLVM shift UB. -/
def maskedShiftAmount (y : UInt64) (w : ShiftWidth) : UInt64 :=
  y &&& (w.bits - 1)

/-! ### 3. Iterative Bounded-Depth RFC 8259 JSON Security Parser (G09) -/

inductive JsonContainer where
  | obj : JsonContainer
  | arr : JsonContainer
  deriving Repr, DecidableEq

inductive NumPhase where
  | afterMinus   : NumPhase
  | afterZero    : NumPhase
  | inInt        : NumPhase
  | afterDot     : NumPhase
  | inFrac       : NumPhase
  | afterExp     : NumPhase
  | afterExpSign : NumPhase
  | inExp        : NumPhase
  deriving Repr, DecidableEq

inductive JsonError where
  | depthExceeded   : JsonError
  | controlChar     : JsonError
  | illegalEscape   : JsonError
  | loneSurrogate   : JsonError
  | leadingZero     : JsonError
  | badNumber       : JsonError
  | trailingGarbage : JsonError
  | unexpectedToken : JsonError
  | unexpectedEof   : JsonError
  deriving Repr, DecidableEq

inductive JsonMode where
  | expectValue                                                                   : JsonMode
  | expectArrValOrClose                                                           : JsonMode
  | expectObjKeyOrClose                                                           : JsonMode
  | expectObjKey                                                                  : JsonMode
  | expectColon                                                                   : JsonMode
  | expectCommaOrClose                                                            : JsonMode
  | inString (isObjKey : Bool)                                                    : JsonMode
  | inEscape (isObjKey : Bool)                                                    : JsonMode
  | inUnicode (isObjKey : Bool) (digitsLeft : Nat) (acc : UInt32) (needLow : Bool) : JsonMode
  | expectLowBackslash (isObjKey : Bool)                                          : JsonMode
  | expectLowU (isObjKey : Bool)                                                  : JsonMode
  | inNumber (phase : NumPhase)                                                   : JsonMode
  | inLiteral (rem : List UInt8)                                                  : JsonMode
  | done                                                                          : JsonMode
  | err (code : JsonError)                                                        : JsonMode
  deriving Repr, DecidableEq

/-- Explicit iterative parser state (zero call-stack recursion). -/
structure JsonState where
  maxDepth : Nat
  stack    : List JsonContainer
  mode     : JsonMode
  deriving Repr, DecidableEq

def JsonState.init (maxDepth : Nat) : JsonState :=
  { maxDepth := maxDepth, stack := [], mode := .expectValue }

def isJsonWs (b : UInt8) : Bool :=
  b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D

def isAsciiDigit (b : UInt8) : Bool :=
  0x30 <= b && b <= 0x39

def isDigit19 (b : UInt8) : Bool :=
  0x31 <= b && b <= 0x39

def hexDigitVal (b : UInt8) : Option UInt32 :=
  if 0x30 <= b && b <= 0x39 then some (b.toUInt32 - 0x30)
  else if 0x41 <= b && b <= 0x46 then some (b.toUInt32 - 0x41 + 10)
  else if 0x61 <= b && b <= 0x66 then some (b.toUInt32 - 0x61 + 10)
  else none

def afterValueMode (stack : List JsonContainer) : JsonMode :=
  match stack with
  | [] => .done
  | _  => .expectCommaOrClose

/-- Process a delimiter byte immediately after a value completes (used by numbers and `expectCommaOrClose`). -/
def stepAfterValue (st : JsonState) (b : UInt8) : JsonState :=
  match st.stack with
  | [] =>
      if isJsonWs b then { st with mode := .done }
      else { st with mode := .err .trailingGarbage }
  | top :: rest =>
      if isJsonWs b then { st with mode := .expectCommaOrClose }
      else if b == 0x2C then -- ','
        match top with
        | .arr => { st with mode := .expectValue }
        | .obj => { st with mode := .expectObjKey }
      else if b == 0x5D then -- ']'
        match top with
        | .arr => { st with stack := rest, mode := afterValueMode rest }
        | .obj => { st with mode := .err .unexpectedToken }
      else if b == 0x7D then -- '}'
        match top with
        | .obj => { st with stack := rest, mode := afterValueMode rest }
        | .arr => { st with mode := .err .unexpectedToken }
      else
        { st with mode := .err .unexpectedToken }

/-- Start parsing a JSON value from byte `b` (assuming whitespace already handled). -/
def startValue (st : JsonState) (b : UInt8) : JsonState :=
  if b == 0x7B then -- '{'
    if st.stack.length >= st.maxDepth then { st with mode := .err .depthExceeded }
    else { st with stack := .obj :: st.stack, mode := .expectObjKeyOrClose }
  else if b == 0x5B then -- '['
    if st.stack.length >= st.maxDepth then { st with mode := .err .depthExceeded }
    else { st with stack := .arr :: st.stack, mode := .expectArrValOrClose }
  else if b == 0x22 then -- '"'
    { st with mode := .inString false }
  else if b == 0x2D then -- '-'
    { st with mode := .inNumber .afterMinus }
  else if b == 0x30 then -- '0'
    { st with mode := .inNumber .afterZero }
  else if isDigit19 b then
    { st with mode := .inNumber .inInt }
  else if b == 0x74 then -- 't' -> "rue"
    { st with mode := .inLiteral [0x72, 0x75, 0x65] }
  else if b == 0x66 then -- 'f' -> "alse"
    { st with mode := .inLiteral [0x61, 0x6C, 0x73, 0x65] }
  else if b == 0x6E then -- 'n' -> "ull"
    { st with mode := .inLiteral [0x75, 0x6C, 0x6C] }
  else
    { st with mode := .err .unexpectedToken }

/-- Single iterative byte step of the RFC 8259 JSON security parser. -/
def jsonStepByte (st : JsonState) (b : UInt8) : JsonState :=
  match st.mode with
  | .err _ => st
  | .done =>
      if isJsonWs b then st else { st with mode := .err .trailingGarbage }
  | .expectValue =>
      if isJsonWs b then st else startValue st b
  | .expectArrValOrClose =>
      if isJsonWs b then st
      else if b == 0x5D then -- ']'
        match st.stack with
        | .arr :: rest => { st with stack := rest, mode := afterValueMode rest }
        | _ => { st with mode := .err .unexpectedToken }
      else startValue st b
  | .expectObjKeyOrClose =>
      if isJsonWs b then st
      else if b == 0x7D then -- '}'
        match st.stack with
        | .obj :: rest => { st with stack := rest, mode := afterValueMode rest }
        | _ => { st with mode := .err .unexpectedToken }
      else if b == 0x22 then { st with mode := .inString true }
      else { st with mode := .err .unexpectedToken }
  | .expectObjKey =>
      if isJsonWs b then st
      else if b == 0x22 then { st with mode := .inString true }
      else { st with mode := .err .unexpectedToken }
  | .expectColon =>
      if isJsonWs b then st
      else if b == 0x3A then { st with mode := .expectValue }
      else { st with mode := .err .unexpectedToken }
  | .expectCommaOrClose =>
      stepAfterValue st b
  | .inString isKey =>
      if b < 0x20 then { st with mode := .err .controlChar }
      else if b == 0x22 then
        if isKey then { st with mode := .expectColon }
        else { st with mode := afterValueMode st.stack }
      else if b == 0x5C then { st with mode := .inEscape isKey }
      else st
  | .inEscape isKey =>
      if b == 0x22 || b == 0x5C || b == 0x2F || b == 0x62 ||
         b == 0x66 || b == 0x6E || b == 0x72 || b == 0x74 then
        { st with mode := .inString isKey }
      else if b == 0x75 then
        { st with mode := .inUnicode isKey 4 0 false }
      else
        { st with mode := .err .illegalEscape }
  | .inUnicode isKey left acc needLow =>
      match hexDigitVal b with
      | none => { st with mode := .err .illegalEscape }
      | some d =>
          let acc' := (acc <<< 4) ||| d
          if left > 1 then
            { st with mode := .inUnicode isKey (left - 1) acc' needLow }
          else if !needLow then
            if 0xD800 <= acc' && acc' <= 0xDBFF then
              { st with mode := .expectLowBackslash isKey }
            else if 0xDC00 <= acc' && acc' <= 0xDFFF then
              { st with mode := .err .loneSurrogate }
            else
              { st with mode := .inString isKey }
          else
            if 0xDC00 <= acc' && acc' <= 0xDFFF then
              { st with mode := .inString isKey }
            else
              { st with mode := .err .loneSurrogate }
  | .expectLowBackslash isKey =>
      if b == 0x5C then { st with mode := .expectLowU isKey }
      else { st with mode := .err .loneSurrogate }
  | .expectLowU isKey =>
      if b == 0x75 then { st with mode := .inUnicode isKey 4 0 true }
      else { st with mode := .err .loneSurrogate }
  | .inNumber phase =>
      match phase with
      | .afterMinus =>
          if b == 0x30 then { st with mode := .inNumber .afterZero }
          else if isDigit19 b then { st with mode := .inNumber .inInt }
          else { st with mode := .err .badNumber }
      | .afterZero =>
          if isAsciiDigit b then { st with mode := .err .leadingZero }
          else if b == 0x2E then { st with mode := .inNumber .afterDot }
          else if b == 0x65 || b == 0x45 then { st with mode := .inNumber .afterExp }
          else stepAfterValue st b
      | .inInt =>
          if isAsciiDigit b then st
          else if b == 0x2E then { st with mode := .inNumber .afterDot }
          else if b == 0x65 || b == 0x45 then { st with mode := .inNumber .afterExp }
          else stepAfterValue st b
      | .afterDot =>
          if isAsciiDigit b then { st with mode := .inNumber .inFrac }
          else { st with mode := .err .badNumber }
      | .inFrac =>
          if isAsciiDigit b then st
          else if b == 0x65 || b == 0x45 then { st with mode := .inNumber .afterExp }
          else stepAfterValue st b
      | .afterExp =>
          if b == 0x2B || b == 0x2D then { st with mode := .inNumber .afterExpSign }
          else if isAsciiDigit b then { st with mode := .inNumber .inExp }
          else { st with mode := .err .badNumber }
      | .afterExpSign =>
          if isAsciiDigit b then { st with mode := .inNumber .inExp }
          else { st with mode := .err .badNumber }
      | .inExp =>
          if isAsciiDigit b then st
          else stepAfterValue st b
  | .inLiteral rem =>
      match rem with
      | [] => { st with mode := .err .unexpectedToken }
      | [expected] =>
          if b == expected then { st with mode := afterValueMode st.stack }
          else { st with mode := .err .unexpectedToken }
      | expected :: rest =>
          if b == expected then { st with mode := .inLiteral rest }
          else { st with mode := .err .unexpectedToken }

/-- Finalize JSON parsing at EOF. -/
def jsonFinish (st : JsonState) : JsonState :=
  match st.mode with
  | .err _ => st
  | .done => st
  | .inNumber .afterZero | .inNumber .inInt | .inNumber .inFrac | .inNumber .inExp =>
      if st.stack.isEmpty then { st with mode := .done }
      else { st with mode := .err .unexpectedEof }
  | .expectLowBackslash _ | .expectLowU _ | .inUnicode _ _ _ true =>
      { st with mode := .err .loneSurrogate }
  | _ => { st with mode := .err .unexpectedEof }

/-- Run iterative JSON parser over a byte list. -/
def jsonRunBytes (st : JsonState) : List UInt8 → JsonState
  | [] => st
  | b :: rest => jsonRunBytes (jsonStepByte st b) rest

/-- Parse a complete JSON byte slice with nesting depth limit `maxDepth`. -/
def parseJsonBytes (maxDepth : Nat) (bytes : List UInt8) : JsonState :=
  jsonFinish (jsonRunBytes (JsonState.init maxDepth) bytes)

/-! ### 4. Seeded Non-Zero String Hasher (G11) -/

/-- Non-zero sentinel matching V8 `kZeroHash = 27`. -/
def kZeroHash : UInt32 := 27

def hashMixLoop (h : UInt64) : List UInt8 → UInt64
  | [] => h
  | b :: rest =>
      let h' := (h ^^^ b.toUInt64) * 0x100000001b3
      hashMixLoop h' rest

/-- Seeded string hasher guaranteeing a strictly non-zero 32-bit hash. -/
def stringHashSeeded (seed : UInt64) (bytes : List UInt8) : UInt32 :=
  let mixed := hashMixLoop (seed ^^^ 0xcbf29ce484222325) bytes
  let folded := (mixed ^^^ (mixed >>> 32)).toUInt32
  if folded == 0 then kZeroHash else folded

/-! ### 5. AoS vs SoA Columnar Transform Equivalence -/

/-- Row record representing a `Table<Body>` physics entity in AoS layout. -/
structure Row where
  id     : UInt32
  mass   : Int64
  vel    : Int64
  active : Bool
  deriving Repr, DecidableEq

/-- Array-of-Structures layout. -/
abbrev AoSTable := List Row

/-- Structure-of-Arrays columnar layout. -/
structure SoATable where
  ids     : List UInt32
  masses  : List Int64
  vels    : List Int64
  actives : List Bool
  deriving Repr, DecidableEq

/-- Transpose AoS -> SoA. -/
def aosToSoa : AoSTable → SoATable
  | [] => { ids := [], masses := [], vels := [], actives := [] }
  | r :: rest =>
      let t := aosToSoa rest
      { ids := r.id :: t.ids
      , masses := r.mass :: t.masses
      , vels := r.vel :: t.vels
      , actives := r.active :: t.actives }

/-- Transpose SoA -> AoS. -/
def soaToAosAux : List UInt32 → List Int64 → List Int64 → List Bool → AoSTable
  | i :: is, m :: ms, v :: vs, a :: as =>
      { id := i, mass := m, vel := v, active := a } :: soaToAosAux is ms vs as
  | _, _, _, _ => []

def soaToAos (t : SoATable) : AoSTable :=
  soaToAosAux t.ids t.masses t.vels t.actives

/-- Filtered physics update on a single AoS row. -/
def stepRow (dt : Int64) (r : Row) : Row :=
  if r.active then { r with vel := r.vel + r.mass * dt } else r

/-- Columnar filtered update on SoA velocity column. -/
def stepVelCol (dt : Int64) : List Int64 → List Int64 → List Bool → List Int64
  | m :: ms, v :: vs, a :: as =>
      (if a then v + m * dt else v) :: stepVelCol dt ms vs as
  | _, _, _ => []

def stepSoA (dt : Int64) (t : SoATable) : SoATable :=
  { t with vels := stepVelCol dt t.masses t.vels t.actives }

/-- Active-row velocity sum in AoS layout. -/
def reduceAoS : AoSTable → Int64
  | [] => 0
  | r :: rest => (if r.active then r.vel else 0) + reduceAoS rest

/-- Active-row velocity sum in SoA layout. -/
def reduceSoAAux : List Int64 → List Bool → Int64
  | v :: vs, a :: as => (if a then v else 0) + reduceSoAAux vs as
  | _, _ => 0

def reduceSoA (t : SoATable) : Int64 :=
  reduceSoAAux t.vels t.actives

/-! ### Formal Safety Contract (`VuroCoreSemSpec`) -/

/-- Overflow-safe 64-bit TypedArray check matches exact mathematical alignment & bounds. -/
def TypedArrayNoWrapSpec : Prop :=
  ∀ (k : TypedArrayKind) (off len buf : UInt64),
    validateTypedArrayView k off len buf = .okValid ↔
      off.toNat % (elemWidth k).toNat = 0 ∧
      off.toNat + len.toNat * (elemWidth k).toNat ≤ buf.toNat

/-- `toUint8Clamp` handles NaN, `-0.0`, `-Inf`, `+Inf`, and ties-to-even (`0.5 -> 0`, `1.5 -> 2`, `2.5 -> 2`). -/
def ToUint8ClampSpec : Prop :=
  (∀ x : F64Bits, x.isNaN = true → toUint8Clamp x = 0) ∧
  toUint8Clamp F64Bits.negZero = 0 ∧
  toUint8Clamp F64Bits.negInf = 0 ∧
  toUint8Clamp F64Bits.posInf = 255 ∧
  toUint8Clamp ⟨0x3FE0000000000000⟩ = 0 ∧   -- 0.5 -> 0 (ties to even)
  toUint8Clamp ⟨0x3FF8000000000000⟩ = 2 ∧   -- 1.5 -> 2 (ties to even)
  toUint8Clamp ⟨0x4004000000000000⟩ = 2     -- 2.5 -> 2 (ties to even)

/-- `doubleToInt32` is total and maps NaN, ±Inf, and ±0.0 cleanly to `0`. -/
def DoubleToInt32TotalSpec : Prop :=
  (∀ x : F64Bits, x.isNaN = true → doubleToInt32 x = 0) ∧
  doubleToInt32 F64Bits.posInf = 0 ∧
  doubleToInt32 F64Bits.negInf = 0 ∧
  doubleToInt32 F64Bits.posZero = 0 ∧
  doubleToInt32 F64Bits.negZero = 0

/-- `checkedDivI64` safely rejects `/ 0` and `INT64_MIN / -1` and matches exact truncating division otherwise. -/
def CheckedDivI64SafeSpec : Prop :=
  (∀ a : Int64, checkedDivI64 a 0 = .errDivByZero) ∧
  checkedDivI64 Int64.minValue (-1) = .errOverflow ∧
  (∀ a b : Int64, b ≠ 0 → ¬ (a = Int64.minValue ∧ b = -1) →
    checkedDivI64 a b = .ok (a / b) ∧ (a / b).toInt = a.toInt.tdiv b.toInt)

/-- Masked shift amount is strictly less than the bit-width `w ∈ {8, 16, 32, 64}`. -/
def MaskedShiftBoundSpec : Prop :=
  ∀ (y : UInt64) (w : ShiftWidth),
    (maskedShiftAmount y w).toNat < w.bits.toNat

/-- IEEE-754 NaN non-reflexivity and `-0.0` preservation under `+ (+0.0)`. -/
def FloatSignAndNanSpec : Prop :=
  (∀ x : F64Bits, x.isNaN = true → x.ieeeEq x = false) ∧
  F64Bits.addPosZero F64Bits.negZero = F64Bits.posZero ∧
  F64Bits.negZero ≠ F64Bits.posZero

/-- Iterative JSON security parser never exceeds `maxDepth` on any byte sequence. -/
def JsonDepthBoundedSpec : Prop :=
  ∀ (st : JsonState) (bytes : List UInt8),
    st.stack.length ≤ st.maxDepth →
    (jsonRunBytes st bytes).stack.length ≤ st.maxDepth

/-- JSON security parser rejects raw `< 0x20` control bytes, lone surrogates, leading zeros, and trailing garbage. -/
def JsonSecurityRejectionSpec : Prop :=
  (∀ (maxD : Nat) (stk : List JsonContainer) (k : Bool) (b : UInt8),
    b < 0x20 →
    (jsonStepByte { maxDepth := maxD, stack := stk, mode := .inString k } b).mode = .err .controlChar) ∧
  (∀ (maxD : Nat) (stk : List JsonContainer) (k : Bool) (b : UInt8),
    b ≠ 0x5C →
    (jsonStepByte { maxDepth := maxD, stack := stk, mode := .expectLowBackslash k } b).mode = .err .loneSurrogate) ∧
  (∀ (maxD : Nat) (stk : List JsonContainer) (b : UInt8),
    isAsciiDigit b = true →
    (jsonStepByte { maxDepth := maxD, stack := stk, mode := .inNumber .afterZero } b).mode = .err .leadingZero) ∧
  (∀ (maxD : Nat) (stk : List JsonContainer) (b : UInt8),
    isJsonWs b = false →
    (jsonStepByte { maxDepth := maxD, stack := stk, mode := .done } b).mode = .err .trailingGarbage)

/-- Seeded string hasher never returns `0`. -/
def StringHashNonZeroSpec : Prop :=
  ∀ (seed : UInt64) (bytes : List UInt8), stringHashSeeded seed bytes ≠ 0

/-- AoS vs SoA columnar transform preserves data, filtered updates, and reductions identically. -/
def AosSoaEquivSpec : Prop :=
  (∀ rows : AoSTable, soaToAos (aosToSoa rows) = rows) ∧
  (∀ (dt : Int64) (rows : AoSTable), aosToSoa (rows.map (stepRow dt)) = stepSoA dt (aosToSoa rows)) ∧
  (∀ rows : AoSTable, reduceSoA (aosToSoa rows) = reduceAoS rows) ∧
  (∀ (dt : Int64) (rows : AoSTable),
    reduceSoA (stepSoA dt (aosToSoa rows)) = reduceAoS (rows.map (stepRow dt)))

/-- Master contract for `VuroCoreSemModel`. -/
def VuroCoreSemSpec : Prop :=
  TypedArrayNoWrapSpec ∧
  ToUint8ClampSpec ∧
  DoubleToInt32TotalSpec ∧
  CheckedDivI64SafeSpec ∧
  MaskedShiftBoundSpec ∧
  FloatSignAndNanSpec ∧
  JsonDepthBoundedSpec ∧
  JsonSecurityRejectionSpec ∧
  StringHashNonZeroSpec ∧
  AosSoaEquivSpec

end Specs.Models.VuroCoreSemModel

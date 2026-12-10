// Real MLIR-20 lowering target for VURO CoreSem 3-way differential verification (PLT-010).
// Lowered via: mlir-opt (scf/arith/memref/func -> llvm) -> mlir-translate --mlir-to-llvmir -> clang-20.

module {
  // Masked shift amount: y & (width - 1), total and UB-free.
  func.func @vuro_mlir_masked_shift_u64(%y: i64, %width: i64) -> i64 {
    %c1 = arith.constant 1 : i64
    %mask = arith.subi %width, %c1 : i64
    %amt = arith.andi %y, %mask : i64
    return %amt : i64
  }

  // Checked signed 64-bit truncating division:
  // returns status in %out_status (0=ok, 1=div_by_zero, 2=overflow) and quotient as return value.
  func.func @vuro_mlir_checked_div_i64(%a: i64, %b: i64, %out_status: memref<1xi32>) -> i64 {
    %c0 = arith.constant 0 : i64
    %c0_idx = arith.constant 0 : index
    %c0_i32 = arith.constant 0 : i32
    %c1_i32 = arith.constant 1 : i32
    %c2_i32 = arith.constant 2 : i32
    %cm1 = arith.constant -1 : i64
    %cmin = arith.constant -9223372036854775808 : i64

    %is_zero = arith.cmpi eq, %b, %c0 : i64
    %res = scf.if %is_zero -> (i64) {
      memref.store %c1_i32, %out_status[%c0_idx] : memref<1xi32>
      scf.yield %c0 : i64
    } else {
      %is_min = arith.cmpi eq, %a, %cmin : i64
      %is_m1 = arith.cmpi eq, %b, %cm1 : i64
      %is_ovf = arith.andi %is_min, %is_m1 : i1
      %inner = scf.if %is_ovf -> (i64) {
        memref.store %c2_i32, %out_status[%c0_idx] : memref<1xi32>
        scf.yield %c0 : i64
      } else {
        memref.store %c0_i32, %out_status[%c0_idx] : memref<1xi32>
        %q = arith.divsi %a, %b : i64
        scf.yield %q : i64
      }
      scf.yield %inner : i64
    }
    return %res : i64
  }

  // Columnar SoA filtered physics update & reduction matching VuroCoreSemModel.stepSoA / reduceSoA.
  // Operates directly on contiguous columnar arrays (masses, vels, active) over [0, n).
  func.func @vuro_mlir_step_reduce_soa(
      %dt: i64,
      %masses: memref<?xi64>,
      %vels: memref<?xi64>,
      %active: memref<?xi8>,
      %n: index) -> i64 {
    %c0 = arith.constant 0 : index
    %c1 = arith.constant 1 : index
    %z64 = arith.constant 0 : i64
    %z8 = arith.constant 0 : i8
    %sum = scf.for %i = %c0 to %n step %c1 iter_args(%acc = %z64) -> (i64) {
      %a = memref.load %active[%i] : memref<?xi8>
      %is_act = arith.cmpi ne, %a, %z8 : i8
      %next_acc = scf.if %is_act -> (i64) {
        %m = memref.load %masses[%i] : memref<?xi64>
        %v = memref.load %vels[%i] : memref<?xi64>
        %dv = arith.muli %m, %dt : i64
        %nv = arith.addi %v, %dv : i64
        memref.store %nv, %vels[%i] : memref<?xi64>
        %na = arith.addi %acc, %nv : i64
        scf.yield %na : i64
      } else {
        scf.yield %acc : i64
      }
      scf.yield %next_acc : i64
    }
    return %sum : i64
  }
}

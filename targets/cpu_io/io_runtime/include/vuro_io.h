#ifndef VURO_IO_H
#define VURO_IO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle to a VURO zero-copy completion IoReactor. */
typedef struct VuroIoReactor VuroIoReactor;

/* Completion backend kind identifiers. */
#define VURO_IO_BACKEND_IO_URING      1u
#define VURO_IO_BACKEND_KQUEUE        2u
#define VURO_IO_BACKEND_IOCP          3u
#define VURO_IO_BACKEND_WASI_FALLBACK 4u
#define VURO_IO_BACKEND_SIMULATED     5u

/* Create a pre-allocated zero-copy completion reactor.
 * entries:   submission/completion ring capacity (e.g. 64..256).
 * buf_count: number of 64-byte aligned fixed I/O buffers (1..256).
 * buf_size:  size of each fixed I/O buffer in bytes (rounded up to 64B multiple).
 * Returns NULL on invalid arguments or OS allocation failure.
 */
VuroIoReactor *vuro_io_reactor_create(uint32_t entries, uint32_t buf_count, uint32_t buf_size);

/* Run one paced completion tick: submit pending SQEs, wait for at least
 * `min_complete` completions (clamped to current in-flight count), and drain
 * completed callbacks within `budget_ns` nanoseconds.
 * Returns number of completions processed (>= 0), or negative errno on error.
 */
int32_t vuro_io_reactor_tick(VuroIoReactor *reactor, uint32_t min_complete, uint64_t budget_ns);

/* Destroy reactor and release its static arena slab and kernel ring. */
void vuro_io_reactor_destroy(VuroIoReactor *reactor);

/* Acquire a 64B-aligned fixed buffer slot from the pre-allocated slab.
 * Writes buffer pointer and byte capacity to out_ptr/out_len.
 * Returns non-negative buffer slot index (0..255), or -1 if exhausted/invalid.
 */
int32_t vuro_io_reactor_acquire_buf(VuroIoReactor *reactor, uint8_t **out_ptr, uint32_t *out_len);

/* Return a previously acquired fixed buffer slot to the slab. Returns 0 on success, -1 on error. */
int32_t vuro_io_reactor_release_buf(VuroIoReactor *reactor, uint16_t buf_id);

/* Enqueue completion operations directly onto the underlying OS ring.
 * Returns 0 on success, negative error code on failure.
 */
int32_t vuro_io_reactor_submit_nop(VuroIoReactor *reactor, uint64_t user_tag);
int32_t vuro_io_reactor_submit_read(
    VuroIoReactor *reactor, int32_t fd, uint16_t buf_id, uint32_t len, uint64_t offset, uint64_t user_tag);
int32_t vuro_io_reactor_submit_write(
    VuroIoReactor *reactor, int32_t fd, uint16_t buf_id, uint32_t len, uint64_t offset, uint64_t user_tag);

/* Reactor telemetry queries. */
uint32_t vuro_io_reactor_backend_kind(const VuroIoReactor *reactor);
uint32_t vuro_io_reactor_in_flight(const VuroIoReactor *reactor);
uint64_t vuro_io_reactor_completed_total(const VuroIoReactor *reactor);

#ifdef __cplusplus
}
#endif

#endif /* VURO_IO_H */

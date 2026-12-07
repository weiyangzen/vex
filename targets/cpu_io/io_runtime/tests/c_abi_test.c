#include "vex_io.h"

#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    VexIoReactor *r = vex_io_reactor_create(64, 16, 4096);
    assert(r != NULL);

    uint32_t backend = vex_io_reactor_backend_kind(r);
#if defined(__linux__)
    assert(backend == VEX_IO_BACKEND_IO_URING);
#elif defined(__APPLE__)
    assert(backend == VEX_IO_BACKEND_KQUEUE);
#else
    assert(backend >= 1u);
#endif

    /* Acquire two 64-byte aligned fixed buffers from the static slab. */
    uint8_t *tx_ptr = NULL;
    uint32_t tx_len = 0;
    int32_t tx_id = vex_io_reactor_acquire_buf(r, &tx_ptr, &tx_len);
    assert(tx_id >= 0 && tx_ptr != NULL && tx_len == 4096u);
    assert(((uintptr_t)tx_ptr % 64u) == 0u);

    uint8_t *rx_ptr = NULL;
    uint32_t rx_len = 0;
    int32_t rx_id = vex_io_reactor_acquire_buf(r, &rx_ptr, &rx_len);
    assert(rx_id >= 0 && rx_id != tx_id && rx_ptr != NULL && rx_len == 4096u);
    assert(((uintptr_t)rx_ptr % 64u) == 0u);

    /* Batch NOP completions through the native kernel ring. */
    for (uint64_t i = 0; i < 8u; ++i) {
        assert(vex_io_reactor_submit_nop(r, 0x1000u + i) == 0);
    }
    assert(vex_io_reactor_in_flight(r) == 8u);
    int32_t done = 0;
    while (done < 8) {
        int32_t n = vex_io_reactor_tick(r, (uint32_t)(8 - done), 0u);
        assert(n > 0);
        done += n;
    }
    assert(vex_io_reactor_in_flight(r) == 0u);
    assert(vex_io_reactor_completed_total(r) == 8u);

    /* Zero-copy file Write + Read through C-ABI fixed buffers. */
    char path[128];
    snprintf(path, sizeof(path), "/tmp/vex_cio001_c_abi_%ld.bin", (long)getpid());
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
    assert(fd >= 0);

    const char *msg = "VEX-C-ABI-ZERO-COPY-IO-REACTOR-2026!";
    uint32_t msg_len = (uint32_t)strlen(msg);
    memcpy(tx_ptr, msg, msg_len);
    memset(rx_ptr, 0, msg_len);

    assert(vex_io_reactor_submit_write(r, fd, (uint16_t)tx_id, msg_len, 0u, 2001u) == 0);
    assert(vex_io_reactor_tick(r, 1u, 0u) == 1);

    assert(vex_io_reactor_submit_read(r, fd, (uint16_t)rx_id, msg_len, 0u, 2002u) == 0);
    assert(vex_io_reactor_tick(r, 1u, 0u) == 1);

    assert(memcmp(rx_ptr, msg, msg_len) == 0);
    assert(vex_io_reactor_completed_total(r) == 10u);

    close(fd);
    unlink(path);

    assert(vex_io_reactor_release_buf(r, (uint16_t)tx_id) == 0);
    assert(vex_io_reactor_release_buf(r, (uint16_t)rx_id) == 0);
    assert(vex_io_reactor_release_buf(r, (uint16_t)rx_id) == -1);

    vex_io_reactor_destroy(r);
    printf("[OK] C11 vex_io.h + libvex_io_runtime.a link & roundtrip passed (backend=%u)\n", backend);
    return 0;
}

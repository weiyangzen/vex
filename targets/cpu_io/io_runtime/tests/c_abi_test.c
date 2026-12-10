#include "vuro_io.h"

#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    VuroIoReactor *r = vuro_io_reactor_create(64, 16, 4096);
    assert(r != NULL);

    uint32_t backend = vuro_io_reactor_backend_kind(r);
#if defined(__linux__)
    assert(backend == VURO_IO_BACKEND_IO_URING);
#elif defined(__APPLE__)
    assert(backend == VURO_IO_BACKEND_KQUEUE);
#else
    assert(backend >= 1u);
#endif

    /* Acquire two 64-byte aligned fixed buffers from the static slab. */
    uint8_t *tx_ptr = NULL;
    uint32_t tx_len = 0;
    int32_t tx_id = vuro_io_reactor_acquire_buf(r, &tx_ptr, &tx_len);
    assert(tx_id >= 0 && tx_ptr != NULL && tx_len == 4096u);
    assert(((uintptr_t)tx_ptr % 64u) == 0u);

    uint8_t *rx_ptr = NULL;
    uint32_t rx_len = 0;
    int32_t rx_id = vuro_io_reactor_acquire_buf(r, &rx_ptr, &rx_len);
    assert(rx_id >= 0 && rx_id != tx_id && rx_ptr != NULL && rx_len == 4096u);
    assert(((uintptr_t)rx_ptr % 64u) == 0u);

    /* Batch NOP completions through the native kernel ring. */
    for (uint64_t i = 0; i < 8u; ++i) {
        assert(vuro_io_reactor_submit_nop(r, 0x1000u + i) == 0);
    }
    assert(vuro_io_reactor_in_flight(r) == 8u);
    int32_t done = 0;
    while (done < 8) {
        int32_t n = vuro_io_reactor_tick(r, (uint32_t)(8 - done), 0u);
        assert(n > 0);
        done += n;
    }
    assert(vuro_io_reactor_in_flight(r) == 0u);
    assert(vuro_io_reactor_completed_total(r) == 8u);

    /* Zero-copy file Write + Read through C-ABI fixed buffers. */
    char path[128];
    snprintf(path, sizeof(path), "/tmp/vuro_cio001_c_abi_%ld.bin", (long)getpid());
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
    assert(fd >= 0);

    const char *msg = "VURO-C-ABI-ZERO-COPY-IO-REACTOR-2026!";
    uint32_t msg_len = (uint32_t)strlen(msg);
    memcpy(tx_ptr, msg, msg_len);
    memset(rx_ptr, 0, msg_len);

    assert(vuro_io_reactor_submit_write(r, fd, (uint16_t)tx_id, msg_len, 0u, 2001u) == 0);
    assert(vuro_io_reactor_tick(r, 1u, 0u) == 1);

    assert(vuro_io_reactor_submit_read(r, fd, (uint16_t)rx_id, msg_len, 0u, 2002u) == 0);
    assert(vuro_io_reactor_tick(r, 1u, 0u) == 1);

    assert(memcmp(rx_ptr, msg, msg_len) == 0);
    assert(vuro_io_reactor_completed_total(r) == 10u);

    close(fd);
    unlink(path);

    assert(vuro_io_reactor_release_buf(r, (uint16_t)tx_id) == 0);
    assert(vuro_io_reactor_release_buf(r, (uint16_t)rx_id) == 0);
    assert(vuro_io_reactor_release_buf(r, (uint16_t)rx_id) == -1);

    vuro_io_reactor_destroy(r);
    printf("[OK] C11 vuro_io.h + libvuro_io_runtime.a link & roundtrip passed (backend=%u)\n", backend);
    return 0;
}

/*
 * Apache-2.0
 * ISO C11 Consumer, Direct <stdatomic.h> Binary Layout Interop & Cross-Process Fork Test
 * Compiled strictly with: cc -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror
 */

#define _POSIX_C_SOURCE 200809L

#include "vuro_host_abi_v2.h"

#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static void test_c11_layout_and_crc32_parity(void) {
    assert(vuro_abi_v2_sizeof_ring_hdr() == sizeof(vuro_shm_ring_hdr_t));
    assert(vuro_abi_v2_sizeof_frame_desc() == sizeof(vuro_frame_desc_t));
    assert(vuro_abi_v2_sizeof_lease_v2() == sizeof(vuro_buffer_lease_v2_t));

    const uint8_t vec[] = "123456789";
    assert(vuro_abi_v2_crc32_ieee(vec, 9) == 0xCBF43926u);
}

static void test_c11_direct_stdatomic_ring_interop_with_rust(void) {
    size_t req = vuro_abi_v2_ring_required_bytes(8, 16, 128);
    assert(req >= sizeof(vuro_shm_ring_hdr_t) + 8 * sizeof(vuro_frame_desc_t));

    VuroShmHandle *shm = vuro_shm_create_anon(req);
    assert(shm != NULL);
    assert(vuro_ring_init_in_shm(
        shm, 0, VURO_RING_MODE_SPSC, 8, 16, 128, VURO_RING_FLAG_CRC32, VURO_CAP_RING_DEFAULT
    ) == VURO_ABI_V2_OK);

    /* Rust enqueues an inline frame; pure C11 <stdatomic.h> inspects & dequeues directly from memory! */
    const uint8_t msg1[] = "c11-atomic-view";
    assert(vuro_ring_try_send(shm, 0, VURO_CAP_RING_SEND, 0x4242u, msg1, 15) == VURO_ABI_V2_OK);

    uint8_t *base = vuro_shm_base_ptr(shm);
    vuro_shm_ring_hdr_t *hdr = (vuro_shm_ring_hdr_t *)(void *)base;
    assert(hdr->magic == VURO_SHM_RING_MAGIC);
    assert(hdr->abi_version == VURO_HOST_ABI_V2_VERSION);

    uint64_t pos = atomic_load_explicit(&hdr->tail_seq, memory_order_relaxed);
    assert(pos == 0);
    vuro_frame_desc_t *descs = (vuro_frame_desc_t *)(void *)(base + hdr->desc_offset);
    vuro_frame_desc_t *slot0 = &descs[0];
    uint64_t seq = atomic_load_explicit(&slot0->seq, memory_order_acquire);
    assert(seq == pos + 1);
    assert(slot0->msg_type == 0x4242u);
    assert(slot0->payload_len == 15u);
    assert((slot0->flags & VURO_FRAME_FLAG_INLINE) != 0);
    assert(memcmp(slot0->inline_data, msg1, 15) == 0);
    assert(slot0->payload_crc32 == vuro_abi_v2_crc32_ieee(msg1, 15));

    /* C11 recycles slot 0 directly using the exact Vyukov acquire/release protocol */
    atomic_store_explicit(&slot0->seq, pos + hdr->ring_capacity, memory_order_release);
    atomic_store_explicit(&hdr->tail_seq, pos + 1, memory_order_release);

    /* Subsequent Rust recv sees ring empty, proving seamless C11 <-> Rust cursor handoff */
    uint32_t out_ty = 0;
    uint32_t out_len = 0;
    uint8_t buf[128];
    assert(vuro_ring_try_recv(shm, 0, VURO_CAP_RING_RECV, &out_ty, buf, sizeof(buf), &out_len)
        == VURO_ABI_V2_ERR_RING_EMPTY);

    /* Now send a >24B zero-copy Arena slab payload and receive via C11 FFI */
    uint8_t big[72];
    memset(big, 0x7Eu, sizeof(big));
    assert(vuro_ring_try_send(
        shm, 0, VURO_CAP_RING_SEND | VURO_CAP_SLAB_ALLOC, 0x9999u, big, sizeof(big)
    ) == VURO_ABI_V2_OK);
    assert(vuro_ring_try_recv(shm, 0, VURO_CAP_RING_RECV, &out_ty, buf, sizeof(buf), &out_len)
        == VURO_ABI_V2_OK);
    assert(out_ty == 0x9999u && out_len == 72u && memcmp(buf, big, 72) == 0);

    vuro_shm_destroy(shm);
}

static void test_c11_lease_v2_and_fork_sab_atomics(void) {
    VuroShmHandle *shm = vuro_shm_create_anon(262144);
    assert(shm != NULL);

    /* 1. Resizable ExternalBufferLeaseV2 epoch fencing & busy exclusions */
    assert(vuro_lease_v2_init_in_shm(
        shm, 0, 64, 64, 256,
        VURO_LEASE_FLAG_RESIZABLE | VURO_LEASE_FLAG_ZERO_ON_GROW,
        VURO_CAP_BUF_ALL
    ) == VURO_ABI_V2_OK);

    uint8_t *wptr = NULL;
    uint64_t wlen = 0;
    vuro_lease_token_v2_t wtok;
    assert(vuro_lease_v2_acquire_write(shm, 0, VURO_CAP_BUF_WRITE, &wptr, &wlen, &wtok) == VURO_ABI_V2_OK);
    assert(wlen == 64 && wtok.epoch == 0 && wtok.is_write == 1);
    wptr[0] = 0xDEu;
    wptr[63] = 0xADu;

    /* Detach & resize must fail with LEASE_BUSY while write lease is active */
    assert(vuro_lease_v2_detach(shm, 0, VURO_CAP_BUF_DETACH) == VURO_ABI_V2_ERR_LEASE_BUSY);
    assert(vuro_lease_v2_resize(shm, 0, VURO_CAP_BUF_RESIZE, 128) == VURO_ABI_V2_ERR_LEASE_BUSY);
    assert(vuro_lease_v2_release(shm, 0, wtok) == VURO_ABI_V2_OK);

    assert(vuro_lease_v2_resize(shm, 0, VURO_CAP_BUF_RESIZE, 128) == VURO_ABI_V2_OK);
    const uint8_t *rptr = NULL;
    uint64_t rlen = 0;
    vuro_lease_token_v2_t rtok;
    assert(vuro_lease_v2_acquire_read(shm, 0, VURO_CAP_BUF_READ, &rptr, &rlen, &rtok) == VURO_ABI_V2_OK);
    assert(rlen == 128 && rtok.epoch == 1 && rptr[0] == 0xDEu && rptr[63] == 0xADu && rptr[127] == 0u);
    assert(vuro_lease_v2_release(shm, 0, rtok) == VURO_ABI_V2_OK);

    assert(vuro_lease_v2_detach(shm, 0, VURO_CAP_BUF_DETACH) == VURO_ABI_V2_OK);
    assert(vuro_lease_v2_acquire_read(shm, 0, VURO_CAP_BUF_READ, &rptr, &rlen, &rtok)
        == VURO_ABI_V2_ERR_DETACHED);

    /* 2. Wasm 64 KiB page grow */
    assert(vuro_lease_v2_init_in_shm(
        shm, 512, 65536, 65536, 131072,
        VURO_LEASE_FLAG_WASM_MEM | VURO_LEASE_FLAG_ZERO_ON_GROW,
        VURO_CAP_BUF_ALL
    ) == VURO_ABI_V2_OK);
    uint32_t old_pages = 0;
    assert(vuro_lease_v2_wasm_grow(shm, 512, VURO_CAP_BUF_WASM_GROW, 1, &old_pages) == VURO_ABI_V2_OK);
    assert(old_pages == 1);
    assert(vuro_lease_v2_wasm_grow(shm, 512, VURO_CAP_BUF_WASM_GROW, 1, &old_pages)
        == VURO_ABI_V2_ERR_WASM_PAGE_LIMIT);

    /* 3. SharedArrayBuffer mut-lease prohibition + cross-process fork() atomic RMW */
    assert(vuro_lease_v2_init_in_shm(
        shm, 1024, 2048, 64, 64,
        VURO_LEASE_FLAG_SHARED_ARRAY,
        VURO_CAP_BUF_ALL
    ) == VURO_ABI_V2_OK);
    assert(vuro_lease_v2_acquire_write(shm, 1024, VURO_CAP_BUF_WRITE, &wptr, &wlen, &wtok)
        == VURO_ABI_V2_ERR_SAB_MUT_PROHIBITED);
    assert(vuro_lease_v2_acquire_read(shm, 1024, VURO_CAP_BUF_READ, &rptr, &rlen, &rtok)
        == VURO_ABI_V2_ERR_SAB_REQUIRES_ATOMIC);
    assert(vuro_lease_v2_sab_atomic_store_u32(shm, 1024, VURO_CAP_BUF_SAB_ATOMIC, 0, 100u)
        == VURO_ABI_V2_OK);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        for (uint32_t i = 0; i < 2500; ++i) {
            if (vuro_lease_v2_sab_atomic_add_u32(shm, 1024, VURO_CAP_BUF_SAB_ATOMIC, 0, 1u, NULL)
                != VURO_ABI_V2_OK) {
                _exit(3);
            }
        }
        _exit(0);
    }

    for (uint32_t i = 0; i < 2500; ++i) {
        assert(vuro_lease_v2_sab_atomic_add_u32(shm, 1024, VURO_CAP_BUF_SAB_ATOMIC, 0, 1u, NULL)
            == VURO_ABI_V2_OK);
    }
    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    uint32_t total = 0;
    assert(vuro_lease_v2_sab_atomic_load_u32(shm, 1024, VURO_CAP_BUF_SAB_ATOMIC, 0, &total)
        == VURO_ABI_V2_OK);
    assert(total == 5100u);

    vuro_shm_destroy(shm);
}

int main(void) {
    test_c11_layout_and_crc32_parity();
    test_c11_direct_stdatomic_ring_interop_with_rust();
    test_c11_lease_v2_and_fork_sab_atomics();
    puts("[OK] vuro_host_abi_v2 ISO C11 <stdatomic.h>, ExternalBufferLeaseV2 & fork() suite passed");
    return 0;
}

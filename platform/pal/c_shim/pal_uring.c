#define _GNU_SOURCE
#include "pal_uring.h"

#include <errno.h>
#include <liburing.h>
#include <stdlib.h>

#define PAL_URING_BATCH_CHUNK 64u

struct pal_uring {
    struct io_uring ring;
    uint32_t entries;
};

int pal_uring_init(struct pal_uring **out, uint32_t entries) {
    if (!out || entries == 0) {
        return -EINVAL;
    }
    struct pal_uring *u = (struct pal_uring *)calloc(1, sizeof(struct pal_uring));
    if (!u) {
        return -ENOMEM;
    }
    int ret = io_uring_queue_init((unsigned)entries, &u->ring, 0);
    if (ret < 0) {
        free(u);
        return ret;
    }
    u->entries = entries;
    *out = u;
    return 0;
}

void pal_uring_destroy(struct pal_uring *u) {
    if (!u) {
        return;
    }
    io_uring_queue_exit(&u->ring);
    free(u);
}

int pal_uring_prep_nop(struct pal_uring *u, uint64_t user_data) {
    if (!u) {
        return -EINVAL;
    }
    struct io_uring_sqe *sqe = io_uring_get_sqe(&u->ring);
    if (!sqe) {
        return -EAGAIN;
    }
    io_uring_prep_nop(sqe);
    io_uring_sqe_set_data64(sqe, user_data);
    return 0;
}

int pal_uring_prep_read(struct pal_uring *u, int fd, void *buf, uint32_t len,
                        uint64_t offset, uint64_t user_data) {
    if (!u || (!buf && len > 0)) {
        return -EINVAL;
    }
    struct io_uring_sqe *sqe = io_uring_get_sqe(&u->ring);
    if (!sqe) {
        return -EAGAIN;
    }
    io_uring_prep_read(sqe, fd, buf, (unsigned)len, (__u64)offset);
    io_uring_sqe_set_data64(sqe, user_data);
    return 0;
}

int pal_uring_prep_write(struct pal_uring *u, int fd, const void *buf, uint32_t len,
                         uint64_t offset, uint64_t user_data) {
    if (!u || (!buf && len > 0)) {
        return -EINVAL;
    }
    struct io_uring_sqe *sqe = io_uring_get_sqe(&u->ring);
    if (!sqe) {
        return -EAGAIN;
    }
    io_uring_prep_write(sqe, fd, buf, (unsigned)len, (__u64)offset);
    io_uring_sqe_set_data64(sqe, user_data);
    return 0;
}

int pal_uring_prep_poll_add(struct pal_uring *u, int fd, uint32_t poll_mask,
                            uint64_t user_data) {
    if (!u) {
        return -EINVAL;
    }
    struct io_uring_sqe *sqe = io_uring_get_sqe(&u->ring);
    if (!sqe) {
        return -EAGAIN;
    }
    io_uring_prep_poll_add(sqe, fd, (unsigned)poll_mask);
    io_uring_sqe_set_data64(sqe, user_data);
    return 0;
}

static int drain_cqes(struct pal_uring *u, struct pal_uring_cqe *out, uint32_t max_out) {
    if (max_out == 0 || !out) {
        return 0;
    }
    struct io_uring_cqe *batch[PAL_URING_BATCH_CHUNK];
    uint32_t total = 0;
    while (total < max_out) {
        uint32_t want = max_out - total;
        if (want > PAL_URING_BATCH_CHUNK) {
            want = PAL_URING_BATCH_CHUNK;
        }
        unsigned got = io_uring_peek_batch_cqe(&u->ring, batch, (unsigned)want);
        if (got == 0) {
            break;
        }
        for (unsigned i = 0; i < got; ++i) {
            out[total + i].user_data = io_uring_cqe_get_data64(batch[i]);
            out[total + i].res = batch[i]->res;
            out[total + i].flags = batch[i]->flags;
        }
        io_uring_cq_advance(&u->ring, got);
        total += got;
        if (got < want) {
            break;
        }
    }
    return (int)total;
}

int pal_uring_submit_and_wait(struct pal_uring *u, uint32_t wait_nr,
                              struct pal_uring_cqe *out, uint32_t max_out) {
    if (!u) {
        return -EINVAL;
    }
    int ret;
    do {
        if (wait_nr == 0) {
            ret = io_uring_submit(&u->ring);
        } else {
            ret = io_uring_submit_and_wait(&u->ring, (unsigned)wait_nr);
        }
    } while (ret == -EINTR);

    if (ret < 0) {
        return ret;
    }
    return drain_cqes(u, out, max_out);
}

int pal_uring_poll_cqes(struct pal_uring *u, struct pal_uring_cqe *out,
                        uint32_t max_out) {
    if (!u) {
        return -EINVAL;
    }
    return drain_cqes(u, out, max_out);
}

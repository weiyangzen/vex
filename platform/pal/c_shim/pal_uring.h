#ifndef VURO_PAL_URING_H
#define VURO_PAL_URING_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct pal_uring;

struct pal_uring_cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};

int pal_uring_init(struct pal_uring **out, uint32_t entries);
void pal_uring_destroy(struct pal_uring *u);

int pal_uring_prep_nop(struct pal_uring *u, uint64_t user_data);
int pal_uring_prep_read(struct pal_uring *u, int fd, void *buf, uint32_t len,
                        uint64_t offset, uint64_t user_data);
int pal_uring_prep_write(struct pal_uring *u, int fd, const void *buf, uint32_t len,
                         uint64_t offset, uint64_t user_data);
int pal_uring_prep_poll_add(struct pal_uring *u, int fd, uint32_t poll_mask,
                            uint64_t user_data);

int pal_uring_submit_and_wait(struct pal_uring *u, uint32_t wait_nr,
                              struct pal_uring_cqe *out, uint32_t max_out);
int pal_uring_poll_cqes(struct pal_uring *u, struct pal_uring_cqe *out,
                        uint32_t max_out);

#ifdef __cplusplus
}
#endif

#endif /* VURO_PAL_URING_H */

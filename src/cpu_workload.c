#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

/* Time only the arithmetic loop. Parent timing separately covers process,
 * sandbox, and transport overhead. Unsigned overflow is defined by C. */
int main(void) {
    struct timespec start, end;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) return 74;
    uint64_t value = 1;
    for (uint64_t i = 0; i < UINT64_C(100000000); ++i)
        value = value * UINT64_C(6364136223846793005) + 1;
    if (clock_gettime(CLOCK_MONOTONIC, &end) != 0) return 74;
    int64_t elapsed = ((int64_t)end.tv_sec - (int64_t)start.tv_sec) * INT64_C(1000000000)
                    + ((int64_t)end.tv_nsec - (int64_t)start.tv_nsec);
    if (elapsed <= 0) return 74;
    printf("{\"checksum\":\"%" PRIu64 "\",\"iterations\":100000000,\"compute_ns\":%" PRId64 "}\n", value, elapsed);
    return 0;
}

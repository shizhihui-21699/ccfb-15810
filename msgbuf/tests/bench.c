/*
 * bench.c - throughput comparison: legacy hand-rolled snprintf loop vs the
 *           hardened msg_writer_t builder. Both assemble the same normal
 *           frame repeatedly; times are reported in ns/frame.
 */
#include "msgbuf.h"
#include "report_proto.h"
#include "safe_builder.h"
#include "legacy_builder.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#define ITERS 2000000U

static double now_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1.0e9;
}

int main(void)
{
    static char frame[FRAME_CAP];
    car_report_input_t in;
    double t0, t1;
    size_t i;
    volatile int sink = 0;
    double legacy_ns, safe_ns;

    memset(&in, 0, sizeof(in));
    in.seq = 777U;
    in.device_id = "GW-E7-009";
    in.car_id = 3U;
    in.floor_alias = "LOBBY";
    in.state = CAR_STATE_RUNNING;
    in.load_kg = 420;

    t0 = now_seconds();
    for (i = 0U; i < ITERS; ++i) {
        sink += legacy_build_normal(frame, sizeof(frame), &in);
    }
    t1 = now_seconds();
    legacy_ns = (t1 - t0) * 1.0e9 / (double)ITERS;

    t0 = now_seconds();
    for (i = 0U; i < ITERS; ++i) {
        sink += safe_build_report(frame, sizeof(frame), &in);
    }
    t1 = now_seconds();
    safe_ns = (t1 - t0) * 1.0e9 / (double)ITERS;

    printf("iterations : %u\n", ITERS);
    printf("legacy     : %.1f ns/frame\n", legacy_ns);
    printf("hardened   : %.1f ns/frame\n", safe_ns);
    printf("ratio      : %.2fx (hardened/legacy)\n",
           legacy_ns > 0.0 ? safe_ns / legacy_ns : 0.0);
    printf("(sink=%d)\n", (int)sink);
    return 0;
}

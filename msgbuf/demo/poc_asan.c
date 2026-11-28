/*
 * poc_asan.c - one function per bug class so AddressSanitizer reports each
 *              overflow at its own frame with an exact source location.
 *              Built only under sanitizers for evidence; never shipped.
 */
#include "msgbuf.h"
#include "report_proto.h"
#include "legacy_builder.h"
#include "safe_builder.h"

#include <stdio.h>
#include <string.h>

static const char ATTACK_ALIAS[] =
    "PENTEST_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA;AUTH=1;";

static car_report_input_t make_input(void)
{
    car_report_input_t in;
    memset(&in, 0, sizeof(in));
    in.seq = 1024U;
    in.device_id = "GW-E7-009";
    in.car_id = 3U;
    in.floor_alias = ATTACK_ALIAS;
    in.state = CAR_STATE_RUNNING;
    in.load_kg = 420;
    return in;
}

/* Each vulnerable builder gets its own frame so ASan attributes the OOB to a
 * distinct stack frame and the report names the exact buggy line. */
__attribute__((noinline))
static void run_b1_snprintf(void)
{
    char frame[FRAME_CAP];
    car_report_input_t in = make_input();
    int n = legacy_build_snprintf_overflow(frame, sizeof(frame), &in);
    printf("B1 returned %d (frame not trusted)\n", n);
}

__attribute__((noinline))
static void run_b2_strncat(void)
{
    char frame[FRAME_CAP];
    car_report_input_t in = make_input();
    int n = legacy_build_strncat_misuse(frame, sizeof(frame), &in);
    printf("B2 returned %d (frame not trusted)\n", n);
}

__attribute__((noinline))
static void run_b3_strlcpy(void)
{
    char frame[FRAME_CAP];
    car_report_input_t in = make_input();
    int n = legacy_build_strlcpy_misuse(frame, sizeof(frame), &in);
    printf("B3 returned %d (frame not trusted)\n", n);
}

__attribute__((noinline))
static void run_safe(void)
{
    char frame[FRAME_CAP];
    car_report_input_t in = make_input();
    int n = safe_build_report(frame, sizeof(frame), &in);
    printf("hardened returned %d (MSGW_ETRUNC=%d); frame discarded, no OOB\n",
           n, MSGW_ETRUNC);
}

int main(int argc, char **argv)
{
    /*
     * Select one case per process via argv so an ASan abort does not mask the
     * others. Usage: poc_asan b1|b2|b3|safe
     */
    const char *pick = (argc >= 2) ? argv[1] : "safe";

    if (strcmp(pick, "b1") == 0) {
        run_b1_snprintf();
    } else if (strcmp(pick, "b2") == 0) {
        run_b2_strncat();
    } else if (strcmp(pick, "b3") == 0) {
        run_b3_strlcpy();
    } else {
        run_safe();
    }
    puts("case completed without sanitizer error");
    return 0;
}

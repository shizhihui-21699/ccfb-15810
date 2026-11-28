/*
 * poc_main.c - end-to-end demonstration.
 *
 * For each bug class it lays out a frame buffer with adjacent stack canaries
 * (standing in for the maintenance-authorization flag) and runs first the
 * vulnerable builder, then the hardened builder against the same over-long
 * floor alias. Under AddressSanitizer the vulnerable runs abort on the
 * out-of-bounds store; the hardened runs stay clean and report truncation.
 */
#include "msgbuf.h"
#include "report_proto.h"
#include "safe_builder.h"
#include "legacy_builder.h"

#include <stdio.h>
#include <string.h>

#define CANARY_A 0xA11CE001U
#define CANARY_B 0xB22DF002U

/*
 * Frame sandwiched between canary words. The exact stack ordering is not
 * guaranteed, so the demo also relies on ASan for definitive OOB detection;
 * the canaries make corruption visible even in an unsanitized build.
 */
typedef struct {
    uint32_t guard_before;
    char     frame[FRAME_CAP];
    uint32_t guard_after;
    uint32_t auth_flag;      /* the value that must never be overwritten */
} frame_slot_t;

static car_report_input_t make_input(const char *alias)
{
    car_report_input_t in;
    memset(&in, 0, sizeof(in));
    in.seq = 1024U;
    in.device_id = "GW-E7-009";
    in.car_id = 3U;
    in.floor_alias = alias;
    in.state = CAR_STATE_RUNNING;
    in.load_kg = 420;
    return in;
}

static void arm(frame_slot_t *s)
{
    s->guard_before = CANARY_A;
    s->guard_after = CANARY_B;
    s->auth_flag = 0U;
    s->frame[0] = '\0';
}

static int canaries_intact(const frame_slot_t *s)
{
    return (s->guard_before == CANARY_A &&
            s->guard_after == CANARY_B &&
            s->auth_flag == 0U);
}

static void report(const char *tag, int ok, const frame_slot_t *s, int len)
{
    printf("  %-28s result=%s len=%d canaries=%s auth=%u\n",
           tag,
           ok ? "FRAME OK" : "DISCARDED",
           len,
           canaries_intact(s) ? "intact" : "CORRUPTED",
           s->auth_flag);
}

/* A normal alias and the pentest's over-long, delimiter-injected alias. */
static const char NORMAL_ALIAS[] = "LOBBY";
static const char ATTACK_ALIAS[] =
    "PENTEST_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA;AUTH=1;";

int main(void)
{
    frame_slot_t slot;
    car_report_input_t normal = make_input(NORMAL_ALIAS);
    car_report_input_t attack = make_input(ATTACK_ALIAS);
    int len;

    printf("== Normal input: hardened output must equal legacy output ==\n");
    arm(&slot);
    len = safe_build_report(slot.frame, sizeof(slot.frame), &normal);
    report("safe(normal)", len > 0, &slot, len);
    if (len > 0) {
        printf("  frame: %s", slot.frame);
    }

    printf("\n== B1 snprintf offset overflow + unsigned underflow ==\n");
    arm(&slot);
    printf("  running vulnerable builder (ASan aborts here on OOB)...\n");
    len = legacy_build_snprintf_overflow(slot.frame, sizeof(slot.frame),
                                         &attack);
    report("legacy-snprintf(attack)", 0, &slot, len);

    arm(&slot);
    len = safe_build_report(slot.frame, sizeof(slot.frame), &attack);
    report("safe(attack)", len >= 0, &slot, len);

    printf("\n== B2 strncat length = total buffer size ==\n");
    arm(&slot);
    len = legacy_build_strncat_misuse(slot.frame, sizeof(slot.frame),
                                      &attack);
    report("legacy-strncat(attack)", 0, &slot, len);

    arm(&slot);
    len = safe_build_report(slot.frame, sizeof(slot.frame), &attack);
    report("safe(attack)", len >= 0, &slot, len);

    printf("\n== B3 strlcpy source length treated as copied length ==\n");
    arm(&slot);
    len = legacy_build_strlcpy_misuse(slot.frame, sizeof(slot.frame),
                                      &attack);
    report("legacy-strlcpy(attack)", 0, &slot, len);

    arm(&slot);
    len = safe_build_report(slot.frame, sizeof(slot.frame), &attack);
    report("safe(attack)", len >= 0, &slot, len);

    printf("\nDone. Any 'CORRUPTED' line (or an ASan abort) demonstrates the "
           "bug class;\nonly the hardened builder is safe to ship.\n");
    return 0;
}

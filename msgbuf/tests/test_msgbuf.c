/*
 * test_msgbuf.c - host unit + differential tests for the hardened writer.
 *
 * Built with and without AddressSanitizer/UBSan by the Makefile. The tests
 * exercise the exact failure modes the firmware had (truncation, underflow,
 * delimiter injection) and prove normal-frame byte equivalence.
 */
#include "msgbuf.h"
#include "msgbuf_legacy.h"
#include "report_proto.h"
#include "safe_builder.h"
#include "legacy_builder.h"

#include <stdio.h>
#include <string.h>

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond) do {                                          \
    g_checks++;                                                   \
    if (!(cond)) {                                                \
        g_failures++;                                             \
        printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    }                                                             \
} while (0)

/* Deterministic PRNG so differential runs are reproducible. */
static uint32_t rng_state = 0x12345678U;
static uint32_t xr_next(void)
{
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_state = x;
    return x;
}

/* ---- core writer behavior ------------------------------------------------ */

static void test_basic_appends(void)
{
    char buf[32];
    msg_writer_t w;

    printf("[test] basic appends\n");
    msgw_init(&w, buf, sizeof(buf));
    CHECK(msgw_ok(&w));
    CHECK(msgw_puts(&w, "abc") == MSGW_OK);
    CHECK(msgw_putc(&w, ';') == MSGW_OK);
    CHECK(msgw_printf(&w, "n=%d", 7) == MSGW_OK);
    CHECK(strcmp(buf, "abc;n=7") == 0);
    CHECK(msgw_len(&w) == strlen("abc;n=7"));
    CHECK(msgw_remain(&w) == sizeof(buf) - 1U - strlen("abc;n=7"));
    CHECK(msgw_data(&w) == buf);
}

static void test_exact_fit_and_nul(void)
{
    /* Capacity for 5 payload bytes: indices 0..4, NUL at 5. */
    char buf[6];
    msg_writer_t w;

    printf("[test] exact fit and NUL termination\n");
    msgw_init(&w, buf, sizeof(buf));
    CHECK(msgw_puts(&w, "hello") == MSGW_OK);
    CHECK(msgw_len(&w) == 5U);
    CHECK(buf[5] == '\0');
    /* No room for even one more byte. */
    CHECK(msgw_putc(&w, '!') == MSGW_ETRUNC);
    CHECK(!msgw_ok(&w));
    CHECK(msgw_error(&w) == MSGW_ETRUNC);
    /* Frame length reads as 0 once poisoned: nothing to send. */
    CHECK(msgw_len(&w) == 0U);
}

static void test_truncation_poisons_and_short_circuits(void)
{
    char buf[12];
    msg_writer_t w;

    printf("[test] truncation poisons writer and short-circuits\n");
    msgw_init(&w, buf, sizeof(buf));
    CHECK(msgw_puts(&w, "abc;") == MSGW_OK);
    /* "longvalue" is 9 bytes; only 6 payload bytes remain (12-1-5). */
    CHECK(msgw_puts(&w, "longvalue") == MSGW_ETRUNC);
    CHECK(!msgw_ok(&w));
    /* Every later append short-circuits with the same sticky error. */
    CHECK(msgw_puts(&w, "x") == MSGW_ETRUNC);
    CHECK(msgw_putc(&w, 'x') == MSGW_ETRUNC);
    CHECK(msgw_printf(&w, "%d", 1) == MSGW_ETRUNC);
    /* Cursor stayed at the last good boundary; prefix intact. */
    CHECK(strcmp(buf, "abc;") == 0);

    /* rewind clears the poison and reuses the buffer. */
    msgw_rewind(&w);
    CHECK(msgw_ok(&w));
    CHECK(msgw_puts(&w, "z") == MSGW_OK);
    CHECK(strcmp(buf, "z") == 0);
}

static void test_snprintf_style_truncation(void)
{
    char buf[16];
    msg_writer_t w;

    printf("[test] printf truncation returns error, not would-have length\n");
    msgw_init(&w, buf, sizeof(buf));
    CHECK(msgw_printf(&w, "X=%d;", 123) == MSGW_OK);
    /* This would want far more than the remaining space. */
    CHECK(msgw_printf(&w, "LONG=%s", "0123456789ABCDEF") == MSGW_ETRUNC);
    CHECK(!msgw_ok(&w));
    /* The clipped vsnprintf output was not adopted. */
    CHECK(strcmp(buf, "X=123;") == 0);
}

static void test_puts_max_and_binary(void)
{
    char buf[24];
    msg_writer_t w;
    const unsigned char bin[] = { 0x01, 0x00, 0x02, 0x7F };

    printf("[test] puts_max width limit and binary put\n");
    msgw_init(&w, buf, sizeof(buf));
    CHECK(msgw_puts_max(&w, "short", 8U) == MSGW_OK);
    CHECK(msgw_puts_max(&w, "way-too-long", 4U) == MSGW_ETRUNC);
    CHECK(!msgw_ok(&w));

    msgw_rewind(&w);
    CHECK(msgw_put(&w, bin, sizeof(bin)) == MSGW_OK);
    CHECK(msgw_len(&w) == sizeof(bin));
    CHECK(memcmp(buf, bin, sizeof(bin)) == 0);
    /* A text append after embedded NUL still terminates correctly. */
    CHECK(msgw_puts(&w, "Q") == MSGW_OK);
    CHECK(buf[4] == 'Q' && buf[5] == '\0');
}

static void test_invalid_arguments(void)
{
    char buf[8];
    msg_writer_t w;

    printf("[test] invalid arguments fail closed\n");
    CHECK(msgw_puts(NULL, "x") == MSGW_EINVAL);

    msgw_init(&w, NULL, 8U);
    CHECK(!msgw_ok(&w));
    CHECK(msgw_puts(&w, "x") == MSGW_EINVAL);

    msgw_init(&w, buf, 0U);
    CHECK(!msgw_ok(&w));
    CHECK(msgw_putc(&w, 'x') == MSGW_EINVAL);

    msgw_init(&w, buf, sizeof(buf));
    CHECK(msgw_puts(&w, NULL) == MSGW_EINVAL);
}

static void test_escaping_neutralizes_injection(void)
{
    char buf[64];
    msg_writer_t w;
    const char evil[] = "A;AUTH=1;\nBREAK=\\x";

    printf("[test] escaping neutralizes delimiter injection\n");
    msgw_init(&w, buf, sizeof(buf));
    CHECK(msgw_puts(&w, "FL=") == MSGW_OK);
    CHECK(msgw_puts_esc(&w, evil) == MSGW_OK);
    CHECK(msgw_ok(&w));
    /* No raw delimiters survive, and no newline can end the record early. */
    CHECK(strchr(buf, ';') == NULL);
    CHECK(strchr(buf, '\n') == NULL);
    CHECK(strchr(buf, '\r') == NULL);
    /* Escape byte itself is escaped (backslash -> backslash hex). */
    CHECK(strstr(buf, "\\5C") != NULL);
    /* Plain text is untouched. */
    msgw_rewind(&w);
    CHECK(msgw_puts_esc(&w, "LOBBY") == MSGW_OK);
    CHECK(strcmp(buf, "LOBBY") == 0);
}

/* ---- legacy shim behavior ------------------------------------------------ */

static void test_legacy_shims_reject_overflow(void)
{
    char frame[40];
    char small[8];
    size_t off;
    size_t copied;
    msg_writer_t w;

    printf("[test] legacy shims reject overflow instead of underflowing\n");

    /* Shape B mprintf: over-long printf returns negative, off untouched. */
    off = 0U;
    CHECK(mprintf(frame, sizeof(frame), &off, "OK=%s;", "abc") >= 0);
    CHECK(off == strlen("OK=abc;"));
    CHECK(mprintf(frame, sizeof(frame), &off, "BIG=%s",
                  "0123456789012345678901234567890123456789") < 0);

    /* Shape B mstrncat: bounds against free space, not total size. */
    off = 0U;
    CHECK(mstrncat(frame, sizeof(frame), &off, "first;") >= 0);
    CHECK(mstrncat(frame, sizeof(frame), &off,
                   "0123456789012345678901234567890123456789") < 0);

    /* Shape B mstrlcpy: over-long source is truncation, not a long cursor. */
    copied = 123U;
    CHECK(mstrlcpy(small, sizeof(small), &copied,
                   "01234567890123456789") < 0);

    /* Shape A offset helper returns the sentinel. Frame is 40 bytes and
     * already holds 5 ("A=5;"); need a write longer than the 34 bytes left. */
    CHECK(msgw_legacy_init(&w, frame, sizeof(frame)) == 0U);
    CHECK(msgw_legacy_snprintf(&w, frame, sizeof(frame), 0U, "A=%d;", 5)
          != MSGW_LEGACY_ERROR);
    CHECK(msgw_legacy_snprintf(&w, frame, sizeof(frame), w.off,
                               "LONG%s",
                               "0123456789012345678901234567890123456789")
          == MSGW_LEGACY_ERROR);
    CHECK(!msgw_ok(&w));
}

/* ---- equivalence: hardened == legacy on normal inputs ------------------- */

static void test_normal_equivalence(void)
{
    static const char *aliases[] = {
        "LOBBY", "B1", "P3", "ROOFTOP", "SKY-09", "G"
    };
    char legacy_frame[FRAME_CAP];
    char safe_frame[FRAME_CAP];
    size_t i;

    printf("[test] byte-equivalence on normal inputs\n");
    for (i = 0U; i < sizeof(aliases) / sizeof(aliases[0]); ++i) {
        car_report_input_t in;
        int lrc, src;

        memset(&in, 0, sizeof(in));
        in.seq = 100U + (uint32_t)i;
        in.device_id = "GW-E7-009";
        in.car_id = (uint8_t)(i + 1U);
        in.floor_alias = aliases[i];
        in.state = (car_state_t)(i % 4);
        in.load_kg = (int16_t)(100 + (int)i * 37);

        lrc = legacy_build_normal(legacy_frame, sizeof(legacy_frame), &in);
        src = safe_build_report(safe_frame, sizeof(safe_frame), &in);

        CHECK(lrc > 0);
        CHECK(src > 0);
        CHECK((size_t)lrc == (size_t)src);
        CHECK(memcmp(legacy_frame, safe_frame, (size_t)src) == 0);
    }
}

/* ---- differential fuzz: random inputs, safety invariants hold ----------- */

static void test_differential_random(void)
{
    char frame[FRAME_CAP];
    char alphabet[] = "AB09-;=\\\nZ";
    int i;

    printf("[test] differential random: hardened never overflows\n");
    for (i = 0; i < 2000; ++i) {
        char alias[40];
        size_t alen = (size_t)(xr_next() % (sizeof(alias) + 8U)); /* may exceed */
        size_t k;
        car_report_input_t in;
        int rc;

        for (k = 0U; k < alen && k < sizeof(alias) - 1U; ++k) {
            alias[k] = alphabet[xr_next() % (sizeof(alphabet) - 1U)];
        }
        alias[k] = '\0';

        memset(&in, 0, sizeof(in));
        in.seq = xr_next();
        in.device_id = "GW-X";
        in.car_id = (uint8_t)(xr_next() & 0xFFU);
        in.floor_alias = alias;
        in.state = (car_state_t)(xr_next() % 4U);
        in.load_kg = (int16_t)(xr_next() & 0x7FFFU);

        rc = safe_build_report(frame, sizeof(frame), &in);
        if (rc > 0) {
            /* Any accepted frame is NUL-terminated and within capacity. */
            CHECK((size_t)rc < sizeof(frame));
            CHECK(frame[rc] == '\0');
        } else {
            /* Rejected frames must be discarded; never partially trusted. */
            CHECK(rc == MSGW_ETRUNC || rc == MSGW_EINVAL);
        }
    }
}

int main(void)
{
    test_basic_appends();
    test_exact_fit_and_nul();
    test_truncation_poisons_and_short_circuits();
    test_snprintf_style_truncation();
    test_puts_max_and_binary();
    test_invalid_arguments();
    test_escaping_neutralizes_injection();
    test_legacy_shims_reject_overflow();
    test_normal_equivalence();
    test_differential_random();

    printf("\n%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}

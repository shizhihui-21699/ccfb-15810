/*
 * legacy_builder.c - VULNERABLE reference implementation, kept solely to
 *                    reproduce the three reported bug classes and to prove
 *                    the hardened builder emits identical frames for normal
 *                    inputs. Do not link this into production firmware.
 *
 * Bugs reproduced:
 *   B1  off += snprintf(...) with unsigned (size - off) underflow.
 *   B2  strncat(dst, src, sizeof(dst))  -- total size instead of free space.
 *   B3  n = strlcpy(...); off += n      -- source length instead of copied.
 */
#include "legacy_builder.h"
#include "report_proto.h"

#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------ B1 */
/*
 * The reported incident: snprintf's "would-have-written" return is added to
 * the offset, then (sizeof - off) underflows and later writes leave the frame.
 * Returns the frame length, or -1 only if the legacy code happened to notice.
 */
int legacy_build_snprintf_overflow(char *frame, size_t size,
                                   const car_report_input_t *in)
{
    size_t off = 0U;
    int n;

    n = snprintf(frame + off, size - off, "ELR|%u;DEV=%s;CAR=%u;FL=",
                 (unsigned)in->seq, in->device_id, (unsigned)in->car_id);
    off += (size_t)n;                       /* B1: blind accumulation */

    n = snprintf(frame + off, size - off, "%s", in->floor_alias);
    off += (size_t)n;                       /* over-long alias: off >= size */

    /*
     * size - off is unsigned: now a gigantic "remaining" value. The next
     * snprintf is told the buffer is enormous, so vsnprintf clips at the
     * (bogus) bound and the cursor is pushed even further out.
     */
    n = snprintf(frame + off, size - off, ";ST=%d;LD=%d;",
                 (int)in->state, (int)in->load_kg);
    off += (size_t)n;

    /*
     * The post-underflow write that actually leaves the frame in the field
     * incident: a later field is copied using the same corrupted cursor/space
     * accounting, overwriting whatever sits beyond frame[] (the maintenance
     * authorization flag in the real stack layout).
     */
    {
        const char tail[] = ";TAIL=1;";
        size_t remain = size - off;                 /* underflowed: huge */
        size_t copylen = sizeof(tail) - 1U;
        if (copylen > remain) {
            copylen = remain;                       /* never true now */
        }
        memcpy(frame + off, tail, copylen);         /* OOB store */
        off += copylen;
    }

    (void)proto_append_checksum(frame, size, off);
    return (int)off;
}

/* ------------------------------------------------------------------ B2 */
/*
 * strncat's third argument is the amount of room REMAINING, not the total
 * buffer size. Passing the total lets the terminating NUL and tail bytes run
 * past the end.
 */
int legacy_build_strncat_misuse(char *frame, size_t size,
                                const car_report_input_t *in)
{
    size_t off = 0U;
    int n;
    char prefix[64];

    n = snprintf(prefix, sizeof(prefix), "ELR|%u;DEV=%s;CAR=%u;FL=",
                 (unsigned)in->seq, in->device_id, (unsigned)in->car_id);
    off = (size_t)n;
    memcpy(frame, prefix, off + 1U);

    /* B2: sizeof(frame-as-array) style total, ignoring bytes already used. */
    strncat(frame, in->floor_alias, size);
    off += strlen(in->floor_alias);

    strncat(frame, ";END;\n", size);       /* same mistake again */
    off += 6U;
    return (int)off;
}

/* ------------------------------------------------------------------ B3 */
/*
 * strlcpy returns the length of the SOURCE string, even when it truncated.
 * The caller treats that as bytes copied and advances the cursor by it.
 */
int legacy_build_strlcpy_misuse(char *frame, size_t size,
                                const car_report_input_t *in)
{
    char alias_slot[24];
    size_t off = 0U;
    size_t copied;
    int n;

    n = snprintf(frame + off, size - off, "ELR|%u;DEV=%s;CAR=%u;FL=",
                 (unsigned)in->seq, in->device_id, (unsigned)in->car_id);
    off += (size_t)n;

    /* B3: source length returned, not bytes placed in alias_slot. */
    copied = (size_t)strlcpy(alias_slot, in->floor_alias, sizeof(alias_slot));
    memcpy(frame + off, alias_slot, copied);  /* reads past alias_slot */
    off += copied;                            /* cursor jumps by source len */

    n = snprintf(frame + off, size - off, ";ST=%d;\n", (int)in->state);
    off += (size_t)n;
    return (int)off;
}

/*
 * A normal-input legacy builder used only as the byte-for-byte reference in
 * the equivalence test. With well-formed, in-range inputs the legacy code
 * happens to work, which is why these bugs survived normal traffic.
 */
int legacy_build_normal(char *frame, size_t size,
                        const car_report_input_t *in)
{
    size_t off = 0U;
    int n;

    n = snprintf(frame + off, size - off, "ELR|%u;DEV=%s;CAR=%u;FL=%s;ST=%d;LD=%d;",
                 (unsigned)in->seq, in->device_id, (unsigned)in->car_id,
                 in->floor_alias, (int)in->state, (int)in->load_kg);
    off += (size_t)n;
    if (proto_append_checksum(frame, size, off) != 0) {
        return -1;
    }
    /* With in-range inputs every write fit, so strlen is the true length. */
    return (int)strlen(frame);
}

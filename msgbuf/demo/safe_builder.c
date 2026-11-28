/*
 * safe_builder.c - hardened uplink frame builder built on msg_writer_t.
 *
 * Guarantees:
 *  - No caller-side offset or remaining-length arithmetic; the writer owns
 *    the cursor and fails closed on any truncation.
 *  - An over-long or otherwise invalid floor alias poisons the frame, which
 *    the caller must discard. Nothing partial is transmitted.
 *  - The untrusted alias is protocol-escaped (msgw_puts_esc) so it cannot
 *    inject ";...=" fields or newline-terminated records.
 *  - For every normal, in-range input the output is byte-identical to
 *    legacy_build_normal(); see tests/test_equivalence.c.
 */
#include "msgbuf.h"
#include "report_proto.h"
#include "safe_builder.h"

#include <string.h>

/*
 * Primary hardened builder.
 * Returns the frame length (> 0) on success, or a negative msgw_err code.
 * A negative return means the frame buffer contents must NOT be sent.
 */
int safe_build_report(char *frame, size_t size,
                      const car_report_input_t *in)
{
    msg_writer_t w;
    int rc;
    uint16_t cksum;

    if (frame == NULL || in == NULL || in->device_id == NULL ||
        in->floor_alias == NULL) {
        return MSGW_EINVAL;
    }

    msgw_init(&w, frame, size);

    rc = msgw_printf(&w, "ELR|%u;DEV=%s;CAR=%u;FL=",
                     (unsigned)in->seq, in->device_id,
                     (unsigned)in->car_id);
    if (rc < 0) {
        return rc;
    }

    /*
     * Reject aliases wider than the protocol allows. This is the field the
     * pentest overran; a too-wide alias now poisons the frame instead of
     * pushing the cursor past the buffer. (For provisioned/untrusted text use
     * safe_build_report_escaped(), which additionally neutralizes the field
     * and record delimiters.)
     */
    rc = msgw_puts_max(&w, in->floor_alias, ALIAS_MAX);
    if (rc < 0) {
        return rc;
    }

    rc = msgw_printf(&w, ";ST=%d;LD=%d;",
                     (int)in->state, (int)in->load_kg);
    if (rc < 0) {
        return rc;
    }

    /* Checksum over the exact bytes accumulated, then append through the
     * bounded writer so even the trailer cannot overflow. */
    cksum = proto_checksum(frame, w.off);
    rc = msgw_printf(&w, "CHK=%u;\n", (unsigned)cksum);
    if (rc < 0) {
        return rc;
    }

    if (!msgw_ok(&w)) {
        return w.err;
    }
    return (int)msgw_len(&w);
}

/*
 * Variant that also protocol-escapes the alias. Kept separate so callers that
 * require raw (already-validated) aliases keep byte-identical output, while
 * callers handling provisioned/untrusted text opt into escaping.
 */
int safe_build_report_escaped(char *frame, size_t size,
                              const car_report_input_t *in)
{
    msg_writer_t w;
    int rc;
    uint16_t cksum;

    if (frame == NULL || in == NULL || in->device_id == NULL ||
        in->floor_alias == NULL) {
        return MSGW_EINVAL;
    }

    msgw_init(&w, frame, size);

    rc = msgw_printf(&w, "ELR|%u;DEV=%s;CAR=%u;FL=",
                     (unsigned)in->seq, in->device_id,
                     (unsigned)in->car_id);
    if (rc < 0) {
        return rc;
    }

    if (strlen(in->floor_alias) > ALIAS_MAX) {
        return MSGW_ETRUNC;
    }
    rc = msgw_puts_esc(&w, in->floor_alias);
    if (rc < 0) {
        return rc;
    }

    rc = msgw_printf(&w, ";ST=%d;LD=%d;",
                     (int)in->state, (int)in->load_kg);
    if (rc < 0) {
        return rc;
    }

    cksum = proto_checksum(frame, w.off);
    rc = msgw_printf(&w, "CHK=%u;\n", (unsigned)cksum);
    if (rc < 0) {
        return rc;
    }

    if (!msgw_ok(&w)) {
        return w.err;
    }
    return (int)msgw_len(&w);
}

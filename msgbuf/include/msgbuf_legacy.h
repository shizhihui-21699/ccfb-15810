/*
 * msgbuf_legacy.h - low-churn migration shims for the hand-rolled
 *                   snprintf/strncat/strlcpy call sites.
 *
 * Hundreds of modules assemble frames with their own `off`/`remain` locals.
 * Rewriting every one of them into explicit msg_writer_t calls in a single
 * pass is risky. These thin inlines let a module migrate mechanically while
 * the offset bookkeeping moves inside the writer (where it cannot underflow).
 *
 * Two migration shapes are supported.
 *
 * Shape A - keep an `off` variable, change only the calls:
 *
 *     msg_writer_t w;
 *     size_t off = msgw_legacy_init(&w, frame, sizeof(frame));
 *     off = msgw_legacy_snprintf(&w, frame, sizeof(frame), off,
 *                                "FL=%s;", alias);
 *     if (off == MSGW_LEGACY_ERROR) goto discard;
 *
 * Shape B - keep the original `buf + off, sizeof(buf) - off` argument order:
 *
 *     if (mprintf(buf, sizeof(buf), &off, "FL=%s;", alias) < 0) goto discard;
 *     if (mstrncat(buf, sizeof(buf), &off, state) < 0)     goto discard;
 *     if (mstrlcpy(tmp, sizeof(tmp), &noff, field) < 0)    goto discard;
 *
 * Both shapes share one rule: a negative return means truncation or an
 * invalid argument, the frame is already poisoned, and the caller must
 * discard it. The legacy "return the would-have-written length and keep
 * going" behavior is intentionally gone.
 *
 * Everything is static inline: a migrated module pays no function-call cost
 * beyond the underlying msgbuf primitives and keeps zero extra storage beyond
 * the original locals.
 */
#ifndef MSGBUF_LEGACY_H
#define MSGBUF_LEGACY_H

#include <stddef.h>
#include "msgbuf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Sentinel returned by the Shape A offset-style helpers on failure. */
#define MSGW_LEGACY_ERROR ((size_t)-1)

/* Shape A: bind a writer over an existing buffer; returns starting offset 0. */
static inline size_t msgw_legacy_init(msg_writer_t *w, char *buf, size_t size)
{
    msgw_init(w, buf, size);
    if (!msgw_ok(w)) {
        return MSGW_LEGACY_ERROR;
    }
    return 0U;
}

/*
 * Shape A replacement for
 *     off += snprintf(buf + off, sizeof(buf) - off, fmt, ...);
 * Returns the new safe offset, or MSGW_LEGACY_ERROR if the frame must die.
 */
static inline size_t msgw_legacy_snprintf(msg_writer_t *w, char *buf,
                                          size_t size, size_t off,
                                          const char *fmt, ...)
{
    va_list ap;
    int rc;

    (void)buf; (void)size; (void)off;   /* writer owns these now */
    va_start(ap, fmt);
    rc = msgw_vprintf(w, fmt, ap);
    va_end(ap);

    if (rc < 0) {
        return MSGW_LEGACY_ERROR;
    }
    return msgw_len(w);
}

/*
 * Shape B: drop-in for snprintf(buf + off, size - off, fmt, ...).
 * `offp` is the module's existing cursor; it is advanced only on success.
 * Returns bytes appended (>= 0) or a negative msgw_err.
 */
static inline int mprintf(char *buf, size_t size, size_t *offp,
                          const char *fmt, ...)
{
    msg_writer_t w;
    va_list ap;
    int rc;

    if (offp == NULL) {
        return MSGW_EINVAL;
    }
    /* Re-homed over the current cursor; init rewinds, so seed it via a
     * temporary writer positioned at *offp. */
    msgw_init(&w, buf, size);
    if (!msgw_ok(&w)) {
        return MSGW_EINVAL;
    }
    w.off = *offp;                 /* resume at the module's cursor */
    if (w.off >= w.size) {
        return MSGW_ETRUNC;
    }

    va_start(ap, fmt);
    rc = msgw_vprintf(&w, fmt, ap);
    va_end(ap);
    if (rc < 0) {
        return rc;
    }
    *offp = msgw_len(&w);
    return MSGW_OK;
}

/*
 * Shape B safe replacement for the misused
 *     strncat(buf, src, sizeof(buf));                 // BUG: total, not space
 * Bounds the copy against the space actually remaining at *offp.
 */
static inline int mstrncat(char *buf, size_t size, size_t *offp,
                           const char *src)
{
    msg_writer_t w;
    int rc;

    if (offp == NULL) {
        return MSGW_EINVAL;
    }
    msgw_init(&w, buf, size);
    if (!msgw_ok(&w)) {
        return MSGW_EINVAL;
    }
    w.off = *offp;
    if (w.off >= w.size) {
        return MSGW_ETRUNC;
    }
    rc = msgw_puts(&w, src);
    if (rc < 0) {
        return rc;
    }
    *offp = msgw_len(&w);
    return MSGW_OK;
}

/*
 * Shape B safe replacement for
 *     n = strlcpy(dst, src, dsize);   off += n;   // BUG: n is SRC length
 * Advances *offp by the number of bytes ACTUALLY copied, and treats an
 * over-long source as truncation (frame discard) instead of a silent clip.
 */
static inline int mstrlcpy(char *dst, size_t dsize, size_t *copiedp,
                           const char *src)
{
    msg_writer_t w;
    int rc;

    if (copiedp == NULL) {
        return MSGW_EINVAL;
    }
    msgw_init(&w, dst, dsize);
    if (!msgw_ok(&w)) {
        return MSGW_EINVAL;
    }
    /* msgw_puts rejects any source that cannot fit in full. */
    rc = msgw_puts(&w, src);
    if (rc < 0) {
        return rc;
    }
    *copiedp = msgw_len(&w);        /* bytes really copied, excluding NUL */
    return MSGW_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* MSGBUF_LEGACY_H */

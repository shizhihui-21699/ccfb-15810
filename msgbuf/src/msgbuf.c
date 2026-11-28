/*
 * msgbuf.c - implementation of the bounded message writer.
 *
 * See msgbuf.h for the contract. The whole safety argument is local to this
 * translation unit: callers never compute offsets or remaining lengths, so
 * the snprintf/strncat/strlcpy misuse classes cannot be reintroduced at a
 * call site.
 */
#include "msgbuf.h"

#include <stdio.h>   /* vsnprintf */
#include <string.h>  /* memcpy, strlen, memchr */

/* ---- internal helpers ---------------------------------------------------- */

/*
 * Validate the writer and return the writable capacity excluding the byte
 * reserved for the terminating NUL. Returns (size_t)-1 on any invalid state;
 * callers treat that as MSGW_EINVAL. A poisoned writer short-circuits with
 * its stored error.
 */
static int check_writable(const msg_writer_t *w, size_t *cap_out)
{
    if (w == NULL || w->buf == NULL || w->size == 0U) {
        return MSGW_EINVAL;
    }
    if (w->err != MSGW_OK) {
        return w->err;                 /* sticky: first failure wins */
    }
    /*
     * Invariant: off < size while healthy, so this subtraction can never
     * underflow. Defensive clamp anyway: a corrupt object fails closed.
     */
    if (w->off >= w->size) {
        return MSGW_EINVAL;
    }
    /* Reserve one byte for the terminating NUL. */
    *cap_out = w->size - w->off - 1U;
    return MSGW_OK;
}

static int fail(msg_writer_t *w, int code)
{
    /* First error sticks; later failures never overwrite the original cause. */
    if (w != NULL && w->err == MSGW_OK) {
        w->err = code;
    }
    return code;
}

/* ---- lifecycle ----------------------------------------------------------- */

void msgw_init(msg_writer_t *w, char *buf, size_t size)
{
    if (w == NULL) {
        return;
    }
    w->buf  = buf;
    w->size = size;
    w->off  = 0U;
    w->err  = MSGW_OK;

    if (buf == NULL || size == 0U) {
        /* An unusable buffer is an explicit, testable failure state. */
        w->err = MSGW_EINVAL;
        return;
    }
    /* Always NUL-terminated from the first byte. */
    buf[0] = '\0';
}

void msgw_rewind(msg_writer_t *w)
{
    if (w == NULL) {
        return;
    }
    w->off = 0U;
    w->err = (w->buf == NULL || w->size == 0U) ? MSGW_EINVAL : MSGW_OK;
    if (w->err == MSGW_OK) {
        w->buf[0] = '\0';
    }
}

/* ---- append primitives --------------------------------------------------- */

int msgw_puts(msg_writer_t *w, const char *s)
{
    size_t cap;
    size_t len;
    int rc = check_writable(w, &cap);

    if (rc != MSGW_OK) {
        return rc;
    }
    if (s == NULL) {
        return fail(w, MSGW_EINVAL);
    }

    len = strlen(s);
    if (len > cap) {
        /*
         * Do NOT write a clipped prefix and do NOT advance off. The frame is
         * poisoned; the caller must discard it. Leaving prior bytes intact
         * keeps msgw_data() a valid (but unsendable) NUL-terminated string.
         */
        return fail(w, MSGW_ETRUNC);
    }

    /* len + 1 <= size - off, so this copy and the NUL are both in bounds. */
    memcpy(w->buf + w->off, s, len);
    w->off += len;
    w->buf[w->off] = '\0';
    return MSGW_OK;
}

int msgw_puts_max(msg_writer_t *w, const char *s, size_t maxlen)
{
    size_t cap;
    size_t len;
    int rc = check_writable(w, &cap);

    if (rc != MSGW_OK) {
        return rc;
    }
    if (s == NULL) {
        return fail(w, MSGW_EINVAL);
    }

    len = strlen(s);
    if (len > maxlen) {
        /* Protocol field wider than its declared limit: reject, never clip. */
        return fail(w, MSGW_ETRUNC);
    }
    if (len > cap) {
        return fail(w, MSGW_ETRUNC);
    }

    memcpy(w->buf + w->off, s, len);
    w->off += len;
    w->buf[w->off] = '\0';
    return MSGW_OK;
}

int msgw_putc(msg_writer_t *w, int c)
{
    size_t cap;
    int rc = check_writable(w, &cap);

    if (rc != MSGW_OK) {
        return rc;
    }
    if (cap < 1U) {
        return fail(w, MSGW_ETRUNC);
    }

    w->buf[w->off] = (char)c;
    w->off += 1U;
    w->buf[w->off] = '\0';
    return MSGW_OK;
}

int msgw_put(msg_writer_t *w, const void *data, size_t len)
{
    size_t cap;
    int rc = check_writable(w, &cap);

    if (rc != MSGW_OK) {
        return rc;
    }
    /* A zero-length put of a NULL pointer is harmless and allowed. */
    if (len != 0U && data == NULL) {
        return fail(w, MSGW_EINVAL);
    }
    if (len > cap) {
        return fail(w, MSGW_ETRUNC);
    }
    if (len != 0U) {
        memcpy(w->buf + w->off, data, len);
        w->off += len;
        /*
         * Binary payload may contain NULs; terminate the byte after it so the
         * stream stays a valid C string for any subsequent text append.
         */
        w->buf[w->off] = '\0';
    }
    return MSGW_OK;
}

int msgw_vprintf(msg_writer_t *w, const char *fmt, va_list ap)
{
    size_t cap;
    int rc = check_writable(w, &cap);
    int n;
    size_t need;

    if (rc != MSGW_OK) {
        return rc;
    }
    if (fmt == NULL) {
        return fail(w, MSGW_EINVAL);
    }

    /*
     * cap excludes the reserved NUL byte; vsnprintf's size argument includes
     * room for its own NUL, so pass cap + 1. The format is intentionally a
     * runtime parameter (the whole point of the wrapper); the caller-facing
     * msgw_printf() carries a format(printf) attribute, and here we silence
     * only the non-literal-format diagnostic locally.
     */
#if defined(__clang__)
#  pragma clang diagnostic push
#  pragma clang diagnostic ignored "-Wformat-nonliteral"
#elif defined(__GNUC__)
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Wformat-nonliteral"
#endif
    n = vsnprintf(w->buf + w->off, cap + 1U, fmt, ap);
#if defined(__clang__)
#  pragma clang diagnostic pop
#elif defined(__GNUC__)
#  pragma GCC diagnostic pop
#endif
    if (n < 0) {
        /* Encoding error: nothing trustworthy was written. */
        w->buf[w->off] = '\0';
        return fail(w, MSGW_EENCODING);
    }

    /*
     * n is the length that WOULD have been written -- the exact value the
     * legacy code added blindly. We compare instead of adding.
     */
    need = (size_t)n;
    if (need > cap) {
        /*
         * vsnprintf already wrote a clipped prefix and NUL inside the buffer,
         * but we do not adopt it: keep off at the last good boundary and
         * poison the frame.
         */
        w->buf[w->off] = '\0';
        return fail(w, MSGW_ETRUNC);
    }

    w->off += need;          /* need <= cap < size, so off stays < size */
    /* vsnprintf placed the NUL at off; no separate store needed. */
    return MSGW_OK;
}

int msgw_printf(msg_writer_t *w, const char *fmt, ...)
{
    va_list ap;
    int rc;

    va_start(ap, fmt);
    rc = msgw_vprintf(w, fmt, ap);
    va_end(ap);
    return rc;
}

/*
 * Protocol escaping. The text report uses '=' between field name and value,
 * ';' between fields, '\n' between records and '\\' as the escape byte. An
 * attacker controlling a floor alias could otherwise inject ";AUTH=1" style
 * structure. Every protected byte is rendered as backslash + two hex digits,
 * which is unambiguous and reversible at the platform side.
 */
static int needs_escape(char c)
{
    unsigned char u = (unsigned char)c;

    if (u == '=' || u == ';' || u == '\\' || u == '\n' || u == '\r') {
        return 1;
    }
    /* Control bytes other than the common printable set are escaped too. */
    if (u < 0x20U || u == 0x7FU) {
        return 1;
    }
    return 0;
}

int msgw_puts_esc(msg_writer_t *w, const char *s)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t cap;
    int rc = check_writable(w, &cap);
    const unsigned char *p;

    if (rc != MSGW_OK) {
        return rc;
    }
    if (s == NULL) {
        return fail(w, MSGW_EINVAL);
    }

    /*
     * Emit byte-by-byte through the bounded primitives so each expansion is
     * itself checked. On the first failure the writer is already poisoned and
     * subsequent calls short-circuit, making the loop cheap to unwind.
     */
    for (p = (const unsigned char *)s; *p != '\0'; ++p) {
        if (needs_escape((char)*p)) {
            rc = msgw_putc(w, '\\');
            if (rc != MSGW_OK) {
                return rc;
            }
            rc = msgw_putc(w, hex[(*p >> 4) & 0x0F]);
            if (rc != MSGW_OK) {
                return rc;
            }
            rc = msgw_putc(w, hex[*p & 0x0F]);
            if (rc != MSGW_OK) {
                return rc;
            }
        } else {
            rc = msgw_putc(w, (int)*p);
            if (rc != MSGW_OK) {
                return rc;
            }
        }
    }
    return MSGW_OK;
}

/* ---- accessors ----------------------------------------------------------- */

int msgw_ok(const msg_writer_t *w)
{
    return (w != NULL && w->err == MSGW_OK) ? 1 : 0;
}

int msgw_error(const msg_writer_t *w)
{
    if (w == NULL) {
        return MSGW_EINVAL;
    }
    return w->err;
}

size_t msgw_len(const msg_writer_t *w)
{
    /* Only a healthy frame has a meaningful wire length. */
    if (w == NULL || w->err != MSGW_OK) {
        return 0U;
    }
    return w->off;
}

const char *msgw_data(const msg_writer_t *w)
{
    if (w == NULL || w->buf == NULL) {
        return "";
    }
    return w->buf;
}

size_t msgw_remain(const msg_writer_t *w)
{
    if (w == NULL || w->buf == NULL || w->size == 0U || w->err != MSGW_OK) {
        return 0U;
    }
    if (w->off >= w->size) {
        return 0U;
    }
    /* Excludes the reserved NUL byte; matches what an append may consume. */
    return w->size - w->off - 1U;
}

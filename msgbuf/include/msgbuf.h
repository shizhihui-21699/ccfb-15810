/*
 * msgbuf.h - Bounded, self-checking message assembly for the elevator IoT
 *            edge gateway.
 *
 * Problem this replaces
 * ---------------------
 * The legacy report builder maintained an offset by hand:
 *
 *     off += snprintf(buf + off, sizeof(buf) - off, ...);   // off may pass end
 *     remain = sizeof(buf) - off;                            // unsigned underflow
 *     strncat(buf, field, sizeof(buf));                      // size = TOTAL, not space
 *     n = strlcpy(tmp, field, sizeof(tmp));                  // n = SRC length,
 *     off += n;                                              //     not bytes copied
 *
 * snprintf() returns the length that *would have been* written, so on a long
 * field (e.g. an over-long floor alias) the offset runs past the buffer end,
 * the "remaining" unsigned length underflows into a huge value, and every
 * following write overflows the stack -- in the reported incident, the
 * maintenance-authorization flag.
 *
 * Design contract
 * ---------------
 *  - Every append goes through one writer object that owns the buffer, the
 *    cursor and a sticky error state. There is no hand-maintained offset and
 *    no length arithmetic for the caller to get wrong.
 *  - Every append returns int: <0 on any error (encoding failure, truncation,
 *    invalid argument), >=0 on success. Once an error is recorded the writer
 *    is poisoned: further appends short-circuit and the buffer must never be
 *    transmitted.
 *  - Truncation is an error, not a silent clip. The caller aborts the whole
 *    frame (msgw_ok() is false), so a partial, attacker-influenced frame is
 *    never sent.
 *  - The byte stream is always NUL-terminated while the writer is usable, but
 *    embedded NULs (msgw_put()) are supported and the binary length is taken
 *    from msgw_len().
 *  - No dynamic allocation, no VLAs, no global state, no recursion. Reentrant
 *    across distinct writer instances; a single instance is not shared.
 *
 * Standard: C99.
 */
#ifndef MSGBUF_H
#define MSGBUF_H

#include <stdarg.h>   /* va_list */
#include <stddef.h>   /* size_t */

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Compiler format checking: msgw_printf mirrors printf(1), so tell GCC/Clang
 * to validate the format string against the variadic arguments even though
 * the format is a runtime parameter.
 */
#if defined(__GNUC__) || defined(__clang__)
#  define MSGW_PRINTF_ATTR(fmt_idx, arg_idx) \
       __attribute__((format(printf, fmt_idx, arg_idx)))
#else
#  define MSGW_PRINTF_ATTR(fmt_idx, arg_idx) /* nothing */
#endif

/*
 * Error codes. All are negative so a caller can test `rc < 0` uniformly.
 */
enum msgw_err {
    MSGW_OK             =  0,  /* append fully fit                                   */
    MSGW_EINVAL         = -1,  /* NULL/invalid argument or uninitialized writer      */
    MSGW_ETRUNC         = -2,  /* output did not fully fit: frame is poisoned        */
    MSGW_EENCODING      = -3   /* underlying vsnprintf encoding error (returns < 0)  */
};

/*
 * Opaque-ish state. Fields are exposed only for static initialization; treat
 * them as private and use the API below.
 *
 * Invariants while err == MSGW_OK:
 *   buf != NULL, size > 0, off < size, remain == size - off > 0
 * On any error, err < 0 and the writer refuses further writes.
 */
typedef struct {
    char  *buf;     /* caller-owned destination buffer            */
    size_t size;    /* total capacity in bytes (>= 1)             */
    size_t off;     /* bytes written, always < size while healthy */
    int    err;     /* sticky MSGW_* error, MSGW_OK while healthy */
} msg_writer_t;

/*
 * Lifecycle
 * ---------
 * Bind a writer to a caller-owned stack/global buffer. No allocation.
 * A zero-size or NULL buffer yields a writer that fails every append with
 * MSGW_EINVAL rather than invoking undefined behavior.
 */
void msgw_init(msg_writer_t *w, char *buf, size_t size);

/* Reset cursor and error state, reusing the same backing buffer. */
void msgw_rewind(msg_writer_t *w);

/*
 * Append primitives. Each returns MSGW_OK (0) on success or a negative
 * msgw_err on failure. Check the return after every call; on the first
 * failure the correct action is to discard the frame, not to keep appending.
 *
 *   msgw_puts      append a NUL-terminated string (excluding its NUL)
 *   msgw_puts_max  append at most maxlen bytes of s; longer input is an
 *                  MSGW_ETRUNC error rather than a silent clip. Use this for
 *                  protocol fields with a declared maximum width.
 *   msgw_putc      append one byte
 *   msgw_put       append raw bytes (embedded NULs allowed)
 *   msgw_printf    formatted append (snprintf semantics for the format)
 *   msgw_vprintf   va_list form of msgw_printf
 *   msgw_puts_esc  append s, escaping the field/record delimiters and the
 *                  escape byte so untrusted text cannot inject protocol
 *                  structure. Escaping never loses data, so it cannot
 *                  truncate a *valid* field, but the expanded output is still
 *                  bounds-checked and can return MSGW_ETRUNC.
 */
int msgw_puts(msg_writer_t *w, const char *s);
int msgw_puts_max(msg_writer_t *w, const char *s, size_t maxlen);
int msgw_putc(msg_writer_t *w, int c);
int msgw_put(msg_writer_t *w, const void *data, size_t len);
int msgw_printf(msg_writer_t *w, const char *fmt, ...)
    MSGW_PRINTF_ATTR(2, 3);
int msgw_vprintf(msg_writer_t *w, const char *fmt, va_list ap);
int msgw_puts_esc(msg_writer_t *w, const char *s);

/*
 * Accessors
 * ---------
 * msgw_ok    true only if no append has failed; the frame is sendable.
 * msgw_error last sticky error code.
 * msgw_len   number of payload bytes (the length to put on the wire).
 * msgw_data  pointer to the first payload byte.
 * msgw_remain writable bytes still available, excluding the NUL terminator.
 */
int    msgw_ok(const msg_writer_t *w);
int    msgw_error(const msg_writer_t *w);
size_t msgw_len(const msg_writer_t *w);
const char *msgw_data(const msg_writer_t *w);
size_t msgw_remain(const msg_writer_t *w);

#ifdef __cplusplus
}
#endif

#endif /* MSGBUF_H */

/*
 * fixture_unsafe.c - synthetic module containing every pattern the scanner
 *                    must detect, written in several layouts (single-line,
 *                    multi-line, varied variable names). Used only to validate
 *                    tools/scan_concat.py.
 */
#include <stdio.h>
#include <string.h>

void r1_offset_accumulate(char *buf, size_t cap, const char *alias)
{
    size_t off = 0;
    int n;

    /* single-line accumulation */
    off += snprintf(buf + off, cap - off, "FL=%s", alias);

    /* multi-line accumulation */
    n = snprintf(buf + off,
                 cap - off,
                 "ST=%d", 1);
    off += (size_t)n;

    /* vsnprintf variant */
    /* (declared below via helper) */
}

void r2_underflow(char *buf, size_t cap, size_t off)
{
    size_t remain = cap - off;              /* unsigned underflow when off>cap */
    size_t room_left = sizeof(buf) - off;   /* named variant */
    snprintf(buf + off, cap - off, "X");    /* R2b inline subtraction */
    (void)remain; (void)room_left;
}

void r3_strncat_total(char *dst, const char *src)
{
    strncat(dst, src, sizeof(dst));          /* total size, not space left */
    char local[64];
    strncat(local, src, 64);                 /* constant total size */
}

void r4_strlcpy_source_len(char *dst, const char *src, size_t n)
{
    size_t copied = strlcpy(dst, src, n);    /* returns SOURCE length */
    size_t c2;
    c2 = strlcat(dst, src, n);
    (void)copied; (void)c2;
}

void r0_banned(char *dst, const char *src)
{
    strcpy(dst, src);
    strcat(dst, src);
    sprintf(dst, "v=%d", 1);
    char line[16];
    (void)line;
}

/*
 * report_proto.c - shared checksum helper used by both builders.
 */
#include "report_proto.h"

#include <stdio.h>

uint16_t proto_checksum(const char *p, size_t len)
{
    uint32_t sum = 0U;
    size_t i;

    for (i = 0U; i < len; ++i) {
        sum = (sum + (unsigned char)p[i]) & 0xFFFFU;
    }
    return (uint16_t)sum;
}

int proto_append_checksum(char *frame, size_t size, size_t off)
{
    uint16_t cksum;
    int n;

    if (off >= size) {
        return -1;
    }
    cksum = proto_checksum(frame, off);
    n = snprintf(frame + off, size - off, "CHK=%u;\n", (unsigned)cksum);
    /*
     * Caller convention for THIS helper: n must fit; a non-fitting checksum
     * is reported as an error. (The hardened builder routes this through the
     * checked writer instead and never relies on the raw return.)
     */
    if (n < 0 || (size_t)n >= (size - off)) {
        return -1;
    }
    return 0;
}

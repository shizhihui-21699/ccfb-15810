/*
 * safe_builder.h - hardened uplink frame builder entry points.
 */
#ifndef SAFE_BUILDER_H
#define SAFE_BUILDER_H

#include "report_proto.h"

/*
 * Build a frame into caller-owned `frame` of capacity `size`.
 * Returns the wire length (> 0) on success; returns a negative msgw_err if
 * the frame could not be assembled (in that case the buffer must be
 * discarded, never transmitted).
 */
int safe_build_report(char *frame, size_t size,
                      const car_report_input_t *in);

/* Same, but protocol-escapes the floor alias for untrusted provisioned text. */
int safe_build_report_escaped(char *frame, size_t size,
                              const car_report_input_t *in);

#endif /* SAFE_BUILDER_H */

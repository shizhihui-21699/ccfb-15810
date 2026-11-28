/*
 * legacy_builder.h - prototypes for the VULNERABLE reference builders.
 * Production firmware must not link legacy_builder.c.
 */
#ifndef LEGACY_BUILDER_H
#define LEGACY_BUILDER_H

#include "report_proto.h"

int legacy_build_snprintf_overflow(char *frame, size_t size,
                                   const car_report_input_t *in);
int legacy_build_strncat_misuse(char *frame, size_t size,
                                const car_report_input_t *in);
int legacy_build_strlcpy_misuse(char *frame, size_t size,
                                const car_report_input_t *in);
/* Correct-on-normal-inputs reference used for byte-equivalence testing. */
int legacy_build_normal(char *frame, size_t size,
                        const car_report_input_t *in);

#endif /* LEGACY_BUILDER_H */

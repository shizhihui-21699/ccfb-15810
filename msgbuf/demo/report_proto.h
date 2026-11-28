/*
 * report_proto.h - the (illustrative) uplink text frame shared by the
 *                  vulnerable legacy builder and the hardened builder.
 *
 * Frame layout, kept byte-identical between the two implementations so the
 * platform and the throughput profile do not change:
 *
 *   ELR|<seq>;DEV=<device>;CAR=<car>;FL=<floor alias>;ST=<state>;...;CHK=<c>;\n
 *
 * '=' separates name and value, ';' separates fields, '\n' ends the record.
 * This header only declares the common pieces; the two builders live in
 * separate translation units.
 */
#ifndef REPORT_PROTO_H
#define REPORT_PROTO_H

#include <stddef.h>
#include <stdint.h>

#define FRAME_CAP 128U   /* on-device uplink frame buffer size */
#define ALIAS_MAX 16U   /* declared maximum floor-alias width  */

/* Car motion states, encoded exactly as the platform expects today. */
typedef enum {
    CAR_STATE_IDLE = 0,
    CAR_STATE_RUNNING = 1,
    CAR_STATE_DOOR_OPEN = 2,
    CAR_STATE_FAULT = 3
} car_state_t;

/* Inputs collected by the gateway from the CAN/IO layer. */
typedef struct {
    uint32_t    seq;
    const char *device_id;
    uint8_t     car_id;
    const char *floor_alias;   /* untrusted, provisioned text */
    car_state_t state;
    int16_t     load_kg;
} car_report_input_t;

/* Deterministic, platform-compatible checksum (simple byte sum mod 65536). */
uint16_t proto_checksum(const char *p, size_t len);

/* Append "CHK=<sum>;\n" given the bytes accumulated so far. */
int proto_append_checksum(char *frame, size_t size, size_t off);

#endif /* REPORT_PROTO_H */

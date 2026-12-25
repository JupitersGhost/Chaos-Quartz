/* Host shim for the KAT build only: the two things cw_mixers.h needs from the P4's
 * main/chaoswatcher.h (whose real version pulls in ESP-IDF and FreeRTOS). */
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef enum { CW_SHA3_256 = 256, CW_SHA3_512 = 512 } cw_sha3_bits_t;
#ifndef CW_SCORE_RING
#define CW_SCORE_RING 8192
#endif
typedef struct cw_health cw_health_t;  /* opaque: not used by the SHA3 code */

#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
void *zr_open(const char *path);
void zr_close(void *reader);
const char *zr_error(void);
const char *zr_origin(void *reader);
/* Returned allocation: repeated big-endian uint32 length + uncompressed RR wire.
 * state: 0 absent/outside, 1 explicit owner, 2 empty nonterminal, -1 error.
 * The caller owns the returned allocation and releases it using zr_free(). */
void *zr_lookup(void *reader, const char *owner, uint16_t type, int *state, size_t *size);
void *zr_all(void *reader, size_t *size);
void zr_free(void *allocation);
#ifdef __cplusplus
}
#endif

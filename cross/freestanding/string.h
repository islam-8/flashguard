/*
 * Minimal <string.h> for freestanding builds of the FlashGuard target code.
 *
 * ISO C requires a freestanding implementation to provide <stddef.h>, <stdint.h>, <stdbool.h> and
 * <limits.h> only.  The compiler itself also assumes these four functions exist, whatever the
 * source says, so they are the whole of the libc contract of the bootloader, ISO-TP, UDS and
 * crypto code (scripts/check_target_code.py enforces that nothing else is referenced).
 */
#ifndef FG_FREESTANDING_STRING_H
#define FG_FREESTANDING_STRING_H

#include <stddef.h>

void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);

#endif /* FG_FREESTANDING_STRING_H */

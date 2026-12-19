/* FlashGuard - CRC-32 (IEEE 802.3, reflected, poly 0xEDB88320) and CRC-15/CAN. */
#ifndef FG_CRC32_H
#define FG_CRC32_H

#include "fg_types.h"

/* Streaming CRC-32: start with crc = 0, feed chunks, the return value is the running CRC. */
uint32_t fg_crc32_update(uint32_t crc, const void *data, size_t len);

static inline uint32_t fg_crc32(const void *data, size_t len)
{
    return fg_crc32_update(0u, data, len);
}

/* CRC-15 used by the CAN data link layer (poly 0x4599), bit-serial update. */
uint16_t fg_crc15_can_bit(uint16_t crc, unsigned bit);

#endif /* FG_CRC32_H */

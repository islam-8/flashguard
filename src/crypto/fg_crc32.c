/* FlashGuard - CRC-32/IEEE and CRC-15/CAN. Table-free to keep the footprint small. */
#include "fg/fg_crc32.h"

uint32_t fg_crc32_update(uint32_t crc, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    size_t i;
    unsigned b;

    crc = ~crc;
    for (i = 0; i < len; i++) {
        crc ^= (uint32_t)p[i];
        for (b = 0; b < 8u; b++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1u)));
        }
    }
    return ~crc;
}

uint16_t fg_crc15_can_bit(uint16_t crc, unsigned bit)
{
    const unsigned msb = (unsigned)((crc >> 14) & 1u);
    const unsigned fb = msb ^ (bit & 1u);

    crc = (uint16_t)((crc << 1) & 0x7FFFu);
    if (fb != 0u) {
        crc ^= 0x4599u;
    }
    return crc;
}

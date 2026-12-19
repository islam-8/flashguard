/*
 * FlashGuard - common types and status codes.
 *
 * Coding rules for everything under src/crypto, src/proto and src/boot:
 *   - fixed-width integer types only, no dynamic allocation, no recursion;
 *   - every loop has a statically visible bound;
 *   - no hidden global state: every module is an explicit object.
 */
#ifndef FG_TYPES_H
#define FG_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    FG_OK = 0,
    FG_ERR_ARG = -1,   /* invalid argument                                  */
    FG_ERR_RANGE = -2, /* address / length outside the permitted region     */
    FG_ERR_ALIGN = -3, /* address or length violates flash alignment        */
    FG_ERR_FLASH = -4, /* flash read/program/erase reported a failure       */
    FG_ERR_STATE = -5, /* operation not allowed in the current state        */
    FG_ERR_CRC = -6,   /* integrity check failed                            */
    FG_ERR_AUTH = -7,  /* authenticity check failed                         */
    FG_ERR_FULL = -8,  /* queue / buffer / log is full                      */
    FG_ERR_BUSY = -9   /* resource temporarily unavailable, retry later     */
} fg_status_t;

#define FG_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

static inline uint32_t fg_rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint16_t fg_rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static inline void fg_wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void fg_wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline uint32_t fg_rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static inline void fg_wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline void fg_wr_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static inline uint16_t fg_rd_be16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

#endif /* FG_TYPES_H */

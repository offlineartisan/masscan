/*
    Calculates Internet checksums for protocols like TCP/IP.

    Author: Robert David Graham
    Copyright: 2020
    License: The MIT License (MIT)
    Dependencies: none
*/
#include "util-checksum.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(_MSC_VER) && !defined(inline)
#define inline __inline
#endif

#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && \
    defined(__ORDER_BIG_ENDIAN__)
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define MASSCAN_CHECKSUM_LE 1
#else
#define MASSCAN_CHECKSUM_LE 0
#endif
#elif defined(_WIN32) || defined(__x86_64__) || defined(_M_X64) || \
      defined(__i386__) || defined(_M_IX86) || defined(_M_ARM64)
#define MASSCAN_CHECKSUM_LE 1
#else
#define MASSCAN_CHECKSUM_LE 0
#endif

static inline uint16_t
_checksum_load16(const unsigned char *p)
{
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint32_t
_checksum_load32(const unsigned char *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t
_checksum_load64(const unsigned char *p)
{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

/*
 * 64-bit ones'-complement addition (carry wrap mod 2^64 - 1).
 * Because 65535 divides 2^64 - 1, wrapping carry at bit 64 is exact
 * modulo 65535, never overflows uint64_t, and preserves sum == 0
 * iff every added word is zero.
 */
static inline uint64_t
_checksum_adc64(uint64_t sum, uint64_t word)
{
    sum += word;
    return sum + (sum < word);
}

#if MASSCAN_CHECKSUM_LE
static inline uint32_t
_checksum_bswap32(uint32_t x)
{
    return ((x & 0x000000FFU) << 24) |
           ((x & 0x0000FF00U) <<  8) |
           ((x & 0x00FF0000U) >>  8) |
           ((x & 0xFF000000U) >> 24);
}

static inline uint64_t
_checksum_bswap64(uint64_t x)
{
    return ((x & 0x00000000000000FFULL) << 56) |
           ((x & 0x000000000000FF00ULL) << 40) |
           ((x & 0x0000000000FF0000ULL) << 24) |
           ((x & 0x00000000FF000000ULL) <<  8) |
           ((x & 0x000000FF00000000ULL) >>  8) |
           ((x & 0x0000FF0000000000ULL) >> 24) |
           ((x & 0x00FF000000000000ULL) >> 40) |
           ((x & 0xFF00000000000000ULL) >> 56);
}
#endif

/**
 * Sums full 32-byte blocks using four independent 64-bit carry-chain
 * accumulators. Caller guarantees length >= 32 and length % 32 == 0.
 */
static uint64_t
_checksum_sum_blocks(const unsigned char *buf, size_t length)
{
    uint64_t s0 = 0;
    uint64_t s1 = 0;
    uint64_t s2 = 0;
    uint64_t s3 = 0;

    do {
        s0 = _checksum_adc64(s0, _checksum_load64(buf));
        s1 = _checksum_adc64(s1, _checksum_load64(buf + 8));
        s2 = _checksum_adc64(s2, _checksum_load64(buf + 16));
        s3 = _checksum_adc64(s3, _checksum_load64(buf + 24));
        buf += 32;
        length -= 32;
    } while (length >= 32);

    return _checksum_adc64(_checksum_adc64(s0, s1),
                           _checksum_adc64(s2, s3));
}

/**
 * Calculates the 64-bit ones'-complement word sum over a buffer in host
 * byte order (RFC 1071 byte-order independence lets little-endian hosts
 * accumulate directly and byte-swap once at the final 16-bit fold).
 *
 * @param buf
 *      Byte buffer starting on a 16-bit packet word boundary.
 * @param length
 *      Length of the buffer in bytes.
 */
static inline uint64_t
_checksum_calculate(const unsigned char *buf, size_t length)
{
    uint64_t sum = 0;

    if (length >= 32) {
        size_t blocks = length & ~(size_t)31;
        sum = _checksum_sum_blocks(buf, blocks);
        buf += blocks;
        length -= blocks;
    }

    if (length >= 16) {
        sum = _checksum_adc64(sum, _checksum_load64(buf));
        sum = _checksum_adc64(sum, _checksum_load64(buf + 8));
        buf += 16;
        length -= 16;
    }

    if (length >= 8) {
        sum = _checksum_adc64(sum, _checksum_load64(buf));
        buf += 8;
        length -= 8;
    }

    if (length >= 4) {
        sum = _checksum_adc64(sum, _checksum_load32(buf));
        buf += 4;
        length -= 4;
    }

    if (length >= 2) {
        sum = _checksum_adc64(sum, _checksum_load16(buf));
        buf += 2;
        length -= 2;
    }

    /* Trailing odd byte is padded with a zero low byte in network order. */
    if (length) {
#if MASSCAN_CHECKSUM_LE
        sum = _checksum_adc64(sum, (uint64_t)buf[0]);
#else
        sum = _checksum_adc64(sum, (uint64_t)buf[0] << 8);
#endif
    }

    return sum;
}

/**
 * Folds a 64-bit host-order ones'-complement sum down to 16 bits,
 * converts from little-endian to network word value when needed,
 * and returns the 16-bit ones' complement.
 */
static inline unsigned
_checksum_finish(uint64_t sum)
{
    sum = (sum >> 32) + (sum & 0xFFFFFFFFULL);
    sum = (sum >> 16) + (sum & 0xFFFFULL);
    sum = (sum >> 16) + (sum & 0xFFFFULL);
#if MASSCAN_CHECKSUM_LE
    /* After 32-bit + two 16-bit folds, sum <= 0x10000; if sum == 0x10000,
     * ((sum & 0xFF) << 8) | (sum >> 8) == 0x0100 == bswap16(0x0001). */
    sum = ((sum & 0xFFULL) << 8) | (sum >> 8);
#else
    sum = (sum >> 16) + (sum & 0xFFFFULL);
#endif
    return (unsigned)((~sum) & 0xFFFFULL);
}

unsigned 
checksum_ipv4(unsigned ip_src, unsigned ip_dst, unsigned ip_proto, size_t payload_length, const void *payload)
{
    uint64_t sum = 0;
    size_t chk_offset;
    int has_pseudo = 0;
    const unsigned char *buf = (const unsigned char *)payload;

    switch (ip_proto) {
    case 0: /* IP header -- has no pseudo header */
        chk_offset = 10;
        break;
    case 1: /* ICMPv4 (RFC 792) -- has no pseudo header */
        chk_offset = 2;
        break;
    case 2: /* IGMP - group message - has no pseudo header */
        chk_offset = 2;
        break;
    case 6: /* TCP */
        chk_offset = 16;
        has_pseudo = 1;
        break;
    case 17: /* UDP */
        chk_offset = 6;
        has_pseudo = 1;
        break;
    default:
        return 0xFFFFFFFF;
    }

    if (payload_length < chk_offset + 2)
        return 0xFFFFFFFF;

    /* Sum the payload prefix before the checksum field, skipping the 2-byte
     * checksum word directly so no subtraction is required. */
    if (chk_offset == 16) {
        sum = _checksum_adc64(_checksum_load64(buf), _checksum_load64(buf + 8));
    } else if (chk_offset == 10) {
        sum = _checksum_adc64(_checksum_load64(buf), _checksum_load16(buf + 8));
    } else if (chk_offset == 6) {
        sum = (uint64_t)_checksum_load32(buf) + (uint64_t)_checksum_load16(buf + 4);
    } else {
        sum = (uint64_t)_checksum_load16(buf);
    }

    /* Sum the pseudo-header when required. These fields are in host byte
     * order; on little-endian hosts, byte-swapping each 16/32/64-bit word
     * aligns them with the little-endian payload accumulator for one fold. */
    if (has_pseudo) {
#if MASSCAN_CHECKSUM_LE
        sum = _checksum_adc64(sum, (uint64_t)_checksum_bswap32((uint32_t)ip_src) +
                                   (uint64_t)_checksum_bswap32((uint32_t)ip_dst));
        sum = _checksum_adc64(sum, ((uint64_t)ip_proto << 8));
        sum = _checksum_adc64(sum, _checksum_bswap64((uint64_t)payload_length));
#else
        sum = _checksum_adc64(sum, (uint64_t)(uint32_t)ip_src +
                                   (uint64_t)(uint32_t)ip_dst);
        sum = _checksum_adc64(sum, (uint64_t)ip_proto);
        sum = _checksum_adc64(sum, (uint64_t)payload_length);
#endif
    }

    if (payload_length > chk_offset + 2) {
        sum = _checksum_adc64(sum,
            _checksum_calculate(buf + chk_offset + 2,
                                payload_length - (chk_offset + 2)));
    }

    return _checksum_finish(sum);
}

unsigned 
checksum_ipv6(const unsigned char *ip_src, const unsigned char *ip_dst, unsigned ip_proto, size_t payload_length, const void *payload)
{
    const unsigned char *buf = (const unsigned char *)payload;
    size_t chk_offset;
    uint64_t sum;

    switch (ip_proto) {
    case 0:
        return 0;
    case 1:
    case 58:
        chk_offset = 2;
        break;
    case 6:
        chk_offset = 16;
        break;
    case 17:
        chk_offset = 6;
        break;
    default:
        return 0xFFFFFFFF;
    }

    if (payload_length < chk_offset + 2)
        return 0xFFFFFFFF;

    /* Sum the 16-byte network-order IPv6 addresses directly. */
    sum = _checksum_adc64(
              _checksum_adc64(_checksum_load64(ip_src), _checksum_load64(ip_src + 8)),
              _checksum_adc64(_checksum_load64(ip_dst), _checksum_load64(ip_dst + 8)));

    /* Add host-order length and protocol in the accumulator's byte order. */
#if MASSCAN_CHECKSUM_LE
    sum = _checksum_adc64(sum, ((uint64_t)ip_proto << 8));
    sum = _checksum_adc64(sum, _checksum_bswap64((uint64_t)payload_length));
#else
    sum = _checksum_adc64(sum, (uint64_t)ip_proto);
    sum = _checksum_adc64(sum, (uint64_t)payload_length);
#endif

    /* Sum the payload prefix before the checksum field, skipping the 2-byte
     * checksum word directly. */
    if (chk_offset == 16) {
        sum = _checksum_adc64(sum,
                  _checksum_adc64(_checksum_load64(buf), _checksum_load64(buf + 8)));
    } else if (chk_offset == 6) {
        sum = _checksum_adc64(sum,
                  (uint64_t)_checksum_load32(buf) + (uint64_t)_checksum_load16(buf + 4));
    } else {
        sum = _checksum_adc64(sum, (uint64_t)_checksum_load16(buf));
    }

    if (payload_length > chk_offset + 2) {
        sum = _checksum_adc64(sum,
            _checksum_calculate(buf + chk_offset + 2,
                                payload_length - (chk_offset + 2)));
    }

    /* fold and invert */
    return _checksum_finish(sum);
}

/*
 * Test cases for IPv4
 */
static struct {
    unsigned checksum;
    const char *buf;
    unsigned ip_src;
    unsigned ip_dst;
    size_t length;
    unsigned ip_proto;
} ipv4packets[] = {
    {
        0xee9b,
        "\x11\x64\xee\x9b\x00\x00\x00\x00",
        0x0a141e01, 0xe0000001, 8, 2 /* IGMP - Group Message protocol */
    }, {
        0x6042,
        "\xdc\x13\x01\xbb\x00\x29\x60\x42"
        "\x5b\xd6\x16\x3a\xb1\x78\x3d\x5d\xdd\x0e\x5a\x05\x35\x74\x92\x91"
        "\x57\x4c\xaa\xc1\x85\x76\xc0\x0f\x8d\x9e\x19\xa5\xcc\xa2\x81\x65\xbe",
        0x0a141ec9, 0xadc2900a, 41, 17 /* UDP */
    }, {
        0x84b2,
        "\x7e\x70\x69\x95\x1f\xb9\x77\xc6\xee\x09\x7b\x72\x50\x18\x03\xfd" 
        "\x84\xb2\x00\x00"
        "\x17\x03\x03\x00\x3a\x6c\x04\xe3\x0e\x25\x79\x8e\x1c\x98\xdd\x2c"
        "\x8d\x41\x39\x53\xfb\xd0\xd5\x3e\x14\xf8\xdf\xb9\xb8\x47\xe0\x43"
        "\xab\x09\x24\x58\x7c\x6a\xab\x91\xaf\x24\xc0\x5c\xc6\xaf\x56\x45"
        "\xed\xa3\xde\x06\xa2\xd1\x79\x0a\x21\xfe\x9c\x2e\x6e\x81\x19",
        0x0a141ec9, 0xa2fec14a, 83, 6 /* TCP */
    }, {
        0xb861,
        "\x45\x00\x00\x73\x00\x00\x40\x00\x40\x11\xb8\x61"
        "\xc0\xa8\x00\x01\xc0\xa8\x00\xc7",
        0xc0a80001, 0xc0a800c7, 20, 0 /* IPv4 header */
    }, {
        0xf7ff,
        "\x08\x00\xf7\xff\x00\x00\x00\x00",
        0x0a141e01, 0x0a141e02, 8, 1 /* ICMPv4 Echo Request (no pseudo-header, RFC 792) */
    }, {0}
};

/*
 * Test cases for IPv6
 */
static struct {
    unsigned checksum;
    const char *buf;
    const char *ip_src;
    const char *ip_dst;
    size_t length;
    unsigned ip_proto;
} ipv6packets[] = {
    {
        0x09e3,
        "\x02\x22\x02\x23\x00\x32\x09\xe3"
        "\x0b\x15\x18\x54\x00\x06\x00\x0a\x00\x17\x00\x18\x00\x38\x00\x1f"
        "\x00\x0e\x00\x01\x00\x0e\x00\x02\x00\x00\xab\x11\xfd\xb3\xae\xbb"
        "\xe6\x57\x00\x5c\x00\x08\x00\x02\x00\x00",
        "\xfe\x80\x00\x00\x00\x00\x00\x00\x02\x07\x32\xff\xfe\x42\x5e\x35",
        "\xff\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x02",
        50, 17 /* UDP */
    }, {   0xbf3c,
        "\x8f\x00\xbf\x3c\x00\x00\x00\x04\x04\x00\x00\x00\xff\x02\x00\x00"
        "\x00\x00\x00\x00\x00\x00\x00\x01\xff\x03\x68\x4c\x04\x00\x00\x00"
        "\xff\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\xff\xd4\xa6\x80"
        "\x04\x00\x00\x00\xff\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"
        "\xff\x06\xab\x72\x04\x00\x00\x00\xff\x02\x00\x00\x00\x00\x00\x00"
        "\x00\x00\x00\x01\xff\x2f\x65\x52",
        "\xfe\x80\x00\x00\x00\x00\x00\x00\x1c\x7b\x06\x42\x4e\x57\x19\xcc",
        "\xff\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x16",
        88, 58 /* ICMPv6 */
    }, {   0x0d0e,
        "\x8d\x59\x01\xbb\xed\xb8\x70\x8b\x91\x6c\x8d\x68\x50\x10\x04\x01"
        "\x0d\x0e\x00\x00",
        "\x20\x02\x18\x62\x5d\xeb\x00\x00\xac\xc3\x59\xad\x84\x6b\x97\x80",
        "\x26\x02\xff\x52\x00\x00\x00\x6a\x00\x00\x00\x00\x1f\xd2\x94\x5a",
        20, 6 /* TCP */
    }, {0}
};



int checksum_selftest(void)
{
    unsigned sum;
    size_t i;

    /* Run through some IPv6 examples of TCP, UDP, and ICMP */
    for (i=0; ipv6packets[i].buf; i++) {
        sum = checksum_ipv6(
            (const unsigned char *)ipv6packets[i].ip_src, 
            (const unsigned char *)ipv6packets[i].ip_dst, 
            ipv6packets[i].ip_proto, 
            ipv6packets[i].length, 
            ipv6packets[i].buf);
        if (sum != ipv6packets[i].checksum)
            return 1; /* fail */
    }


    /* Run through some IPv4 examples of TCP, UDP, and ICMP */
    for (i=0; ipv4packets[i].buf; i++) {
        sum = checksum_ipv4(ipv4packets[i].ip_src, 
            ipv4packets[i].ip_dst, 
            ipv4packets[i].ip_proto, 
            ipv4packets[i].length, 
            ipv4packets[i].buf);
        if (sum != ipv4packets[i].checksum)
            return 1; /* fail */
    }

    /* All-zero IPv4 header yields 0xFFFF (ones' complement of +0) */
    {
        unsigned char zeros[20];
        memset(zeros, 0, sizeof(zeros));
        if (checksum_ipv4(0, 0, 0, sizeof(zeros), zeros) != 0xFFFF)
            return 1;
        zeros[10] = 0xFF;
        zeros[11] = 0xFF;
        if (checksum_ipv4(0, 0, 0, sizeof(zeros), zeros) != 0xFFFF)
            return 1;
    }

    /* Large buffers (> 128 KiB) must not overflow 32-bit accumulation */
    {
        size_t big_len = 131080;
        unsigned char *big = (unsigned char *)malloc(big_len);
        unsigned char ff6[16];
        if (big == NULL)
            return 1;

        memset(big, 0xFF, big_len);
        big[2] = 0;
        big[3] = 0;
        if (checksum_ipv4(0x0a141e01, 0xe0000001, 2, big_len, big) != 0x0000) {
            free(big);
            return 1;
        }

        /* Exact sum = 0x10000FFFF: catches both 32-bit overflow and 2-fold truncation */
        big[0] = 0x80;
        big[1] = 0x00;
        big[4] = 0x80;
        big[5] = 0x00;
        if (checksum_ipv4(0x0a141e01, 0xe0000001, 2, big_len, big) != 0xFFFE) {
            free(big);
            return 1;
        }

        memset(ff6, 0xFF, sizeof(ff6));
        memset(big, 0xFF, 131072);
        big[16] = 0;
        big[17] = 0;
        if (checksum_ipv6(ff6, ff6, 6, 131072, big) != 0xFFF7) {
            free(big);
            return 1;
        }
        free(big);
    }

    /* Truncated payloads shorter than the checksum field must fail cleanly */
    {
        unsigned char tiny[17];
        unsigned char src6[16];
        unsigned char dst6[16];
        memset(tiny, 0x11, sizeof(tiny));
        memset(src6, 0x20, sizeof(src6));
        memset(dst6, 0x26, sizeof(dst6));

        if (checksum_ipv4(0, 0, 0, 11, tiny) != 0xFFFFFFFF)
            return 1;
        if (checksum_ipv4(0, 0, 1, 3, tiny) != 0xFFFFFFFF)
            return 1;
        if (checksum_ipv4(0, 0, 2, 3, tiny) != 0xFFFFFFFF)
            return 1;
        if (checksum_ipv4(0, 0, 6, 17, tiny) != 0xFFFFFFFF)
            return 1;
        if (checksum_ipv4(0, 0, 17, 7, tiny) != 0xFFFFFFFF)
            return 1;
        if (checksum_ipv4(0, 0, 99, sizeof(tiny), tiny) != 0xFFFFFFFF)
            return 1;

        if (checksum_ipv6(src6, dst6, 0, 0, tiny) != 0)
            return 1;
        if (checksum_ipv6(src6, dst6, 1, 3, tiny) != 0xFFFFFFFF)
            return 1;
        if (checksum_ipv6(src6, dst6, 58, 3, tiny) != 0xFFFFFFFF)
            return 1;
        if (checksum_ipv6(src6, dst6, 6, 17, tiny) != 0xFFFFFFFF)
            return 1;
        if (checksum_ipv6(src6, dst6, 17, 7, tiny) != 0xFFFFFFFF)
            return 1;
        if (checksum_ipv6(src6, dst6, 99, sizeof(tiny), tiny) != 0xFFFFFFFF)
            return 1;
    }

    /* Exercise every block/tail boundary (0..66B tail), unaligned offsets
     * (0..15), and carry-wrap against a scalar big-endian RFC 1071 reference */
    {
        static const unsigned v4_protos[5] = {0, 1, 2, 6, 17};
        static const size_t v4_offs[5] = {10, 2, 2, 16, 6};
        static const unsigned v6_protos[4] = {1, 6, 17, 58};
        static const size_t v6_offs[4] = {2, 16, 6, 2};
        unsigned char raw[128];
        unsigned char addrs[48];
        size_t p, tail, k;

        for (k = 0; k < sizeof(raw); k++)
            raw[k] = (unsigned char)(((k * 37) + 11) ^ (k >> 1));
        for (k = 0; k < sizeof(addrs); k++)
            addrs[k] = (unsigned char)(((k * 53) + 29) ^ (k << 1));

        for (p = 0; p < 5; p++) {
            unsigned proto = v4_protos[p];
            size_t chk = v4_offs[p];
            for (tail = 0; tail <= 66; tail++) {
                size_t len = chk + 2 + tail;
                const unsigned char *buf = raw + (tail & 15);
                uint64_t ref = 0;
                if (proto == 6 || proto == 17) {
                    ref += (0x12345678U >> 16) + (0x12345678U & 0xFFFFU);
                    ref += (0x9ABCDEF0U >> 16) + (0x9ABCDEF0U & 0xFFFFU);
                    ref += proto + (uint64_t)len;
                }
                for (k = 0; k + 1 < len; k += 2) {
                    if (k != chk)
                        ref += ((uint64_t)buf[k] << 8) | buf[k + 1];
                }
                if (len & 1)
                    ref += (uint64_t)buf[len - 1] << 8;
                while (ref >> 16)
                    ref = (ref >> 16) + (ref & 0xFFFFULL);
                if (checksum_ipv4(0x12345678U, 0x9ABCDEF0U, proto, len, buf) !=
                    (unsigned)((~ref) & 0xFFFFULL))
                    return 1;
            }
        }

        for (p = 0; p < 4; p++) {
            unsigned proto = v6_protos[p];
            size_t chk = v6_offs[p];
            for (tail = 0; tail <= 66; tail++) {
                size_t len = chk + 2 + tail;
                size_t align = tail & 15;
                const unsigned char *buf = raw + align;
                const unsigned char *s6 = addrs + align;
                const unsigned char *d6 = addrs + align + 16;
                uint64_t ref = (uint64_t)len + proto;
                for (k = 0; k < 16; k += 2) {
                    ref += ((uint64_t)s6[k] << 8) | s6[k + 1];
                    ref += ((uint64_t)d6[k] << 8) | d6[k + 1];
                }
                for (k = 0; k + 1 < len; k += 2) {
                    if (k != chk)
                        ref += ((uint64_t)buf[k] << 8) | buf[k + 1];
                }
                if (len & 1)
                    ref += (uint64_t)buf[len - 1] << 8;
                while (ref >> 16)
                    ref = (ref >> 16) + (ref & 0xFFFFULL);
                if (checksum_ipv6(s6, d6, proto, len, buf) !=
                    (unsigned)((~ref) & 0xFFFFULL))
                    return 1;
            }
        }
    }

    return 0; /* success */
}

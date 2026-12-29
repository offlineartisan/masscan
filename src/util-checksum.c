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

/**
 * Calculates the checksum over a buffer.
 * @param vbuf
 *      The buffer that we are checksumming, such as all the
 *      payload after an IPv4 or IPv6 header.
 * @param length
 *      Length of the buffer in bytes.
 */
static uint64_t
_checksum_calculate(const void *vbuf, size_t length)
{
    uint64_t sum = 0;
    size_t i;
    const unsigned char *buf = (const unsigned char *)vbuf;
    int is_remainder;

    /* If there is an odd number of bytes, then we handle the 
     * last byte in a custom manner. */
    is_remainder = (int)(length & 1);
    length &= ~(size_t)1;

    /* Sum up all the 16-bit words in the packet */
    for (i=0; i<length; i += 2) {
        sum += ((uint64_t)buf[i] << 8) | buf[i+1];
    }

    /* If there is an odd number of bytes, then add the last
     * byte to the sum, in big-endian format as if there was
     * an additional trailing byte of zero. */
    if (is_remainder)
        sum += (uint64_t)buf[length] << 8;

    /* Return the raw checksum. Note that this hasn't been
     * truncated to 16-bits yet or had the bits reversed. */
    return sum;
}


/**
 * After we sum up all the numbers involved, we must "fold" the upper
 * bits back into the lower 16-bits until the result fits in 16 bits.
 * For any 64-bit input, folding once at 32 bits (<= 0x1FFFFFFFE) and
 * three times at 16 bits (<= 0x2FFFE -> <= 0x10000 -> <= 0xFFFF)
 * always reaches the exact 16-bit ones'-complement sum. After this,
 * we take the 1s-complement, flipping all 16 bits.
 */
static unsigned
_checksum_finish(uint64_t sum)
{
    sum = (sum >> 32) + (sum & 0xFFFFFFFFULL);
    sum = (sum >> 16) + (sum & 0xFFFFULL);
    sum = (sum >> 16) + (sum & 0xFFFFULL);
    sum = (sum >> 16) + (sum & 0xFFFFULL);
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

    /* Calculate the sum of the pseudo-header when required. Note that all
     * these fields are assumed to be in host byte-order, not big-endian. */
    if (has_pseudo) {
        sum = (ip_src>>16) & 0xFFFF;
        sum += (ip_src>> 0) & 0xFFFF;
        sum += (ip_dst>>16) & 0xFFFF;
        sum += (ip_dst>> 0) & 0xFFFF;
        sum += ip_proto;
        sum += (uint64_t)payload_length;
    }

    sum += _checksum_calculate(buf, payload_length);

    /* Remove the existing checksum field from the calculation. */
    sum -= ((uint64_t)buf[chk_offset] << 8) | buf[chk_offset + 1];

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

    /* Calculate the pseudo-header */
    sum = _checksum_calculate(ip_src, 16);
    sum += _checksum_calculate(ip_dst, 16);
    sum += (uint64_t)payload_length;
    sum += ip_proto;

    /* Calculate the remainder of the checksum */
    sum += _checksum_calculate(payload, payload_length);

    /* Remove the existing checksum field. */
    sum -= ((uint64_t)buf[chk_offset] << 8) | buf[chk_offset + 1];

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

    return 0; /* success */
}

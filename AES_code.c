#pragma GCC optimize("O3,unroll-loops,omit-frame-pointer")

#include <openssl/aes.h>
#include <stdint.h>

#ifndef AES_MAXNR
#define AES_MAXNR 14
#endif

#ifndef AES_RD_KEY_NATIVE_BYTES
#define AES_RD_KEY_NATIVE_BYTES 0
#endif

#define BS_MASK 0xFFFFu
#define ROW0    0x1111u
#define ROW1    0x2222u
#define ROW2    0x4444u
#define ROW3    0x8888u

#if defined(__GNUC__)
#define FORCE_INLINE static inline __attribute__((always_inline,optimize("O3")))
#else
#define FORCE_INLINE static inline
#endif

FORCE_INLINE uint32_t
load32_le(const unsigned char *p)
{
    return ((uint32_t)p[0])
        | (((uint32_t)p[1]) << 8)
        | (((uint32_t)p[2]) << 16)
        | (((uint32_t)p[3]) << 24);
}

/*
 * Return one round-key word with byte 0 in the least-significant byte,
 * ready for fixed bit packing.  Every address is a fixed round/word position.
 */
FORCE_INLINE uint32_t
rk_word_le(const AES_KEY *key, unsigned word)
{
    return (uint32_t)key->rd_key[word];
}

FORCE_INLINE void
pack_words_bitslice(uint32_t q[8], uint32_t w0, uint32_t w1,
                    uint32_t w2, uint32_t w3);

FORCE_INLINE void
precompute_round_keys_bitsliced(const AES_KEY *enc_key, uint32_t rk[11][8])
{
    for (unsigned round = 0; round <= 10; ++round) {
        unsigned base = round << 2;
        uint32_t w0 = rk_word_le(enc_key, base + 0);
        uint32_t w1 = rk_word_le(enc_key, base + 1);
        uint32_t w2 = rk_word_le(enc_key, base + 2);
        uint32_t w3 = rk_word_le(enc_key, base + 3);

        pack_words_bitslice(rk[round], w0, w1, w2, w3);
    }
}

#define GATHER4(x, bit) \
    ((((((x) >> (bit)) & 0x01010101u) * 0x01020408u) >> 24) & 0x0Fu)

static const AES_KEY *cached_round_key_owner = NULL;
static uint32_t cached_round_keys[11][8];

FORCE_INLINE void
ensure_cached_round_keys(const AES_KEY *enc_key)
{
    if (cached_round_key_owner == enc_key) {
        return;
    }

    precompute_round_keys_bitsliced(enc_key, cached_round_keys);
    cached_round_key_owner = enc_key;
}

FORCE_INLINE void
pack_words_bitslice(uint32_t q[8], uint32_t w0, uint32_t w1,
                    uint32_t w2, uint32_t w3)
{
    q[0] = GATHER4(w0, 0) | (GATHER4(w1, 0) << 4)
        | (GATHER4(w2, 0) << 8) | (GATHER4(w3, 0) << 12);
    q[1] = GATHER4(w0, 1) | (GATHER4(w1, 1) << 4)
        | (GATHER4(w2, 1) << 8) | (GATHER4(w3, 1) << 12);
    q[2] = GATHER4(w0, 2) | (GATHER4(w1, 2) << 4)
        | (GATHER4(w2, 2) << 8) | (GATHER4(w3, 2) << 12);
    q[3] = GATHER4(w0, 3) | (GATHER4(w1, 3) << 4)
        | (GATHER4(w2, 3) << 8) | (GATHER4(w3, 3) << 12);
    q[4] = GATHER4(w0, 4) | (GATHER4(w1, 4) << 4)
        | (GATHER4(w2, 4) << 8) | (GATHER4(w3, 4) << 12);
    q[5] = GATHER4(w0, 5) | (GATHER4(w1, 5) << 4)
        | (GATHER4(w2, 5) << 8) | (GATHER4(w3, 5) << 12);
    q[6] = GATHER4(w0, 6) | (GATHER4(w1, 6) << 4)
        | (GATHER4(w2, 6) << 8) | (GATHER4(w3, 6) << 12);
    q[7] = GATHER4(w0, 7) | (GATHER4(w1, 7) << 4)
        | (GATHER4(w2, 7) << 8) | (GATHER4(w3, 7) << 12);
}

FORCE_INLINE void
load_bitslice(uint32_t q[8], const unsigned char in[16])
{
    pack_words_bitslice(q, load32_le(in), load32_le(in + 4),
                        load32_le(in + 8), load32_le(in + 12));
}

FORCE_INLINE void
store_bitslice(unsigned char out[16], const uint32_t q[8])
{
#pragma GCC unroll 16
    for (unsigned i = 0; i < 16; i++) {
        out[i] = (unsigned char)(
            (((q[0] >> i) & 1u) << 0) |
            (((q[1] >> i) & 1u) << 1) |
            (((q[2] >> i) & 1u) << 2) |
            (((q[3] >> i) & 1u) << 3) |
            (((q[4] >> i) & 1u) << 4) |
            (((q[5] >> i) & 1u) << 5) |
            (((q[6] >> i) & 1u) << 6) |
            (((q[7] >> i) & 1u) << 7));
    }
}

FORCE_INLINE void
xor_bitsliced_round_key(uint32_t q[8], const uint32_t rk[8])
{
    q[0] ^= rk[0];
    q[1] ^= rk[1];
    q[2] ^= rk[2];
    q[3] ^= rk[3];
    q[4] ^= rk[4];
    q[5] ^= rk[5];
    q[6] ^= rk[6];
    q[7] ^= rk[7];
}

/*
 * AES SubBytes as a Boolean circuit, applied to 16 state bytes in parallel.
 * q[0] contains input/output bit 0 (least significant bit).
 */
FORCE_INLINE void
subbytes_boolean(uint32_t q[8])
{
    uint32_t x0, x1, x2, x3, x4, x5, x6, x7;
    uint32_t y1, y2, y3, y4, y5, y6, y7, y8, y9;
    uint32_t y10, y11, y12, y13, y14, y15, y16, y17, y18, y19;
    uint32_t y20, y21;
    uint32_t z0, z1, z2, z3, z4, z5, z6, z7, z8, z9;
    uint32_t z10, z11, z12, z13, z14, z15, z16, z17;
    uint32_t t0, t1, t2, t3, t4, t5, t6, t7, t8, t9;
    uint32_t t10, t11, t12, t13, t14, t15, t16, t17, t18, t19;
    uint32_t t20, t21, t22, t23, t24, t25, t26, t27, t28, t29;
    uint32_t t30, t31, t32, t33, t34, t35, t36, t37, t38, t39;
    uint32_t t40, t41, t42, t43, t44, t45, t46, t47, t48, t49;
    uint32_t t50, t51, t52, t53, t54, t55, t56, t57, t58, t59;
    uint32_t t60, t61, t62, t63, t64, t65, t66, t67;
    uint32_t s0, s1, s2, s3, s4, s5, s6, s7;

    x0 = q[7]; x1 = q[6]; x2 = q[5]; x3 = q[4];
    x4 = q[3]; x5 = q[2]; x6 = q[1]; x7 = q[0];

    y14 = x3 ^ x5;
    y13 = x0 ^ x6;
    y9  = x0 ^ x3;
    y8  = x0 ^ x5;
    t0  = x1 ^ x2;
    y1  = t0 ^ x7;
    y4  = y1 ^ x3;
    y12 = y13 ^ y14;
    y2  = y1 ^ x0;
    y5  = y1 ^ x6;
    y3  = y5 ^ y8;
    t1  = x4 ^ y12;
    y15 = t1 ^ x5;
    y20 = t1 ^ x1;
    y6  = y15 ^ x7;
    y10 = y15 ^ t0;
    y11 = y20 ^ y9;
    y7  = x7 ^ y11;
    y17 = y10 ^ y11;
    y19 = y10 ^ y8;
    y16 = t0 ^ y11;
    y21 = y13 ^ y16;
    y18 = x0 ^ y16;

    t2  = y12 & y15;
    t3  = y3  & y6;
    t4  = t3 ^ t2;
    t5  = y4  & x7;
    t6  = t5 ^ t2;
    t7  = y13 & y16;
    t8  = y5  & y1;
    t9  = t8 ^ t7;
    t10 = y2  & y7;
    t11 = t10 ^ t7;
    t12 = y9  & y11;
    t13 = y14 & y17;
    t14 = t13 ^ t12;
    t15 = y8  & y10;
    t16 = t15 ^ t12;
    t17 = t4 ^ t14;
    t18 = t6 ^ t16;
    t19 = t9 ^ t14;
    t20 = t11 ^ t16;
    t21 = t17 ^ y20;
    t22 = t18 ^ y19;
    t23 = t19 ^ y21;
    t24 = t20 ^ y18;

    t25 = t21 ^ t22;
    t26 = t21 & t23;
    t27 = t24 ^ t26;
    t28 = t25 & t27;
    t29 = t28 ^ t22;
    t30 = t23 ^ t24;
    t31 = t22 ^ t26;
    t32 = t31 & t30;
    t33 = t32 ^ t24;
    t34 = t23 ^ t33;
    t35 = t27 ^ t33;
    t36 = t24 & t35;
    t37 = t36 ^ t34;
    t38 = t27 ^ t36;
    t39 = t29 & t38;
    t40 = t25 ^ t39;

    t41 = t40 ^ t37;
    t42 = t29 ^ t33;
    t43 = t29 ^ t40;
    t44 = t33 ^ t37;
    t45 = t42 ^ t41;
    z0  = t44 & y15;
    z1  = t37 & y6;
    z2  = t33 & x7;
    z3  = t43 & y16;
    z4  = t40 & y1;
    z5  = t29 & y7;
    z6  = t42 & y11;
    z7  = t45 & y17;
    z8  = t41 & y10;
    z9  = t44 & y12;
    z10 = t37 & y3;
    z11 = t33 & y4;
    z12 = t43 & y13;
    z13 = t40 & y5;
    z14 = t29 & y2;
    z15 = t42 & y9;
    z16 = t45 & y14;
    z17 = t41 & y8;

    t46 = z15 ^ z16;
    t47 = z10 ^ z11;
    t48 = z5 ^ z13;
    t49 = z9 ^ z10;
    t50 = z2 ^ z12;
    t51 = z2 ^ z5;
    t52 = z7 ^ z8;
    t53 = z0 ^ z3;
    t54 = z6 ^ z7;
    t55 = z16 ^ z17;
    t56 = z12 ^ t48;
    t57 = t50 ^ t53;
    t58 = z4 ^ t46;
    t59 = z3 ^ t54;
    t60 = t46 ^ t57;
    t61 = z14 ^ t57;
    t62 = t52 ^ t58;
    t63 = t49 ^ t58;
    t64 = z4 ^ t59;
    t65 = t61 ^ t62;
    t66 = z1 ^ t63;
    s0  = t59 ^ t63;
    s6  = t56 ^ (~t62);
    s7  = t48 ^ (~t60);
    t67 = t64 ^ t65;
    s3  = t53 ^ t66;
    s4  = t51 ^ t66;
    s5  = t47 ^ t65;
    s1  = t64 ^ (~s3);
    s2  = t55 ^ (~t67);

    q[7] = s0 & BS_MASK;
    q[6] = s1 & BS_MASK;
    q[5] = s2 & BS_MASK;
    q[4] = s3 & BS_MASK;
    q[3] = s4 & BS_MASK;
    q[2] = s5 & BS_MASK;
    q[1] = s6 & BS_MASK;
    q[0] = s7 & BS_MASK;
}

#define SHIFTROWS_PLANE(x) (                                      \
    ((x) & 0x1111u) |                                             \
    (((x) & 0x2220u) >> 4) | (((x) & 0x0002u) << 12) |            \
    (((x) & 0x4400u) >> 8) | (((x) & 0x0044u) << 8)  |            \
    (((x) & 0x8000u) >> 12) | (((x) & 0x0888u) << 4))

FORCE_INLINE void
shiftrows_bitsliced(uint32_t q[8])
{
    q[0] = SHIFTROWS_PLANE(q[0]);
    q[1] = SHIFTROWS_PLANE(q[1]);
    q[2] = SHIFTROWS_PLANE(q[2]);
    q[3] = SHIFTROWS_PLANE(q[3]);
    q[4] = SHIFTROWS_PLANE(q[4]);
    q[5] = SHIFTROWS_PLANE(q[5]);
    q[6] = SHIFTROWS_PLANE(q[6]);
    q[7] = SHIFTROWS_PLANE(q[7]);
}

FORCE_INLINE void
mixcolumns_bitsliced(uint32_t q[8])
{
    uint32_t q0 = q[0], q1 = q[1], q2 = q[2], q3 = q[3];
    uint32_t q4 = q[4], q5 = q[5], q6 = q[6], q7 = q[7];

    uint32_t a0 = q0 & ROW0, a1 = q1 & ROW0, a2 = q2 & ROW0, a3 = q3 & ROW0;
    uint32_t a4 = q4 & ROW0, a5 = q5 & ROW0, a6 = q6 & ROW0, a7 = q7 & ROW0;
    uint32_t b0 = (q0 & ROW1) >> 1, b1 = (q1 & ROW1) >> 1;
    uint32_t b2 = (q2 & ROW1) >> 1, b3 = (q3 & ROW1) >> 1;
    uint32_t b4 = (q4 & ROW1) >> 1, b5 = (q5 & ROW1) >> 1;
    uint32_t b6 = (q6 & ROW1) >> 1, b7 = (q7 & ROW1) >> 1;
    uint32_t c0 = (q0 & ROW2) >> 2, c1 = (q1 & ROW2) >> 2;
    uint32_t c2 = (q2 & ROW2) >> 2, c3 = (q3 & ROW2) >> 2;
    uint32_t c4 = (q4 & ROW2) >> 2, c5 = (q5 & ROW2) >> 2;
    uint32_t c6 = (q6 & ROW2) >> 2, c7 = (q7 & ROW2) >> 2;
    uint32_t d0 = (q0 & ROW3) >> 3, d1 = (q1 & ROW3) >> 3;
    uint32_t d2 = (q2 & ROW3) >> 3, d3 = (q3 & ROW3) >> 3;
    uint32_t d4 = (q4 & ROW3) >> 3, d5 = (q5 & ROW3) >> 3;
    uint32_t d6 = (q6 & ROW3) >> 3, d7 = (q7 & ROW3) >> 3;

#define XTIME_SET(p, o)                          \
    uint32_t o##0 = p##7;                        \
    uint32_t o##1 = p##0 ^ p##7;                 \
    uint32_t o##2 = p##1;                        \
    uint32_t o##3 = p##2 ^ p##7;                 \
    uint32_t o##4 = p##3 ^ p##7;                 \
    uint32_t o##5 = p##4;                        \
    uint32_t o##6 = p##5;                        \
    uint32_t o##7 = p##6

    XTIME_SET(a, ax);
    XTIME_SET(b, bx);
    XTIME_SET(c, cx);
    XTIME_SET(d, dx);

#undef XTIME_SET

#define MIX_BIT(n) do {                                           \
        uint32_t a3_ = ax##n ^ a##n;                              \
        uint32_t b3_ = bx##n ^ b##n;                              \
        uint32_t c3_ = cx##n ^ c##n;                              \
        uint32_t d3_ = dx##n ^ d##n;                              \
        uint32_t r0_ = ax##n ^ b3_  ^ c##n  ^ d##n;               \
        uint32_t r1_ = a##n  ^ bx##n ^ c3_   ^ d##n;              \
        uint32_t r2_ = a##n  ^ b##n  ^ cx##n ^ d3_;               \
        uint32_t r3_ = a3_   ^ b##n  ^ c##n  ^ dx##n;             \
        q[n] = (r0_ | (r1_ << 1) | (r2_ << 2) | (r3_ << 3)) & BS_MASK; \
    } while (0)

    MIX_BIT(0); MIX_BIT(1); MIX_BIT(2); MIX_BIT(3);
    MIX_BIT(4); MIX_BIT(5); MIX_BIT(6); MIX_BIT(7);

#undef MIX_BIT
}

#define AES_FULL_ROUND(q, rk) do {        \
        subbytes_boolean((q));             \
        shiftrows_bitsliced((q));          \
        mixcolumns_bitsliced((q));         \
        xor_bitsliced_round_key((q), (rk));\
    } while (0)

#define AES_FINAL_ROUND(q, rk) do {        \
        subbytes_boolean((q));             \
        shiftrows_bitsliced((q));          \
        xor_bitsliced_round_key((q), (rk));\
    } while (0)

void
AES_encrypt_custom(const unsigned char * restrict plaintext,
                   unsigned char * restrict ciphertext,
                   const AES_KEY * restrict enc_key)
{
    uint32_t q[8];

    ensure_cached_round_keys(enc_key);

    load_bitslice(q, plaintext);
    xor_bitsliced_round_key(q, cached_round_keys[0]);

    AES_FULL_ROUND(q, cached_round_keys[1]);
    AES_FULL_ROUND(q, cached_round_keys[2]);
    AES_FULL_ROUND(q, cached_round_keys[3]);
    AES_FULL_ROUND(q, cached_round_keys[4]);
    AES_FULL_ROUND(q, cached_round_keys[5]);
    AES_FULL_ROUND(q, cached_round_keys[6]);
    AES_FULL_ROUND(q, cached_round_keys[7]);
    AES_FULL_ROUND(q, cached_round_keys[8]);
    AES_FULL_ROUND(q, cached_round_keys[9]);
    AES_FINAL_ROUND(q, cached_round_keys[10]);

    store_bitslice(ciphertext, q);
}

void
AES_code(unsigned char plaintext[16],
         unsigned char ciphertext[16],
         AES_KEY *enc_key)
{
    AES_encrypt_custom(plaintext, ciphertext, (const AES_KEY *)enc_key);
    //AES_encrypt(plaintext, ciphertext, enc_key);

}

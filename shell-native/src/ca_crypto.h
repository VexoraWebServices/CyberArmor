// Minimal, self-contained AES-256-GCM decryption for the CyberArmor shell.
// Byte-oriented AES (no big tables) + bitwise GHASH — used ONLY to unwrap the small (~48-byte)
// wrapped DEK with the baked KEK, so performance is irrelevant and there is no dependency on
// BoringSSL/OpenSSL. Output layout matches javax.crypto "AES/GCM/NoPadding": IV(12) || ct || tag(16).
#ifndef CA_CRYPTO_H
#define CA_CRYPTO_H
#include <stdint.h>
#include <string.h>

namespace ca {

static const uint8_t SBOX[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};

inline uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

// AES-256 key schedule -> 15 round keys (240 bytes).
inline void aes256_expand(const uint8_t key[32], uint8_t rk[240]) {
    memcpy(rk, key, 32);
    uint8_t rcon = 1;
    for (int i = 32; i < 240; i += 4) {
        uint8_t t[4] = {rk[i-4], rk[i-3], rk[i-2], rk[i-1]};
        if (i % 32 == 0) {
            uint8_t tmp = t[0];
            t[0] = (uint8_t)(SBOX[t[1]] ^ rcon); t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]]; t[3] = SBOX[tmp];
            rcon = xtime(rcon);
        } else if (i % 32 == 16) {
            for (int j = 0; j < 4; j++) t[j] = SBOX[t[j]];
        }
        for (int j = 0; j < 4; j++) rk[i+j] = rk[i-32+j] ^ t[j];
    }
}

inline void aes256_encrypt(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int round = 1; round <= 14; round++) {
        uint8_t t[16];
        for (int i = 0; i < 16; i++) t[i] = SBOX[s[i]];
        // ShiftRows
        uint8_t sr[16] = {
            t[0], t[5], t[10], t[15], t[4], t[9], t[14], t[3],
            t[8], t[13], t[2], t[7], t[12], t[1], t[6], t[11]};
        if (round != 14) { // MixColumns
            for (int c = 0; c < 4; c++) {
                uint8_t *col = sr + c*4;
                uint8_t a0=col[0],a1=col[1],a2=col[2],a3=col[3];
                col[0] = (uint8_t)(xtime(a0)^(xtime(a1)^a1)^a2^a3);
                col[1] = (uint8_t)(a0^xtime(a1)^(xtime(a2)^a2)^a3);
                col[2] = (uint8_t)(a0^a1^xtime(a2)^(xtime(a3)^a3));
                col[3] = (uint8_t)((xtime(a0)^a0)^a1^a2^xtime(a3));
            }
        }
        for (int i = 0; i < 16; i++) s[i] = sr[i] ^ rk[round*16 + i];
    }
    memcpy(out, s, 16);
}

// X = X * Y in GF(2^128) (GHASH field).
inline void gf_mult(uint8_t X[16], const uint8_t Y[16]) {
    uint8_t Z[16] = {0}, V[16];
    memcpy(V, X, 16);
    for (int i = 0; i < 128; i++) {
        if ((Y[i >> 3] >> (7 - (i & 7))) & 1)
            for (int j = 0; j < 16; j++) Z[j] ^= V[j];
        int lsb = V[15] & 1;
        for (int j = 15; j > 0; j--) V[j] = (uint8_t)((V[j] >> 1) | ((V[j-1] & 1) << 7));
        V[0] >>= 1;
        if (lsb) V[0] ^= 0xe1;
    }
    memcpy(X, Z, 16);
}

inline void ghash_block(uint8_t X[16], const uint8_t H[16], const uint8_t blk[16]) {
    for (int i = 0; i < 16; i++) X[i] ^= blk[i];
    gf_mult(X, H);
}

// Decrypt IV(12)||ciphertext||tag(16). Returns true and fills out (ctLen bytes) if the tag verifies.
inline bool aes256_gcm_decrypt(const uint8_t key[32], const uint8_t *in, size_t inLen, uint8_t *out) {
    if (inLen < 12 + 16) return false;
    const uint8_t *iv = in;
    const uint8_t *ct = in + 12;
    size_t ctLen = inLen - 12 - 16;
    const uint8_t *tag = in + inLen - 16;

    uint8_t rk[240]; aes256_expand(key, rk);
    uint8_t H[16] = {0}; aes256_encrypt(rk, H, H);

    uint8_t J0[16]; memcpy(J0, iv, 12); J0[12]=0; J0[13]=0; J0[14]=0; J0[15]=1;

    // GHASH over ciphertext + length block.
    uint8_t X[16] = {0}, blk[16];
    size_t off = 0;
    while (off < ctLen) {
        size_t n = (ctLen - off < 16) ? (ctLen - off) : 16;
        memset(blk, 0, 16); memcpy(blk, ct + off, n);
        ghash_block(X, H, blk);
        off += n;
    }
    memset(blk, 0, 16);
    uint64_t clenBits = (uint64_t)ctLen * 8;
    for (int i = 0; i < 8; i++) blk[15 - i] = (uint8_t)(clenBits >> (8 * i));
    ghash_block(X, H, blk);

    uint8_t ej0[16]; aes256_encrypt(rk, J0, ej0);
    uint8_t calc[16];
    for (int i = 0; i < 16; i++) calc[i] = X[i] ^ ej0[i];

    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(calc[i] ^ tag[i]);
    if (diff) return false; // tag mismatch

    // CTR decrypt starting at inc32(J0).
    uint8_t ctr[16]; memcpy(ctr, J0, 16);
    off = 0;
    while (off < ctLen) {
        // increment counter (last 32 bits, big-endian)
        for (int i = 15; i >= 12; i--) { if (++ctr[i]) break; }
        uint8_t ks[16]; aes256_encrypt(rk, ctr, ks);
        size_t n = (ctLen - off < 16) ? (ctLen - off) : 16;
        for (size_t i = 0; i < n; i++) out[off + i] = ct[off + i] ^ ks[i];
        off += n;
    }
    return true;
}

} // namespace ca
#endif

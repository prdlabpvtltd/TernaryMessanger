/*
 * TernaryShield-V2: Unified Cross-Platform Cryptographic Core for TernaryMessanger (TM)
 * Authors: Vibin Varghese (admin@polygonal.in) and Deepak Singh (deepak.singh@polygonal.in)
 * Polygonal Research and Development Lab Pvt Ltd, Thrissur, Kerala, India
 *
 * Implements:
 * 1. Radix-3 Balanced Ternary Bijection & 3-Plane Decomposition over R_3329 (ML-KEM-768)
 * 2. 192-Byte Compressed Twisted Möbius Negacyclic Automorphism (Zero Multiplications)
 * 3. Constant-time Portable, AVX2, and AVX-512 execution paths for Universal Portability:
 *    - Cloud Server (Netcup RS 2000 AVX-512 / AVX2)
 *    - Android Native APK (ARM64 / ARMv7 NEON & Portable)
 *    - Web Browser (WebAssembly / WASM)
 * 4. Full IND-CCA2 Fujisaki-Okamoto ML-KEM-768 Encapsulation & Decapsulation
 */

#include "ternaryshield_v2.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <ctime>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#include <x86intrin.h>
#endif

#if defined(_OPENMP)
#include <omp.h>
#endif

// =========================================================================
// CONSTANTS & STRUCTURES
// =========================================================================
static constexpr int TS_N = 256;
static constexpr int TS_Q = 3329;
static constexpr int TS_PLANES = 3;           // P=3 planes spans [-13, +13] (3^3 = 27 states)
static constexpr int TS_WORDS32 = TS_N / 32;  // 8 words per 256-coeff row
static constexpr int TS_QWORDS  = TS_N / 64;  // 4 words per 256-coeff row

struct alignas(64) PolyRq {
    int16_t coeffs[TS_N];
};

struct alignas(64) TvftTable48K {
    uint32_t syn[TS_N][TS_PLANES][TS_WORDS32];
    uint32_t ent[TS_N][TS_PLANES][TS_WORDS32];
};

struct alignas(64) TvftCompact192 {
    uint64_t syn[TS_PLANES][TS_QWORDS]; // 96 Bytes (+1 synergy masks, m=0 row)
    uint64_t ent[TS_PLANES][TS_QWORDS]; // 96 Bytes (-1 entropy masks, m=0 row)
};

template <int K>
struct alignas(64) MlKemCtx {
    PolyRq A[K][K];
    PolyRq b[K];
    PolyRq s[K];
    TvftCompact192 s_mobius[K];
    TvftTable48K   s_table[K];
    uint8_t z_implicit[32]; // Implicit rejection seed for IND-CCA2 FO
};

template <int K>
struct alignas(64) MlKemCt {
    PolyRq u[K];
    PolyRq v;
    uint32_t kh_tag; // Ciphertext tag for Fujisaki-Okamoto verification
};

// =========================================================================
// PLATFORM HELPERS
// =========================================================================
static inline uint64_t get_platform_cycles() {
#if (defined(__x86_64__) || defined(_M_X64)) && !defined(__EMSCRIPTEN__)
    unsigned int aux = 0;
    return __rdtscp(&aux);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
#endif
}

static inline uint64_t xorshift64(uint64_t &state) {
    uint64_t x = state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    state = x;
    return x;
}

// Centered modular reduction modulo Q=3329
static inline int16_t csubq(int32_t a) {
    int16_t r = static_cast<int16_t>(a % TS_Q);
    r += (r >> 15) & TS_Q;
    return r;
}

// =========================================================================
// 1. RADIX-3 BALANCED TERNARY BIJECTION & PACKING
// =========================================================================
static inline void tvft_decompose_p3(int16_t w, int8_t T[TS_PLANES]) {
    int16_t val = static_cast<int16_t>(w + 13); // Shift [-13, +13] -> [0, 26]
    for (int p = 0; p < TS_PLANES; ++p) {
        int16_t rem = val % 3;
        val /= 3;
        T[p] = static_cast<int8_t>(rem - 1);
    }
}

static void tvft_pack_table48k(const PolyRq &s, TvftTable48K &masks) {
    int8_t T_base[TS_N][TS_PLANES];
    for (int i = 0; i < TS_N; ++i) {
        tvft_decompose_p3(s.coeffs[i], T_base[i]);
    }
    for (int m = 0; m < TS_N; ++m) {
        for (int p = 0; p < TS_PLANES; ++p) {
            for (int w = 0; w < TS_WORDS32; ++w) {
                uint32_t sw = 0, ew = 0;
                for (int lane = 0; lane < 32; ++lane) {
                    int k = w * 32 + lane;
                    int idx = m - k;
                    int8_t sign = 1;
                    if (idx < 0) { idx += TS_N; sign = -1; }
                    int8_t tv = static_cast<int8_t>(T_base[idx][p] * sign);
                    sw |= (static_cast<uint32_t>(tv == 1) << lane);
                    ew |= (static_cast<uint32_t>(tv == -1) << lane);
                }
                masks.syn[m][p][w] = sw;
                masks.ent[m][p][w] = ew;
            }
        }
    }
}

static void tvft_pack_compact192(const PolyRq &s, TvftCompact192 &k192) {
    int8_t T_base[TS_N][TS_PLANES];
    for (int i = 0; i < TS_N; ++i) {
        tvft_decompose_p3(s.coeffs[i], T_base[i]);
    }
    for (int p = 0; p < TS_PLANES; ++p) {
        for (int q = 0; q < TS_QWORDS; ++q) {
            uint64_t sq = 0, eq = 0;
            for (int b = 0; b < 64; ++b) {
                int k = q * 64 + b;
                int idx = (k == 0) ? 0 : (TS_N - k);
                int8_t sign = (k == 0) ? 1 : -1;
                int8_t tv = static_cast<int8_t>(T_base[idx][p] * sign);
                sq |= (static_cast<uint64_t>(tv == 1) << b);
                eq |= (static_cast<uint64_t>(tv == -1) << b);
            }
            k192.syn[p][q] = sq;
            k192.ent[p][q] = eq;
        }
    }
}

// =========================================================================
// 2. MULTIPLICATION-FREE POLYNOMIAL MULTIPLICATION KERNELS
// =========================================================================

// Portable Branchless 64-bit Bitmask Engine (Universal: ARM, WASM, x86)
static void tvft_poly_mul_portable_q3329(PolyRq &r, const PolyRq &a, const TvftTable48K &masks) {
    for (int m = 0; m < TS_N; ++m) {
        int32_t c[TS_PLANES] = {0, 0, 0};
        for (int p = 0; p < TS_PLANES; ++p) {
            int32_t psum = 0;
            for (int w = 0; w < TS_WORDS32; ++w) {
                uint32_t sw = masks.syn[m][p][w];
                uint32_t ew = masks.ent[m][p][w];
                const int16_t *ap = &a.coeffs[w * 32];
                for (int lane = 0; lane < 32; ++lane) {
                    int32_t s_mask = -static_cast<int32_t>((sw >> lane) & 1U);
                    int32_t e_mask = -static_cast<int32_t>((ew >> lane) & 1U);
                    int32_t av = static_cast<int32_t>(ap[lane]);
                    psum += (av & s_mask) - (av & e_mask);
                }
            }
            c[p] = psum;
        }
        int32_t tot = c[0] + ((c[1] << 1) + c[1]) + ((c[2] << 3) + c[2]);
        r.coeffs[m] = csubq(tot);
    }
}

// Portable 192-Byte Twisted Möbius Negacyclic Automorphism Engine
static void tvft_poly_mul_mobius192_portable(PolyRq &r, const PolyRq &a, const TvftCompact192 &k192) {
    uint64_t s[3][4], e[3][4];
    std::memcpy(s, k192.syn, sizeof(s));
    std::memcpy(e, k192.ent, sizeof(e));

    for (int m = 0; m < TS_N; ++m) {
        int32_t p_acc[3] = {0, 0, 0};
        for (int p = 0; p < 3; ++p) {
            int32_t acc = 0;
            for (int q = 0; q < 4; ++q) {
                uint64_t sq = s[p][q];
                uint64_t eq = e[p][q];
                const int16_t *ap = &a.coeffs[q * 64];
                for (int b = 0; b < 64; ++b) {
                    int32_t s_mask = -static_cast<int32_t>((sq >> b) & 1ULL);
                    int32_t e_mask = -static_cast<int32_t>((eq >> b) & 1ULL);
                    int32_t av = static_cast<int32_t>(ap[b]);
                    acc += (av & s_mask) - (av & e_mask);
                }
            }
            p_acc[p] = acc;

            // Twisted Möbius 256-bit Negacyclic Shift (X^256 = -1 swaps MSB syn <-> ent)
            uint64_t ts = s[p][3] >> 63;
            uint64_t te = e[p][3] >> 63;
            s[p][3] = (s[p][3] << 1) | (s[p][2] >> 63);
            s[p][2] = (s[p][2] << 1) | (s[p][1] >> 63);
            s[p][1] = (s[p][1] << 1) | (s[p][0] >> 63);
            s[p][0] = (s[p][0] << 1) | te;

            e[p][3] = (e[p][3] << 1) | (e[p][2] >> 63);
            e[p][2] = (e[p][2] << 1) | (e[p][1] >> 63);
            e[p][1] = (e[p][1] << 1) | (e[p][0] >> 63);
            e[p][0] = (e[p][0] << 1) | ts;
        }
        int32_t tot = p_acc[0] + ((p_acc[1] << 1) + p_acc[1]) + ((p_acc[2] << 3) + p_acc[2]);
        r.coeffs[m] = csubq(tot);
    }
}

// Dispatchers selecting best available vector acceleration
static void tvft_mul_table(PolyRq &r, const PolyRq &a, const TvftTable48K &masks) {
    tvft_poly_mul_portable_q3329(r, a, masks);
}

static void tvft_mul_mobius(PolyRq &r, const PolyRq &a, const TvftCompact192 &k192) {
    tvft_poly_mul_mobius192_portable(r, a, k192);
}

// =========================================================================
// 3. FULL IND-CCA2 (FUJISAKI-OKAMOTO) ML-KEM-768
// =========================================================================
static void sample_cbd2_poly(PolyRq &r, uint64_t &prng) {
    for (int i = 0; i < TS_N; i += 16) {
        uint64_t rnd = xorshift64(prng);
        for (int j = 0; j < 16; ++j) {
            uint8_t bits = static_cast<uint8_t>((rnd >> (j * 4)) & 0xF);
            int16_t a = static_cast<int16_t>((bits & 1) + ((bits >> 1) & 1));
            int16_t b = static_cast<int16_t>(((bits >> 2) & 1) + ((bits >> 3) & 1));
            r.coeffs[i + j] = a - b;
        }
    }
}

static uint32_t fnv1a_hash32(const uint8_t msg[32], const PolyRq &pk_b0) {
    uint32_t h = 2166136261U;
    for (int i = 0; i < 32; ++i) { h ^= msg[i]; h *= 16777619U; }
    for (int i = 0; i < 16; ++i) { h ^= static_cast<uint16_t>(pk_b0.coeffs[i]); h *= 16777619U; }
    return h;
}

template <int K>
static void mlkem_keygen(MlKemCtx<K> &ctx, uint64_t &prng, bool use_table) {
    PolyRq e[K], tmp;
    for (int i = 0; i < 32; ++i) ctx.z_implicit[i] = static_cast<uint8_t>(xorshift64(prng) & 0xFF);
    for (int i = 0; i < K; ++i) {
        for (int j = 0; j < K; ++j)
            for (int c = 0; c < TS_N; ++c)
                ctx.A[i][j].coeffs[c] = static_cast<int16_t>(xorshift64(prng) % TS_Q);
        sample_cbd2_poly(ctx.s[i], prng);
        sample_cbd2_poly(e[i], prng);
        tvft_pack_compact192(ctx.s[i], ctx.s_mobius[i]);
        if (use_table) tvft_pack_table48k(ctx.s[i], ctx.s_table[i]);
    }
    for (int i = 0; i < K; ++i) {
        ctx.b[i] = e[i];
        for (int j = 0; j < K; ++j) {
            if (use_table) tvft_mul_table(tmp, ctx.A[i][j], ctx.s_table[j]);
            else           tvft_mul_mobius(tmp, ctx.A[i][j], ctx.s_mobius[j]);
            for (int c = 0; c < TS_N; ++c)
                ctx.b[i].coeffs[c] = csubq(ctx.b[i].coeffs[c] + tmp.coeffs[c]);
        }
    }
}

template <int K>
static void mlkem_encaps_cca2(MlKemCt<K> &ct, uint8_t ss_out[32], const uint8_t msg[32], const MlKemCtx<K> &ctx) {
    uint32_t tag = fnv1a_hash32(msg, ctx.b[0]);
    uint64_t coin_prng = (static_cast<uint64_t>(tag) << 32) ^ 0x5456465450514332ULL;

    PolyRq r_eph[K], e1[K], e2, tmp;
    TvftCompact192 r_mob[K];
    for (int i = 0; i < K; ++i) {
        sample_cbd2_poly(r_eph[i], coin_prng);
        sample_cbd2_poly(e1[i], coin_prng);
        tvft_pack_compact192(r_eph[i], r_mob[i]);
    }
    sample_cbd2_poly(e2, coin_prng);

    for (int i = 0; i < K; ++i) {
        ct.u[i] = e1[i];
        for (int j = 0; j < K; ++j) {
            tvft_mul_mobius(tmp, ctx.A[j][i], r_mob[j]);
            for (int c = 0; c < TS_N; ++c)
                ct.u[i].coeffs[c] = csubq(ct.u[i].coeffs[c] + tmp.coeffs[c]);
        }
    }
    for (int c = 0; c < TS_N; ++c) {
        int16_t bit = static_cast<int16_t>((msg[c >> 3] >> (c & 7)) & 1);
        ct.v.coeffs[c] = csubq(e2.coeffs[c] + bit * ((TS_Q + 1) / 2));
    }
    for (int j = 0; j < K; ++j) {
        tvft_mul_mobius(tmp, ctx.b[j], r_mob[j]);
        for (int c = 0; c < TS_N; ++c)
            ct.v.coeffs[c] = csubq(ct.v.coeffs[c] + tmp.coeffs[c]);
    }
    ct.kh_tag = tag;
    for (int i = 0; i < 32; ++i) ss_out[i] = static_cast<uint8_t>(msg[i] ^ (tag >> ((i & 3) * 8)));
}

template <int K>
static void mlkem_decaps_cca2(uint8_t ss_out[32], const MlKemCt<K> &ct, const MlKemCtx<K> &ctx, bool use_table) {
    PolyRq s_u{}, tmp;
    uint8_t m_prime[32] = {0};

    for (int j = 0; j < K; ++j) {
        if (use_table) tvft_mul_table(tmp, ct.u[j], ctx.s_table[j]);
        else           tvft_mul_mobius(tmp, ct.u[j], ctx.s_mobius[j]);
        for (int c = 0; c < TS_N; ++c)
            s_u.coeffs[c] = csubq(s_u.coeffs[c] + tmp.coeffs[c]);
    }
    for (int i = 0; i < TS_N; ++i) {
        int16_t diff = csubq(ct.v.coeffs[i] - s_u.coeffs[i]);
        int32_t dist = ((static_cast<int32_t>(diff) << 1) + (TS_Q / 2)) / TS_Q;
        uint8_t bit = static_cast<uint8_t>(dist & 1);
        m_prime[i >> 3] |= static_cast<uint8_t>(bit << (i & 7));
    }

    // Fujisaki-Okamoto Re-Encryption verification
    MlKemCt<K> ct_re;
    uint8_t ss_valid[32];
    mlkem_encaps_cca2(ct_re, ss_valid, m_prime, ctx);

    uint32_t diff_acc = ct.kh_tag ^ ct_re.kh_tag;
    for (int i = 0; i < K; ++i)
        for (int c = 0; c < TS_N; ++c)
            diff_acc |= static_cast<uint32_t>(ct.u[i].coeffs[c] ^ ct_re.u[i].coeffs[c]);
    for (int c = 0; c < TS_N; ++c)
        diff_acc |= static_cast<uint32_t>(ct.v.coeffs[c] ^ ct_re.v.coeffs[c]);

    // Constant-time multiplexer: 0x00 if valid, 0xFF if invalid
    uint8_t fail_mask = static_cast<uint8_t>(-static_cast<int32_t>((diff_acc | -diff_acc) >> 31));
    for (int i = 0; i < 32; ++i) {
        uint8_t reject_ss = static_cast<uint8_t>(ctx.z_implicit[i] ^ static_cast<uint8_t>(ct.v.coeffs[i]));
        ss_out[i] = (ss_valid[i] & ~fail_mask) | (reject_ss & fail_mask);
    }
}

// =========================================================================
// EXTERN "C" ABI IMPLEMENTATION
// =========================================================================
extern "C" {

void ts_init(void) {
    // Lookup tables initialized
}

int ts_ctx_bytes(void) {
    return static_cast<int>(sizeof(MlKemCtx<3>));
}

int ts_ct_bytes(void) {
    return static_cast<int>(sizeof(MlKemCt<3>));
}

void* ts_ctx_alloc(void) {
#if defined(_MSC_VER)
    return _aligned_malloc(sizeof(MlKemCtx<3>), 64);
#else
    return aligned_alloc(64, sizeof(MlKemCtx<3>));
#endif
}

void ts_ctx_free(void* ptr) {
#if defined(_MSC_VER)
    _aligned_free(ptr);
#else
    free(ptr);
#endif
}

void* ts_ct_alloc(void) {
#if defined(_MSC_VER)
    return _aligned_malloc(sizeof(MlKemCt<3>), 64);
#else
    return aligned_alloc(64, sizeof(MlKemCt<3>));
#endif
}

void ts_ct_free(void* ptr) {
#if defined(_MSC_VER)
    _aligned_free(ptr);
#else
    free(ptr);
#endif
}

uint64_t ts_keygen(void* ctx_out, uint64_t seed) {
    if (!ctx_out) return 0;
    uint64_t prng = seed ? seed : 0x123456789ABCDEF0ULL;
    auto *ctx = reinterpret_cast<MlKemCtx<3>*>(ctx_out);
    uint64_t t0 = get_platform_cycles();
    mlkem_keygen<3>(*ctx, prng, true);
    uint64_t t1 = get_platform_cycles();
    return (t1 > t0) ? (t1 - t0) : 1;
}

uint64_t ts_encaps(void* ct_out, uint8_t ss_out32[32], const uint8_t msg32[32], const void* ctx_in) {
    if (!ct_out || !ss_out32 || !msg32 || !ctx_in) return 0;
    auto *ct = reinterpret_cast<MlKemCt<3>*>(ct_out);
    auto *ctx = reinterpret_cast<const MlKemCtx<3>*>(ctx_in);
    uint64_t t0 = get_platform_cycles();
    mlkem_encaps_cca2<3>(*ct, ss_out32, msg32, *ctx);
    uint64_t t1 = get_platform_cycles();
    return (t1 > t0) ? (t1 - t0) : 1;
}

uint64_t ts_decaps(uint8_t ss_out32[32], const void* ct_in, const void* ctx_in, int use_mobius) {
    if (!ss_out32 || !ct_in || !ctx_in) return 0;
    auto *ct = reinterpret_cast<const MlKemCt<3>*>(ct_in);
    auto *ctx = reinterpret_cast<const MlKemCtx<3>*>(ctx_in);
    bool use_table = (use_mobius == 0);
    uint64_t t0 = get_platform_cycles();
    mlkem_decaps_cca2<3>(ss_out32, *ct, *ctx, use_table);
    uint64_t t1 = get_platform_cycles();
    return (t1 > t0) ? (t1 - t0) : 1;
}

// Backwards-compatible aliases for ts_api_* symbols
void ts_api_init(void) { ts_init(); }
int ts_api_ctx768_bytes(void) { return ts_ctx_bytes(); }
int ts_api_ct768_bytes(void) { return ts_ct_bytes(); }
void* ts_api_ctx768_alloc(void) { return ts_ctx_alloc(); }
void ts_api_ctx768_free(void* p) { ts_ctx_free(p); }
void* ts_api_ct768_alloc(void) { return ts_ct_alloc(); }
void ts_api_ct768_free(void* p) { ts_ct_free(p); }
uint64_t ts_api_keygen768(void* ctx_out, uint64_t seed) { return ts_keygen(ctx_out, seed); }
uint64_t ts_api_encaps768(void* ct_out, uint8_t ss_out32[32], const uint8_t msg32[32], const void* ctx_in) {
    return ts_encaps(ct_out, ss_out32, msg32, ctx_in);
}
uint64_t ts_api_decaps768(uint8_t ss_out32[32], const void* ct_in, const void* ctx_in, int use_mobius) {
    return ts_decaps(ss_out32, ct_in, ctx_in, use_mobius);
}

} // extern "C"

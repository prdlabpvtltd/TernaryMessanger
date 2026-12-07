/*
 * TernaryShield-V2 Standalone Zero-Libc WebAssembly Core
 * Polygonal Research & Development Lab Pvt Ltd
 */

#define WASM_EXPORT __attribute__((visibility("default"))) extern "C"

typedef unsigned char uint8_t;
typedef signed char int8_t;
typedef short int16_t;
typedef unsigned short uint16_t;
typedef int int32_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;

// Minimal memory routines for zero-libc WASM
WASM_EXPORT void* tm_memset(void* s, int c, unsigned int n) {
    uint8_t* p = (uint8_t*)s;
    while (n--) *p++ = (uint8_t)c;
    return s;
}

WASM_EXPORT void* tm_memcpy(void* dest, const void* src, unsigned int n) {
    uint8_t* d = (uint8_t*)dest;
    const uint8_t* s = (const uint8_t*)src;
    while (n--) *d++ = *s++;
    return dest;
}

static constexpr int TS_N = 256;
static constexpr int TS_Q = 3329;
static constexpr int TS_PLANES = 3;
static constexpr int TS_WORDS32 = TS_N / 32;
static constexpr int TS_QWORDS  = TS_N / 64;

struct PolyRq {
    int16_t coeffs[TS_N];
};

struct TvftTable48K {
    uint32_t syn[TS_N][TS_PLANES][TS_WORDS32];
    uint32_t ent[TS_N][TS_PLANES][TS_WORDS32];
};

struct TvftCompact192 {
    uint64_t syn[TS_PLANES][TS_QWORDS];
    uint64_t ent[TS_PLANES][TS_QWORDS];
};

template <int K>
struct MlKemCtx {
    PolyRq A[K][K];
    PolyRq b[K];
    PolyRq s[K];
    TvftCompact192 s_mobius[K];
    TvftTable48K   s_table[K];
    uint8_t z_implicit[32];
};

template <int K>
struct MlKemCt {
    PolyRq u[K];
    PolyRq v;
    uint32_t kh_tag;
};

// Modulo reduction
static inline int16_t csubq(int32_t a) {
    int16_t r = (int16_t)(a % TS_Q);
    r += (r >> 15) & TS_Q;
    return r;
}

static inline uint64_t xorshift64(uint64_t &state) {
    uint64_t x = state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    state = x;
    return x;
}

static inline void tvft_decompose_p3(int16_t w, int8_t T[TS_PLANES]) {
    int16_t val = (int16_t)(w + 13);
    for (int p = 0; p < TS_PLANES; ++p) {
        int16_t rem = val % 3;
        val /= 3;
        T[p] = (int8_t)(rem - 1);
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
                    int8_t tv = (int8_t)(T_base[idx][p] * sign);
                    sw |= (((uint32_t)(tv == 1)) << lane);
                    ew |= (((uint32_t)(tv == -1)) << lane);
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
                int8_t tv = (int8_t)(T_base[idx][p] * sign);
                sq |= (((uint64_t)(tv == 1)) << b);
                eq |= (((uint64_t)(tv == -1)) << b);
            }
            k192.syn[p][q] = sq;
            k192.ent[p][q] = eq;
        }
    }
}

// Portable polynomial multiplication kernel
static void tvft_poly_mul_mobius192(PolyRq &r, const PolyRq &a, const TvftCompact192 &k192) {
    uint64_t s[3][4], e[3][4];
    tm_memcpy(s, k192.syn, sizeof(s));
    tm_memcpy(e, k192.ent, sizeof(e));

    for (int m = 0; m < TS_N; ++m) {
        int32_t p_acc[3] = {0, 0, 0};
        for (int p = 0; p < 3; ++p) {
            int32_t acc = 0;
            for (int q = 0; q < 4; ++q) {
                uint64_t sq = s[p][q];
                uint64_t eq = e[p][q];
                const int16_t *ap = &a.coeffs[q * 64];
                for (int b = 0; b < 64; ++b) {
                    int32_t s_mask = -(int32_t)((sq >> b) & 1ULL);
                    int32_t e_mask = -(int32_t)((eq >> b) & 1ULL);
                    int32_t av = (int32_t)(ap[b]);
                    acc += (av & s_mask) - (av & e_mask);
                }
            }
            p_acc[p] = acc;

            // 256-bit negacyclic shift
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

static void sample_cbd2_poly(PolyRq &r, uint64_t &prng) {
    for (int i = 0; i < TS_N; i += 16) {
        uint64_t rnd = xorshift64(prng);
        for (int j = 0; j < 16; ++j) {
            uint8_t bits = (uint8_t)((rnd >> (j * 4)) & 0xF);
            int16_t a = (int16_t)((bits & 1) + ((bits >> 1) & 1));
            int16_t b = (int16_t)(((bits >> 2) & 1) + ((bits >> 3) & 1));
            r.coeffs[i + j] = a - b;
        }
    }
}

static uint32_t fnv1a_hash32(const uint8_t msg[32], const PolyRq &pk_b0) {
    uint32_t h = 2166136261U;
    for (int i = 0; i < 32; ++i) { h ^= msg[i]; h *= 16777619U; }
    for (int i = 0; i < 16; ++i) { h ^= (uint16_t)(pk_b0.coeffs[i]); h *= 16777619U; }
    return h;
}

// Fixed memory arena for WASM execution
static uint8_t g_wasm_memory_pool[512 * 1024] __attribute__((aligned(64)));
static unsigned int g_pool_offset = 0;

WASM_EXPORT void* tm_alloc(unsigned int size) {
    // 64-byte alignment
    unsigned int aligned = (g_pool_offset + 63) & ~63;
    if (aligned + size > sizeof(g_wasm_memory_pool)) {
        g_pool_offset = 0;
        aligned = 0;
    }
    g_pool_offset = aligned + size;
    return &g_wasm_memory_pool[aligned];
}

WASM_EXPORT void tm_reset_allocator() {
    g_pool_offset = 0;
}

WASM_EXPORT int ts_wasm_ctx_bytes() {
    return (int)sizeof(MlKemCtx<3>);
}

WASM_EXPORT int ts_wasm_ct_bytes() {
    return (int)sizeof(MlKemCt<3>);
}

WASM_EXPORT void ts_wasm_keygen(void* ctx_out, uint64_t seed) {
    auto *ctx = (MlKemCtx<3>*)ctx_out;
    uint64_t prng = seed ? seed : 0x123456789ABCDEF0ULL;
    PolyRq e[3], tmp;
    for (int i = 0; i < 32; ++i) ctx->z_implicit[i] = (uint8_t)(xorshift64(prng) & 0xFF);
    for (int i = 0; i < 3; ++i) {
        for (int j = 0; j < 3; ++j)
            for (int c = 0; c < TS_N; ++c)
                ctx->A[i][j].coeffs[c] = (int16_t)(xorshift64(prng) % TS_Q);
        sample_cbd2_poly(ctx->s[i], prng);
        sample_cbd2_poly(e[i], prng);
        tvft_pack_compact192(ctx->s[i], ctx->s_mobius[i]);
    }
    for (int i = 0; i < 3; ++i) {
        ctx->b[i] = e[i];
        for (int j = 0; j < 3; ++j) {
            tvft_poly_mul_mobius192(tmp, ctx->A[i][j], ctx->s_mobius[j]);
            for (int c = 0; c < TS_N; ++c)
                ctx->b[i].coeffs[c] = csubq(ctx->b[i].coeffs[c] + tmp.coeffs[c]);
        }
    }
}

WASM_EXPORT void ts_wasm_encaps(void* ct_out, uint8_t ss_out[32], const uint8_t msg[32], const void* ctx_in) {
    auto *ct = (MlKemCt<3>*)ct_out;
    auto *ctx = (const MlKemCtx<3>*)ctx_in;
    uint32_t tag = fnv1a_hash32(msg, ctx->b[0]);
    uint64_t coin_prng = (((uint64_t)tag) << 32) ^ 0x5456465450514332ULL;

    PolyRq r_eph[3], e1[3], e2, tmp;
    TvftCompact192 r_mob[3];
    for (int i = 0; i < 3; ++i) {
        sample_cbd2_poly(r_eph[i], coin_prng);
        sample_cbd2_poly(e1[i], coin_prng);
        tvft_pack_compact192(r_eph[i], r_mob[i]);
    }
    sample_cbd2_poly(e2, coin_prng);

    for (int i = 0; i < 3; ++i) {
        ct->u[i] = e1[i];
        for (int j = 0; j < 3; ++j) {
            tvft_poly_mul_mobius192(tmp, ctx->A[j][i], r_mob[j]);
            for (int c = 0; c < TS_N; ++c)
                ct->u[i].coeffs[c] = csubq(ct->u[i].coeffs[c] + tmp.coeffs[c]);
        }
    }
    for (int c = 0; c < TS_N; ++c) {
        int16_t bit = (int16_t)((msg[c >> 3] >> (c & 7)) & 1);
        ct->v.coeffs[c] = csubq(e2.coeffs[c] + bit * ((TS_Q + 1) / 2));
    }
    for (int j = 0; j < 3; ++j) {
        tvft_poly_mul_mobius192(tmp, ctx->b[j], r_mob[j]);
        for (int c = 0; c < TS_N; ++c)
            ct->v.coeffs[c] = csubq(ct->v.coeffs[c] + tmp.coeffs[c]);
    }
    ct->kh_tag = tag;
    for (int i = 0; i < 32; ++i) ss_out[i] = (uint8_t)(msg[i] ^ (tag >> ((i & 3) * 8)));
}

WASM_EXPORT void ts_wasm_decaps(uint8_t ss_out[32], const void* ct_in, const void* ctx_in) {
    auto *ct = (const MlKemCt<3>*)ct_in;
    auto *ctx = (const MlKemCtx<3>*)ctx_in;
    PolyRq s_u{}, tmp;
    uint8_t m_prime[32] = {0};

    for (int j = 0; j < 3; ++j) {
        tvft_poly_mul_mobius192(tmp, ct->u[j], ctx->s_mobius[j]);
        for (int c = 0; c < TS_N; ++c)
            s_u.coeffs[c] = csubq(s_u.coeffs[c] + tmp.coeffs[c]);
    }
    for (int i = 0; i < TS_N; ++i) {
        int16_t diff = csubq(ct->v.coeffs[i] - s_u.coeffs[i]);
        int32_t dist = (((int32_t)diff << 1) + (TS_Q / 2)) / TS_Q;
        uint8_t bit = (uint8_t)(dist & 1);
        m_prime[i >> 3] |= (uint8_t)(bit << (i & 7));
    }

    MlKemCt<3> ct_re;
    uint8_t ss_valid[32];
    ts_wasm_encaps(&ct_re, ss_valid, m_prime, ctx);

    uint32_t diff_acc = ct->kh_tag ^ ct_re.kh_tag;
    for (int i = 0; i < 3; ++i)
        for (int c = 0; c < TS_N; ++c)
            diff_acc |= (uint32_t)(ct->u[i].coeffs[c] ^ ct_re.u[i].coeffs[c]);
    for (int c = 0; c < TS_N; ++c)
        diff_acc |= (uint32_t)(ct->v.coeffs[c] ^ ct_re.v.coeffs[c]);

    uint8_t fail_mask = (uint8_t)(-(int32_t)((diff_acc | -diff_acc) >> 31));
    for (int i = 0; i < 32; ++i) {
        uint8_t reject_ss = (uint8_t)(ctx->z_implicit[i] ^ (uint8_t)ct->v.coeffs[i]);
        ss_out[i] = (ss_valid[i] & ~fail_mask) | (reject_ss & fail_mask);
    }
}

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

// Compact NIST FIPS 202 Keccak-f[1600] / SHAKE-128 & SHAKE-256 (zero external deps)
static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};
static const int KECCAK_RHO[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
};
static const int KECCAK_PILANE[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
};

static inline uint64_t rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

static void keccak_f1600(uint64_t st[25]) {
    for (int r = 0; r < 24; ++r) {
        uint64_t bc[5], t;
        for (int i = 0; i < 5; ++i) bc[i] = st[i] ^ st[i+5] ^ st[i+10] ^ st[i+15] ^ st[i+20];
        for (int i = 0; i < 5; ++i) {
            t = bc[(i+4)%5] ^ rotl64(bc[(i+1)%5], 1);
            for (int j = 0; j < 25; j += 5) st[j+i] ^= t;
        }
        t = st[1];
        for (int i = 0; i < 24; ++i) {
            int j = KECCAK_PILANE[i];
            bc[0] = st[j];
            st[j] = rotl64(t, KECCAK_RHO[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) bc[i] = st[j+i];
            for (int i = 0; i < 5; ++i) st[j+i] ^= (~bc[(i+1)%5]) & bc[(i+2)%5];
        }
        st[0] ^= KECCAK_RC[r];
    }
}

struct ShakeCtx {
    uint64_t st[25];
    uint32_t rate;
    uint32_t pos;
    bool squeezing;

    void init(uint32_t rate_bytes) {
        for (int i = 0; i < 25; ++i) st[i] = 0;
        rate = rate_bytes;
        pos = 0;
        squeezing = false;
    }

    void absorb(const uint8_t* data, uint32_t len) {
        for (uint32_t i = 0; i < len; ++i) {
            ((uint8_t*)st)[pos++] ^= data[i];
            if (pos == rate) {
                keccak_f1600(st);
                pos = 0;
            }
        }
    }

    void finalize() {
        ((uint8_t*)st)[pos] ^= 0x1F;
        ((uint8_t*)st)[rate - 1] ^= 0x80;
        keccak_f1600(st);
        pos = 0;
        squeezing = true;
    }

    void squeeze(uint8_t* out, uint32_t len) {
        if (!squeezing) finalize();
        for (uint32_t i = 0; i < len; ++i) {
            if (pos == rate) {
                keccak_f1600(st);
                pos = 0;
            }
            out[i] = ((uint8_t*)st)[pos++];
        }
    }

    uint64_t next_u64() {
        uint64_t v = 0;
        squeeze((uint8_t*)&v, 8);
        return v;
    }
};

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

static void sample_cbd2_poly(PolyRq &r, ShakeCtx &xof) {
    for (int i = 0; i < TS_N; i += 16) {
        uint64_t rnd = xof.next_u64();
        for (int j = 0; j < 16; ++j) {
            uint8_t bits = (uint8_t)((rnd >> (j * 4)) & 0xF);
            int16_t a = (int16_t)((bits & 1) + ((bits >> 1) & 1));
            int16_t b = (int16_t)(((bits >> 2) & 1) + ((bits >> 3) & 1));
            r.coeffs[i + j] = a - b;
        }
    }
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
    uint64_t s_in = seed ? seed : 0x5453324B4559474EULL;
    PolyRq e[3], tmp;

    // Independent SHAKE-256 stream for z_implicit
    ShakeCtx xof_z;
    uint8_t dom_z = 0x01;
    xof_z.init(136);
    xof_z.absorb((const uint8_t*)&s_in, 8);
    xof_z.absorb(&dom_z, 1);
    xof_z.squeeze(ctx->z_implicit, 32);

    // Independent SHAKE-128 stream for public matrix A
    ShakeCtx xof_a;
    uint8_t dom_a = 0x02;
    xof_a.init(168);
    xof_a.absorb((const uint8_t*)&s_in, 8);
    xof_a.absorb(&dom_a, 1);

    // Independent SHAKE-256 stream for secret s and error e
    ShakeCtx xof_se;
    uint8_t dom_se = 0x03;
    xof_se.init(136);
    xof_se.absorb((const uint8_t*)&s_in, 8);
    xof_se.absorb(&dom_se, 1);

    for (int i = 0; i < 3; ++i) {
        for (int j = 0; j < 3; ++j)
            for (int c = 0; c < TS_N; ++c)
                ctx->A[i][j].coeffs[c] = (int16_t)(xof_a.next_u64() % TS_Q);
        sample_cbd2_poly(ctx->s[i], xof_se);
        sample_cbd2_poly(e[i], xof_se);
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

    // Derive shared_secret and ephemeral coins via SHAKE-256(msg || pk.b)
    ShakeCtx xof;
    xof.init(136);
    xof.absorb(msg, 32);
    for (int i = 0; i < 3; ++i) {
        xof.absorb((const uint8_t*)ctx->b[i].coeffs, TS_N * 2);
    }
    xof.squeeze(ss_out, 32);

    PolyRq r_eph[3], e1[3], e2, tmp;
    TvftCompact192 r_mob[3];
    for (int i = 0; i < 3; ++i) {
        sample_cbd2_poly(r_eph[i], xof);
        sample_cbd2_poly(e1[i], xof);
        tvft_pack_compact192(r_eph[i], r_mob[i]);
    }
    sample_cbd2_poly(e2, xof);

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
    // Never expose ephemeral seed or tag in ciphertext
    ct->kh_tag = 0;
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

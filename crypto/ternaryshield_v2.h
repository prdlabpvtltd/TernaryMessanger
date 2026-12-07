#ifndef TERNARYSHIELD_V2_H
#define TERNARYSHIELD_V2_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * TernaryShield-V2 C-API Specification
 * Post-Quantum Cryptography Engine based on Radix-3 Balanced Ternary Bijection
 * and Twisted Möbius Negacyclic Automorphism over R_3329 (ML-KEM-768 parameter regime).
 */

// Initialize lookup tables (NTT roots of unity, etc.)
void ts_init(void);

// Sizes in bytes
int ts_ctx_bytes(void);
int ts_ct_bytes(void);

// Memory allocation with 64-byte alignment
void* ts_ctx_alloc(void);
void  ts_ctx_free(void* ptr);
void* ts_ct_alloc(void);
void  ts_ct_free(void* ptr);

// Key Generation: Derives public/private key context from 64-bit entropy seed
// Returns cycle count if supported by platform, or 0
uint64_t ts_keygen(void* ctx_out, uint64_t seed);

// Encapsulation (IND-CCA2 Fujisaki-Okamoto):
// Given public key context 'ctx_in' and 32-byte message seed 'msg32',
// computes ciphertext 'ct_out' and 32-byte shared secret 'ss_out32'.
uint64_t ts_encaps(void* ct_out, uint8_t ss_out32[32], const uint8_t msg32[32], const void* ctx_in);

// Decapsulation (IND-CCA2 Fujisaki-Okamoto):
// Given private key context 'ctx_in' and ciphertext 'ct_in',
// recovers 32-byte shared secret 'ss_out32'.
// If use_mobius != 0, employs the 192-byte compressed Twisted Möbius engine.
uint64_t ts_decaps(uint8_t ss_out32[32], const void* ct_in, const void* ctx_in, int use_mobius);

#ifdef __cplusplus
}
#endif

#endif // TERNARYSHIELD_V2_H

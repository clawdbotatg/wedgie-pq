// SLH-DSA signing (FIPS 205), the SHA2-128s and SHA2-128f sets. A MicroPython native module for the
// wedgie (RP2040), and a plain C program on a computer (-DSLH_HOST) to check it.
// One key signs any number of times: no counter, nothing to keep between signatures.
// A signature is made in parts (begin, each FORS tree, then one layer at a time) so the caller never holds
// more than one part in memory (at most 704 bytes) and never sits in one call for minutes.
#ifndef SLH_HOST
#include "py/dynruntime.h"
#else
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#endif

#define N 16            // bytes in a hash
#define WLEN 35         // WOTS chains: 32 message digits + 3 checksum digits (w = 16)

#ifdef SLH_FAULT
// The fault test (tools/fault_slh.py): flip one bit of the fault_at'th hash this run makes.
static unsigned long fault_n, fault_at, flip_at;
static unsigned fault_bit, flip_off, flip_bit;
static uint8_t *fault_state;
static size_t fault_state_len;
#define FAULT(out) do { \
    ++fault_n; \
    if (fault_n == fault_at) (out)[(fault_bit >> 3) % N] ^= (uint8_t)(1u << (fault_bit & 7)); \
    if (fault_n == flip_at && fault_state) fault_state[flip_off % fault_state_len] ^= (uint8_t)(1u << (flip_bit & 7)); \
} while (0)
#else
#define FAULT(out)
#endif

// ---- SHA-256 ----
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};
static const uint32_t IV[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

#define ROR(x, r) (((x) >> (r)) | ((x) << (32 - (r))))

static void compress(uint32_t *h, const uint8_t *p) {
    uint32_t w[16];
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t x;
        if (i < 16) {
            x = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) | ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
        } else {
            uint32_t s0 = w[(i + 1) & 15], s1 = w[(i + 14) & 15];
            s0 = ROR(s0, 7) ^ ROR(s0, 18) ^ (s0 >> 3);
            s1 = ROR(s1, 17) ^ ROR(s1, 19) ^ (s1 >> 10);
            x = w[i & 15] + s0 + w[(i + 9) & 15] + s1;
        }
        w[i & 15] = x;
        uint32_t t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + x;
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

typedef struct {
    uint32_t h[8];
    uint32_t n;          // bytes taken so far
    uint8_t buf[64];
} sha_t;

static void cpy(uint8_t *d, const uint8_t *s, size_t n) {
    while (n--) {
        *d++ = *s++;
    }
}

// Zeros that the compiler may not drop (a plain loop before a return is "dead" to it).
static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) {
        *v++ = 0;
    }
}

static void sha_init(sha_t *s) {
    for (int i = 0; i < 8; i++) {
        s->h[i] = IV[i];
    }
    s->n = 0;
}

static void sha_update(sha_t *s, const uint8_t *p, size_t len) {
    while (len) {
        size_t at = s->n & 63, take = 64 - at;
        if (take > len) {
            take = len;
        }
        cpy(s->buf + at, p, take);
        s->n += take; p += take; len -= take;
        if ((s->n & 63) == 0) {
            compress(s->h, s->buf);
        }
    }
}

// The first `outlen` bytes of the hash (outlen <= 32).
static void sha_final(sha_t *s, uint8_t *out, size_t outlen) {
    uint32_t bits = s->n << 3, hi = s->n >> 29;
    size_t at = s->n & 63;
    s->buf[at++] = 0x80;
    if (at > 56) {
        while (at < 64) {
            s->buf[at++] = 0;
        }
        compress(s->h, s->buf);
        at = 0;
    }
    while (at < 56) {
        s->buf[at++] = 0;
    }
    s->buf[56] = 0; s->buf[57] = 0; s->buf[58] = 0; s->buf[59] = (uint8_t)hi;
    s->buf[60] = (uint8_t)(bits >> 24); s->buf[61] = (uint8_t)(bits >> 16); s->buf[62] = (uint8_t)(bits >> 8); s->buf[63] = (uint8_t)bits;
    compress(s->h, s->buf);
    for (size_t i = 0; i < outlen; i++) {
        out[i] = (uint8_t)(s->h[i >> 2] >> (24 - 8 * (i & 3)));
    }
    if (outlen >= N) {
        FAULT(out);
    }
}

// ---- SLH-DSA ----
// One signature in progress. Lives in a buffer the caller owns.
//
// A fault (a glitch, a brown-out, a flipped bit) must never make a one-time key sign a wrong value: that
// signature would still verify, and with one good signature through the same key it is two messages under a
// one-time key, which is a forgery (reviews 11-30 F6, 12-01 N1). So everything a step trusts is kept twice
// and compared when the step starts, every tree's root is worked out twice, from nothing, before the next
// key signs it, and every one-time signature is checked against the second copy. A step that finds a
// difference wipes the state and fails: the caller sends nothing of it. About twice the hashing.
typedef struct {
    uint32_t seeded[8];          // SHA-256 after PK.seed and 48 zero bytes: where every tweaked hash starts
    uint32_t tree_hi, tree_lo;   // which tree, at the layer being signed
    uint32_t leaf;               // which leaf in it
    uint8_t hp, d, a, k;         // the set: tree height per layer, layers, FORS tree height, FORS trees
    uint8_t layer;               // next layer to sign
    uint8_t fors;                // next FORS tree to make (k: all made). NONE: no signature started
    uint8_t set;                 // 0 = 128s, 1 = 128f: hp, d, a, k are checked against it
    uint8_t layer2, fors2;       // the second copies
    uint32_t t2_hi, t2_lo, leaf2;
    uint8_t sk_seed[N], pk_seed[N];
    uint32_t seeded2[8];         // second copies of the hash's start and the secret: a flipped bit in either
    uint8_t sk_seed2[N];         // would make every later part come from other keys, found only at the top
    uint8_t root[N], root2[N];   // what the next layer signs
    uint8_t pk_root[N];          // the public key's root: the top tree must come out as this
    uint8_t md[25], md2[25];     // the message digest's FORS part
    sha_t roots, roots2;         // the hash over the FORS roots, as they come
} slh_t;

#define NONE 255

// An address (FIPS 205 ADRS), in the 22-byte compressed form the SHA2 sets hash.
typedef struct {
    uint32_t tree_hi, tree_lo, w1, w2, w3;
    uint8_t layer, type;
} adrs_t;
enum { WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF };

static void be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static void adrs_bytes(const adrs_t *a, uint8_t *p) {
    p[0] = a->layer;
    be32(p + 1, a->tree_hi);
    be32(p + 5, a->tree_lo);
    p[9] = a->type;
    be32(p + 10, a->w1);
    be32(p + 14, a->w2);
    be32(p + 18, a->w3);
}

static void set_type(adrs_t *a, uint8_t type) {
    a->type = type; a->w1 = 0; a->w2 = 0; a->w3 = 0;
}


// F, H and PRF: out = SHA-256(PK.seed || zeros || ADRS || in)[:16], in is 16 or 32 bytes. One block.
static void thash(const slh_t *c, const adrs_t *a, const uint8_t *in, size_t inlen, uint8_t *out) {
    uint8_t blk[64];
    uint32_t h[8];
    adrs_bytes(a, blk);
    cpy(blk + 22, in, inlen);
    size_t at = 22 + inlen;
    blk[at++] = 0x80;
    while (at < 62) {
        blk[at++] = 0;
    }
    uint32_t bits = (64 + 22 + (uint32_t)inlen) * 8;
    blk[62] = (uint8_t)(bits >> 8); blk[63] = (uint8_t)bits;
    for (int i = 0; i < 8; i++) {
        h[i] = c->seeded[i];
    }
    compress(h, blk);
    for (int i = 0; i < N; i++) {
        out[i] = (uint8_t)(h[i >> 2] >> (24 - 8 * (i & 3)));
    }
    FAULT(out);
}

// PRF: the same hash over SK.seed. Its block and state held the secret: wiped.
static void prf(const slh_t *c, const adrs_t *a, uint8_t *out) {
    uint8_t blk[64];
    uint32_t h[8];
    adrs_bytes(a, blk);
    cpy(blk + 22, c->sk_seed, N);
    blk[38] = 0x80;
    for (int i = 39; i < 62; i++) {
        blk[i] = 0;
    }
    blk[62] = (uint8_t)(((64 + 22 + N) * 8) >> 8); blk[63] = (uint8_t)((64 + 22 + N) * 8);
    for (int i = 0; i < 8; i++) {
        h[i] = c->seeded[i];
    }
    compress(h, blk);
    for (int i = 0; i < N; i++) {
        out[i] = (uint8_t)(h[i >> 2] >> (24 - 8 * (i & 3)));
    }
    FAULT(out);
    wipe(blk, sizeof(blk));
    wipe(h, sizeof(h));
}

// T_l: the same hash over many values, taken one at a time.
static void tl_begin(const slh_t *c, const adrs_t *a, sha_t *s) {
    uint8_t ab[22];
    for (int i = 0; i < 8; i++) {
        s->h[i] = c->seeded[i];
    }
    s->n = 64;
    adrs_bytes(a, ab);
    sha_update(s, ab, 22);
}

static void chain(const slh_t *c, adrs_t *a, uint8_t *x, uint32_t start, uint32_t steps) {
    for (uint32_t j = start; j < start + steps; j++) {
        a->w3 = j;
        thash(c, a, x, N, x);
    }
}

// The 35 digits of a 16-byte message: 32 nibbles, then the checksum's 3.
static void digits(const uint8_t *m, uint8_t *dg) {
    uint32_t csum = 0;
    for (int i = 0; i < 16; i++) {
        dg[2 * i] = m[i] >> 4;
        dg[2 * i + 1] = m[i] & 15;
        csum += 30 - dg[2 * i] - dg[2 * i + 1];
    }
    dg[32] = (csum >> 8) & 15; dg[33] = (csum >> 4) & 15; dg[34] = csum & 15;
}

// The same 35 digits, worked out another way, for the check (wots_open): the nibbles from a 64-bit walk, the
// checksum as 480 less their sum. The signer and its checks then share no digit code: a lasting fault in either
// is a mismatch, never a second value under a one-time key (audit 12-10, S1).
static void digits2(const uint8_t *m, uint8_t *dg) {
    uint32_t sum = 0;
    for (int i = 31; i >= 0; i--) {
        uint32_t d = (m[i >> 1] >> ((i & 1) ? 0 : 4)) & 15;
        dg[i] = (uint8_t)d;
        sum += d;
    }
    sum = 480 - sum;
    dg[34] = sum % 16; dg[33] = (sum / 16) % 16; dg[32] = sum / 256;
}

static void wots_secret(const slh_t *c, const adrs_t *a, uint32_t i, uint8_t *out) {
    adrs_t sk = *a;
    sk.type = WOTS_PRF; sk.w2 = i; sk.w3 = 0;
    prf(c, &sk, out);
}

// A leaf of an XMSS tree: the WOTS public key of key pair `kp`.
static void wots_pk(const slh_t *c, adrs_t *a, uint32_t kp, uint8_t *out) {
    sha_t s;
    uint8_t x[N];
    adrs_t pk = *a;
    set_type(&pk, WOTS_PK);
    pk.w1 = kp;
    tl_begin(c, &pk, &s);
    set_type(a, WOTS_HASH);
    a->w1 = kp;
    for (uint32_t i = 0; i < WLEN; i++) {
        wots_secret(c, a, i, x);
        a->w2 = i;
        chain(c, a, x, 0, 15);
        sha_update(&s, x, N);
    }
    sha_final(&s, out, N);
    wipe(x, N);
}

// The WOTS signature of `m` by key pair `kp`, into sig (35 x 16 bytes). Also the leaf it belongs to.
static void wots_sign(const slh_t *c, adrs_t *a, uint32_t kp, const uint8_t *m, uint8_t *sig, uint8_t *leaf) {
    sha_t s;
    uint8_t dg[WLEN], x[N];
    adrs_t pk = *a;
    set_type(&pk, WOTS_PK);
    pk.w1 = kp;
    tl_begin(c, &pk, &s);
    digits(m, dg);
    set_type(a, WOTS_HASH);
    a->w1 = kp;
    for (uint32_t i = 0; i < WLEN; i++) {
        wots_secret(c, a, i, x);
        a->w2 = i;
        chain(c, a, x, 0, dg[i]);
        cpy(sig + i * N, x, N);
        chain(c, a, x, dg[i], 15 - dg[i]);
        sha_update(&s, x, N);
    }
    sha_final(&s, leaf, N);
    wipe(x, N);
    wipe(dg, WLEN);
}

// The leaf a WOTS signature of `m` by key pair `kp` opens to: what a verifier works out.
static void wots_open(const slh_t *c, const adrs_t *a0, uint32_t kp, const uint8_t *m, const uint8_t *sig, uint8_t *leaf) {
    sha_t s;
    uint8_t dg[WLEN], x[N];
    adrs_t pk = *a0, a = *a0;
    set_type(&pk, WOTS_PK);
    pk.w1 = kp;
    tl_begin(c, &pk, &s);
    digits2(m, dg);
    set_type(&a, WOTS_HASH);
    a.w1 = kp;
    for (uint32_t i = 0; i < WLEN; i++) {
        cpy(x, sig + i * N, N);
        a.w2 = i;
        chain(c, &a, x, dg[i], 15 - dg[i]);
        sha_update(&s, x, N);
    }
    sha_final(&s, leaf, N);
}

// 1 when two hashes are the same. No early exit.
static int same(const uint8_t *x, const uint8_t *y, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) {
        d |= x[i] ^ y[i];
    }
    return d == 0;
}

// Node i at height z of the XMSS tree at address a.
static void xmss_node(const slh_t *c, adrs_t *a, uint32_t i, uint32_t z, uint8_t *out) {
    if (z == 0) {
        wots_pk(c, a, i, out);
        return;
    }
    uint8_t lr[2 * N];
    xmss_node(c, a, 2 * i, z - 1, lr);
    xmss_node(c, a, 2 * i + 1, z - 1, lr + N);
    set_type(a, TREE);
    a->w2 = z; a->w3 = i;
    thash(c, a, lr, 2 * N, out);
}

static void fors_secret(const slh_t *c, const adrs_t *a, uint32_t idx, uint8_t *out) {
    adrs_t sk = *a;
    sk.type = FORS_PRF; sk.w2 = 0; sk.w3 = idx;
    prf(c, &sk, out);
}

// Node i at height z across the FORS trees. a is a FORS_TREE address with its key pair set.
static void fors_node(const slh_t *c, adrs_t *a, uint32_t i, uint32_t z, uint8_t *out) {
    if (z == 0) {
        uint8_t sk[N];
        fors_secret(c, a, i, sk);
        a->w2 = 0; a->w3 = i;
        thash(c, a, sk, N, out);
        wipe(sk, N);
        return;
    }
    uint8_t lr[2 * N];
    fors_node(c, a, 2 * i, z - 1, lr);
    fors_node(c, a, 2 * i + 1, z - 1, lr + N);
    a->w2 = z; a->w3 = i;
    thash(c, a, lr, 2 * N, out);
}

// Up from a node to its tree's root along an authentication path. idx: the node's place at height 0
// (w3 on the way in). kind: TREE or FORS_TREE (already the address's type).
static void climb(const slh_t *c, adrs_t *a, uint32_t idx, uint32_t height, const uint8_t *auth, uint8_t *node) {
    uint8_t lr[2 * N];
    for (uint32_t j = 0; j < height; j++) {
        a->w2 = j + 1;
        a->w3 >>= 1;
        if (((idx >> j) & 1) == 0) {
            cpy(lr, node, N); cpy(lr + N, auth + j * N, N);
        } else {
            cpy(lr, auth + j * N, N); cpy(lr + N, node, N);
        }
        thash(c, a, lr, 2 * N, node);
    }
}

static const uint8_t SETS[2][4] = {
    { 9, 7, 12, 14 },      // 128s: 7 layers of 512 keys, 14 FORS trees of 4096
    { 3, 22, 6, 33 },      // 128f: 22 layers of 8 keys, 33 FORS trees of 64
};

static void set_up(slh_t *c, int set, const uint8_t *sk_seed, const uint8_t *pk_seed) {
    sha_t s;
    uint8_t z[48];
    c->set = (uint8_t)set;
    c->hp = SETS[set][0]; c->d = SETS[set][1]; c->a = SETS[set][2]; c->k = SETS[set][3];
    cpy(c->sk_seed, sk_seed, N);
    cpy(c->pk_seed, pk_seed, N);
    c->fors = NONE; c->layer = NONE; c->fors2 = NONE; c->layer2 = NONE;
    for (int i = 0; i < 48; i++) {
        z[i] = 0;
    }
    sha_init(&s);
    sha_update(&s, pk_seed, N);
    sha_update(&s, z, 48);
    for (int i = 0; i < 8; i++) {
        c->seeded[i] = s.h[i];
        c->seeded2[i] = s.h[i];
    }
    cpy(c->sk_seed2, sk_seed, N);
}

// The stack below here, zeroed: the chain values under a signed digit, the FORS leaf secrets and the trees'
// inner nodes sat there. Called at the depth the work ran at, as each step ends (review 12-01, N3). The
// deepest step uses well under 1 KB.
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void scrub(void) {
    uint8_t deep[1280];
    wipe(deep, sizeof(deep));
}

// The signature is done (or given up, or a fault was found): the whole state.
static void slh_wipe(slh_t *c) {
    scrub();
    wipe(c, sizeof(*c));
    c->fors = NONE; c->layer = NONE; c->fors2 = NONE; c->layer2 = NONE;
}

// 1 while the state is what the last step left: both copies agree and the set's numbers are the set's.
static int sound(const slh_t *c) {
    return c->set < 2 && c->hp == SETS[c->set][0] && c->d == SETS[c->set][1] && c->a == SETS[c->set][2] && c->k == SETS[c->set][3]
        && c->tree_hi == c->t2_hi && c->tree_lo == c->t2_lo && c->leaf == c->leaf2 && c->layer == c->layer2 && c->fors == c->fors2
        && same(c->md, c->md2, sizeof(c->md)) && same(c->sk_seed, c->sk_seed2, N)
        && same((const uint8_t *)c->seeded, (const uint8_t *)c->seeded2, sizeof(c->seeded));
}

// The public key's root: the top tree's root. Nothing of the secret stays in the state.
static void slh_root(slh_t *c, int set, const uint8_t *sk_seed, const uint8_t *pk_seed, uint8_t *out) {
    adrs_t a = { 0 };
    set_up(c, set, sk_seed, pk_seed);
    a.layer = c->d - 1;
    xmss_node(c, &a, 0, c->hp, out);
    slh_wipe(c);
}

// Start a signature of msg. Writes R (16 bytes) to out. Deterministic (no added randomness).
// 0: pk_root is not the root these seeds make, nothing is started and out is zeroed. A signature under another
// root would spend this key's one-time keys on a message digest no verifier asks for (review of lsp.c, 12-09:
// the signer refuses a key that isn't the seed's). The top tree is worked out for it: 8 keys in 128f.
static int slh_begin(slh_t *c, int set, const uint8_t *sk_seed, const uint8_t *sk_prf, const uint8_t *pk_seed,
    const uint8_t *pk_root, const uint8_t *msg, size_t msglen, uint8_t *out) {
    sha_t s;
    uint8_t pad[64], inner[32], dig[64], ctr[4] = { 0, 0, 0, 0 };
    slh_root(c, set, sk_seed, pk_seed, inner);
    if (!same(inner, pk_root, N)) {
        wipe(out, N);
        scrub();
        return 0;
    }
    set_up(c, set, sk_seed, pk_seed);
    // R = HMAC-SHA-256(SK.prf, PK.seed || msg)[:16]
    for (int i = 0; i < 64; i++) {
        pad[i] = (i < N ? sk_prf[i] : 0) ^ 0x36;
    }
    sha_init(&s);
    sha_update(&s, pad, 64);
    sha_update(&s, pk_seed, N);
    sha_update(&s, msg, msglen);
    sha_final(&s, inner, 32);
    for (int i = 0; i < 64; i++) {
        pad[i] ^= 0x36 ^ 0x5c;
    }
    sha_init(&s);
    sha_update(&s, pad, 64);
    sha_update(&s, inner, 32);
    sha_final(&s, out, N);
    // digest = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || msg)). Worked out twice: once
    // for each copy of what the steps trust (a flipped bit in one digest must not give both copies the same
    // wrong FORS index: review 12-02, C2)
    size_t mdlen = (c->k * c->a + 7) / 8;
    size_t tbits = (size_t)c->hp * (c->d - 1), tlen = (tbits + 7) / 8, llen = (c->hp + 7) / 8;
    for (int copy = 0; copy < 2; copy++) {
        sha_init(&s);
        sha_update(&s, out, N);
        sha_update(&s, pk_seed, N);
        sha_update(&s, pk_root, N);
        sha_update(&s, msg, msglen);
        sha_final(&s, inner, 32);
        for (int b = 0; b < 2; b++) {
            ctr[3] = (uint8_t)b;
            sha_init(&s);
            sha_update(&s, out, N);
            sha_update(&s, pk_seed, N);
            sha_update(&s, inner, 32);
            sha_update(&s, ctr, 4);
            sha_final(&s, dig + 32 * b, 32);
        }
        uint32_t hi = 0, lo = 0, leaf = 0;
        for (size_t i = 0; i < tlen; i++) {
            hi = (hi << 8) | (lo >> 24);
            lo = (lo << 8) | dig[mdlen + i];
        }
        if (tbits < 64) {      // keep the low tbits bits (tbits is 54 or 63)
            hi &= (1u << (tbits - 32)) - 1;
        }
        for (size_t i = 0; i < llen; i++) {
            leaf = (leaf << 8) | dig[mdlen + tlen + i];
        }
        leaf &= (1u << c->hp) - 1;
        if (copy == 0) {
            cpy(c->md, dig, mdlen);
            c->tree_hi = hi; c->tree_lo = lo; c->leaf = leaf;
        } else {
            cpy(c->md2, dig, mdlen);
            c->t2_hi = hi; c->t2_lo = lo; c->leaf2 = leaf;
        }
    }
    cpy(c->pk_root, pk_root, N);
    c->layer = 0; c->layer2 = 0;
    c->fors = 0; c->fors2 = 0;
    wipe(pad, sizeof(pad));              // SK.prf was in it, and in the hash's block
    wipe(inner, sizeof(inner));
    wipe(&s, sizeof(s));
    scrub();
    return 1;
}

// FORS tree i (0..k-1, in order): its secret and path, (a + 1) x 16 bytes, into out (room bytes). One tree
// at a time so the caller's buffer stays small. After the last, what layer 0 signs is in c->root. 0: a fault
// was found, the state is wiped and out is zeroed.
// What is in out is then read back the way a verifier reads it, from the second copies alone (which tree,
// which leaf, which key pair), and must open to the tree's root worked out again from nothing: a flipped
// index that picks another secret of this key pair does not open (review 12-02, C1).
static size_t slh_fors(slh_t *c, uint32_t i, uint8_t *out, size_t room) {
    adrs_t a = { 0 }, b = { 0 };
    uint8_t node[N], chk[N];
    if (!sound(c) || i != c->fors || i >= c->k || room < (size_t)(SETS[c->set][2] + 1) * N) {
        goto bad;
    }
    const uint32_t ht = SETS[c->set][2];        // the trees' height, read once: what the size check used
    a.tree_hi = c->tree_hi; a.tree_lo = c->tree_lo;
    set_type(&a, FORS_TREE);
    a.w1 = c->leaf;
    if (i == 0) {
        adrs_t pk = a;
        set_type(&pk, FORS_ROOTS);
        pk.w1 = c->leaf;
        tl_begin(c, &pk, &c->roots);
        pk.tree_hi = c->t2_hi; pk.tree_lo = c->t2_lo; pk.w1 = c->leaf2;
        tl_begin(c, &pk, &c->roots2);
    }
    uint32_t idx = 0;                       // bits i*a .. i*a + a - 1 of md, high bit first
    for (uint32_t bit = i * ht; bit < (i + 1) * ht; bit++) {
        idx = (idx << 1) | ((c->md[bit >> 3] >> (7 - (bit & 7))) & 1);
    }
    fors_secret(c, &a, (i << ht) + idx, out);
    for (uint32_t j = 0; j < ht; j++) {
        fors_node(c, &a, (i << (ht - j)) + ((idx >> j) ^ 1), j, out + (j + 1) * N);
    }
    // read back, second copies only
    uint32_t i2 = c->fors2, idx2 = 0;
    for (uint32_t bit = i2 * ht; bit < (i2 + 1) * ht; bit++) {
        idx2 = (idx2 << 1) | ((c->md2[bit >> 3] >> (7 - (bit & 7))) & 1);
    }
    b.tree_hi = c->t2_hi; b.tree_lo = c->t2_lo;
    set_type(&b, FORS_TREE);
    b.w1 = c->leaf2;
    b.w3 = (i2 << ht) + idx2;
    thash(c, &b, out, N, node);
    climb(c, &b, idx2, ht, out + N, node);
    fors_node(c, &b, i2, ht, chk);              // the tree's root, from nothing
    if (!same(node, chk, N) || !sound(c)) {
        goto bad;
    }
    sha_update(&c->roots, node, N);
    sha_update(&c->roots2, chk, N);
    if (i == (uint32_t)c->k - 1) {
        sha_final(&c->roots, c->root, N);
        sha_final(&c->roots2, c->root2, N);
    }
    c->fors = (uint8_t)(i + 1);
    c->fors2 = (uint8_t)(c->fors2 + 1);
    scrub();
    return (size_t)(ht + 1) * N;
bad:
    wipe(out, room);
    slh_wipe(c);
    return 0;
}

// One layer of the hypertree: (35 + hp) x 16 bytes into out (room bytes). Returns how many layers are left;
// -1: a fault was found, the state is wiped and out is zeroed.
static int slh_layer(slh_t *c, uint8_t *out, size_t room) {
    adrs_t a = { 0 }, b = { 0 };
    uint8_t node[N], chk[N];
    if (!sound(c) || !same(c->root, c->root2, N) || c->fors != c->k || c->layer >= c->d
        || room < (size_t)(WLEN + SETS[c->set][0]) * N) {
        goto bad;
    }
    const uint32_t hp = SETS[c->set][0];        // the trees' height, read once: what the size check used
    a.layer = c->layer; a.tree_hi = c->tree_hi; a.tree_lo = c->tree_lo;
    b.layer = c->layer2; b.tree_hi = c->t2_hi; b.tree_lo = c->t2_lo;
    uint8_t *auth = out + WLEN * N;
    for (uint32_t j = 0; j < hp; j++) {
        xmss_node(c, &a, (c->leaf >> j) ^ 1, j, auth + j * N);
    }
    wots_sign(c, &a, c->leaf, c->root, out, node);
    // the signature, read as a verifier reads it, against the second copy of what it signs
    wots_open(c, &b, c->leaf2, c->root2, out, chk);
    if (!same(node, chk, N)) {
        goto bad;
    }
    set_type(&a, TREE);
    a.w3 = c->leaf;
    climb(c, &a, c->leaf, hp, auth, node);
    // this tree's root again, from nothing: the next key signs it only when both agree. The top tree's root
    // is the public key's.
    if (c->layer2 == c->d - 1) {
        cpy(chk, c->pk_root, N);
    } else {
        xmss_node(c, &b, 0, hp, chk);
    }
    if (!same(node, chk, N)) {
        goto bad;
    }
    cpy(c->root, node, N);
    cpy(c->root2, chk, N);
    c->leaf = c->tree_lo & ((1u << c->hp) - 1);
    c->tree_lo = (c->tree_lo >> c->hp) | (c->tree_hi << (32 - c->hp));
    c->tree_hi >>= c->hp;
    c->layer++;
    c->leaf2 = c->t2_lo & ((1u << c->hp) - 1);
    c->t2_lo = (c->t2_lo >> c->hp) | (c->t2_hi << (32 - c->hp));
    c->t2_hi >>= c->hp;
    c->layer2++;
    int left = c->d - c->layer;
    if (!sound(c)) {
        goto bad;
    }
    if (left == 0) {
        slh_wipe(c);                    // the last layer: the secret is not needed any more (N5)
    } else {
        scrub();
    }
    return left;
bad:
    wipe(out, room);
    slh_wipe(c);
    return -1;
}

// ---- checking a whole signature, the way a verifier does (FIPS 205 slh_verify) ----
// For the wedgie: the signature is kept until all of it is made, then read back through these, and only then
// sent. Nothing secret: the state holds the public key alone. Its own state (never the signing one): the same
// struct, the fields it needs.
//   slh_vbegin: R and the message. Then every FORS tree (slh_vfors), then every layer (slh_vlayer), in order,
//   each from the bytes of the signature. The last layer says if the top root is the public key's.
static void slh_vbegin(slh_t *c, int set, const uint8_t *pk_seed, const uint8_t *pk_root, const uint8_t *msg,
    size_t msglen, const uint8_t *r) {
    sha_t s;
    uint8_t zero[N], inner[32], dig[64], ctr[4] = { 0, 0, 0, 0 };
    wipe(zero, N);
    wipe(c, sizeof(*c));
    set_up(c, set, zero, pk_seed);
    size_t mdlen = (c->k * c->a + 7) / 8;
    size_t tbits = (size_t)c->hp * (c->d - 1), tlen = (tbits + 7) / 8, llen = (c->hp + 7) / 8;
    sha_init(&s);
    sha_update(&s, r, N);
    sha_update(&s, pk_seed, N);
    sha_update(&s, pk_root, N);
    sha_update(&s, msg, msglen);
    sha_final(&s, inner, 32);
    for (int b = 0; b < 2; b++) {
        ctr[3] = (uint8_t)b;
        sha_init(&s);
        sha_update(&s, r, N);
        sha_update(&s, pk_seed, N);
        sha_update(&s, inner, 32);
        sha_update(&s, ctr, 4);
        sha_final(&s, dig + 32 * b, 32);
    }
    uint32_t hi = 0, lo = 0, leaf = 0;
    for (size_t i = 0; i < tlen; i++) {
        hi = (hi << 8) | (lo >> 24);
        lo = (lo << 8) | dig[mdlen + i];
    }
    if (tbits < 64) {
        hi &= (1u << (tbits - 32)) - 1;
    }
    for (size_t i = 0; i < llen; i++) {
        leaf = (leaf << 8) | dig[mdlen + tlen + i];
    }
    leaf &= (1u << c->hp) - 1;
    cpy(c->md, dig, mdlen);
    c->tree_hi = hi; c->tree_lo = lo; c->leaf = leaf;
    cpy(c->pk_root, pk_root, N);
    c->layer = 0;
    c->fors = 0;
    adrs_t pk = { 0 };
    pk.tree_hi = hi; pk.tree_lo = lo;
    set_type(&pk, FORS_ROOTS);
    pk.w1 = leaf;
    tl_begin(c, &pk, &c->roots);
}

// FORS tree i of the signature: its secret and path, (a + 1) x 16 bytes at p. 0: out of order.
static int slh_vfors(slh_t *c, uint32_t i, const uint8_t *p, size_t len) {
    if (c->set > 1 || c->fors >= SETS[c->set][3] || i != c->fors || len != (size_t)(SETS[c->set][2] + 1) * N) {
        return 0;
    }
    const uint32_t ht = SETS[c->set][2];
    adrs_t a = { 0 };
    uint8_t node[N];
    uint32_t idx = 0;
    for (uint32_t bit = i * ht; bit < (i + 1) * ht; bit++) {
        idx = (idx << 1) | ((c->md[bit >> 3] >> (7 - (bit & 7))) & 1);
    }
    a.tree_hi = c->tree_hi; a.tree_lo = c->tree_lo;
    set_type(&a, FORS_TREE);
    a.w1 = c->leaf;
    a.w3 = (i << ht) + idx;
    thash(c, &a, p, N, node);
    climb(c, &a, idx, ht, p + N, node);
    sha_update(&c->roots, node, N);
    c->fors = (uint8_t)(i + 1);
    if (c->fors == SETS[c->set][3]) {
        sha_final(&c->roots, c->root, N);
    }
    return 1;
}

// The next layer of the signature: (35 + hp) x 16 bytes at p. Layers left; after the last, 0 when the top root
// is the public key's and -1 when it is not (or anything was out of order): the signature is not good.
static int slh_vlayer(slh_t *c, const uint8_t *p, size_t len) {
    if (c->set > 1 || c->fors != SETS[c->set][3] || c->layer >= SETS[c->set][1] || len != (size_t)(WLEN + SETS[c->set][0]) * N) {
        return -1;
    }
    const uint32_t hp = SETS[c->set][0];
    adrs_t a = { 0 };
    uint8_t node[N];
    a.layer = c->layer; a.tree_hi = c->tree_hi; a.tree_lo = c->tree_lo;
    wots_open(c, &a, c->leaf, c->root, p, node);
    set_type(&a, TREE);
    a.w3 = c->leaf;
    climb(c, &a, c->leaf, hp, p + WLEN * N, node);
    cpy(c->root, node, N);
    c->leaf = c->tree_lo & ((1u << hp) - 1);
    c->tree_lo = (c->tree_lo >> hp) | (c->tree_hi << (32 - hp));
    c->tree_hi >>= hp;
    c->layer++;
    int left = SETS[c->set][1] - c->layer;
    if (left == 0) {
        int ok = same(c->root, c->pk_root, N);
        wipe(c, sizeof(*c));
        c->fors = NONE; c->layer = NONE; c->fors2 = NONE; c->layer2 = NONE;
        return ok ? 0 : -1;
    }
    return left;
}

#ifdef SLH_HOST
// slh_host <set 0|1> <sk_seed> <sk_prf> <pk_seed> <msg>   (hex). Prints the root, then the signature.
#include <stdio.h>
#include <stdlib.h>
static size_t unhex(const char *h, uint8_t *out) {
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(h + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    return n;
}
static void hex(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        printf("%02x", p[i]);
    }
}
int main(int argc, char **argv) {
    if (argc != 6) {
        return 2;
    }
    slh_t c;
    int set = atoi(argv[1]);
    if (set != 0 && set != 1) {
        return 2;
    }
    uint8_t sk_seed[64], sk_prf[64], pk_seed[64], root[N], msg[4096], part[4096];
    static uint8_t sig[50000];
    size_t at = 0, len;
    unhex(argv[2], sk_seed); unhex(argv[3], sk_prf); unhex(argv[4], pk_seed);
    size_t msglen = unhex(argv[5], msg);
    slh_root(&c, set, sk_seed, pk_seed, root);
    hex(root, N); printf("\n");
    {                                   // a root that is not the seeds': refused, nothing started
        uint8_t other[N], none[N];
        cpy(other, root, N);
        other[3] ^= 0x10;
        if (slh_begin(&c, set, sk_seed, sk_prf, pk_seed, other, msg, msglen, none) || c.fors != NONE) {
            return 5;
        }
    }
#ifdef SLH_FAULT
    // SLH_FAULT_AT=n SLH_FAULT_BIT=b: flip bit b of the n'th hash from here on.
    // SLH_FLIP=step:offset:bit: flip a bit of the state itself before step `step` (0: the first FORS tree).
    fault_n = 0;
    fault_at = getenv("SLH_FAULT_AT") ? strtoul(getenv("SLH_FAULT_AT"), 0, 10) : 0;
    fault_bit = getenv("SLH_FAULT_BIT") ? (unsigned)atoi(getenv("SLH_FAULT_BIT")) : 0;
    int fstep = -1; unsigned foff = 0, fbit = 0;
    if (getenv("SLH_FLIP")) {
        sscanf(getenv("SLH_FLIP"), "%d:%u:%u", &fstep, &foff, &fbit);
    }
    // SLH_FLIPH=n:offset:bit: flip a bit of the state as the n'th hash ends (in the middle of a step).
    fault_state = (uint8_t *)&c; fault_state_len = sizeof(c);
    if (getenv("SLH_FLIPH")) {
        sscanf(getenv("SLH_FLIPH"), "%lu:%u:%u", &flip_at, &flip_off, &flip_bit);
    }
    int step = 0;
#define FLIP() do { if (step++ == fstep) ((uint8_t *)&c)[foff % sizeof(c)] ^= (uint8_t)(1u << (fbit & 7)); } while (0)
#else
#define FLIP()
#endif
    // Nothing is printed until the whole signature is made: a fault found on the way prints none of it.
    if (!slh_begin(&c, set, sk_seed, sk_prf, pk_seed, root, msg, msglen, sig)) {
#ifdef SLH_FAULT
        goto fault;                     // a fault while it worked the root out again: refused, nothing made
#endif
        return 5;
    }
    at = N;
    uint32_t k = c.k, hp = c.hp;
    for (uint32_t i = 0; i < k; i++) {
        FLIP();
        len = slh_fors(&c, i, part, sizeof(part));
        if (!len) {
            goto fault;
        }
        cpy(sig + at, part, len); at += len;
    }
    int left;
    do {
        FLIP();
        left = slh_layer(&c, part, sizeof(part));
        if (left < 0) {
            goto fault;
        }
        cpy(sig + at, part, (WLEN + hp) * N); at += (WLEN + hp) * N;
    } while (left);
#ifdef SLH_FAULT
    unsigned long took = fault_n;
    fault_at = 0; flip_at = 0;          // the faults are for the signing: the check below runs clean
#endif
    {                                   // read back as a verifier reads it, as the wedgie does before it sends:
        static slh_t v;                 // the signature checks, and the same one with a bit flipped does not
        for (int pass = 0; pass < 2; pass++) {
            size_t fl = (WLEN + hp) * N, tl = (size_t)(SETS[set][2] + 1) * N, o = N;
            int r = 1;
            if (pass) {
                sig[at / 2] ^= 4;
            }
            slh_vbegin(&v, set, pk_seed, root, msg, msglen, sig);
            for (uint32_t i = 0; i < k; i++, o += tl) {
                if (!slh_vfors(&v, i, sig + o, tl)) {
                    return 6;
                }
            }
            while (r > 0) {
                r = slh_vlayer(&v, sig + o, fl);
                o += fl;
            }
            if (pass) {
                sig[at / 2] ^= 4;
            }
            if (o != at || (r == 0) != (pass == 0)) {
#ifdef SLH_FAULT
                if (pass == 0) {        // A faulted run: no step's check found it, this one did.
                    return 7;           // The wedgie sends none of it. The steps should have found it.
                }
#endif
                return 6;
            }
        }
    }
    hex(sig, at);
    printf("\n");
#ifdef SLH_FAULT
    fprintf(stderr, "%lu\n", took);         // how many hashes it took
#endif
    for (size_t i = 0; i < sizeof(c); i++) {    // the last layer wiped the state
        size_t o = i;
        if (((uint8_t *)&c)[i] && o != (size_t)((uint8_t *)&c.fors - (uint8_t *)&c) && o != (size_t)((uint8_t *)&c.layer - (uint8_t *)&c)
            && o != (size_t)((uint8_t *)&c.fors2 - (uint8_t *)&c) && o != (size_t)((uint8_t *)&c.layer2 - (uint8_t *)&c)) {
            return 3;                   // the wipe left something
        }
    }
    return 0;
fault:                                  // a fault was found. The parts made before it left the wedgie already:
#ifdef SLH_FAULT                        // the test checks each is what an unfaulted run makes
    printf("partial ");
    hex(sig, at);
    printf("\n");
#endif
    return 4;
}
#else
static void *buf(mp_obj_t o, size_t min, mp_uint_t flags) {
    mp_buffer_info_t b;
    mp_get_buffer_raise(o, &b, flags);
    if (b.len < min) {
        mp_raise_ValueError(MP_ERROR_TEXT("too short"));
    }
    return b.buf;
}
#define STATE(o) ((slh_t *)buf(o, sizeof(slh_t), MP_BUFFER_RW))

// size(): how big the state buffer must be.
static mp_obj_t py_size(void) {
    return mp_obj_new_int(sizeof(slh_t));
}
static MP_DEFINE_CONST_FUN_OBJ_0(size_obj, py_size);

// root(state, set, sk_seed, pk_seed, out16): the public key's root. set: 0 = 128s, 1 = 128f.
static int which(mp_obj_t o) {
    mp_int_t set = mp_obj_get_int(o);
    if (set != 0 && set != 1) {         // never a set read from the low bit of some other number
        mp_raise_ValueError(MP_ERROR_TEXT("set"));
    }
    return (int)set;
}
static mp_obj_t py_root(size_t n, const mp_obj_t *a) {
    slh_root(STATE(a[0]), which(a[1]), buf(a[2], N, MP_BUFFER_READ), buf(a[3], N, MP_BUFFER_READ),
        buf(a[4], N, MP_BUFFER_WRITE));
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(root_obj, 5, 5, py_root);

// begin(state, set, sk_seed, sk_prf, pk_seed, pk_root, msg, out16): start a signature; out gets R.
static mp_obj_t py_begin(size_t n, const mp_obj_t *a) {
    mp_buffer_info_t m;
    mp_get_buffer_raise(a[6], &m, MP_BUFFER_READ);
    if (!slh_begin(STATE(a[0]), which(a[1]), buf(a[2], N, MP_BUFFER_READ), buf(a[3], N, MP_BUFFER_READ),
        buf(a[4], N, MP_BUFFER_READ), buf(a[5], N, MP_BUFFER_READ), m.buf, m.len, buf(a[7], N, MP_BUFFER_WRITE))) {
        mp_raise_ValueError(MP_ERROR_TEXT("not this key"));
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(begin_obj, 8, 8, py_begin);

// begin_hash(state, sk_seed, sk_prf, pk_seed, pk_root, hash32, out16[, test]): start the one kind of signature the
// Safe's owner contract takes: set 128f, over 00 00 || a 32-byte hash (FIPS 205's pure form, empty context).
// What PQ Safe Signer calls: the prefix and the length are not left to Python (review 12-01, N4).
// The one message a Safe's owner contract takes: 00 00 || the hash (FIPS 205's pure form, no context). With
// test: 00 04 "test" || the hash, the pure form with the context "test", which no contract asks for: a new
// key signs it once, and the signature is checked, before the key is saved.
static size_t wrapped(mp_obj_t hash, int test, uint8_t *msg) {
    mp_buffer_info_t m;
    size_t at = 2;
    mp_get_buffer_raise(hash, &m, MP_BUFFER_READ);
    if (m.len != 32) {
        mp_raise_ValueError(MP_ERROR_TEXT("not a 32-byte hash"));
    }
    msg[0] = 0; msg[1] = 0;
    if (test) {
        msg[1] = 4; msg[2] = 't'; msg[3] = 'e'; msg[4] = 's'; msg[5] = 't';
        at = 6;
    }
    cpy(msg + at, m.buf, 32);
    return at + 32;
}
static mp_obj_t py_begin_hash(size_t n, const mp_obj_t *a) {
    uint8_t msg[38];
    size_t len = wrapped(a[5], n > 7 && mp_obj_is_true(a[7]), msg);
    if (!slh_begin(STATE(a[0]), 1, buf(a[1], N, MP_BUFFER_READ), buf(a[2], N, MP_BUFFER_READ),
        buf(a[3], N, MP_BUFFER_READ), buf(a[4], N, MP_BUFFER_READ), msg, len, buf(a[6], N, MP_BUFFER_WRITE))) {
        mp_raise_ValueError(MP_ERROR_TEXT("not this key"));
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(begin_hash_obj, 7, 8, py_begin_hash);

// The whole signature read back, the way a verifier reads it, before any byte of it is sent:
//   check_hash(state, pk_seed, pk_root, hash32, r16[, test]), then check(state, part) for each part in the order
//   it was made (33 FORS trees, 22 layers). check returns how many parts are left; 0 after the last: it is good.
//   ValueError "fault": it is not a signature of that hash by that key. The state is the checker's own.
static mp_obj_t py_check_hash(size_t n, const mp_obj_t *a) {
    uint8_t msg[38];
    size_t len = wrapped(a[3], n > 5 && mp_obj_is_true(a[5]), msg);
    slh_vbegin(STATE(a[0]), 1, buf(a[1], N, MP_BUFFER_READ), buf(a[2], N, MP_BUFFER_READ), msg, len,
        buf(a[4], N, MP_BUFFER_READ));
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(check_hash_obj, 5, 6, py_check_hash);

static mp_obj_t py_check(mp_obj_t st, mp_obj_t part) {
    slh_t *c = STATE(st);
    mp_buffer_info_t p;
    mp_get_buffer_raise(part, &p, MP_BUFFER_READ);
    int left = -1;
    if (c->set <= 1 && c->fors < SETS[c->set][3]) {
        if (slh_vfors(c, c->fors, p.buf, p.len)) {
            left = SETS[c->set][3] - c->fors + SETS[c->set][1];
        }
    } else {
        left = slh_vlayer(c, p.buf, p.len);
    }
    if (left < 0) {
        wipe(c, sizeof(*c));
        c->fors = NONE; c->layer = NONE; c->fors2 = NONE; c->layer2 = NONE;
        mp_raise_ValueError(MP_ERROR_TEXT("fault"));
    }
    return mp_obj_new_int(left);
}
static MP_DEFINE_CONST_FUN_OBJ_2(check_obj, py_check);

// fors(state, i, out): FORS tree i (0..k-1, in order) into out. Returns its length, (a + 1) x 16.
static mp_obj_t py_fors(mp_obj_t st, mp_obj_t i, mp_obj_t out) {
    slh_t *c = STATE(st);
    uint32_t n = mp_obj_get_int(i);
    if (c->fors == NONE || n != c->fors || n >= c->k) {      // in order, once each
        mp_raise_ValueError(MP_ERROR_TEXT("out of order"));
    }
    mp_buffer_info_t o;
    mp_get_buffer_raise(out, &o, MP_BUFFER_WRITE);
    size_t len = slh_fors(c, n, o.buf, o.len);
    if (!len) {                         // the state is wiped: this signature is over, nothing of it may be sent
        mp_raise_ValueError(MP_ERROR_TEXT("fault"));
    }
    return mp_obj_new_int(len);
}
static MP_DEFINE_CONST_FUN_OBJ_3(fors_obj, py_fors);

// layer(state, out): the next layer into out. Returns how many layers are left.
static mp_obj_t py_layer(mp_obj_t st, mp_obj_t out) {
    slh_t *c = STATE(st);
    if (c->fors != c->k || c->layer >= c->d) {      // after every FORS tree, d times
        mp_raise_ValueError(MP_ERROR_TEXT("out of order"));
    }
    mp_buffer_info_t o;
    mp_get_buffer_raise(out, &o, MP_BUFFER_WRITE);
    int left = slh_layer(c, o.buf, o.len);
    if (left < 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("fault"));
    }
    return mp_obj_new_int(left);
}
static MP_DEFINE_CONST_FUN_OBJ_2(layer_obj, py_layer);

// wipe(state): zero the state and the stack the steps used. Call it when a signature ends, however it ends.
static mp_obj_t py_wipe(mp_obj_t st) {
    slh_wipe(STATE(st));
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_1(wipe_obj, py_wipe);

mp_obj_t mpy_init(mp_obj_fun_bc_t *self, size_t n_args, size_t n_kw, mp_obj_t *args) {
    MP_DYNRUNTIME_INIT_ENTRY
    mp_store_global(MP_QSTR_size, MP_OBJ_FROM_PTR(&size_obj));
    mp_store_global(MP_QSTR_root, MP_OBJ_FROM_PTR(&root_obj));
    mp_store_global(MP_QSTR_begin, MP_OBJ_FROM_PTR(&begin_obj));
    mp_store_global(MP_QSTR_begin_hash, MP_OBJ_FROM_PTR(&begin_hash_obj));
    mp_store_global(MP_QSTR_fors, MP_OBJ_FROM_PTR(&fors_obj));
    mp_store_global(MP_QSTR_layer, MP_OBJ_FROM_PTR(&layer_obj));
    mp_store_global(MP_QSTR_check_hash, MP_OBJ_FROM_PTR(&check_hash_obj));
    mp_store_global(MP_QSTR_check, MP_OBJ_FROM_PTR(&check_obj));
    mp_store_global(MP_QSTR_wipe, MP_OBJ_FROM_PTR(&wipe_obj));
    MP_DYNRUNTIME_INIT_EXIT
}
#endif

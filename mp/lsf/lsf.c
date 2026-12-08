// leanSphincs-f over keccak256: the signer, for a wedgie (RP2040, MicroPython native module) and for a host test.
// The scheme, its bytes and its verifier are nconsigny/SPHINCS-'s (docs/leanSphincs-f-keccak.md and
// docs/leanSphincs-S-keccak.md there, at 61b63f1). Nothing here changes them: a signature made here is the
// signature their signers make for the same seed, kept subtree and message, byte for byte.
//
// A wedgie keeps a "Light" key: a subtree of 2^13 one-time keys, and that subtree's 1,024 level-3 nodes in a
// file (16 KB). A signature is made in steps so the screen can show progress, held whole in the state, and
// checked the way the contract checks it before any of it is given out.
//
// Host build:  cc -O2 -DLSF_HOST -o lsfhost lsf.c
#include <stdint.h>
#include <stddef.h>

#define N 16
#define H 26            // tree height
#define K 20            // FORS trees
#define A 9             // FORS tree height
#define V 64            // WOTS chains
#define TSUM 122        // WOTS+C target sum
#define SIGLEN 4660
#define OFF_C 3216
#define OFF_W 3220
#define OFF_P 4244
enum { T_PRF = 0, T_CHAIN = 1, T_LEAF = 2, T_NODE = 3, T_ENC = 4, T_PARAM = 5, T_RAND = 7, T_FPRF = 8, T_FLEAF = 9,
       T_FNODE = 10, T_MSG = 12, T_SURR = 13 };

static void cpy(uint8_t *d, const uint8_t *s, size_t n) { while (n--) *d++ = *s++; }
static void zero(void *p, size_t n) { volatile uint8_t *v = (volatile uint8_t *)p; while (n--) *v++ = 0; }
static int same(const uint8_t *a, const uint8_t *b, size_t n) { uint8_t r = 0; while (n--) r |= *a++ ^ *b++; return r == 0; }

// ---- Keccak-256 (Ethereum's: 0x01 padding). A little-endian CPU. ----
static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL, 0x000000000000808bULL,
    0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL, 0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL };
#define ROL(x, n) (((x) << (n)) | ((x) >> (64 - (n))))
#ifdef LSF_HOST
static unsigned long perms;
#endif
#include "lsf_round.h"          // f1600(uint64_t *s): 24 rounds, unrolled (tools/gen_round.py)

typedef struct { uint64_t s[25]; unsigned at; } kec_t;
static void k_init(kec_t *k) { for (int i = 0; i < 25; i++) k->s[i] = 0; k->at = 0; }
static void k_add(kec_t *k, const uint8_t *in, size_t n) {
    uint8_t *b = (uint8_t *)k->s;
    while (n--) {
        b[k->at++] ^= *in++;
        if (k->at == 136) { f1600(k->s); k->at = 0; }
    }
}
static void k_end(kec_t *k, uint8_t *out32) {
    uint8_t *b = (uint8_t *)k->s;
    b[k->at] ^= 0x01; b[135] ^= 0x80;
    f1600(k->s);
    cpy(out32, b, 32);
}

// The start of every hash: P || address(t, step, hi, lo), 32 bytes.
static void k_head(kec_t *k, const uint8_t *P, unsigned t, unsigned step, uint32_t hi, uint32_t lo) {
    uint8_t h[32];
    cpy(h, P, N);
    h[16] = (uint8_t)lo; h[17] = (uint8_t)(lo >> 8); h[18] = (uint8_t)(lo >> 16); h[19] = (uint8_t)(lo >> 24);
    h[20] = (uint8_t)hi; h[21] = (uint8_t)(hi >> 8); h[22] = (uint8_t)(hi >> 16);
    h[23] = (uint8_t)(t | (step << 5));
    for (int i = 24; i < 32; i++) h[i] = 0;
    k_init(k);
    k_add(k, h, 32);
}
// keccak256(P || address || pay): all 32 bytes into out.
static void th(const uint8_t *P, unsigned t, unsigned step, uint32_t hi, uint32_t lo, const uint8_t *pay, size_t n,
               uint8_t *out32) {
    kec_t k;
    k_head(&k, P, t, step, hi, lo);
    k_add(&k, pay, n);
    k_end(&k, out32);
}
// The same, 16 bytes out, in place allowed.
static void th16(const uint8_t *P, unsigned t, unsigned step, uint32_t hi, uint32_t lo, const uint8_t *pay, size_t n,
                 uint8_t *out16) {
    uint8_t d[32];
    th(P, t, step, hi, lo, pay, n, d);
    cpy(out16, d, N);
    zero(d, sizeof(d));
}

// ---- Keys ----
// P = Th(0^16, address(PARAMETER), S)
static void lsf_param(const uint8_t *S, uint8_t *P) {
    uint8_t z[N] = {0};
    th16(z, T_PARAM, 0, 0, 0, S, 32, P);
}
// Where the kept subtree of height b sits: the low (26 - b) bits of P's first 8 bytes, little endian.
static uint32_t lsf_s(const uint8_t *P, unsigned b) {
    uint32_t lo = (uint32_t)P[0] | ((uint32_t)P[1] << 8) | ((uint32_t)P[2] << 16) | ((uint32_t)P[3] << 24);
    return b < H ? lo & (((uint32_t)1 << (H - b)) - 1) : 0;
}
// The 64 secrets of the one-time key at leaf e, 16 bytes each, into sk (1024 bytes).
static void wots_secrets(const uint8_t *P, const uint8_t *S, uint32_t e, uint8_t *sk) {
    for (unsigned t = 0; t < V / 2; t++) th(P, T_PRF, 0, t, e, S, 32, sk + 32 * t);
}
// One step of chain i, onto position `to` (1..3), in place.
static void chain_step(const uint8_t *P, uint32_t e, unsigned i, unsigned to, uint8_t *x) {
    th16(P, T_CHAIN, to - 1, i, e, x, N, x);
}
// The leaf (the one-time public key's hash) at e: every chain walked to its end.
static void wots_leaf(const uint8_t *P, const uint8_t *S, uint32_t e, uint8_t *out) {
    uint8_t sk[V * N];
    wots_secrets(P, S, e, sk);
    for (unsigned i = 0; i < V; i++) {
        for (unsigned to = 1; to <= 3; to++) chain_step(P, e, i, to, sk + N * i);
    }
    th16(P, T_LEAF, 0, 0, e, sk, sizeof(sk), out);
    zero(sk, sizeof(sk));
}
static void xmss_node(const uint8_t *P, unsigned level, uint32_t j, const uint8_t *l, const uint8_t *r, uint8_t *out) {
    uint8_t lr[2 * N];
    cpy(lr, l, N); cpy(lr + N, r, N);
    th16(P, T_NODE, 0, level, j, lr, sizeof(lr), out);
}
static void surrogate(const uint8_t *P, const uint8_t *S, unsigned level, uint8_t *out) {
    th16(P, T_SURR, 0, level, 0, S, 32, out);
}
// The root of the 2^n leaves that start at leaf `first` (a multiple of 2^n): the node at level n. With path
// set, also the siblings of leaf first + local, levels 0..n-1, 16 bytes each.
static void block(const uint8_t *P, const uint8_t *S, uint32_t first, unsigned n, uint32_t local, uint8_t *path,
                  uint8_t *root) {
    uint8_t st[H][N], node[N];
    for (uint32_t j = 0; j < ((uint32_t)1 << n); j++) {
        unsigned level = 0;
        wots_leaf(P, S, first + j, node);
        if (path && j == (local ^ 1)) cpy(path, node, N);
        while (level < n && ((j >> level) & 1)) {
            xmss_node(P, level + 1, (first + j) >> (level + 1), st[level], node, node);
            level++;
            if (path && level < n && (j >> level) == ((local >> level) ^ 1)) cpy(path + N * level, node, N);
        }
        if (level < n) cpy(st[level], node, N);
    }
    cpy(root, node, N);
}

// ---- The message digest ----
// D = keccak256(P || address(MSG) || m || rho). idx: the leaf. u: the K FORS leaves.
static void digest(const uint8_t *P, const uint8_t *m, const uint8_t *rho, uint32_t *idx, uint16_t *u) {
    uint8_t in[48], d[32];
    uint64_t w[4];
    cpy(in, m, 32); cpy(in + 32, rho, N);
    th(P, T_MSG, 0, 0, 0, in, sizeof(in), d);
    for (int i = 0; i < 4; i++) {
        w[i] = 0;
        for (int j = 7; j >= 0; j--) w[i] = (w[i] << 8) | d[8 * i + j];
    }
    *idx = (uint32_t)(w[3] & (((uint32_t)1 << H) - 1));
    if (u) for (unsigned k = 0; k < K; k++) u[k] = (uint16_t)((w[k / 7] >> (A * (k % 7))) & 0x1ff);
}

// ---- FORS ----
static uint32_t pos(unsigned kappa, unsigned level, uint32_t j) { return kappa + 32 * level + 512 * j; }
// Tree kappa of instance idx, opened at leaf u: its secret and 9 path nodes into out (160 bytes), its two
// level-8 nodes into tops (32 bytes).
static void fors_tree(const uint8_t *P, const uint8_t *S, uint32_t idx, unsigned kappa, unsigned u, uint8_t *out,
                      uint8_t *tops) {
    uint8_t st[A][N], pair[32], node[N], lr[2 * N];
    for (uint32_t j = 0; j < ((uint32_t)1 << A); j++) {
        unsigned level = 0;
        if (!(j & 1)) th(P, T_FPRF, 0, pos(kappa, 0, j >> 1), idx, S, 32, pair);
        if (j == u) cpy(out, pair + N * (j & 1), N);
        th16(P, T_FLEAF, 0, pos(kappa, 0, j), idx, pair + N * (j & 1), N, node);
        if (j == (u ^ 1)) cpy(out + N, node, N);
        while (level < A - 1 && ((j >> level) & 1)) {
            cpy(lr, st[level], N); cpy(lr + N, node, N);
            level++;
            th16(P, T_FNODE, 0, pos(kappa, level, j >> level), idx, lr, sizeof(lr), node);
            if ((j >> level) == (((uint32_t)u >> level) ^ 1)) cpy(out + N * (1 + level), node, N);
        }
        if (level == A - 1) cpy(tops + N * (j >> level), node, N);
        else cpy(st[level], node, N);
    }
    zero(pair, sizeof(pair));
}

// ---- WOTS+C ----
// The codeword of d (16 bytes): x[i] = bits 2i, 2i+1 of d read as a little-endian number. Returns its sum.
static unsigned codeword(const uint8_t *d, uint8_t *x) {
    unsigned sum = 0;
    for (unsigned i = 0; i < V; i++) {
        unsigned v = (d[i >> 2] >> (2 * (i & 3))) & 3;
        if (x) x[i] = (uint8_t)v;
        sum += v;
    }
    return sum;
}
// d = Th(P, address(ENC, e), tops || LE32(c))
static void enc_start(kec_t *k, const uint8_t *P, uint32_t e, const uint8_t *tops) {
    k_head(k, P, T_ENC, 0, 0, e);
    k_add(k, tops, 2 * K * N);
}
static void enc_try(const kec_t *base, uint32_t c, uint8_t *d16) {
    kec_t k = *base;
    uint8_t cb[4] = { (uint8_t)c, (uint8_t)(c >> 8), (uint8_t)(c >> 16), (uint8_t)(c >> 24) }, d[32];
    k_add(&k, cb, 4);
    k_end(&k, d);
    cpy(d16, d, N);
}

// ---- Checking a signature, as the contract does. 1: good. ----
static int lsf_verify(const uint8_t *P, const uint8_t *root, const uint8_t *m, const uint8_t *sig) {
    uint32_t idx, c;
    uint16_t u[K];
    uint8_t tops[2 * K * N], node[N], lr[2 * N], x[V], d[N], ends[V * N];
    kec_t k;
    digest(P, m, sig, &idx, u);
    for (unsigned kap = 0; kap < K; kap++) {
        const uint8_t *p = sig + 16 + 160 * kap;
        th16(P, T_FLEAF, 0, pos(kap, 0, u[kap]), idx, p, N, node);
        for (unsigned l = 0; l < A - 1; l++) {
            if ((u[kap] >> l) & 1) { cpy(lr, p + N * (1 + l), N); cpy(lr + N, node, N); }
            else { cpy(lr, node, N); cpy(lr + N, p + N * (1 + l), N); }
            th16(P, T_FNODE, 0, pos(kap, l + 1, u[kap] >> (l + 1)), idx, lr, sizeof(lr), node);
        }
        if ((u[kap] >> (A - 1)) & 1) { cpy(tops + 32 * kap, p + N * A, N); cpy(tops + 32 * kap + N, node, N); }
        else { cpy(tops + 32 * kap, node, N); cpy(tops + 32 * kap + N, p + N * A, N); }
    }
    c = (uint32_t)sig[OFF_C] | ((uint32_t)sig[OFF_C + 1] << 8) | ((uint32_t)sig[OFF_C + 2] << 16) | ((uint32_t)sig[OFF_C + 3] << 24);
    enc_start(&k, P, idx, tops);
    enc_try(&k, c, d);
    if (codeword(d, x) != TSUM) return 0;
    for (unsigned i = 0; i < V; i++) {
        cpy(ends + N * i, sig + OFF_W + N * i, N);
        for (unsigned to = x[i] + 1; to <= 3; to++) chain_step(P, idx, i, to, ends + N * i);
    }
    th16(P, T_LEAF, 0, 0, idx, ends, sizeof(ends), node);
    for (unsigned l = 0; l < H; l++) {
        const uint8_t *sib = sig + OFF_P + N * l;
        if ((idx >> l) & 1) xmss_node(P, l + 1, idx >> (l + 1), sib, node, node);
        else xmss_node(P, l + 1, idx >> (l + 1), node, sib, node);
    }
    return same(node, root, N);
}

// ---- Signing, in steps ----
#define KEPT 13         // the kept subtree's height (the Light tier)
#define CL 3            // the level whose nodes are kept in the file: 2^(KEPT - CL) = 1,024 of them
enum { ST_NONE = 0, ST_GRIND, ST_FORS, ST_WOTS, ST_BLOCK, ST_FEED, ST_DONE };
typedef struct {
    uint8_t stage, fors;            // which step is next; the next FORS tree
    uint8_t S[32], P[N], root[N], m[32];
    uint8_t r0[N];                  // the randomizer's start
    uint32_t tries;                 // randomizers tried so far
    uint32_t s, idx, fed;           // the subtree; the leaf; cached nodes taken so far
    uint16_t u[K];
    uint8_t tops[2 * K * N];
    uint8_t mine[N];                // this leaf's level-3 node, worked out from the seed
    uint8_t st[KEPT - CL + 1][N];   // the fold over the cached nodes
    uint8_t sig[SIGLEN];
} lsf_t;

static void lsf_wipe(lsf_t *c) { zero(c, sizeof(*c)); }

// Start a signature of m (32 bytes) under seed S. P and root: the public key (as kept in the file).
static void lsf_begin(lsf_t *c, const uint8_t *S, const uint8_t *P, const uint8_t *root, const uint8_t *m) {
    uint8_t in[64];
    lsf_wipe(c);
    cpy(c->S, S, 32); cpy(c->P, P, N); cpy(c->root, root, N); cpy(c->m, m, 32);
    c->s = lsf_s(P, KEPT);
    cpy(in, S, 32); cpy(in + 32, m, 32);
    th16(P, T_RAND, 0, 0, 0, in, sizeof(in), c->r0);
    zero(in, sizeof(in));
    c->stage = ST_GRIND;
}
// Try up to n randomizers (R_0 + i, a 128-bit little-endian count) for one whose leaf is in the kept subtree.
// 1: found, and the FORS trees are next. 0: call again.
static int lsf_grind(lsf_t *c, uint32_t n) {
    if (c->stage != ST_GRIND) return -1;
    while (n--) {
        uint8_t rho[N];
        uint32_t carry = c->tries, idx;
        for (int i = 0; i < N; i++) {           // rho = r0 + tries
            uint32_t v = c->r0[i] + (carry & 0xff);
            rho[i] = (uint8_t)v;
            carry = (carry >> 8) + (v >> 8);
        }
        digest(c->P, c->m, rho, &idx, 0);
        if ((idx >> KEPT) == c->s) {
            cpy(c->sig, rho, N);
            digest(c->P, c->m, rho, &c->idx, c->u);
            c->fors = 0;
            c->stage = ST_FORS;
            return 1;
        }
        c->tries++;
    }
    return 0;
}
// The next FORS tree. Returns how many are left.
static int lsf_fors(lsf_t *c) {
    if (c->stage != ST_FORS || c->fors >= K) return -1;
    fors_tree(c->P, c->S, c->idx, c->fors, c->u[c->fors], c->sig + 16 + 160 * c->fors, c->tops + 32 * c->fors);
    if (++c->fors == K) c->stage = ST_WOTS;
    return K - c->fors;
}
// The one-time signature of the FORS tops: the least counter whose codeword sums right, then the chains.
static int lsf_wots(lsf_t *c) {
    kec_t k;
    uint8_t d[N], x[V], sk[V * N];
    uint32_t ctr = 0;
    if (c->stage != ST_WOTS) return -1;
    enc_start(&k, c->P, c->idx, c->tops);
    for (;; ctr++) {
        enc_try(&k, ctr, d);
        if (codeword(d, x) == TSUM) break;
        if (ctr == 0xffffffffu) return -1;
    }
    c->sig[OFF_C] = (uint8_t)ctr; c->sig[OFF_C + 1] = (uint8_t)(ctr >> 8);
    c->sig[OFF_C + 2] = (uint8_t)(ctr >> 16); c->sig[OFF_C + 3] = (uint8_t)(ctr >> 24);
    wots_secrets(c->P, c->S, c->idx, sk);
    for (unsigned i = 0; i < V; i++) {
        for (unsigned to = 1; to <= x[i]; to++) chain_step(c->P, c->idx, i, to, sk + N * i);
        cpy(c->sig + OFF_W + N * i, sk + N * i, N);
    }
    zero(sk, sizeof(sk));
    c->stage = ST_BLOCK;
    return 0;
}
// The 8 leaves around this one, from the seed: the path's first 3 nodes, and this leaf's level-3 node.
static int lsf_block(lsf_t *c) {
    if (c->stage != ST_BLOCK) return -1;
    block(c->P, c->S, c->idx & ~(((uint32_t)1 << CL) - 1), CL, c->idx & (((uint32_t)1 << CL) - 1), c->sig + OFF_P, c->mine);
    c->fed = 0;
    c->stage = ST_FEED;
    return 0;
}
// The kept level-3 nodes, in order, n at a time (all 1,024 in the end): the path's nodes 3..12. This leaf's
// own node must be the one worked out from the seed. Returns how many are still to come, -1 on a mismatch.
static int lsf_feed(lsf_t *c, const uint8_t *nodes, uint32_t n) {
    uint32_t local = c->idx & (((uint32_t)1 << KEPT) - 1), total = (uint32_t)1 << (KEPT - CL);
    if (c->stage != ST_FEED || c->fed + n > total) return -1;
    for (; n--; nodes += N, c->fed++) {
        uint32_t j = c->fed;
        unsigned level = CL;
        uint8_t node[N];
        cpy(node, nodes, N);
        if (j == (local >> CL) && !same(node, c->mine, N)) { lsf_wipe(c); return -1; }
        if (j == ((local >> CL) ^ 1)) cpy(c->sig + OFF_P + N * CL, node, N);
        while (level < KEPT && ((j >> (level - CL)) & 1)) {
            level++;
            xmss_node(c->P, level, ((c->s << KEPT) >> level) + (j >> (level - CL)), c->st[level - 1 - CL], node, node);
            if (level < KEPT && (j >> (level - CL)) == ((local >> level) ^ 1)) cpy(c->sig + OFF_P + N * level, node, N);
        }
        cpy(c->st[level - CL], node, N);
    }
    if (c->fed == total) c->stage = ST_DONE;
    return (int)(total - c->fed);
}
// The rest of the path (the stand-in nodes above the kept subtree), then the whole signature checked as the
// contract checks it. 1: out (4,660 bytes) holds the signature. 0: it did not check: out is zeroed.
// Either way the state is wiped.
static int lsf_finish(lsf_t *c, uint8_t *out) {
    int ok;
    if (c->stage != ST_DONE) { lsf_wipe(c); return -1; }
    for (unsigned l = KEPT; l < H; l++) surrogate(c->P, c->S, l, c->sig + OFF_P + N * l);
    ok = lsf_verify(c->P, c->root, c->m, c->sig);
    if (ok && out == (uint8_t *)c) {            // in place: the signature to the state's start, zeros after it
        cpy(out, c->sig, SIGLEN);               // (it moves down, so an ascending copy is right)
        zero(out + SIGLEN, sizeof(*c) - SIGLEN);
        return ok;
    }
    if (ok) cpy(out, c->sig, SIGLEN);
    else zero(out, SIGLEN);
    lsf_wipe(c);
    return ok;
}

// The public key's root for a kept subtree of height b: the subtree's root folded through the stand-ins.
static void fold_up(const uint8_t *P, const uint8_t *S, unsigned b, uint32_t s, uint8_t *node) {
    for (unsigned t = 0; b + t < H; t++) {
        uint8_t sib[N];
        uint32_t j = s >> t;
        surrogate(P, S, b + t, sib);
        if (j & 1) xmss_node(P, b + t + 1, j >> 1, sib, node, node);
        else xmss_node(P, b + t + 1, j >> 1, node, sib, node);
    }
}

#ifdef LSF_HOST
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void unhex(const char *h, uint8_t *o, size_t n) {
    if (h[0] == '0' && h[1] == 'x') h += 2;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); o[i] = (uint8_t)v; }
}
static void hex(const uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); printf("\n"); }
// lsfhost kat <seed> <b> <msg>: P, root, signature, the plain way (any b, nothing kept): for their vectors.
// lsfhost dev <seed> <msg>: the wedgie's way (b = 13, the level-3 nodes kept, the steps): P, root, signature.
int main(int argc, char **argv) {
    uint8_t S[32], m[32], P[N], root[N];
    if (argc == 5 && !strcmp(argv[1], "kat")) {
        unsigned b = (unsigned)atoi(argv[3]);
        static uint8_t sig[SIGLEN], tops[2 * K * N], sk[V * N];
        uint8_t r0[N], rho[N], in[64], d[N], x[V];
        uint16_t u[K];
        uint32_t idx, s, ctr = 0;
        kec_t k;
        unhex(argv[2], S, 32); unhex(argv[4], m, 32);
        lsf_param(S, P);
        s = lsf_s(P, b);
        memcpy(in, S, 32); memcpy(in + 32, m, 32);
        th16(P, T_RAND, 0, 0, 0, in, 64, r0);
        for (uint32_t i = 0;; i++) {
            uint32_t carry = i;
            for (int q = 0; q < N; q++) { uint32_t v = r0[q] + (carry & 0xff); rho[q] = (uint8_t)v; carry = (carry >> 8) + (v >> 8); }
            digest(P, m, rho, &idx, u);
            if (b == H || (idx >> b) == s) break;
        }
        memcpy(sig, rho, N);
        for (unsigned kap = 0; kap < K; kap++) fors_tree(P, S, idx, kap, u[kap], sig + 16 + 160 * kap, tops + 32 * kap);
        enc_start(&k, P, idx, tops);
        for (;; ctr++) { enc_try(&k, ctr, d); if (codeword(d, x) == TSUM) break; }
        sig[OFF_C] = (uint8_t)ctr; sig[OFF_C + 1] = (uint8_t)(ctr >> 8); sig[OFF_C + 2] = (uint8_t)(ctr >> 16); sig[OFF_C + 3] = (uint8_t)(ctr >> 24);
        wots_secrets(P, S, idx, sk);
        for (unsigned i = 0; i < V; i++) {
            for (unsigned to = 1; to <= x[i]; to++) chain_step(P, idx, i, to, sk + N * i);
            memcpy(sig + OFF_W + N * i, sk + N * i, N);
        }
        block(P, S, s << b, b, idx - (s << b), sig + OFF_P, root);
        for (unsigned l = b; l < H; l++) surrogate(P, S, l, sig + OFF_P + N * l);
        fold_up(P, S, b, s, root);
        hex(P, N); hex(root, N); hex(sig, SIGLEN);
        fprintf(stderr, "verify %d idx %u counter %u\n", lsf_verify(P, root, m, sig), idx, ctr);
        return lsf_verify(P, root, m, sig) ? 0 : 1;
    }
    if (argc == 4 && !strcmp(argv[1], "dev")) {
        static uint8_t cache[(1 << (KEPT - CL)) * N], sig[SIGLEN];
        static lsf_t c;
        uint8_t st[KEPT][N], node[N];
        uint32_t s;
        unsigned long keyp, g0;
        int ok;
        unhex(argv[2], S, 32); unhex(argv[3], m, 32);
        lsf_param(S, P);
        s = lsf_s(P, KEPT);
        // making the key: each level-3 node from the seed, kept; folded to the subtree's root; then up
        for (uint32_t j = 0; j < (1u << (KEPT - CL)); j++) {
            unsigned level = CL;
            block(P, S, (s << KEPT) + (j << CL), CL, 0, 0, node);
            memcpy(cache + N * j, node, N);
            while (level < KEPT && ((j >> (level - CL)) & 1)) {
                level++;
                xmss_node(P, level, ((s << KEPT) >> level) + (j >> (level - CL)), st[level - 1 - CL], node, node);
            }
            if (level < KEPT) memcpy(st[level - CL], node, N);
        }
        memcpy(root, node, N);
        fold_up(P, S, KEPT, s, root);
        keyp = perms;
        lsf_begin(&c, S, P, root, m);
        while (!lsf_grind(&c, 500)) { }
        g0 = perms;
        while (lsf_fors(&c) > 0) { }
        lsf_wots(&c);
        lsf_block(&c);
        for (uint32_t j = 0; j < (1u << (KEPT - CL)); j += 64) {
            if (lsf_feed(&c, cache + N * j, 64) < 0) { fprintf(stderr, "feed\n"); return 1; }
        }
        ok = lsf_finish(&c, sig);
        if (getenv("LSF_CACHE")) { FILE *f = fopen(getenv("LSF_CACHE"), "wb"); fwrite(cache, 1, sizeof(cache), f); fclose(f); }
        hex(P, N); hex(root, N); hex(sig, SIGLEN);
        fprintf(stderr, "ok %d keygen %lu perms, grind %lu, rest %lu\n", ok, keyp, g0 - keyp, perms - g0);
        for (size_t i = 0; i < sizeof(c); i++) if (((uint8_t *)&c)[i]) { fprintf(stderr, "state not wiped\n"); return 1; }
        return ok == 1 ? 0 : 1;
    }
    fprintf(stderr, "usage: lsfhost kat <seed> <b> <msg> | dev <seed> <msg>\n");
    return 2;
}
#else
#include "py/dynruntime.h"
// What MicroPython sees. Buffers are bytes or bytearrays; a state is a bytearray of size() bytes.
static void *buf(mp_obj_t o, size_t len, int flags) {
    mp_buffer_info_t b;
    mp_get_buffer_raise(o, &b, flags);
    if (b.len < len) {
        mp_raise_ValueError(MP_ERROR_TEXT("buffer too small"));
    }
    return b.buf;
}
#define RD(o, n) ((const uint8_t *)buf(o, n, MP_BUFFER_READ))
#define WR(o, n) ((uint8_t *)buf(o, n, MP_BUFFER_WRITE))
#define STATE(o) ((lsf_t *)buf(o, sizeof(lsf_t), MP_BUFFER_WRITE))
static mp_obj_t step(int r) {
    if (r < 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("out of order"));
    }
    return mp_obj_new_int(r);
}
static mp_obj_t py_size(void) { return mp_obj_new_int(sizeof(lsf_t)); }
static MP_DEFINE_CONST_FUN_OBJ_0(size_obj, py_size);
// param(seed32, out16): P. Returns where the kept subtree sits (s).
static mp_obj_t py_param(mp_obj_t S, mp_obj_t out) {
    uint8_t *P = WR(out, N);
    lsf_param(RD(S, 32), P);
    return mp_obj_new_int(lsf_s(P, KEPT));
}
static MP_DEFINE_CONST_FUN_OBJ_2(param_obj, py_param);
// kept(P, seed32, j, out16): making the key: kept node j (0..1023), from the seed. About half a second.
static mp_obj_t py_kept(size_t n, const mp_obj_t *a) {
    const uint8_t *P = RD(a[0], N);
    mp_int_t j = mp_obj_get_int(a[2]);
    if (j < 0 || j >= (1 << (KEPT - CL))) {
        mp_raise_ValueError(MP_ERROR_TEXT("node"));
    }
    block(P, RD(a[1], 32), (lsf_s(P, KEPT) << KEPT) + ((uint32_t)j << CL), CL, 0, 0, WR(a[3], N));
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(kept_obj, 4, 4, py_kept);
// fold(P, st, j, node16): making the key: kept node j (0, 1, 2.. in order) into the fold st (a bytearray of 176
// bytes the caller keeps): the subtree's root is worked out as the nodes come, none of them held.
static mp_obj_t py_fold(size_t n, const mp_obj_t *a) {
    const uint8_t *P = RD(a[0], N);
    uint8_t (*st)[N] = (uint8_t (*)[N])buf(a[1], (KEPT - CL + 1) * N, MP_BUFFER_WRITE);
    uint32_t j = (uint32_t)mp_obj_get_int(a[2]), s = lsf_s(P, KEPT);
    unsigned level = CL;
    uint8_t node[N];
    if (j >= ((uint32_t)1 << (KEPT - CL))) {
        mp_raise_ValueError(MP_ERROR_TEXT("node"));
    }
    cpy(node, RD(a[3], N), N);
    while (level < KEPT && ((j >> (level - CL)) & 1)) {
        level++;
        xmss_node(P, level, ((s << KEPT) >> level) + (j >> (level - CL)), st[level - 1 - CL], node, node);
    }
    cpy(st[level - CL], node, N);
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(fold_obj, 4, 4, py_fold);
// top(P, seed32, st, out16): making the key: after all 1,024 nodes went into st, the public key's root.
static mp_obj_t py_top(size_t n, const mp_obj_t *a) {
    const uint8_t *P = RD(a[0], N);
    uint8_t node[N];
    cpy(node, RD(a[2], (KEPT - CL + 1) * N) + (KEPT - CL) * N, N);
    fold_up(P, RD(a[1], 32), KEPT, lsf_s(P, KEPT), node);
    cpy(WR(a[3], N), node, N);
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(top_obj, 4, 4, py_top);
// begin(state, seed32, P, root, hash32)
static mp_obj_t py_begin(size_t n, const mp_obj_t *a) {
    lsf_begin(STATE(a[0]), RD(a[1], 32), RD(a[2], N), RD(a[3], N), RD(a[4], 32));
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(begin_obj, 5, 5, py_begin);
// grind(state, tries): 1 when the randomizer is found, 0 to call again.
static mp_obj_t py_grind(mp_obj_t st, mp_obj_t n) { return step(lsf_grind(STATE(st), (uint32_t)mp_obj_get_int(n))); }
static MP_DEFINE_CONST_FUN_OBJ_2(grind_obj, py_grind);
// fors(state): the next of the 20 trees. Returns how many are left.
static mp_obj_t py_fors(mp_obj_t st) { return step(lsf_fors(STATE(st))); }
static MP_DEFINE_CONST_FUN_OBJ_1(fors_obj, py_fors);
static mp_obj_t py_wots(mp_obj_t st) { return step(lsf_wots(STATE(st))); }
static MP_DEFINE_CONST_FUN_OBJ_1(wots_obj, py_wots);
static mp_obj_t py_block(mp_obj_t st) { return step(lsf_block(STATE(st))); }
static MP_DEFINE_CONST_FUN_OBJ_1(block_obj, py_block);
// feed(state, nodes): the next kept nodes, in order (a multiple of 16 bytes). Returns how many are left.
static mp_obj_t py_feed(mp_obj_t st, mp_obj_t nodes) {
    mp_buffer_info_t b;
    mp_get_buffer_raise(nodes, &b, MP_BUFFER_READ);
    if (b.len % N) {
        mp_raise_ValueError(MP_ERROR_TEXT("nodes"));
    }
    int r = lsf_feed(STATE(st), b.buf, b.len / N);
    if (r < 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("the kept nodes are not this key's"));
    }
    return mp_obj_new_int(r);
}
static MP_DEFINE_CONST_FUN_OBJ_2(feed_obj, py_feed);
// finish(state, out): the signature (4,660 bytes) into out, checked as the contract checks it. The state is
// wiped. out may be the state itself (no second block of memory): the signature is then its first 4,660 bytes. A signature that does not check is never given out: out is zeroed and this raises.
static mp_obj_t py_finish(mp_obj_t st, mp_obj_t out) {
    int r = lsf_finish(STATE(st), WR(out, SIGLEN));
    if (r != 1) {
        mp_raise_ValueError(MP_ERROR_TEXT("fault"));
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_2(finish_obj, py_finish);
// verify(P, root, hash32, sig): True if sig is this key's signature of the hash.
static mp_obj_t py_verify(size_t n, const mp_obj_t *a) {
    return mp_obj_new_bool(lsf_verify(RD(a[0], N), RD(a[1], N), RD(a[2], 32), RD(a[3], SIGLEN)));
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(verify_obj, 4, 4, py_verify);
static mp_obj_t py_wipe(mp_obj_t st) { lsf_wipe(STATE(st)); return mp_const_none; }
static MP_DEFINE_CONST_FUN_OBJ_1(wipe_obj, py_wipe);

mp_obj_t mpy_init(mp_obj_fun_bc_t *self, size_t n_args, size_t n_kw, mp_obj_t *args) {
    MP_DYNRUNTIME_INIT_ENTRY
    mp_store_global(MP_QSTR_size, MP_OBJ_FROM_PTR(&size_obj));
    mp_store_global(MP_QSTR_param, MP_OBJ_FROM_PTR(&param_obj));
    mp_store_global(MP_QSTR_kept, MP_OBJ_FROM_PTR(&kept_obj));
    mp_store_global(MP_QSTR_fold, MP_OBJ_FROM_PTR(&fold_obj));
    mp_store_global(MP_QSTR_top, MP_OBJ_FROM_PTR(&top_obj));
    mp_store_global(MP_QSTR_begin, MP_OBJ_FROM_PTR(&begin_obj));
    mp_store_global(MP_QSTR_grind, MP_OBJ_FROM_PTR(&grind_obj));
    mp_store_global(MP_QSTR_fors, MP_OBJ_FROM_PTR(&fors_obj));
    mp_store_global(MP_QSTR_wots, MP_OBJ_FROM_PTR(&wots_obj));
    mp_store_global(MP_QSTR_block, MP_OBJ_FROM_PTR(&block_obj));
    mp_store_global(MP_QSTR_feed, MP_OBJ_FROM_PTR(&feed_obj));
    mp_store_global(MP_QSTR_finish, MP_OBJ_FROM_PTR(&finish_obj));
    mp_store_global(MP_QSTR_verify, MP_OBJ_FROM_PTR(&verify_obj));
    mp_store_global(MP_QSTR_wipe, MP_OBJ_FROM_PTR(&wipe_obj));
    MP_DYNRUNTIME_INIT_EXIT
}
#endif

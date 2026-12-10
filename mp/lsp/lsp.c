// leanSPHINCS (github.com/ethereum/lean-sphincs): the signer, for a wedgie (RP2040, MicroPython native module)
// and for a host test. The scheme is theirs, unchanged: formal/Scheme/Spec.lean there, followed here through
// their Python signer (evm/sphincs.py), at 1758c48. A signature made here is the one their signer makes for the
// same seed and message, byte for byte, and their verifier (evm/src/LeanSphincs.sol) takes it.
//
// The "standard users" profile: the signer keeps the first 2^10 leaves of the top tree. A wedgie keeps those
// 1,024 leaves in files (18 KB, nothing secret). A signature is made in steps so the screen can show progress,
// held whole in the state, and checked the way the contract checks it before any of it is given out.
//
// Host build:  cc -O2 -DLSP_HOST -o lsphost lsp.c
#include <stdint.h>
#include <stddef.h>

#define N 18            // bytes of a hash value
#define K 16            // FORS trees
#define A 10            // FORS tree height
#define V 36            // WOTS+C chains
#define W 16            // positions of a chain
#define TSUM 340        // WOTS+C target sum
#define MSG 36          // bytes of a message
#define LOW 5           // height of each of the two lower trees
#define TOP 18          // height of the top tree
#define KEPT 10         // the signer keeps the first 2^10 leaves of the top tree
#define WSIG (4 + V * N)                // a one-time signature: the counter, the chains
#define OFF_FORS N
#define OFF_L0 (N + K * (A + 1) * N)    // 3186
#define OFF_L1 (OFF_L0 + WSIG + LOW * N)
#define OFF_L2 (OFF_L1 + WSIG + LOW * N)
#define SIGLEN (OFF_L2 + WSIG + TOP * N)    // 5646
enum { T_CHAIN = 0, T_WOTS_PK, T_TREE, T_FORS_TREE, T_FORS_ROOTS, T_WOTS_PRF, T_FORS_PRF, T_ENCODING, T_SURROGATE,
       T_KEYS };

static void cpy(uint8_t *d, const uint8_t *s, size_t n) { while (n--) *d++ = *s++; }
static void zero(void *p, size_t n) { volatile uint8_t *v = (volatile uint8_t *)p; while (n--) *v++ = 0; }
static int same(const uint8_t *a, const uint8_t *b, size_t n) { uint8_t r = 0; while (n--) r |= *a++ ^ *b++; return r == 0; }

// What the last calls left on the stack (hash states that took in secrets) is zeroed: called at the end of
// every step that touches the seed, from the same depth as the work.
static void __attribute__((noinline, unused)) scrub(void) {
    volatile uint8_t pad[1280];
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = 0;
}

// ---- Keccak-f[1600], and the two sponges over it (rate 136): Keccak-256 (Ethereum's) and SHAKE256.
// A little-endian CPU. ----
static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL, 0x000000000000808bULL,
    0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL, 0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL };
#define ROL(x, n) (((x) << (n)) | ((x) >> (64 - (n))))
#ifdef LSP_HOST
#define LSF_HOST
static unsigned long perms;
#endif
#include "lsp_round.h"          // f1600(uint64_t *s): 24 rounds, unrolled (tools/gen_round.py)

typedef struct { uint64_t s[25]; unsigned at; } kec_t;
static void k_init(kec_t *k) { for (int i = 0; i < 25; i++) k->s[i] = 0; k->at = 0; }
static void k_add(kec_t *k, const uint8_t *in, size_t n) {
    uint8_t *b = (uint8_t *)k->s;
    while (n--) {
        b[k->at++] ^= *in++;
        if (k->at == 136) { f1600(k->s); k->at = 0; }
    }
}
// The end of the input: the suffix (0x01 Keccak-256, 0x1f SHAKE256), the padding, one permutation.
static void k_pad(kec_t *k, uint8_t suffix) {
    uint8_t *b = (uint8_t *)k->s;
    b[k->at] ^= suffix; b[135] ^= 0x80;
    f1600(k->s);
    k->at = 0;
}
// The next n bytes of the output.
static void k_take(kec_t *k, uint8_t *out, size_t n) {
    const uint8_t *b = (const uint8_t *)k->s;
    while (n--) {
        if (k->at == 136) { f1600(k->s); k->at = 0; }
        *out++ = b[k->at++];
    }
}

// The start of every hash: P || the 22-byte address: layer (1 byte), tree (8), type (1), key pair (4), two
// words (4 each), big endian.
static void k_head(kec_t *k, const uint8_t *P, unsigned layer, uint32_t tree, unsigned type, uint32_t kp, uint32_t w2,
                   uint32_t w3) {
    uint8_t h[N + 22];
    cpy(h, P, N);
    h[18] = (uint8_t)layer;
    h[19] = h[20] = h[21] = h[22] = 0;
    h[23] = (uint8_t)(tree >> 24); h[24] = (uint8_t)(tree >> 16); h[25] = (uint8_t)(tree >> 8); h[26] = (uint8_t)tree;
    h[27] = (uint8_t)type;
    h[28] = (uint8_t)(kp >> 24); h[29] = (uint8_t)(kp >> 16); h[30] = (uint8_t)(kp >> 8); h[31] = (uint8_t)kp;
    h[32] = (uint8_t)(w2 >> 24); h[33] = (uint8_t)(w2 >> 16); h[34] = (uint8_t)(w2 >> 8); h[35] = (uint8_t)w2;
    h[36] = (uint8_t)(w3 >> 24); h[37] = (uint8_t)(w3 >> 16); h[38] = (uint8_t)(w3 >> 8); h[39] = (uint8_t)w3;
    k_init(k);
    k_add(k, h, sizeof(h));
}
// The first 18 bytes of Keccak-256 of what k took.
static void k_end(kec_t *k, uint8_t *out) {
    k_pad(k, 0x01);
    cpy(out, (const uint8_t *)k->s, N);
}
// th: Keccak-256(P || address || x), 18 bytes. In place allowed.
static void th(const uint8_t *P, unsigned layer, uint32_t tree, unsigned type, uint32_t kp, uint32_t w2, uint32_t w3,
               const uint8_t *x, size_t n, uint8_t *out) {
    kec_t k;
    k_head(&k, P, layer, tree, type, kp, w2, w3);
    k_add(&k, x, n);
    k_end(&k, out);
}
// Secrets: the blocks of SHAKE256(P || address || S), 18 bytes each, taken in order with k_take.
static void secrets(kec_t *k, const uint8_t *P, const uint8_t *S, unsigned layer, uint32_t tree, unsigned type,
                    uint32_t kp, uint32_t w3) {
    k_head(k, P, layer, tree, type, kp, 0, w3);
    k_add(k, S, 32);
    k_pad(k, 0x1f);
}

// ---- Keys ----
// P (18 bytes) and the randomizer's key (32 bytes) of the seed S, for the standard profile.
static void lsp_keys(const uint8_t *S, uint8_t *P, uint8_t *prf) {
    static const uint8_t tag[N] = { 'l', 'e', 'a', 'n', 'S', 'P', 'H', 'I', 'N', 'C', 'S', 0, 0, 0, 0, 0, 0, KEPT };
    kec_t k;
    uint8_t o[N + 32];
    k_head(&k, tag, 0, 0, T_KEYS, 0, 0, 0);     // the tag and the profile in P's place
    k_add(&k, S, 32);
    k_pad(&k, 0x1f);
    k_take(&k, o, sizeof(o));
    cpy(P, o, N);
    if (prf) cpy(prf, o + N, 32);
    zero(o, sizeof(o)); zero(&k, sizeof(k));
}

// ---- WOTS+C: a one-time key of 36 chains at (layer, tree, leaf) ----
// The chain i's value moved from position `from` to position `to`, in place.
static void chain(const uint8_t *P, unsigned layer, uint32_t tree, uint32_t leaf, unsigned i, uint8_t *x, unsigned from,
                  unsigned to) {
    for (unsigned j = from; j < to; j++) th(P, layer, tree, T_CHAIN, leaf, i, j, x, N, x);
}
// The one-time public key: every chain walked to its end, hashed.
static void wots_pk(const uint8_t *P, const uint8_t *S, unsigned layer, uint32_t tree, uint32_t leaf, uint8_t *out) {
    kec_t sec, pk;
    uint8_t x[N];
    secrets(&sec, P, S, layer, tree, T_WOTS_PRF, leaf, 0);
    k_head(&pk, P, layer, tree, T_WOTS_PK, leaf, 0, 0);
    for (unsigned i = 0; i < V; i++) {
        k_take(&sec, x, N);
        chain(P, layer, tree, leaf, i, x, 0, W - 1);
        k_add(&pk, x, N);
    }
    k_end(&pk, out);
    zero(&sec, sizeof(sec)); zero(x, sizeof(x));
}
// What a one-time key signs, as 36 digits of 4 bits: Keccak-256(P || address || M || counter), its first 18
// bytes, the high half of each byte first. base holds everything but the counter.
static void enc_start(kec_t *base, const uint8_t *P, unsigned layer, uint32_t tree, uint32_t leaf, const uint8_t *M) {
    k_head(base, P, layer, tree, T_ENCODING, leaf, 0, 0);
    k_add(base, M, N);
}
static unsigned enc_try(const kec_t *base, uint32_t c, uint8_t *x) {
    kec_t k = *base;
    uint8_t cb[4] = { (uint8_t)(c >> 24), (uint8_t)(c >> 16), (uint8_t)(c >> 8), (uint8_t)c }, d[N];
    unsigned sum = 0;
    k_add(&k, cb, 4);
    k_end(&k, d);
    for (unsigned i = 0; i < N; i++) {
        x[2 * i] = d[i] >> 4; x[2 * i + 1] = d[i] & 15;
        sum += x[2 * i] + x[2 * i + 1];
    }
    return sum;
}
// The one-time signature of M: the least counter whose digits sum to 340, then each chain at its digit.
// 0, or -1 if no counter below 2^32 does (never, in practice).
static int wots_sign(const uint8_t *P, const uint8_t *S, unsigned layer, uint32_t tree, uint32_t leaf, const uint8_t *M,
                     uint8_t *sig) {
    kec_t k, sec;
    uint8_t x[V];
    uint32_t c = 0;
    enc_start(&k, P, layer, tree, leaf, M);
    while (enc_try(&k, c, x) != TSUM) {
        if (c == 0xffffffffu) return -1;
        c++;
    }
    sig[0] = (uint8_t)(c >> 24); sig[1] = (uint8_t)(c >> 16); sig[2] = (uint8_t)(c >> 8); sig[3] = (uint8_t)c;
    secrets(&sec, P, S, layer, tree, T_WOTS_PRF, leaf, 0);
    for (unsigned i = 0; i < V; i++) {
        k_take(&sec, sig + 4 + N * i, N);
        chain(P, layer, tree, leaf, i, sig + 4 + N * i, 0, x[i]);
    }
    zero(&sec, sizeof(sec));
    return 0;
}
// The one-time public key a signature of M stands for. 0 if its counter's digits don't sum to 340.
static int wots_pk_from_sig(const uint8_t *P, unsigned layer, uint32_t tree, uint32_t leaf, const uint8_t *M,
                            const uint8_t *sig, uint8_t *out) {
    kec_t k, pk;
    uint8_t x[V], v[N];
    uint32_t c = ((uint32_t)sig[0] << 24) | ((uint32_t)sig[1] << 16) | ((uint32_t)sig[2] << 8) | sig[3];
    enc_start(&k, P, layer, tree, leaf, M);
    if (enc_try(&k, c, x) != TSUM) return 0;
    k_head(&pk, P, layer, tree, T_WOTS_PK, leaf, 0, 0);
    for (unsigned i = 0; i < V; i++) {
        cpy(v, sig + 4 + N * i, N);
        chain(P, layer, tree, leaf, i, v, x[i], W - 1);
        k_add(&pk, v, N);
    }
    k_end(&pk, out);
    return 1;
}
// Node i at height z of a tree, from its two children. out may be l or r.
static void tree_node(const uint8_t *P, unsigned layer, uint32_t tree, unsigned z, uint32_t i, const uint8_t *l,
                      const uint8_t *r, uint8_t *out) {
    uint8_t lr[2 * N];
    cpy(lr, l, N); cpy(lr + N, r, N);
    th(P, layer, tree, T_TREE, 0, z, i, lr, sizeof(lr), out);
}
// The root from a leaf and its siblings (h of them), in place.
static void climb(const uint8_t *P, unsigned layer, uint32_t tree, uint32_t leaf, const uint8_t *path, unsigned h,
                  uint8_t *node) {
    for (unsigned z = 1; z <= h; z++) {
        const uint8_t *sib = path + N * (z - 1);
        if ((leaf >> (z - 1)) & 1) tree_node(P, layer, tree, z, leaf >> z, sib, node, node);
        else tree_node(P, layer, tree, z, leaf >> z, node, sib, node);
    }
}

// ---- The digest of a message (FIPS 205's H_msg): the leaf of the hypertree and the 16 FORS secrets ----
static const uint8_t FRAME[42] = "\x00\x28leanSPHINCS:n18:h5.5.18:k16a10w16v36T340";
static void digest(const uint8_t *R, const uint8_t *P, const uint8_t *root, const uint8_t *m, uint32_t *index,
                   uint16_t *u) {
    kec_t k;
    uint8_t d[32];
    k_init(&k);
    k_add(&k, R, N); k_add(&k, P, N); k_add(&k, root, N); k_add(&k, FRAME, sizeof(FRAME)); k_add(&k, m, MSG);
    k_pad(&k, 0x01);
    cpy(d, (const uint8_t *)k.s, 32);
    // 28 bits: the leaf, bottom layer lowest
    *index = (((((uint32_t)d[20] << 16) | ((uint32_t)d[21] << 8) | d[22]) & 0x7fffff) << 5) | (d[23] & 31);
    if (u) {
        for (unsigned c = 0; c < K; c++) {          // bits 10c .. 10c+9 of the first 20 bytes, the high bit first
            unsigned bit = A * c, v = ((unsigned)d[bit >> 3] << 16) | ((unsigned)d[(bit >> 3) + 1] << 8);
            if ((bit >> 3) + 2 < 20) v |= d[(bit >> 3) + 2];
            u[c] = (uint16_t)((v >> (24 - A - (bit & 7))) & ((1 << A) - 1));
        }
    }
}

// ---- FORS: tree c of the instance under (tree, leaf) of the bottom layer ----
// Opened at secret u: the secret and its 10 siblings into out (198 bytes), the tree's root into root.
static void fors_tree(const uint8_t *P, const uint8_t *S, uint32_t tree, uint32_t leaf, unsigned c, unsigned u,
                      uint8_t *out, uint8_t *root) {
    kec_t sec;
    uint8_t st[A][N], node[N], lr[2 * N];
    secrets(&sec, P, S, 0, tree, T_FORS_PRF, leaf, (uint32_t)c << A);
    for (uint32_t j = 0; j < ((uint32_t)1 << A); j++) {
        unsigned z = 0;
        k_take(&sec, node, N);
        if (j == u) cpy(out, node, N);
        th(P, 0, tree, T_FORS_TREE, leaf, 0, ((uint32_t)c << A) + j, node, N, node);
        if (j == (u ^ 1)) cpy(out + N, node, N);
        while (z < A && ((j >> z) & 1)) {
            cpy(lr, st[z], N); cpy(lr + N, node, N);
            z++;
            th(P, 0, tree, T_FORS_TREE, leaf, z, ((uint32_t)c << (A - z)) + (j >> z), lr, sizeof(lr), node);
            if (z < A && (j >> z) == (((uint32_t)u >> z) ^ 1)) cpy(out + N * (1 + z), node, N);
        }
        if (z < A) cpy(st[z], node, N);
    }
    cpy(root, node, N);
    zero(&sec, sizeof(sec));
}
// The root of tree c from its opening.
static void fors_root(const uint8_t *P, uint32_t tree, uint32_t leaf, unsigned c, unsigned u, const uint8_t *open,
                      uint8_t *node) {
    uint8_t lr[2 * N];
    th(P, 0, tree, T_FORS_TREE, leaf, 0, ((uint32_t)c << A) + u, open, N, node);
    for (unsigned z = 1; z <= A; z++) {
        const uint8_t *sib = open + N * z;
        if ((u >> (z - 1)) & 1) { cpy(lr, sib, N); cpy(lr + N, node, N); }
        else { cpy(lr, node, N); cpy(lr + N, sib, N); }
        th(P, 0, tree, T_FORS_TREE, leaf, z, ((uint32_t)c << (A - z)) + (u >> z), lr, sizeof(lr), node);
    }
}

// ---- Checking a signature, as the contract does. 1: good. ----
static int lsp_verify(const uint8_t *P, const uint8_t *root, const uint8_t *m, const uint8_t *sig) {
    static const uint8_t height[3] = { LOW, LOW, TOP };
    uint32_t index;
    uint16_t u[K];
    uint8_t M[N], node[N];
    kec_t roots;
    const uint8_t *at = sig + OFF_L0;
    digest(sig, P, root, m, &index, u);
    k_head(&roots, P, 0, index >> LOW, T_FORS_ROOTS, index & 31, 0, 0);
    for (unsigned c = 0; c < K; c++) {
        fors_root(P, index >> LOW, index & 31, c, u[c], sig + OFF_FORS + (A + 1) * N * c, node);
        k_add(&roots, node, N);
    }
    k_end(&roots, M);
    for (unsigned layer = 0; layer < 3; layer++) {
        uint32_t e = index >> (LOW * layer), leaf = e & (((uint32_t)1 << height[layer]) - 1), tree = e >> height[layer];
        if (!wots_pk_from_sig(P, layer, tree, leaf, M, at, M)) return 0;
        at += WSIG;
        climb(P, layer, tree, leaf, at, height[layer], M);
        at += height[layer] * N;
    }
    return same(M, root, N);
}

// ---- Signing, in steps ----
enum { ST_NONE = 0, ST_GRIND, ST_FORS, ST_LOW, ST_TOP, ST_FEED, ST_DONE };
#define LOW_UNIT 4                              // leaves of a lower tree made in one step
#define LOW_STEPS (1 + (1 << LOW) / LOW_UNIT)   // steps of a lower layer: its one-time signature, then its leaves
typedef struct {
    uint8_t stage, fors, layer, unit;   // which step is next
    uint8_t S[32], P[N], root[N], m[MSG];
    uint8_t r0[N];                      // the randomizer's start
    uint32_t tries;                     // randomizers tried so far
    uint32_t index, fed;                // the leaf; kept leaves taken so far
    uint16_t u[K];
    uint8_t M[N];                       // what the next one-time key signs
    uint8_t roots[K * N];
    uint8_t mine[N];                    // this signature's leaf of the top tree, worked out from the seed
    uint8_t st[KEPT + 1][N];            // the fold over a lower tree's leaves, then over the kept leaves
    uint8_t sig[SIGLEN];
} lsp_t;

static void lsp_wipe(lsp_t *c) { zero(c, sizeof(*c)); }

// Start a signature of m (36 bytes) under seed S. P and root: the public key (as kept in the file).
// 0, or -1 if P is not this seed's (nothing is started).
static int lsp_begin(lsp_t *c, const uint8_t *S, const uint8_t *P, const uint8_t *root, const uint8_t *m) {
    kec_t k;
    uint8_t p2[N], prf[32];
    lsp_wipe(c);
    lsp_keys(S, p2, prf);
    if (!same(p2, P, N)) { zero(prf, sizeof(prf)); return -1; }
    cpy(c->S, S, 32); cpy(c->P, P, N); cpy(c->root, root, N); cpy(c->m, m, MSG);
    k_init(&k);
    k_add(&k, prf, 32); k_add(&k, P, N); k_add(&k, FRAME, sizeof(FRAME)); k_add(&k, m, MSG);
    k_end(&k, c->r0);
    zero(prf, sizeof(prf)); zero(&k, sizeof(k));
    c->stage = ST_GRIND;
    return 0;
}
// Try up to n randomizers (R0 + i, a 144-bit big-endian number) for one whose leaf is among the kept ones.
// 1: found, and the FORS trees are next. 0: call again.
static int lsp_grind(lsp_t *c, uint32_t n) {
    if (c->stage != ST_GRIND) return -1;
    while (n--) {
        uint8_t R[N];
        uint32_t carry = c->tries, index;
        for (int i = N - 1; i >= 0; i--) {      // R = r0 + tries
            uint32_t v = c->r0[i] + (carry & 0xff);
            R[i] = (uint8_t)v;
            carry = (carry >> 8) + (v >> 8);
        }
        digest(R, c->P, c->root, c->m, &index, 0);
        if ((index >> (2 * LOW)) < ((uint32_t)1 << KEPT)) {
            cpy(c->sig, R, N);
            digest(R, c->P, c->root, c->m, &c->index, c->u);
            c->fors = 0;
            c->stage = ST_FORS;
            return 1;
        }
        if (c->tries == 0xffffffffu) return -1;
        c->tries++;
    }
    return 0;
}
// The next FORS tree. Returns how many are left.
static int lsp_fors(lsp_t *c) {
    if (c->stage != ST_FORS || c->fors >= K) return -1;
    fors_tree(c->P, c->S, c->index >> LOW, c->index & 31, c->fors, c->u[c->fors],
              c->sig + OFF_FORS + (A + 1) * N * c->fors, c->roots + N * c->fors);
    if (++c->fors == K) {
        th(c->P, 0, c->index >> LOW, T_FORS_ROOTS, c->index & 31, 0, 0, c->roots, sizeof(c->roots), c->M);
        c->layer = 0; c->unit = 0;
        c->stage = ST_LOW;
    }
    return K - c->fors;
}
// The next step of the two lower layers: a layer's one-time signature of M, then its tree rebuilt, 4 leaves a
// step: its path, and its root, which the next layer signs. Returns how many steps are left.
static int lsp_low(lsp_t *c) {
    uint32_t e, leaf, tree;
    uint8_t *at;
    if (c->stage != ST_LOW || c->layer > 1 || c->unit >= LOW_STEPS) return -1;
    e = c->index >> (LOW * c->layer); leaf = e & 31; tree = e >> LOW;
    at = c->sig + (c->layer ? OFF_L1 : OFF_L0);
    if (c->unit == 0) {
        if (wots_sign(c->P, c->S, c->layer, tree, leaf, c->M, at) < 0) return -1;
    } else {
        uint8_t node[N];
        uint8_t *path = at + WSIG;
        for (uint32_t j = (uint32_t)(c->unit - 1) * LOW_UNIT; j < (uint32_t)c->unit * LOW_UNIT; j++) {
            unsigned z = 0;
            wots_pk(c->P, c->S, c->layer, tree, j, node);
            if (j == (leaf ^ 1)) cpy(path, node, N);
            while (z < LOW && ((j >> z) & 1)) {
                z++;
                tree_node(c->P, c->layer, tree, z, j >> z, c->st[z - 1], node, node);
                if (z < LOW && (j >> z) == ((leaf >> z) ^ 1)) cpy(path + N * z, node, N);
            }
            cpy(c->st[z], node, N);
        }
    }
    if (++c->unit == LOW_STEPS) {
        cpy(c->M, c->st[LOW], N);
        c->unit = 0;
        if (++c->layer == 2) c->stage = ST_TOP;
    }
    return c->stage == ST_TOP ? 0 : (2 - c->layer) * LOW_STEPS - c->unit;
}
// The top layer's one-time signature, and this leaf from the seed (the kept leaves must agree with it).
static int lsp_top(lsp_t *c) {
    uint32_t leaf = c->index >> (2 * LOW);
    if (c->stage != ST_TOP) return -1;
    if (wots_sign(c->P, c->S, 2, 0, leaf, c->M, c->sig + OFF_L2) < 0) return -1;
    wots_pk(c->P, c->S, 2, 0, leaf, c->mine);
    c->fed = 0;
    c->stage = ST_FEED;
    return 0;
}
// The kept leaves, in order, n at a time (all 1,024 in the end): the path's first 10 nodes. This signature's
// own leaf must be the one worked out from the seed. Returns how many are still to come, -1 on a mismatch.
static int lsp_feed(lsp_t *c, const uint8_t *leaves, uint32_t n) {
    uint32_t local = c->index >> (2 * LOW), total = (uint32_t)1 << KEPT;
    uint8_t *path = c->sig + OFF_L2 + WSIG;
    if (c->stage != ST_FEED || c->fed + n > total) return -1;
    for (; n--; leaves += N, c->fed++) {
        uint32_t j = c->fed;
        unsigned z = 0;
        uint8_t node[N];
        cpy(node, leaves, N);
        if (j == local && !same(node, c->mine, N)) { lsp_wipe(c); return -1; }
        if (j == (local ^ 1)) cpy(path, node, N);
        while (z < KEPT && ((j >> z) & 1)) {
            z++;
            tree_node(c->P, 2, 0, z, j >> z, c->st[z - 1], node, node);
            if (z < KEPT && (j >> z) == ((local >> z) ^ 1)) cpy(path + N * z, node, N);
        }
        cpy(c->st[z], node, N);
    }
    if (c->fed == total) c->stage = ST_DONE;
    return (int)(total - c->fed);
}
// The stand-in nodes of the top tree above the kept leaves, heights 10 to 17: 8 of them, 144 bytes.
static void surrogates(const uint8_t *P, const uint8_t *S, uint8_t *out) {
    kec_t sec;
    secrets(&sec, P, S, 2, 0, T_SURROGATE, 0, 0);
    k_take(&sec, out, (TOP - KEPT) * N);
    zero(&sec, sizeof(sec));
}
// The rest of the path (the stand-in nodes), then the whole signature checked as the contract checks it.
// 1: out (5,646 bytes) holds the signature. 0: it did not check: out is zeroed. Either way the state is wiped.
// out may be the state itself.
static int lsp_finish(lsp_t *c, uint8_t *out) {
    int ok;
    if (c->stage != ST_DONE) { lsp_wipe(c); return -1; }
    surrogates(c->P, c->S, c->sig + OFF_L2 + WSIG + KEPT * N);
    ok = lsp_verify(c->P, c->root, c->m, c->sig);
    if (ok) {
        if (out == (uint8_t *)c) {
            for (size_t i = 0; i < SIGLEN; i++) out[i] = c->sig[i];         // down: sig is after the start
            zero(out + SIGLEN, sizeof(*c) - SIGLEN);
            return 1;
        }
        cpy(out, c->sig, SIGLEN);
    } else if (out != (uint8_t *)c) {
        zero(out, SIGLEN);
    }
    lsp_wipe(c);
    return ok;
}

// Making the key: kept leaf j (0..1023), from the seed.
static void lsp_kept(const uint8_t *P, const uint8_t *S, uint32_t j, uint8_t *out) { wots_pk(P, S, 2, 0, j, out); }
// Making the key: kept leaf j (0, 1, 2.. in order) into the fold st (11 nodes): the kept leaves' root is
// worked out as they come, none of them held.
static void lsp_fold(const uint8_t *P, uint8_t (*st)[N], uint32_t j, const uint8_t *leaf) {
    unsigned z = 0;
    uint8_t node[N];
    cpy(node, leaf, N);
    while (z < KEPT && ((j >> z) & 1)) {
        z++;
        tree_node(P, 2, 0, z, j >> z, st[z - 1], node, node);
    }
    cpy(st[z], node, N);
}
// Making the key: the public key's root, from the kept leaves' root: folded through the stand-ins.
static void lsp_root(const uint8_t *P, const uint8_t *S, uint8_t *node) {
    uint8_t sur[(TOP - KEPT) * N];
    surrogates(P, S, sur);
    for (unsigned z = KEPT + 1; z <= TOP; z++) tree_node(P, 2, 0, z, 0, node, sur + N * (z - KEPT - 1), node);
}

#ifdef LSP_HOST
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void unhex(const char *h, uint8_t *o, size_t n) {
    if (h[0] == '0' && h[1] == 'x') h += 2;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); o[i] = (uint8_t)v; }
}
static void hex(const uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); printf("\n"); }
// lsphost dev <seed> <msg> [<msg>..]: the wedgie's way (the 1,024 leaves kept, the steps): P, the root, then a
//   signature per message. LSP_CACHE=file: the kept leaves are written there.
// lsphost verify <P> <root> <msg> <sig>: exit 0 if it checks.
int main(int argc, char **argv) {
    static uint8_t cache[(1 << KEPT) * N], sig[SIGLEN + 8], S[32], m[MSG], P[N], root[N];
    if (argc == 6 && !strcmp(argv[1], "verify")) {
        if (strlen(argv[5]) != 2 * SIGLEN) return 1;
        unhex(argv[2], P, N); unhex(argv[3], root, N); unhex(argv[4], m, MSG); unhex(argv[5], sig, SIGLEN);
        return lsp_verify(P, root, m, sig) ? 0 : 1;
    }
    if (argc >= 4 && !strcmp(argv[1], "dev")) {
        static lsp_t c;
        uint8_t st[KEPT + 1][N];
        unsigned long keyp;
        unhex(argv[2], S, 32);
        lsp_keys(S, P, 0);
        for (uint32_t j = 0; j < (1u << KEPT); j++) {
            lsp_kept(P, S, j, cache + N * j);
            lsp_fold(P, st, j, cache + N * j);
        }
        memcpy(root, st[KEPT], N);
        lsp_root(P, S, root);
        keyp = perms;
        if (getenv("LSP_CACHE")) { FILE *f = fopen(getenv("LSP_CACHE"), "wb"); fwrite(cache, 1, sizeof(cache), f); fclose(f); }
        hex(P, N); hex(root, N);
        for (int a = 3; a < argc; a++) {
            unsigned long p0 = perms, g0;
            int ok, steps = 0;
            unhex(argv[a], m, MSG);
            if (lsp_begin(&c, S, P, root, m) < 0) { fprintf(stderr, "begin\n"); return 1; }
            while (!lsp_grind(&c, 500)) { }
            g0 = perms;
            while (lsp_fors(&c) > 0) { }
            while (lsp_low(&c) > 0) steps++;
            if (lsp_top(&c) < 0) { fprintf(stderr, "top\n"); return 1; }
            for (uint32_t j = 0; j < (1u << KEPT); j += 64) {
                if (lsp_feed(&c, cache + N * j, 64) < 0) { fprintf(stderr, "feed\n"); return 1; }
            }
            if (getenv("LSP_INPLACE")) {
                ok = lsp_finish(&c, (uint8_t *)&c);
                memcpy(sig, &c, SIGLEN);
                for (size_t i = SIGLEN; i < sizeof(c); i++) if (((uint8_t *)&c)[i]) { fprintf(stderr, "state not wiped\n"); return 1; }
            } else {
                ok = lsp_finish(&c, sig);
                for (size_t i = 0; i < sizeof(c); i++) if (((uint8_t *)&c)[i]) { fprintf(stderr, "state not wiped\n"); return 1; }
            }
            hex(sig, SIGLEN);
            fprintf(stderr, "ok %d keygen %lu perms, grind %lu, rest %lu, low steps %d, state %lu bytes\n", ok, keyp,
                    g0 - p0, perms - g0, steps + 1, (unsigned long)sizeof(c));
            if (ok != 1 || !lsp_verify(P, root, m, sig)) return 1;
        }
        return 0;
    }
    fprintf(stderr, "usage: lsphost dev <seed> <msg>.. | verify <P> <root> <msg> <sig>\n");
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
#define STATE(o) ((lsp_t *)buf(o, sizeof(lsp_t), MP_BUFFER_WRITE))
static mp_obj_t step(int r) {
    if (r < 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("out of order"));
    }
    return mp_obj_new_int(r);
}
static mp_obj_t py_size(void) { return mp_obj_new_int(sizeof(lsp_t)); }
static MP_DEFINE_CONST_FUN_OBJ_0(size_obj, py_size);
// param(seed32, out18): P, the public key's first half.
static mp_obj_t py_param(mp_obj_t S, mp_obj_t out) {
    lsp_keys(RD(S, 32), WR(out, N), 0);
    scrub();
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_2(param_obj, py_param);
// kept(P, seed32, j, out18): making the key: kept leaf j (0..1023), from the seed.
static mp_obj_t py_kept(size_t n, const mp_obj_t *a) {
    mp_int_t j = mp_obj_get_int(a[2]);
    if (j < 0 || j >= (1 << KEPT)) {
        mp_raise_ValueError(MP_ERROR_TEXT("leaf"));
    }
    lsp_kept(RD(a[0], N), RD(a[1], 32), (uint32_t)j, WR(a[3], N));
    scrub();
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(kept_obj, 4, 4, py_kept);
// fold(P, st, j, leaf18): making the key: kept leaf j (0, 1, 2.. in order) into the fold st (a bytearray of 198
// bytes the caller keeps).
static mp_obj_t py_fold(size_t n, const mp_obj_t *a) {
    mp_int_t j = mp_obj_get_int(a[2]);
    if (j < 0 || j >= (1 << KEPT)) {
        mp_raise_ValueError(MP_ERROR_TEXT("leaf"));
    }
    lsp_fold(RD(a[0], N), (uint8_t (*)[N])buf(a[1], (KEPT + 1) * N, MP_BUFFER_WRITE), (uint32_t)j, RD(a[3], N));
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(fold_obj, 4, 4, py_fold);
// root(P, seed32, st, out18): making the key: after all 1,024 leaves went into st, the public key's root.
static mp_obj_t py_root(size_t n, const mp_obj_t *a) {
    uint8_t node[N];
    cpy(node, RD(a[2], (KEPT + 1) * N) + KEPT * N, N);
    lsp_root(RD(a[0], N), RD(a[1], 32), node);
    cpy(WR(a[3], N), node, N);
    scrub();
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(root_obj, 4, 4, py_root);
// begin(state, seed32, P, root, message36)
static mp_obj_t py_begin(size_t n, const mp_obj_t *a) {
    int r = lsp_begin(STATE(a[0]), RD(a[1], 32), RD(a[2], N), RD(a[3], N), RD(a[4], MSG));
    scrub();
    if (r < 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("not this seed's key"));
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(begin_obj, 5, 5, py_begin);
// grind(state, tries): 1 when the randomizer is found, 0 to call again.
static mp_obj_t py_grind(mp_obj_t st, mp_obj_t n) { return step(lsp_grind(STATE(st), (uint32_t)mp_obj_get_int(n))); }
static MP_DEFINE_CONST_FUN_OBJ_2(grind_obj, py_grind);
// fors(state): the next of the 16 trees. Returns how many are left.
static mp_obj_t py_fors(mp_obj_t st) { int r = lsp_fors(STATE(st)); scrub(); return step(r); }
static MP_DEFINE_CONST_FUN_OBJ_1(fors_obj, py_fors);
// low(state): the next of the 18 steps of the two lower layers. Returns how many are left.
static mp_obj_t py_low(mp_obj_t st) { int r = lsp_low(STATE(st)); scrub(); return step(r); }
static MP_DEFINE_CONST_FUN_OBJ_1(low_obj, py_low);
static mp_obj_t py_top(mp_obj_t st) { int r = lsp_top(STATE(st)); scrub(); return step(r); }
static MP_DEFINE_CONST_FUN_OBJ_1(top_obj, py_top);
// feed(state, leaves): the next kept leaves, in order (a multiple of 18 bytes). Returns how many are left.
static mp_obj_t py_feed(mp_obj_t st, mp_obj_t leaves) {
    mp_buffer_info_t b;
    mp_get_buffer_raise(leaves, &b, MP_BUFFER_READ);
    if (b.len % N) {
        mp_raise_ValueError(MP_ERROR_TEXT("leaves"));
    }
    int r = lsp_feed(STATE(st), b.buf, b.len / N);
    if (r < 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("the kept leaves are not this key's"));
    }
    return mp_obj_new_int(r);
}
static MP_DEFINE_CONST_FUN_OBJ_2(feed_obj, py_feed);
// finish(state, out): the signature (5,646 bytes) into out (the state itself is allowed: it is then the
// state's first bytes), checked as the contract checks it. The state is wiped. A signature that does not check
// is never given out: this raises.
static mp_obj_t py_finish(mp_obj_t st, mp_obj_t out) {
    int r = lsp_finish(STATE(st), WR(out, SIGLEN));
    scrub();
    if (r != 1) {
        mp_raise_ValueError(MP_ERROR_TEXT("fault"));
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_2(finish_obj, py_finish);
// verify(P, root, message36, sig): True if sig is this key's signature of the message.
static mp_obj_t py_verify(size_t n, const mp_obj_t *a) {
    return mp_obj_new_bool(lsp_verify(RD(a[0], N), RD(a[1], N), RD(a[2], MSG), RD(a[3], SIGLEN)));
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(verify_obj, 4, 4, py_verify);
static mp_obj_t py_wipe(mp_obj_t st) { lsp_wipe(STATE(st)); return mp_const_none; }
static MP_DEFINE_CONST_FUN_OBJ_1(wipe_obj, py_wipe);

mp_obj_t mpy_init(mp_obj_fun_bc_t *self, size_t n_args, size_t n_kw, mp_obj_t *args) {
    MP_DYNRUNTIME_INIT_ENTRY
    mp_store_global(MP_QSTR_size, MP_OBJ_FROM_PTR(&size_obj));
    mp_store_global(MP_QSTR_param, MP_OBJ_FROM_PTR(&param_obj));
    mp_store_global(MP_QSTR_kept, MP_OBJ_FROM_PTR(&kept_obj));
    mp_store_global(MP_QSTR_fold, MP_OBJ_FROM_PTR(&fold_obj));
    mp_store_global(MP_QSTR_root, MP_OBJ_FROM_PTR(&root_obj));
    mp_store_global(MP_QSTR_begin, MP_OBJ_FROM_PTR(&begin_obj));
    mp_store_global(MP_QSTR_grind, MP_OBJ_FROM_PTR(&grind_obj));
    mp_store_global(MP_QSTR_fors, MP_OBJ_FROM_PTR(&fors_obj));
    mp_store_global(MP_QSTR_low, MP_OBJ_FROM_PTR(&low_obj));
    mp_store_global(MP_QSTR_top, MP_OBJ_FROM_PTR(&top_obj));
    mp_store_global(MP_QSTR_feed, MP_OBJ_FROM_PTR(&feed_obj));
    mp_store_global(MP_QSTR_finish, MP_OBJ_FROM_PTR(&finish_obj));
    mp_store_global(MP_QSTR_verify, MP_OBJ_FROM_PTR(&verify_obj));
    mp_store_global(MP_QSTR_wipe, MP_OBJ_FROM_PTR(&wipe_obj));
    MP_DYNRUNTIME_INIT_EXIT
}
#endif

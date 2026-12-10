// The wedgie's signer (mp/slh/slh.c, not changed: included as it is) with a message of any length, for NIST's vectors.
// slh.c's own test main keeps the message in 4,096 bytes; NIST's go to 8,427.
//   cc -O2 -o slh_acvp tools/slh_acvp.c
//   slh_acvp <set 0|1> <sk_seed> <sk_prf> <pk_seed> < message.hex      prints the root, then the signature
#define SLH_HOST
#define main slh_host_main
#include "../mp/slh/slh.c"
#undef main

int main(int argc, char **argv) {
    if (argc != 5) {
        return 2;
    }
    static char text[1 << 16];
    static uint8_t msg[1 << 15];
    static slh_t c;
    uint8_t sk_seed[64], sk_prf[64], pk_seed[64], root[N], part[4096];
    size_t got = fread(text, 1, sizeof text - 1, stdin);
    while (got && (text[got - 1] == '\n' || text[got - 1] == '\r')) {
        got--;
    }
    text[got] = 0;
    if (strlen(argv[2]) != 2 * N || strlen(argv[3]) != 2 * N || strlen(argv[4]) != 2 * N || got / 2 > sizeof msg) {
        return 2;
    }
    int set = atoi(argv[1]);
    unhex(argv[2], sk_seed); unhex(argv[3], sk_prf); unhex(argv[4], pk_seed);
    size_t msglen = unhex(text, msg);
    slh_root(&c, set, sk_seed, pk_seed, root);
    hex(root, N); printf("\n");
    if (!slh_begin(&c, set, sk_seed, sk_prf, pk_seed, root, msg, msglen, part)) {
        return 5;
    }
    hex(part, N);
    uint32_t k = c.k, hp = c.hp;        // the last layer wipes the state
    for (uint32_t i = 0; i < k; i++) {
        size_t len = slh_fors(&c, i, part, sizeof(part));
        if (!len) {
            return 4;                   // it found a fault (there is none here: that would be a bug)
        }
        hex(part, len);
    }
    int left;
    do {
        left = slh_layer(&c, part, sizeof(part));
        if (left < 0) {
            return 4;
        }
        hex(part, (WLEN + hp) * N);
    } while (left);
    printf("\n");
    return 0;
}

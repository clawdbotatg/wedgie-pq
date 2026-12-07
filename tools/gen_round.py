"""Writes lsf_round.h: Keccak-f[1600], its 24 rounds unrolled two at a time (3.5x faster on an RP2040 than loops).
  python3 tools/gen_round.py > mp/lsf/lsf_round.h"""
rot = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]   # rot[x][y]
def rnd(a, e, rc):
    L = []
    for x in range(5):
        L.append(f"c{x} = {a}[{x}] ^ {a}[{x + 5}] ^ {a}[{x + 10}] ^ {a}[{x + 15}] ^ {a}[{x + 20}];")
    for x in range(5):
        L.append(f"d{x} = c{(x + 4) % 5} ^ ROL(c{(x + 1) % 5}, 1);")
    for y in range(5):
        for X in range(5):
            xp = [q for q in range(5) if (2 * q + 3 * X) % 5 == y][0]
            r, src = rot[xp][X], f"({a}[{xp + 5 * X}] ^ d{xp})"
            L.append(f"b{X} = {('ROL(' + src + ', ' + str(r) + ')') if r else src};")
        for X in range(5):
            L.append(f"{e}[{X + 5 * y}] = b{X} ^ (~b{(X + 1) % 5} & b{(X + 2) % 5});")
    L.append(f"{e}[0] ^= {rc};")
    return "\n        ".join(L)
print("// Made by gen_round.py. Keccak-f[1600]: s is 25 lanes.")
print("static void f1600(uint64_t *s) {")
print("    uint64_t e[25], c0, c1, c2, c3, c4, d0, d1, d2, d3, d4, b0, b1, b2, b3, b4;")
print("#ifdef LSF_HOST\n    perms++;\n#endif")
print("    for (int r = 0; r < 24; r += 2) {\n        " + rnd("s", "e", "RC[r]") + "\n        " + rnd("e", "s", "RC[r + 1]") + "\n    }")
print("}")

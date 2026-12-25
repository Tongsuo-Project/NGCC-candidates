#!/usr/bin/env python3
"""gen_ntt_ref_consts.py -- emit compile-time static const scalar NTT tables
into @@AUTOGEN:ntt_ref_consts@@ of ref/ntt/<qset>/ntt_ref.c.

Replaces the lazy runtime ntt_ref_init() mutable globals (RINV, ZMONT,
NINVTOMONT, ntt_ref_R2) with read-only compile-time constants so scalar NTT
calls are thread-safe without synchronization.
"""
import os

import autogen

SETS = (
    ("q15361n256", 256, 15361, 8),
    ("q61441n512", 512, 61441, 9),
    ("q59393n1024", 1024, 59393, 10),
)
R = 65536


def mod_order(g, q):
    n = q - 1
    m = q - 1
    p = 2
    while p * p <= m:
        if m % p == 0:
            while m % p == 0:
                m //= p
            while n % p == 0 and pow(g, n // p, q) == 1:
                n //= p
        p += 1
    if m > 1:
        while n % m == 0 and pow(g, n // m, q) == 1:
            n //= m
    return n


def prim_root(order, q):
    for g in range(2, q):
        if mod_order(g, q) == order:
            return g
    raise RuntimeError("no primitive root of order %d mod %d" % (order, q))


def brv(x, bits):
    r = 0
    for i in range(bits):
        r |= ((x >> i) & 1) << (bits - 1 - i)
    return r


def emit_qset(n, q, bits):
    rinv = pow(R % q, q - 2, q)
    w = prim_root(2 * n, q)
    assert pow(w, n, q) == q - 1
    r2 = ((R % q) * (R % q)) % q
    ninv_tomont = (pow(n, q - 2, q) * r2) % q
    zmont = [(pow(w, brv(k, bits), q) * (R % q)) % q for k in range(n)]
    rows = []
    for i in range(0, n, 12):
        rows.append("    " + ", ".join("%uu" % v for v in zmont[i:i + 12]) + ",")
    body = (
        "/* Precomputed scalar NTT constants (tools/gen_ntt_ref_consts.py):\n"
        " * smallest primitive (2*%d)-th root w = %d mod %d. */\n"
        "static const uint32_t RINV = %uu;\n"
        "static const uint16_t NINVTOMONT = %uu;\n"
        "const uint16_t ntt_ref_R2 = %uu;\n"
        "static const uint16_t ZMONT[NTT_N] = {\n%s\n};\n"
        % (n, w, q, rinv, ninv_tomont, r2, "\n".join(rows))
    )
    return w, rinv, r2, ninv_tomont, body


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    log = ["gen_ntt_ref_consts.py -- scalar NTT compile-time constants", ""]
    for qset, n, q, bits in SETS:
        w, rinv, r2, ninv_tomont, body = emit_qset(n, q, bits)
        path = os.path.normpath(
            os.path.join(here, "..", "ref", "ntt", qset, "ntt_ref.c"))
        autogen.patch_region(path, "ntt_ref_consts", body)
        log.append(
            "%s (n=%d, q=%d): w=%d RINV=%d R2=%d NINVTOMONT=%d"
            % (qset, n, q, w, rinv, r2, ninv_tomont))
        print("Patched @@AUTOGEN:ntt_ref_consts@@ in %s" % path)
    logdir = os.path.join(here, "log")
    os.makedirs(logdir, exist_ok=True)
    with open(os.path.join(logdir, "ntt_ref_consts.txt"), "w") as f:
        f.write("\n".join(log) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

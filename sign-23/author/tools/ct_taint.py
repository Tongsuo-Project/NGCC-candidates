#!/usr/bin/env python3
"""Secret-dependent branch and address gate (Valgrind Memcheck taint).

The static scan (tools/ct_scan.py) only blacklists variable-latency mnemonics;
it cannot tell whether a conditional jump or a memory address depends on
secret data.  This gate answers that question dynamically.  For every cell of

    {backend in ref, avx2} x {gcc, clang} x {-O2, -O3, -Os} x {mode} x {xof}

it builds tools/dudect/timecop_smoke.c against the production signing sources
with the production flags plus -g, marks the keygen seed, the secret part of
sk and the signing randomness UNDEFINED, and runs one keygen + sign + verify
under stock Memcheck.  Memcheck then reports

  * UninitCondition: a conditional jump (jcc) whose condition depends on
    secret data.  cmov/setcc/blend selects are NOT reported (Memcheck
    propagates their definedness instead), so this is exactly the
    secret-branch class;
  * UninitValue: a secret value used as a memory address (secret index).

Every report is matched against ALLOW below: a reviewed list of places where
the tainted value is public by the scheme design (rejection-loop decisions
whose outcome is visible through the run time anyway, the challenge, the
signature encoder working on the public response).  Anything else fails the
gate.  Each allowlist entry names the innermost frame's function and file;
an entry may also require a specific caller to keep the match narrow.

The avx512 backend cannot run under Valgrind (no AVX-512 decoder); its
secret selects are covered by the static branch class of tools/ct_scan.py
(lines marked `ct: no branch`).

Usage:
    python3 tools/ct_taint.py                      # full matrix
    python3 tools/ct_taint.py --backends avx2 --ccs gcc --opts=-O3 --modes 128
    python3 tools/ct_taint.py --list               # print every site, no gate
"""
from __future__ import annotations

import argparse
import datetime as _dt
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
QSETS = {128: "q15361n256", 256: "q61441n512", 512: "q59393n1024"}
HARNESS = ROOT / "tools" / "dudect" / "timecop_smoke.c"
SUBMISSION_FLAGS = False
SPINE = ["sign.c", "polyvec.c", "sampler.c", "sampler_u.c", "irs.c",
         "rounding.c", "packing.c", "poly.c", "poly_ntt.c", "reduce.c",
         "rans.c", "approx_exp.c", "approx_log.c"]

# Reviewed allowlist.  Each entry is
#   (kind, innermost-function regex, innermost-file regex,
#    source-line regex or None, any-frame regex or None, reason)
# kind is BRANCH, ADDRESS or ANY.  The source-line regex is matched against
# the text of the reported source line, so an entry keeps matching when code
# moves but stops matching when the statement itself changes.  The any-frame
# regex marks a public subtree: the report is accepted if some frame of the
# stack is that function.
ALLOW = [
    # Public subtrees: inputs derived from the secret seed but public by
    # construction, which the harness cannot declassify in place.
    ("ANY", r".*", r".*", None, r"expand_a\w*",
     "ExpandA: the matrix A comes from the public seed rho"),
    ("ANY", r".*", r".*", None, r"sample_c\w*",
     "SampleC: the challenge c is public (part of the signature)"),
    ("ANY", r".*", r".*", None, r"pack_sig|shuttle_rans_encode",
     "signature encoder: runs on the final response, which is public output"),
    # Rejection-loop control.  The number of attempts is visible from the
    # running time, and for rejection sampling the accepted values are
    # independent of how many candidates were rejected.
    ("BRANCH", r"sign_internal", r"sign\.c", r"if \(!ok\)|if \(unpack_sk\(", None,
     "signing restart decision (attempt count is public) and the sk range "
     "check (fails only on a malformed key)"),
    ("BRANCH", r"keygen_from_xi\w*|crypto_sign_keypair_xi", r"sign\.c",
     r"if \(!ok\)", None, "keygen restart decision: attempt count is public"),
    ("BRANCH", r"\w+", r"polyvec\.c",
     r"if \((?:keep|take) && \*?coefcnt < count\)|"
     r"if \(\*cnt < want &&|"
     r"if \(gauss_finalize\(|&& \*?coefcnt < count\)|!reject\)",
     None,
     "sampler accept bit / output counter: the accepted values are "
     "independent of the rejection pattern"),
    # The same reviewed sites as they appear in link-time-optimized builds,
    # where the callee is inlined across translation units and Memcheck
    # reports the innermost frame without a function name.  They are keyed
    # on the statement text instead of the function.
    ("BRANCH", r".*", r"packing\.c", r"return fail \? -1 : 0;",
     r"sign_internal",
     "sk range check inlined into Sign (fails only on a malformed key)"),
    ("ANY", r".*", r"polyvec\.c",
     r"while \(j > \(uint32_t\)i\);|c->coeffs\[i\] = c->coeffs\[j\];|"
     r"c->coeffs\[j\] = 1;",
     r"sign_internal|crypto_sign_verify",
     "SampleC inlined: the challenge c is public"),
    ("BRANCH", r"keygen_from_xi\w*|crypto_sign_keypair_xi", r"sign\.c",
     r"ok = keygen_norm_ok\(", None,
     "keygen restart decision with the norm test inlined"),
    ("BRANCH", r".*", r"rounding\.c", r"return ge_lo & le_hi;", None,
     "keygen norm window test merged with the restart decision"),
    ("BRANCH", r"main", r"(?:.*/)?timecop_smoke\.c", r"crypto_sign_keypair_xi\(",
     None,
     "keygen fully inlined into the harness: the norm window result feeds "
     "the restart loop and the return code (attempt count is public)"),
]

ALLOW_RE = [(k, re.compile(f"^(?:{f})$"), re.compile(f"^(?:{s})$"),
             re.compile(t) if t else None, re.compile(f"^(?:{c})$") if c else None,
             why) for k, f, s, t, c, why in ALLOW]

_SRC_CACHE = {}


def source_line(path, line):
    try:
        n = int(line)
    except ValueError:
        return ""
    if path not in _SRC_CACHE:
        try:
            _SRC_CACHE[path] = Path(path).read_text(errors="replace").splitlines()
        except OSError:
            _SRC_CACHE[path] = []
    lines = _SRC_CACHE[path]
    if not 1 <= n <= len(lines):
        return ""
    return lines[n - 1].strip()


def backend_cflags(backend, mode, opt, xof):
    qs = QSETS[mode]
    base = [opt, "-gdwarf-4", "-std=c99", "-DDISABLE_NAMESPACE=1",
            f"-DSHUTTLE_MODE={mode}", "-I../tools"]
    # The submission flag strings carry neither -fwrapv nor (for ref) LTO;
    # the vectorized packages are linked with -flto.  SUBMISSION_FLAGS
    # selects exactly those code-generation flags so that the gate also
    # covers the binaries that are shipped; the default keeps -fwrapv.
    if SUBMISSION_FLAGS:
        if backend != "ref":
            base += ["-flto", "-fomit-frame-pointer"]
    else:
        base.append("-fwrapv")
    if xof == "sha3":
        base.append("-DSHA3_MODE")
    if backend == "ref":
        return base + ["-I.", "-Itest", f"-Intt/{qs}"]
    if backend == "avx2":
        return base + ["-march=x86-64", "-mavx2", "-mtune=native", "-mbmi2",
                       "-mpopcnt", "-mno-avx512f", "-I.", "-I../ref",
                       "-I../ref/test", f"-I../ref/ntt/{qs}",
                       "-DUSE_AVX2_NTT", "-DUSE_AVX2_SAMPLER",
                       "-DUSE_AVX2_SHAKE4X", "-DUSE_AVX2_XOF_NWAY"]
    raise ValueError(backend)


def backend_sources(backend, mode, xof):
    qs = QSETS[mode]
    # Scheme XOF sources, as linked by the backend Makefiles (XOF_SRCS and
    # NWAY_XOF): the scheme-owned SM3 XOF (sm3xof.c) under NGCC, the scalar
    # Keccak under SHA3.  The harness injects xi and rnd directly, so the
    # harness-side SM3 DRBG (drng.c) is not linked.
    if backend == "ref":
        xs = ["symmetric.c"]
        xs += ["fips202.c"] if xof == "sha3" else ["sm3xof.c"]
        return SPINE + xs + [f"ntt/{qs}/ntt_ref.c"]
    if backend == "avx2":
        xs = ["symmetric.c", "symmetric_avx2.c"]
        if xof == "sha3":
            xs += ["fips202.c", "fips202x4.c", "f1600x4.S"]
        else:
            xs += ["sm3xof.c", "drng_avx2.c", "auxfunc_avx2.c"]
        return SPINE + xs + [f"{qs}/ntt.S", f"{qs}/ntt_consts.c",
                             f"../ref/ntt/{qs}/ntt_ref.c"]
    raise ValueError(backend)


def frames_of(err):
    out = []
    stack = err.find("stack")
    if stack is None:
        return out
    for fr in stack.findall("frame"):
        out.append((fr.findtext("fn") or "?", fr.findtext("file") or "?",
                    fr.findtext("line") or "?", fr.findtext("dir") or "",
                    fr.findtext("ip") or ""))
    return out


# Memcheck maps a position-independent executable at this base on amd64.
PIE_BASE = 0x108000
_LINEMAP = {}


def objdump_line(binp, ip):
    """Last non-zero source line at or before ip in `objdump -dl` order.

    clang sometimes attaches line 0 to a branch; the line-table row that
    precedes it in the listing is the statement the branch belongs to."""
    if binp not in _LINEMAP:
        txt = subprocess.run(["objdump", "-d", "-l", "--no-show-raw-insn", str(binp)],
                             text=True, capture_output=True).stdout
        m, cur = {}, None
        for ln in txt.splitlines():
            mm = re.match(r"^(/.*):(\d+)(?: \(discriminator \d+\))?$", ln)
            if mm:
                if int(mm.group(2)) > 0:
                    cur = (mm.group(1), mm.group(2))
                continue
            mm = re.match(r"^\s+([0-9a-f]+):\t", ln)
            if mm and cur:
                m[int(mm.group(1), 16)] = cur
        _LINEMAP[binp] = m
    try:
        off = int(ip, 16) - PIE_BASE
    except ValueError:
        return None
    return _LINEMAP[binp].get(off)


def classify(kind, frames, binp):
    if not frames:
        return None
    fn, src, line, d, ip = frames[0]
    path = str(Path(d) / src)
    if line in ("0", "?"):
        hit = objdump_line(binp, ip)
        if hit:
            path, line = hit
    if line in ("0", "?") and len(frames) > 1:
        # An inlined callee without line information: classify the report
        # by the call site, which is the statement it was inlined into.
        fn, src, line, d, ip = frames[1]
        path = str(Path(d) / src)
    text = source_line(path, line)
    names = [f[0].split(".")[0] for f in frames]
    inlined = fn == "UnknownInlinedFun"
    for k, fre, sre, tre, cre, why in ALLOW_RE:
        if k != "ANY" and k != kind:
            continue
        if not ((inlined or fre.match(fn.split(".")[0])) and sre.match(src)):
            continue
        if inlined and tre is None and cre is None:
            continue
        if tre is not None and not tre.search(text):
            continue
        if cre is not None and not any(cre.match(n) for n in names):
            continue
        return why
    return None


def run_cell(backend, cc, opt, mode, xof, workdir, vg):
    cwd = ROOT / backend
    tag = f"{backend}_{cc}_{opt.lstrip('-')}_{mode}_{xof}"
    binp = workdir / f"taint_{tag}"
    xmlp = workdir / f"taint_{tag}.xml"
    cmd = [cc, *backend_cflags(backend, mode, opt, xof), str(HARNESS),
           *backend_sources(backend, mode, xof), "-lm", "-o", str(binp)]
    p = subprocess.run(cmd, cwd=str(cwd), text=True, capture_output=True)
    if p.returncode != 0:
        return "BUILDFAIL", [p.stderr[-2000:]], []
    p = subprocess.run([vg, "--tool=memcheck", "-q", "--xml=yes",
                        f"--xml-file={xmlp}", "--error-limit=no",
                        "--read-inline-info=yes", str(binp)],
                       text=True, capture_output=True)
    if "PASS timecop_smoke" not in p.stdout:
        return "RUNFAIL", [p.stdout[-1000:], p.stderr[-2000:]], []
    root = ET.parse(xmlp).getroot()
    bad, ok = [], []
    seen = set()
    for err in root.findall("error"):
        kind = err.findtext("kind")
        if kind not in ("UninitCondition", "UninitValue"):
            continue
        frames = frames_of(err)
        key = (kind, frames[0][:3] if frames else None)
        if key in seen:
            continue
        seen.add(key)
        where = " <- ".join(f"{f}({Path(s).name}:{l})" for f, s, l, _, _ in frames[:5])
        label = "BRANCH" if kind == "UninitCondition" else "ADDRESS"
        why = classify(label, frames, binp)
        (ok if why else bad).append(f"{label} {where}" + (f"  # {why}" if why else ""))
    return ("FAIL" if bad else "PASS"), bad, ok


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--backends", default="ref avx2")
    ap.add_argument("--ccs", default="gcc clang")
    ap.add_argument("--opts", default="-O2 -O3 -Os")
    ap.add_argument("--modes", default="128 256 512")
    ap.add_argument("--xofs", default="ngcc sha3")
    ap.add_argument("--workdir", default=os.environ.get(
        "CT_TAINT_WORKDIR", "/var/tmp/shuttle-ct-taint"))
    ap.add_argument("--valgrind", default=os.environ.get("VALGRIND", "valgrind"))
    ap.add_argument("--report", default=str(ROOT / "test" / "ct_taint_matrix.txt"))
    ap.add_argument("--submission-flags", action="store_true",
                    help="build with the submission code-generation flags "
                         "(no -fwrapv; -flto -fomit-frame-pointer on avx2)")
    ap.add_argument("--list", action="store_true",
                    help="also print allowlisted sites")
    a = ap.parse_args()
    global SUBMISSION_FLAGS
    SUBMISSION_FLAGS = a.submission_flags
    vg = shutil.which(a.valgrind)
    if not vg:
        print("ct_taint: valgrind not found", file=sys.stderr)
        return 2
    workdir = Path(a.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    lines = [f"# ct_taint matrix  {_dt.datetime.now().isoformat(timespec='seconds')}",
             f"# valgrind: {subprocess.run([vg, '--version'], text=True, capture_output=True).stdout.strip()}"]
    fails = 0
    for backend in a.backends.split():
        for cc in a.ccs.split():
            for opt in a.opts.split():
                for mode in map(int, a.modes.split()):
                    for xof in a.xofs.split():
                        verdict, bad, ok = run_cell(backend, cc, opt, mode, xof,
                                                    workdir, vg)
                        head = (f"{verdict}: backend={backend} cc={cc} opt={opt} "
                                f"mode={mode} xof={xof} flagged={len(bad)} "
                                f"allowlisted={len(ok)}")
                        print(head, flush=True)
                        lines.append(head)
                        for b in bad:
                            print("    " + b)
                            lines.append("    " + b)
                        if a.list:
                            for o in ok:
                                print("    allow " + o)
                        lines += ["    allow " + o for o in ok]
                        if verdict != "PASS":
                            fails += 1
    verdict = "PASS" if fails == 0 else f"FAIL ({fails} cells)"
    lines.append(f"CT_TAINT_VERDICT: {verdict}")
    Path(a.report).parent.mkdir(parents=True, exist_ok=True)
    Path(a.report).write_text("\n".join(lines) + "\n")
    print(f"CT_TAINT_VERDICT: {verdict}  (report: {a.report})")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

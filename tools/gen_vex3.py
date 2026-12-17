#!/usr/bin/env python3
"""gen_vex3.py — gera src/disasm/vex3_tbl.inc (VEX3 C4: mapas 0F/0F38/0F3A,
W=0/1, L=0/1, pp=0..3) e o manifesto tests/expected/vex3.tsv.

Requer capstone (ferramenta de desenvolvimento; o BUILD nao depende dele).
Mesma metodologia do gen_vex2.py: para cada (mm, pp, W, L, opcode) monta
alvos VEX3 canonicos (C4, com decorador NASM `{vex3}` que forca o prefixo
longo) e pergunta ao NASM qual texto reencoda os bytes exatos. Opcodes de
grupo (ModRM.reg = /N) sao derivados varrendo reg=0..7 e ficam numa
sub-tabela indexada por (ModRM>>3)&7. Entradas que o NASM normaliza
(W/L reservados ou ignorados) ficam em db, com contagem no manifesto.

Uso: python tools\\gen_vex3.py
"""
import itertools
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path(__file__).resolve().parent.parent
NASM = r"C:\Nasm\nasm.exe"
OUT_INC = ROOT / "src" / "disasm" / "vex3_tbl.inc"
OUT_TSV = ROOT / "tests" / "expected" / "vex3.tsv"

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
GP32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"]
GP64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]

ROLE = {"R": 1, "V": 2, "M": 3, "I": 4}
CLASS = {"V16": 1, "V32": 2, "G32": 3, "K": 4, "M": 5, "M4": 6, "M8": 7,
         "I8": 8, "G64": 9, "M1": 10, "M2": 11}
MEMKW = [None, "dword", "qword", "byte", "word"]
MEMCLS = {"byte": "M1", "word": "M2", "dword": "M4", "qword": "M8"}

_asm_cache = {}
_dec_cache = {}

def dec(b):
    key = bytes(b)
    if key in _dec_cache:
        return _dec_cache[key]
    try:
        insns = list(md.disasm(key, 0x1000))
    except Exception:
        insns = []
    out = None
    if insns:
        i = insns[0]
        if i.size == len(key) and not i.mnemonic.startswith("("):
            out = i
    _dec_cache[key] = out
    return out

def v3(mm, pp, w, L, vvvv, rbar=1, xbar=1, bbar=1):
    p0 = ((rbar & 1) << 7) | ((xbar & 1) << 6) | ((bbar & 1) << 5) | (mm & 0x1F)
    p1 = ((w & 1) << 7) | ((~vvvv & 0xF) << 3) | ((L & 1) << 2) | (pp & 3)
    return [0xC4, p0, p1]

def assemble(src):
    if src in _asm_cache:
        return _asm_cache[src]
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "t.asm"
        o = Path(td) / "t.bin"
        p.write_text("bits 64\ndefault rel\n" + src + "\n", encoding="ascii")
        r = subprocess.run([NASM, "-f", "bin", "-o", str(o), str(p)],
                           capture_output=True, text=True)
        out = o.read_bytes() if r.returncode == 0 else None
    _asm_cache[src] = out
    return out

def kinds_of(i):
    out = []
    for o in i.operands:
        if o.type == 1:
            name = i.reg_name(o.reg) or "?"
            if name.startswith("xmm"):
                out.append(("V16", None))
            elif name.startswith("ymm"):
                out.append(("V32", None))
            elif name[0] == "k" and name[1:].isdigit():
                out.append(("K", None))
            elif name in GP64:
                out.append(("G64", None))
            elif name in GP32:
                out.append(("G32", None))
            else:
                out.append(("?", None))
        elif o.type == 2:
            out.append(("I8", None) if (o.size or 0) == 1 else ("?", None))
        elif o.type == 3:
            out.append(("M", None))
        else:
            out.append(("?", None))
    return out

def reg_name(cls, n):
    if cls == "V16":
        return "xmm%d" % n
    if cls == "V32":
        return "ymm%d" % n
    if cls == "K":
        return "k%d" % (n & 7)
    if cls == "G32":
        return GP32[n & 15]
    if cls == "G64":
        return GP64[n & 15]
    return "?"

def render(mne, kinds, roles, memkw):
    parts = []
    for k, (cls, _) in enumerate(kinds):
        if cls in ("V16", "V32", "G32", "G64", "K"):
            idx = {"R": 1, "V": 2, "M": 3}[roles[k]]
            parts.append(reg_name(cls, idx))
        elif cls == "M":
            parts.append(("%s [rax]" % memkw) if memkw else "[rax]")
        elif cls == "I8":
            parts.append("0x1b")
    body = (mne + " " + ", ".join(parts)) if parts else mne
    return "    {vex3} %s" % body

def try_shapes(mne, kinds, target):
    if any(c == "?" for c, _ in kinds):
        return None
    reg_idx = [k for k, (cls, _) in enumerate(kinds) if cls not in ("M", "I8")]
    has_mem = any(c == "M" for c, _ in kinds)
    if has_mem:
        cand = list(itertools.permutations(["R", "V"], len(reg_idx)))
    else:
        # ordem de preferencia: RVM / RM / VM / RV / ... (formas VEX comuns)
        n = len(reg_idx)
        pref = {(3, 0, 1): 0, (1, 2): 0, (2, 2): 0, (1, 1): 0}
        orders = list(itertools.permutations(["R", "V", "M"], n))
        def rank(o):
            if n == 3:
                return 0 if o == ("R", "V", "M") else 1
            if n == 2:
                pri = [("R", "M"), ("V", "M"), ("R", "V"),
                       ("M", "R"), ("V", "R"), ("M", "V")]
                return pri.index(o)
            if n == 1:
                return [("R",), ("V",), ("M",)].index(o)
            return 0
        cand = sorted(orders, key=rank)
    if len(reg_idx) > 3:
        return None
    mem_opts = MEMKW if has_mem else [None]
    for order in cand:
        roles = dict(zip(reg_idx, order))
        for memkw in mem_opts:
            txt = render(mne, kinds, roles, memkw)
            if assemble(txt) == target:
                ops = []
                for k, (cls, _) in enumerate(kinds):
                    role = roles[k] if k in roles else {"M": "M", "I8": "I"}[cls]
                    c = cls
                    if cls == "M" and memkw:
                        c = MEMCLS[memkw]
                    ops.append((role, c))
                return ops, txt.strip(), memkw
    return None

def build_bytes(mm, pp, w, L, op, vvvv, tail, imm, reg=1):
    b = v3(mm, pp, w, L, vvvv) + [op]
    if tail == "rr":
        b.append(0xC0 | ((reg & 7) << 3) | 3)
    elif tail == "mem":
        b.append(((reg & 7) << 3) | 0)
    if imm:
        b.append(0x1B)
    return b

def attempt(mm, pp, w, L, op, vvvv, tail, imm, reg=1):
    b = build_bytes(mm, pp, w, L, op, vvvv, tail, imm, reg)
    i = dec(b)
    if not i:
        return None, None, None, False
    return i.mnemonic, try_shapes(i.mnemonic, kinds_of(i), bytes(b)), tail != "none", imm

def search(mm, pp, w, L, op, reg=1, allow_none=True):
    hit = None
    seen = None
    # 1) tentativas com ModRM (rr/mem). Se nenhuma decodifica, pode ser
    # instrucao sem ModRM (ex.: vzeroupper) — so entao tenta tail none.
    for vvvv, vtag in ((2, "used"), (0, "unused")):
        for tail in ("rr", "mem"):
            for imm in (False, True):
                mne, r, modrm, immf = attempt(
                    mm, pp, w, L, op, vvvv, tail, imm, reg)
                if mne and seen is None:
                    seen = (mne, vtag, modrm, immf)
                if r:
                    hit = (mne, vtag, r[0], r[1], modrm, immf, r[2])
                    break
            if hit:
                break
        if hit:
            break
    if hit is None and seen is None and allow_none:
        for vvvv, vtag in ((2, "used"), (0, "unused")):
            for imm in (False, True):
                mne, r, modrm, immf = attempt(
                    mm, pp, w, L, op, vvvv, "none", imm, reg)
                if mne and seen is None:
                    seen = (mne, vtag, False, immf)
                if r:
                    hit = (mne, vtag, r[0], r[1], False, immf, r[2])
                    break
            if hit:
                break
    return hit, seen

def probe_any(mm, pp, w, L, op, reg):
    """Probe barato: algum encoding valido para este reg field?"""
    for vvvv in (0, 2):
        for tail in ("rr", "mem"):
            for imm in (False, True):
                b = build_bytes(mm, pp, w, L, op, vvvv, tail, imm, reg)
                i = dec(b)
                if i:
                    return i.mnemonic, tail != "none", imm
    return None

def has_role_R(hit):
    return hit is not None and any(role == "R" for role, _ in hit[2])

def make_row(mm, pp, w, L, op, reg, hit, seen):
    if hit:
        return {"mm": mm, "pp": pp, "w": w, "L": L, "op": op, "reg": reg,
                "mne": hit[0], "vvvv": hit[1], "ops": hit[2],
                "tmpl": hit[3], "modrm": hit[4], "imm": hit[5],
                "seen_vvvv": None}
    if seen:
        return {"mm": mm, "pp": pp, "w": w, "L": L, "op": op, "reg": reg,
                "mne": seen[0], "vvvv": "db", "ops": None, "tmpl": "",
                "modrm": seen[2], "imm": seen[3], "seen_vvvv": seen[1]}
    return None

def derive():
    rows = []
    groups = defaultdict(dict)     # key -> {reg: row}
    memkw_stats = Counter()
    t0 = time.time()
    for mm in (1, 2, 3):
        for pp in range(4):
            for w in range(2):
                for L in range(2):
                    for op in range(256):
                        key = (mm, pp, w, L, op)
                        hit, seen = search(mm, pp, w, L, op, 1)
                        is_group = False
                        if hit:
                            if has_role_R(hit):
                                row = make_row(*key, None, hit, seen)
                                rows.append(row)
                                if hit[6]:
                                    memkw_stats[str(hit[6])] += 1
                                continue
                            if hit[4]:       # hit com ModRM e sem papel R
                                is_group = True
                        elif seen and seen[2]:
                            # pode ser grupo (reg=1 invalido ou outro /N);
                            # normal tem o mesmo mnemonico em reg 0..7.
                            mn0 = probe_any(*key, 0)
                            mn2 = probe_any(*key, 2)
                            if (mn0 and mn0[0] != seen[0]) or \
                               (mn2 and mn2[0] != seen[0]):
                                is_group = True
                        else:
                            # reg=1 nao decodificou: procura grupo em 0..7
                            for r in range(8):
                                if probe_any(*key, r):
                                    is_group = True
                                    break
                        if is_group:
                            for r in range(8):
                                hitr, seenr = search(mm, pp, w, L, op, r,
                                                     allow_none=False)
                                row = make_row(*key, r, hitr, seenr)
                                if row:
                                    groups[key][r] = row
                                    if hitr and hitr[6]:
                                        memkw_stats[str(hitr[6])] += 1
                        else:
                            row = make_row(*key, None, hit, seen)
                            if row:
                                rows.append(row)
    dt = time.time() - t0
    return rows, groups, memkw_stats, dt

def emit(rows, groups):
    lines = []
    lines.append(";=============================================================================\n")
    lines.append("; Dexter/src/disasm/vex3_tbl.inc\n")
    lines.append("; Tabela VEX3 (C4, mapas 0F/0F38/0F3A): mnemonico + forma de operando.\n")
    lines.append(";\n")
    lines.append("; GERADO por tools/gen_vex3.py (capstone 5.0.7 + NASM como juiz).\n")
    lines.append("; NAO EDITAR A MAO. Regenerar: python tools\\gen_vex3.py\n")
    lines.append(";\n")
    lines.append("; Descritor (20 B, alinhado a 4):\n")
    lines.append(";   dq mnemonico (ou ponteiro p/ tabela de grupo se bit5)\n")
    lines.append(";   db nops | flags (0x80 vvvv=0; 0x40 sem forma; 0x20 grupo;\n")
    lines.append(";                    0x08 ModRM; 0x10 imm8)\n")
    lines.append(";   db role0, class0, role1, class1\n")
    lines.append(";   db role2, class2, role3, class3\n")
    lines.append(";   db 0,0,0\n")
    lines.append("; Indice: vex3_idx[(((mm-1)*4+pp)*2+W)*2+L)*256+op] = id (0xFFFF=db).\n")
    lines.append("; Grupo: id aponta p/ descritor com bit5; dq = vex3_grp_<g> (8 dq);\n")
    lines.append(";        escolha em ((ModRM>>3)&7). 0 = db/legado.\n")
    lines.append(";=============================================================================\n\n")
    lines.append("%define VEX3_DESC_NONE 0xFFFF\n")
    lines.append("%define VEX3_DESC_SIZE 20\n")
    lines.append("%define VEX3_F_GROUP 0x20\n\n")
    # ids: linhas normais + variantes de grupo primeiro; cabecalhos depois
    all_rows = list(rows)
    for key in sorted(groups):
        for r in sorted(groups[key]):
            all_rows.append(groups[key][r])
    ids = {}
    lines.append("section .rodata\n\n")
    for n, r in enumerate(all_rows):
        label = "s_v3_%04d" % n
        r["_label"] = label
        lines.append('%s: db "%s", 0\n' % (label, r["mne"]))
    lines.append("\nalign 8\nvex3_desc:\n")
    for n, r in enumerate(all_rows):
        lines.append("vex3_d_%04d:\n" % n)
        flags = 0
        if r["vvvv"] == "unused":
            flags |= 0x80
        elif r["vvvv"] == "db" and r.get("seen_vvvv") == "unused":
            flags |= 0x80
        if r["ops"] is None:
            flags |= 0x40
            nops = 0
        else:
            nops = len(r["ops"])
        if r["modrm"]:
            flags |= 0x08
        if r["imm"]:
            flags |= 0x10
        ops = list(r["ops"] or []) + [("?", "?")] * (4 - nops)
        lines.append("    dq %s\n" % r["_label"])
        lines.append("    db %d, %d, %d, %d, %d\n" % (
            (nops | flags) & 0xFF,
            ROLE.get(ops[0][0], 0) or 0, CLASS.get(ops[0][1], 0) or 0,
            ROLE.get(ops[1][0], 0) or 0, CLASS.get(ops[1][1], 0) or 0))
        lines.append("    db %d, %d, %d, %d\n" % (
            ROLE.get(ops[2][0], 0) or 0, CLASS.get(ops[2][1], 0) or 0,
            ROLE.get(ops[3][0], 0) or 0, CLASS.get(ops[3][1], 0) or 0))
        lines.append("    db 0, 0, 0\n")
        r["_id"] = n
    # cabecalhos de grupo + tabelas de ponteiros
    grp_headers = []
    warnings = []
    for key in sorted(groups):
        g = groups[key]
        gid = len(grp_headers)
        immflags = {r["imm"] for r in g.values()}
        if len(immflags) > 1:
            warnings.append("grupo %s com imm misto: %s" % (key, immflags))
        any_imm = any(r["imm"] for r in g.values())
        any_modrm = any(r["modrm"] for r in g.values())
        hdr_id = len(all_rows) + len(grp_headers)
        grp_headers.append((key, gid, hdr_id, g, any_imm, any_modrm))
        ids[key] = ("group", hdr_id)
    for key, gid, hdr_id, g, any_imm, any_modrm in grp_headers:
        lines.append("vex3_d_%04d:\n" % hdr_id)
        lines.append("    dq vex3_grp_%03d\n" % gid)
        flags = 0x20 | (0x08 if any_modrm else 0) | (0x10 if any_imm else 0)
        lines.append("    db %d, 0, 0, 0, 0\n" % flags)
        lines.append("    db 0, 0, 0, 0\n")
        lines.append("    db 0, 0, 0\n")
    lines.append("\nalign 8\n")
    for key, gid, hdr_id, g, any_imm, any_modrm in grp_headers:
        lines.append("vex3_grp_%03d:\n" % gid)
        for r in range(8):
            row = g.get(r)
            if row:
                lines.append("    dq vex3_d_%04d\n" % row["_id"])
            else:
                lines.append("    dq 0\n")
    # indice principal
    def id_of(key, reg=None):
        if key in groups:
            return ids[key][1]
        for r in rows:
            if (r["mm"], r["pp"], r["w"], r["L"], r["op"]) == key:
                return r["_id"]
        return 0xFFFF
    row_id_map = {}
    for r in rows:
        row_id_map.setdefault((r["mm"], r["pp"], r["w"], r["L"], r["op"]),
                              r["_id"])
    lines.append("\nalign 8\nvex3_idx:\n")
    for mm in (1, 2, 3):
        for pp in range(4):
            for w in range(2):
                for L in range(2):
                    lines.append("    ; mm=%d pp=%d W=%d L=%d\n" % (mm, pp, w, L))
                    vals = []
                    for op in range(256):
                        key = (mm, pp, w, L, op)
                        if key in groups:
                            vals.append(ids[key][1])
                        else:
                            vals.append(row_id_map.get(key, 0xFFFF))
                    for i in range(0, 256, 16):
                        lines.append("    dw " + ", ".join(
                            "0x%04X" % v for v in vals[i:i + 16]) + "\n")
    OUT_INC.write_text("".join(lines), encoding="utf-8", newline="\n")
    return len(all_rows) + len(grp_headers), warnings

def main():
    rows, groups, memkw, dt = derive()
    nd, warnings = emit(rows, groups)
    all_rows = list(rows)
    for key in sorted(groups):
        all_rows.extend(groups[key][r] for r in sorted(groups[key]))
    OUT_TSV.parent.mkdir(parents=True, exist_ok=True)
    with OUT_TSV.open("w", encoding="utf-8", newline="\n") as f:
        f.write("# mm\tpp\tW\tL\top\treg\tvvvv\tmnemonic\tshape\ttemplate\tmodrm\timm\n")
        for r in all_rows:
            shape = "" if r["ops"] is None else " ".join("%s:%s" % o for o in r["ops"])
            reg = "-" if r["reg"] is None else str(r["reg"])
            f.write("%d\t%d\t%d\t%d\t%02X\t%s\t%s\t%s\t%s\t%s\t%d\t%d\n" % (
                r["mm"], r["pp"], r["w"], r["L"], r["op"], reg, r["vvvv"],
                r["mne"], shape, r["tmpl"],
                1 if r["modrm"] else 0, 1 if r["imm"] else 0))
    print("linhas: %d | descritores: %d | grupos: %d | db: %d | tempo: %.1fs" % (
        len(all_rows), nd, len(groups),
        sum(1 for r in all_rows if r["ops"] is None), dt))
    print("vvvv:", dict(Counter(r["vvvv"] for r in all_rows)))
    print("memkw:", dict(memkw))
    print("mapas:", dict(Counter(r["mm"] for r in all_rows)))
    print("grupos:", dict(Counter(len(g) for g in groups.values())))
    for w in warnings:
        print("AVISO:", w)

if __name__ == "__main__":
    main()

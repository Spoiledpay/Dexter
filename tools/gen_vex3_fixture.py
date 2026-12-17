#!/usr/bin/env python3
"""gen_vex3_fixture.py — gera tests/vex3nat.asm + tests/expected/vex3nat.tsv.

Le tests/expected/vex3.tsv (de tools/gen_vex3.py) e monta um fixture com
variacoes de cada entrada VEX3 (mapas 0F/0F38/0F3A):
  - reg/reg canonico (reg=1/rm=3/vvvv=2, ou grupo /N fixo)
  - reg/reg com extensoes altas (reg=10, rm=13, vvvv=11)
  - memoria [rax] / [rbx+0x10] / [rsi+rcx*4+0x1000] e variantes com
    base/indice estendidos ([r9], [rsi+r10*4+0x1000])
  - imediato do proprio encoding (0x1B) quando a forma tem I:I8
Cada variante so entra se o capstone decodificar o mesmo mnemonico E o NASM
reencodar os bytes com o texto que o Dexter deve emitir (juiz duplo).

Saida: fixture (payload inalcancavel apos ExitProcess, exit 42) + manifesto
com expectativa por instrucao (native/db). Regenerar:
  python tools\\gen_vex3.py && python tools\\gen_vex3_fixture.py
"""
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path(__file__).resolve().parent.parent
NASM = r"C:\Nasm\nasm.exe"
IN_TSV = ROOT / "tests" / "expected" / "vex3.tsv"
OUT_ASM = ROOT / "tests" / "vex3nat.asm"
OUT_TSV = ROOT / "tests" / "expected" / "vex3nat.tsv"

md = Cs(CS_ARCH_X86, CS_MODE_64)
GP32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"]
GP64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]

HEADER = """; vex3nat.asm — CORPUS 2c: VEX3 (C4, mapas 0F/0F38/0F3A), variacoes.
; FONTE SAGRADA DO CORPUS: nunca gerar .asm em cima deste arquivo!
; GERADO por tools/gen_vex3_fixture.py — nao editar a mao.
; Payload inalcancavel (apos ExitProcess); o fixture sai com 42.
bits 64
default rel

global main
extern ExitProcess

section .text
main:
    sub rsp, 40
    mov ecx, 42
    call ExitProcess

; ---- payload VEX3 (uma instrucao por linha) ----
"""

FOOTER = """
section .rdata
align 8
vex3data: dq 0x3FF0000000000000
"""

_asm_cache = {}

def dec(b):
    try:
        insns = list(md.disasm(bytes(b), 0x1000))
    except Exception:
        return None
    if not insns:
        return None
    i = insns[0]
    if i.size != len(b) or i.mnemonic.startswith("("):
        return None
    return i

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

def load_rows():
    rows = []
    for line in IN_TSV.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        p = line.split("\t")
        mm, pp, w, L, op, reg, vvvv, mne, shape, tmpl, modrm, imm = p
        ops = []
        if shape:
            for tok in shape.split():
                role, cls = tok.split(":")
                ops.append((role, cls))
        rows.append({"mm": int(mm), "pp": int(pp), "w": int(w), "L": int(L),
                     "op": int(op, 16),
                     "grp": None if reg == "-" else int(reg),
                     "vvvv": vvvv, "mne": mne, "ops": ops,
                     "modrm": modrm == "1", "imm": imm == "1"})
    return rows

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

def render(mne, ops, regs, memtext, imm, memvariant):
    parts = []
    for role, cls in ops:
        if role == "I":
            parts.append("0x%X" % imm)
            continue
        if role == "M" and memvariant:
            kw = {"M1": "byte ", "M2": "word ", "M4": "dword ",
                  "M8": "qword ", "G32": "dword ", "G64": "qword "}.get(cls, "")
            parts.append("%s[%s]" % (kw, memtext))
            continue
        n = regs.get(role)
        parts.append(reg_name(cls, n))
    body = (mne + " " + ", ".join(parts)) if parts else mne
    return "    {vex3} %s" % body

def encode(row, modrm_reg, rm, vvvv, mode, imm):
    """mode: ('rr',) | ('mem', base, index, scale, disp)
       base/index sao numeros 0..15 ou None; disp: 0/None p/ sem disp."""
    mm, pp, w, L, op = row["mm"], row["pp"], row["w"], row["L"], row["op"]
    # extensoes (P0): Rbar/Xbar/Bbar
    rbar = 0 if (modrm_reg & 8) else 1
    if mode[0] == "rr":
        xbar = 1
        bbar = 0 if (rm & 8) else 1
    else:
        _, base, index, scale, disp = mode
        xbar = 0 if (index is not None and (index & 8)) else 1
        bbar = 0 if (base is not None and (base & 8)) else 1
    p0 = ((rbar & 1) << 7) | ((xbar & 1) << 6) | ((bbar & 1) << 5) | (mm & 0x1F)
    p1 = ((w & 1) << 7) | ((~vvvv & 0xF) << 3) | ((L & 1) << 2) | (pp & 3)
    b = [0xC4, p0, p1, op]
    r3 = (modrm_reg & 7) << 3
    if mode[0] == "rr":
        b.append(0xC0 | r3 | (rm & 7))
    else:
        _, base, index, scale, disp = mode
        if index is not None:
            mod = 2 if disp else 0
            b.append((mod << 6) | r3 | 4)
            sib = ((scale.bit_length() - 1) << 6) | ((index & 7) << 3) | (base & 7)
            b.append(sib)
            if disp:
                b += list((disp & 0xFFFFFFFF).to_bytes(4, "little"))
        else:
            if disp:
                mod = 1 if -128 <= disp <= 127 else 2
                b.append((mod << 6) | r3 | (base & 7))
                if mod == 1:
                    b.append(disp & 0xFF)
                else:
                    b += list((disp & 0xFFFFFFFF).to_bytes(4, "little"))
            else:
                b.append(r3 | (base & 7))
    if imm is not None:
        b.append(imm)
    return b

def find_valid_db_bytes(row):
    """Para linha db: reconstroi bytes validos com os flags da tabela."""
    reg = row["grp"] if row["grp"] is not None else 1
    vopts = [0, 2] if row["vvvv"] == "unused" else [2, 0]
    imm = 0x1B if row["imm"] else None
    kinds = ("rr", "mem") if row["modrm"] else ("none",)
    for vvvv in vopts:
        for kind in kinds:
            if kind == "rr":
                mode = ("rr",)
                b = encode(row, reg, 3, vvvv, mode, imm)
            elif kind == "mem":
                mode = ("mem", 0, None, 1, 0)
                b = encode(row, reg, 0, vvvv, mode, imm)
            else:
                b = encode(row, reg, 3, vvvv, ("rr",), imm)  # fallback abaixo
                # sem ModRM: prefixo + opcode (+ imm)
                mm, pp, w, L, op = row["mm"], row["pp"], row["w"], row["L"], row["op"]
                p0 = 0xE0 | (mm & 0x1F)
                p1 = ((w & 1) << 7) | ((~vvvv & 0xF) << 3) | ((L & 1) << 2) | (pp & 3)
                b = [0xC4, p0, p1, op] + ([imm] if imm is not None else [])
            ci = dec(b)
            if ci and ci.mnemonic == row["mne"]:
                return b
    return None

def main():
    rows = load_rows()
    body = []
    manifest = ["# idx\tbytes\tkind\tmnemonic"]
    idx = 0
    nvars = {"rr": 0, "mem": 0, "db": 0, "skip": 0}
    missing_native = []
    for row in rows:
        ops = row["ops"]
        is_db = row["vvvv"] == "db"
        if is_db:
            b = find_valid_db_bytes(row)
            if not b:
                nvars["skip"] += 1
                continue
            body.append("    db %s   ; %s\n" % (
                ", ".join("0x%02X" % x for x in b), row["mne"]))
            manifest.append("%d\t%s\tdb\t%s" % (
                idx, "".join("%02X" % x for x in b), row["mne"]))
            nvars["db"] += 1
            idx += 1
            continue
        has_imm = any(role == "I" for role, _ in ops)
        has_mem = any(role == "M" for role, _ in ops)
        wire_imm = 0x1B if row["imm"] else None
        render_imm = 0x1B if has_imm else None
        g = row["grp"]
        if row["vvvv"] == "unused":
            v1, v2 = 0, 0
        else:
            v1, v2 = 2, 11
        if not row["modrm"]:
            # sem ModRM (ex.: vzeroupper/vzeroall): prefixo + opcode (+imm)
            mm, pp, w, L, op = row["mm"], row["pp"], row["w"], row["L"], row["op"]
            p0 = 0xE0 | (mm & 0x1F)
            p1 = ((w & 1) << 7) | ((~v1 & 0xF) << 3) | ((L & 1) << 2) | (pp & 3)
            b = [0xC4, p0, p1, op] + ([wire_imm] if wire_imm is not None else [])
            ci = dec(b)
            txt = render(row["mne"], ops, {}, None,
                         render_imm if render_imm is not None else 0x1B, False)
            if ci and ci.mnemonic == row["mne"] and assemble(txt) == bytes(b):
                body.append("    db %s   ; %s\n" % (
                    ", ".join("0x%02X" % x for x in b), txt.strip()))
                manifest.append("%d\t%s\tnative\t%s" % (
                    idx, "".join("%02X" % x for x in b), row["mne"]))
                nvars["rr"] += 1
                idx += 1
            else:
                missing_native.append((row["mm"], row["pp"], row["w"], row["L"],
                                       row["op"], row["grp"], row["mne"]))
            continue
        variants = []
        # rr baixo (reg=1/rm=3) e rr alto (reg=10/rm=13 se nao for grupo)
        mr_lo = g if g is not None else 1
        mr_hi = g if g is not None else 10
        variants.append(("rr", mr_lo, 3, v1, None))
        variants.append(("rr", mr_hi, 13, v2, None))
        if has_mem:
            variants += [
                ("mem", mr_lo, None, v1, ("rax",)),
                ("mem", mr_lo, None, v1, ("rbx+0x10",)),
                ("mem", mr_lo, None, v1, ("rsi+rcx*4+0x1000",)),
                ("mem", mr_hi, None, v1, ("r9",)),
                ("mem", mr_hi, None, v1, ("rsi+r10*4+0x1000",)),
            ]
        mem_specs = {
            "rax": ("mem", 0, None, 1, 0),
            "rbx+0x10": ("mem", 3, None, 1, 0x10),
            "rsi+rcx*4+0x1000": ("mem", 6, 1, 4, 0x1000),
            "r9": ("mem", 9, None, 1, 0),
            "rsi+r10*4+0x1000": ("mem", 6, 10, 4, 0x1000),
        }
        row_added = 0
        for kind, modrm_reg, rm, vvvv, memspec in variants:
            if kind == "rr":
                mode = ("rr",)
                memtext = None
            else:
                mode = mem_specs[memspec[0]]
                memtext = memspec[0]
            b = encode(row, modrm_reg, rm, vvvv, mode, wire_imm)
            ci = dec(b)
            if not ci or ci.mnemonic != row["mne"]:
                nvars["skip"] += 1
                continue
            if kind == "rr":
                if g is not None:
                    regs = {"V": vvvv, "M": rm}
                else:
                    regs = {"R": modrm_reg, "V": vvvv, "M": rm}
            else:
                if g is not None:
                    regs = {"V": vvvv, "M": 0}
                else:
                    regs = {"R": modrm_reg, "V": vvvv, "M": 0}
            txt = render(row["mne"], ops, regs, memtext,
                         render_imm if render_imm is not None else 0x1B,
                         kind == "mem")
            got = assemble(txt)
            if got != bytes(b):
                nvars["skip"] += 1
                continue
            body.append("    db %s   ; %s\n" % (
                ", ".join("0x%02X" % x for x in b), txt.strip()))
            manifest.append("%d\t%s\tnative\t%s" % (
                idx, "".join("%02X" % x for x in b), row["mne"]))
            nvars["mem" if kind == "mem" else "rr"] += 1
            row_added += 1
            idx += 1
        if row_added == 0:
            missing_native.append((row["mm"], row["pp"], row["w"], row["L"],
                                   row["op"], row["grp"], row["mne"]))
    OUT_ASM.write_text(HEADER + "".join(body) + FOOTER, encoding="utf-8",
                       newline="\n")
    OUT_TSV.parent.mkdir(parents=True, exist_ok=True)
    OUT_TSV.write_text("\n".join(manifest) + "\n", encoding="utf-8",
                       newline="\n")
    nat = sum(1 for m in manifest[1:] if "\tnative\t" in m)
    print("instrucoes: %d | rr=%d mem=%d db=%d | variantes descartadas=%d" % (
        idx, nvars["rr"], nvars["mem"], nvars["db"], nvars["skip"]))
    print("nativas no manifesto: %d | db: %d" % (
        nat, sum(1 for m in manifest[1:] if "\tdb\t" in m)))
    if missing_native:
        print("linhas nativas sem variante (%d):" % len(missing_native))
        for x in missing_native[:20]:
            print("  ", x)

if __name__ == "__main__":
    main()

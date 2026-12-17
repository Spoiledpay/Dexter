;=============================================================================
; Dexter/src/disasm/vex3.asm
; Semantica VEX3 (prefixo C4, mapas 0F/0F38/0F3A) — item 2c.
;
; O QUE: resolve descritor (mnemonico + forma de operando) de uma instrucao
;   VEX3 a partir da tabela gerada src/disasm/vex3_tbl.inc (inclui grupos
;   ModRM.reg = /N numa sub-tabela de 8 ponteiros).
; POR QUE: o decoder ja entrega limites byte-exatos (R-2.7), mas o emissor
;   so sabia `db`; a tabela derivada (capstone + NASM com `{vex3}`) da a
;   forma exata por (mm, pp, W, L, opcode) sem heuristica.
; CONTRATO: rcx=Insn* (enc=1, vex_npre=3, vex_mm 1..3) -> rax=descritor
;   (20 B) ou 0 (sem forma/entrada: db). Gate de vvvv (flags bit7) exige
;   vvvv logico 0 quando o encoding nao usa vvvv.
; TESTES: tests/vex3nat.asm + tests/vex3_native_check.py ([62]).
; Autor: Dexter Engineer
; Requisitos: 2c (fila pos-2b)
;=============================================================================
bits 64
default rel

%include "dexter.inc"
%include "vex3_tbl.inc"

global dex_vex3_desc
global dex_vex3_flags

section .text

;-----------------------------------------------------------------------------
; dex_vex3_desc
; Resolve o descritor da tabela VEX3 para a instrucao.
;
; Args:   rcx = Insn* (nao nulo)
; Ret:    rax = ponteiro p/ descritor de 20 B (ver vex3_tbl.inc) ou 0 = db
; Clobber: rax, rcx, rdx, r8
; Preserva: rbx, rbp, rdi, rsi, r9-r15
;-----------------------------------------------------------------------------
dex_vex3_desc:
    test rcx, rcx
    jz .none
    cmp byte [rcx+Insn.enc], 1
    jne .none
    cmp byte [rcx+Insn.vex_npre], 3   ; VEX3 (C4) apenas
    jne .none
    mov r8, rcx                       ; preserva Insn*
    ; idx = ((((mm-1)*4 + pp)*2 + W)*2 + L)*256 + opcode
    movzx eax, byte [r8+Insn.vex_mm]
    sub eax, 1
    cmp eax, 2
    ja .none
    shl eax, 2
    movzx edx, byte [r8+Insn.vex_pp]
    add eax, edx
    shl eax, 1
    movzx edx, byte [r8+Insn.vex_w]
    add eax, edx
    shl eax, 1
    movzx edx, byte [r8+Insn.vex_l]
    add eax, edx
    shl eax, 8
    movzx edx, byte [r8+Insn.opcode]
    add eax, edx
    lea rdx, [rel vex3_idx]
    movzx eax, word [rdx+rax*2]
    cmp eax, VEX3_DESC_NONE
    je .none
    imul eax, VEX3_DESC_SIZE
    lea rdx, [rel vex3_desc]
    add rax, rdx
    ; grupo (ModRM.reg = /N): cabecalho.dq aponta 8 ponteiros
    test byte [rax+8], VEX3_F_GROUP
    jz .gate
    mov rdx, [rax]
    movzx ecx, byte [r8+Insn.modrm]
    shr ecx, 3
    and ecx, 7
    mov rax, [rdx+rcx*8]
    test rax, rax
    jz .none
.gate:
    ; bit7 = vvvv precisa ser 0 (campo 1111)
    test byte [rax+8], 0x80
    jz .ok
    cmp byte [r8+Insn.vex_vvvv], 0
    jne .none
.ok:
    ret
.none:
    xor eax, eax
    ret

;-----------------------------------------------------------------------------
; dex_vex3_flags
; Flags de DECODE (F_MODRM/F_I8) para uma instrucao VEX3 (mapas 0F/38/3A).
; A tabela e derivada; cobre inclusive entradas sem forma (bit6) para o
; decoder nunca usar flags legadas com lacunas.
;
; Args:   rcx = Insn* (vex_mm/pp/w/l ja preenchidos)
;         edx = byte de opcode
; Ret:    eax = bit8 setado + flags (bit0 = modrm, bit1 = imm8);
;               eax sem bit8 = sem entrada (usar tabela legada)
; Clobber: rax, rcx, rdx, r8
; Preserva: rbx, rbp, rdi, rsi, r9-r15
;-----------------------------------------------------------------------------
dex_vex3_flags:
    test rcx, rcx
    jz .nof
    mov r8d, edx                      ; opcode
    movzx eax, byte [rcx+Insn.vex_mm]
    sub eax, 1
    cmp eax, 2
    ja .nof
    shl eax, 2
    movzx edx, byte [rcx+Insn.vex_pp]
    add eax, edx
    shl eax, 1
    movzx edx, byte [rcx+Insn.vex_w]
    add eax, edx
    shl eax, 1
    movzx edx, byte [rcx+Insn.vex_l]
    add eax, edx
    shl eax, 8
    add eax, r8d
    lea r8, [rel vex3_idx]
    movzx eax, word [r8+rax*2]
    cmp eax, VEX3_DESC_NONE
    je .nof
    imul eax, VEX3_DESC_SIZE
    lea r8, [rel vex3_desc]
    add rax, r8
    movzx ecx, byte [rax+8]
    xor edx, edx
    test cl, 0x08
    jz .fl_nomod
    or edx, 1
.fl_nomod:
    test cl, 0x10
    jz .fl_noimm
    or edx, 2
.fl_noimm:
    mov eax, edx
    or eax, 0x100
    ret
.nof:
    xor eax, eax
    ret

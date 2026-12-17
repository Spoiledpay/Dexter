# ADR-0008 — VEX3: tabela derivada com grupos ModRM.reg=/N e decorador `{vex3}`

- Data: 2026-12-16
- Status: aceito
- Requisito: item 2c da fila pós-2b (VEX3 C4: mapas 0F/0F38/0F3A, W=0/1, L=0/1, pp)
- Ver: `docs/PE_NOTES.md §34`, `tools/gen_vex3.py`, `tools/gen_vex3_fixture.py`,
  `src/disasm/vex3_tbl.inc`, `src/disasm/vex3.asm`, `tests/vex3nat.asm`, `[62]`

## Contexto

O decoder já reconhecia VEX3 (`C4`, `Insn.enc=1`, `vex_npre=3`) com limites
byte-exatos (R-2.7), mas o emissor nativo só conhecia VEX2 (`C5`, mapa 0F).
VEX3 adiciona mapas `0F38`/`0F3A`, o bit `W`, extensões `R/X/B` de memória e
opcodes de grupo (`ModRM.reg = /N`) como `0F 71/72/73` (shifts por imm) e
`0F AE /2,/3` (`vldmxcsr`/`vstmxcsr`). O NASM também normaliza W/L
reservados/ignorados e, sem `{vex3}`, escolhe C5 (VEX2) quando possível.

## Decisão

1. **Mesma tabela derivada do VEX2**, chaveada por `(mm, pp, W, L, opcode)`,
   gerada por `tools/gen_vex3.py` com capstone + NASM como juiz. O texto
   candidato usa o decorador **`{vex3}`** para forçar o prefixo C4 exato.
2. **Grupos `/N`**: quando a forma não tem papel `R` (ModRM.reg é extensão de
   opcode), o gerador varre `reg=0..7` e emite um descritor-cabeçalho
   (flag `0x20`, `dq` = ponteiro para uma tabela de 8 ponteiros). Lookup
   resolve o grupo por `(ModRM>>3)&7`. Decodificação usa os flags do
   cabeçalho (ModRM/imm uniformes por opcode).
3. **Flags de decode derivadas** (`dex_vex3_flags`) para os três mapas,
   inclusive entradas sem forma (bit6): o decoder não depende mais das
   tabelas legadas 38/3A (que têm lacunas). Fallback legado só para
   encodings fora da tabela.
4. **Extensões de memória e tamanho**: `.build_rm` usa `Insn.vex_b/vex_x`
   (0/8) como B/X para base/índice; a semântica mapeia classes G32/G64 (e
   M1/M2/M4/M8) para `DexOp.size`, e o emissor emite keyword de memória em
   VEX/EVEX sempre que o size é explícito (ex.: `vcvtsi2ss W=1` exige
   `qword [mem]` mesmo com o REG xmm presente).
5. **Formas sem forma (db) declaradas**: 623 das 1347 linhas — W=1 WIG
   normalizado pelo NASM, L reservado/ignorado e FMA4/is4 com o 4º
   registrador no imm8 (fora do modelo de 3 DexOps + imm8). Onde o NASM
   reproduz o mnemônico pseudo de compare (`vcmpfalse_osps`), o imm é
   implícito no mnemônico e não é anexado de novo.
6. **`{vex3}` no emissor**: `dex_emit_native` prefixa `{vex3} ` quando
   `enc==1 && vex_npre==3`; o lexer/parser não precisam entender o decorador
   para o rebuild (nasm consume o `.asm`).

## Alternativas descartadas

- **Sem `{vex3}`**: o NASM reencoda mapas 0F/W=0 como C5 e quebra o
  round-trip byte-idêntico.
- **Heurística "v" + legado**: não cobre mapas 38/3A, BMI/FMA nem grupos
  `/N`, e erra ordem de operandos (RVM/RM/MR).
- **Chavear só por `(mm,pp,W,L,op)` sem grupo**: shifts `0F 71/72/73` e
  `0F AE` colidiriam no mesmo descritor.
- **Derivar em build time**: acoplaria o build ao capstone; o `.inc` é
  versionado (263 KB).

## Consequências

- `dexter.exe` cresce com a tabela VEX3 (~263 KB de `.inc`; descritores +
  índice + strings) e um módulo novo `src/disasm/vex3.asm`.
- Fixture `tests/vex3nat.asm` tem 5017 instruções (4394 nativas + 623 db);
  `nasm -f bin` do `.asm` gerado é byte-idêntico ao `.exe`, exit 42, e
  `-native -r` win64 também linka e roda 42. Suíte **481/481** (1.2.440).
- Lacuna achada no gerador do VEX2: `gen_vex2.py` também não varria grupos
  `/N` (0F 71/72/73/AE ficaram fora da tabela 2b); registrada na próxima
  fila do `marco.md` para correção com a mesma técnica.
- EVEX (2d) continua `db` byte-exato; a metodologia já está pronta para
  receber `{evex}`, qualificadores `{k}`/`{z}`/broadcast/rounding e
  `disp8*N`.

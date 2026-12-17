# Dexter — Notas de PE/COFF (achados de campo)

## 1. `Magic = 0x0000` (negativo)

PE com `OptionalHeader.Magic` zerado (esperado `0x20B`/`0x10B`). O Dexter
rejeita com saída 3 — comportamento correto por especificação. A suíte
gera o fixture na hora (`tests\out\corrupt_mz.exe`, `hello.exe` com `MZ`
zerado) e nunca o executa.
Usado em `run_tests.bat` como teste de rejeição.

## 2. Arquivos de 32 bits (`var32.exe`, `link.exe` de tests)

`Machine = 0x14C`, `Magic = 0x10B`. Rejeitados com 3 (só x64 suportado).
`tests\link.exe` é cópia do linker MS de 32 bits — serve de negativo.

## 3. `SizeOfOptionalHeader` de x64 real = 240 (`0xF0`)

`hello.exe`/`var64.exe` (link.exe MS) usam 240. O loader exige `>= 240`
quando `Magic == 0x20B`.

## 4. Import Directory pode viver em `.rdata` (não só `.idata`)

`hello.exe` (link MS): `dir[1]` aponta p/ dentro de `.rdata`. O parser
resolve via `rva_to_offset` genérico (qualquer seção), não assume `.idata`.

## 5. MinGW (`var64.exe`): 11 seções, nomes de 8 bytes

`.eh_fram` (truncado de `.eh_frame`), `.xdata`/`.pdata` SEH, `.tls` com
`vsize < raw_size`, `.bss` com `raw_size = 0`. Tudo tratado: db-copy,
trim de unwind p/ `vsize`, `.bss` vazia.

## 6. Linker MS reordena seções e injeta `.rdata` próprio

`link.exe` (mesmo `/NODEFAULTLIB /DEBUG:NONE`) emite `.rdata$voltmd` /
`.rdata$zzzdbg` + load-config e, com atributos diferentes (`LNK4078`),
**não funde** com o nosso `.rdata` — cria segunda seção em outro VA.
Lições aplicadas:
- seções R/O com classe NASM `rdata` (`0x40400040`), não `data`;
- DataDirectories adotados via `dex_patch_dirs` (o link não regenera
  diretórios a partir de bytes `db`);
- round-trip fiel de PEs reais = `-m bin` (sem linker no caminho).

## 7. `.pdata` com padding zero → `LNK1223`

O linker valida `RUNTIME_FUNCTION` das contribuições e rejeita entradas
zeradas de padding. Solução: aparar `.pdata`/`.xdata` p/ `vsize` no modo
win64 **se e somente se** o VA da próxima seção não mudar (guarda por
`SectionAlignment`).

## 8. `NumberOfRvaAndSizes` real = 16; limitar, não falhar

Leituras de diretório sempre com `min(count, 16)` e checagem de limites.
Diretórios ausentes/corrompidos → count 0 (degradação graciosa), nunca crash
(requisito fuzz do SKILL).

## 9. RVAs absolutas em código (`mov rax, imm64`) exigem base fixa

Por isso o rebuild win64 usa `/BASE:<original> /DYNAMICBASE:NO`, e o modo
bin preserva a base byte a byte.

## 10. Quirk WinAPI neste ambiente (documentado, sem workaround necessário)

`SetFilePointerEx` (por valor, conforme ABI) e `ReadFile` com `OVERLAPPED`
explícito falharam com `87` em handles válidos onde `ReadFile`
sequencial, `GetFileSizeEx` e `mmap` funcionam. I/O posicional do Dexter =
`mmap_rw`; wrappers de seek foram removidos em vez de mantidos quebrados.

## 11. Corpus de exceção real (`tests/exc.exe`) — R-5.4 F4
`tests/exc.exe` (MinGW-w64 `g++ -O1`, fonte `tests/exc_cpp.cpp`) é um
programa C++ que lança `throw 7` no fundo de uma recursão **não-tail**
(6 frames, cada um com um destrutor não-trivial) e captura em `main`
(`catch (int)`), exigindo que o desenrolar (unwind) do Windows percorra os
`RUNTIME_FUNCTION`/`UNWIND_INFO` reais e rode os destrutores.

Perfil do binário (oráculo para o fixture): **18 seções**; `.pdata` com
**117 `RUNTIME_FUNCTION`** e flags de unwind
`{UNW_FLAG_NHANDLER(0), EHANDLER(1), EHANDLER|UHANDLER(3)}` — ou seja
`UNWIND_INFO` com **handler RVA real** (`__CxxFrameHandler3`), não apenas
prolog. É o corpus que exercita o handler de verdade (o `var64` só tinha
prologs).

Fatos de campo:
- `-m bin -native`: **byte-idêntico** (`fc /b` 0 diffs) e o reconstruído
  roda o throw/catch (`caught=7 cleanups=6`, **exit 42**) — prova que a
  `.pdata`/`.xdata` simbólica da F3 é funcional, não só fiel em bytes.
- **Modo win64: o rebuild crasha (`0xC000007B`).** Causa = **D-19**: o
  `link.exe` funde/reordena (`18→16` seções; `.xdata` some dentro de
  `.rdata`; `.pdata` muda de VA) e o `dex_patch_dirs` copia os
  DataDirectories originais cegos — o Import Directory continua apontando
  `0x10000`, que após o remanejo é `.bss` (a `.idata` foi para `0xE000`).
  Não é falha do unwind simbólico (as flags reemitidas da `.pdata` saem
  idênticas às originais); reforça que PEs reais pedem `-m bin`
  (D-19 / R-8.2).

## 12. `-f bin`: label = file-offset ⇒ `disp32` entre seções precisa de K

Em `nasm -f bin` **não há segmentos**: cada label recebe como valor o seu
**offset no arquivo** (não o RVA). O layout do Dexter reproduz os
`raw_ptr` originais (padding `times N db 0`), então *dentro* de uma seção
o deslocamento relativo coincide com o RVA e o `disp32` RIP-relativo sai
correto. **Entre seções diferentes não coincide**, porque cada seção tem
seu próprio `delta = vaddr − raw_ptr` (hello: `.text` 0xC00, `.rdata`
0x1A00).

Consequência para `call|jmp [rel __imp_X]` (IAT em `.rdata`, código em
`.text`): o `disp32` montado seria o do espaço de offsets, deslocado do
original por `K = (vaddr_iat − raw_iat) − (vaddr_code − raw_code)`.
Correção (R-5.3 F1): emitir `[rel __imp_X + K]` — a expressão somada ao
label devolve o `disp32` original (hello/var64: `K = 0xE00` / `0x6600`).
Sem K o `.asm` ainda monta, mas o binário fica byte-diferente (falha
silenciosa se não houver o gate `[rel __imp_` na suíte).

## 13. `-f bin` simbólico: descritores de import (R-5.3 F2)

No `-m bin -native` o `IMAGE_IMPORT_DESCRIPTOR` (20 B) deixa de ser `db`
opaco: cada descritor vira `label_<VA>:` + 5 `dd`, com
`OriginalFirstThunk`/`Name`/`FirstThunk` como `dd label_<alvoVA> + C`
(`C = vaddr − raw_ptr` da seção do alvo — a mesma constante do `.pdata` da
F3) e o alvo ganhando `label_<VA>:` no stream. `TimeDateStamp`/`ForwarderChain`
ficam crus (`dd 0x…`).

- **`Import Directory.Size` cobre MAIS que os descritores.** No MSVC/MinGW ele
  abrange também a ILT/IAT/nomes: `hello` `dir[1].Size = 0x28` (2 descritores),
  `var64` `Size = 0xC18` = 12 descritores + ILT/IAT/nomes (`size/20` = 154,8).
  Logo NÃO se pode derivar a contagem de `size/20`; o limite correto é o
  **descritor terminador** (5 campos u32 zero), com tetos de segurança
  (`imp_rva+Size`, nº máx., `raw_size` da seção e `offset+20 ≤ file_size`).
- **Label só para alvo "rotulável".** Só se concede `dd label_ + C` se o alvo
  cai numa seção de dados com bytes (`raw>0`), não executável e não
  `.pdata`/`.xdata`; caso contrário sai `dd 0x<rva>` cru (byte-idêntico, sem
  risco de label indefinido). A referência e a emissão do label concordam por
  construção.
- **Evento = menor VA, não item.** Um mesmo VA pode ser descritor, alvo e slot
  de IAT (ex.: `FirstThunk == início da IAT`); os rótulos são deduplicados por
  VA. O label da seção já cobre `off==0`.
- **Verificação estrutural:** `tests/pe_impdesc.py <exe> <asm>` reconstrói cada
  campo a partir dos bytes originais do PE e confere as linhas `dd` e os
  labels (seção `[45]`). É mais forte que `findstr`, pois `db` e `dd` são
  byte-idênticos (o `fc` não distingue simbólico de copiado).

## 14. Limite honesto: `ld.lld -m bin -native` (pré-existente, fora da F2)

`tests/ld.lld.exe` (68 MB) em `-m bin -native` **já falhava no `nasm`** antes
da F2: a `.pdata` simbólica (F3) referencia RVAs de `.xdata` que não recebem
label em seções grandes do ld.lld → **59160** `symbol ... not defined` + **5**
`label-redef-late`. Provado gerando com o binário do HEAD (sem F2): assinatura
de erro idêntica (58960 "not defined" + 5 "redef-late" nos dois). A suíte
lenta cobre ld.lld apenas em `-m bin` (`[S1]`, byte-idêntico OK); o caminho
`-native` de PE grande provado é o `gcc` (`[S2]`) + hello/var64/exc/tiny.

## 15. `UNWIND_INFO` em QUALQUER seção (R-5.4) — MS funde `.xdata` no `.rdata`

MSVC / MS link em PE real (ex.: `tests/notepad.exe`) **não** cria seção
`.xdata`: o `UNWIND_INFO` vive dentro do `.rdata`. O código SEH antigo só
rotulava unwinds numa seção **nomeada** `.xdata`, então a `.pdata`
(`dd label_<UnwindInfo>`) gerava label indefinido (386 no notepad; `win64` e
`-m bin -native` falhavam no `nasm`). Agora o unwind é reemitido simbólico
**onde estiver**: núcleo `.uw_bitmap` (bitmap dos inícios na seção, da `.pdata`
+ `chained` propagado) + `.uw_emit` (`label_` + `db` do header/codes + `dd`
simbólico dos campos RVA via `.pd_field`); o bin (`.gb_db_slots`) varre os
inícios e os reemite intercalados com imports/db, byte-exato.

**D-20 (FECHADA):** `-m bin -native` do notepad agora é **byte-idêntico**
(`fc /b` 0), via `src/disasm/emit_nasm.asm`. Duas classes de divergência do
codegen nativo (achadas com `fc`+listing): (1) ALU/mov **reg-reg na forma
"load"** (`02/03..3A/3B`, `8A/8B`: reg=dst) — o NASM monta na forma "store"
(`89/31`) → cai p/ `db`; (2) **prefixo de segmento** (`gs:`/`fs:`) era
descartado nos caminhos **sem base** (`[abs …]`/`[rel …]`) → reemitido
`[<seg>:…]` (sub-rotina `.fo_segpre`). O path **fiel** `-m bin` também segue
byte-idêntico. O `win64` de PE MS real segue **D-19** (link funde seções →
Import Directory aponta p/ seção errada → `0xC000007B`).

## 16. `-f bin` simbólico: thunks ILT/IAT (R-5.3 F3)

No `-m bin -native` as arrays de thunks deixam de ser `db`: cada entrada
não-nula de `OriginalFirstThunk` (ILT) e `FirstThunk` (IAT) sai
`dq label_<hint/name VA> + C` (`C = vaddr − raw_ptr` da seção do alvo — mesma
constante da F2; o alvo `IMAGE_IMPORT_BY_NAME` ganha `label_` no stream).

- **`bound`/ordinal → `dq 0x<v>` cru.** O valor de um thunk é um RVA de
  `IMAGE_IMPORT_BY_NAME` **apenas se** o bit63 estiver limpo (senão é ordinal)
  e o valor couber em 32 bits. IAT *bound* (pré-vinculada) guarda endereços
  reais (> 4 GiB) → `> 32 bits` → sai cru; ordinal idem. Alvo não-rotulável
  (`.pdata`/`.xdata`/código/sem bytes) também cai em cru. Byte-fiel em todos
  os casos (`notepad`: `thunks=630 sym=620 raw=10`).
- **Alvo ≠ slot no scanner de 1-VA-por-iteração.** O caminho de dados do bin
  resolve **um** VA por iteração (o menor ≥ `floor`), então registrar o alvo
  dentro do teste do slot o deixaria órfão quando o slot já tivesse sido
  emitido (< `floor`) — o `label_` nunca sairia e o nasm acusaria *symbol not
  defined*. Correção: o alvo é testado **independente** do slot.
- **Terminador do array fica em `db`.** A varredura para na primeira entrada
  zero (não registra evento), então os 8 bytes do terminador saem no `db`
  seguinte — inofensivo (`dq 0` e `db 0×8` são idênticos).
- **Verificação:** `tests/pe_impdesc.py` percorre OFT/FT do PE original e
  confere cada `dq`/`label_`; a suíte trava o golden em `[47]`.

## 17. `-f bin` simbólico: hint/name + nomes de DLL (R-5.3 F4)

Com a F4 a import table fica **100% regenerada** no `-m bin -native`:

- cada `IMAGE_IMPORT_BY_NAME` (alvo de um thunk by-name) sai
  `label_<VA>:` + `dw <hint>` + `db "<nome>", 0`;
- o `Name` do `IMAGE_IMPORT_DESCRIPTOR` sai `label_<VA>:` + `db "<dll>", 0`.

Regras e armadilhas:

- **Fallback honesto.** Só vira string se o cstring é ASCII imprimível
  (0x20..0x7E), tem NUL **dentro da seção** (`raw - best`) e len ≤ 255; senão
  emite `db` cru (1 byte por evento, o resto pelo caminho normal) — byte-fiel
  sempre. O escape de `"` é feito por `dex_emit_qstr` (vira `", 34, "`).
- **`dex_emit_qstr` é file-scope.** O antigo `.emit_qstr` era um label
  **local** de `dex_generate_asm`; labels com `.` são escopados ao label
  não-local anterior, então os `.gb_*` (escopo `dex_generate_bin`) geravam
  `symbol 'dex_generate_bin.emit_qstr' not defined` (e uma cascata de
  `label-redef-late`). Promovido a `dex_emit_qstr`.
- **`dw` validado ANTES de emitir** (`.gb_hint_emit` lê e valida o nome antes
  de escrever o `dw`) — evita `dw` órfão se o nome for inválido.
- **Verificação:** `tests/pe_impdesc.py` lê o hint (`<H`) e o nome dos bytes
  do PE e confere as linhas `dw`/`db`; golden na suíte `[48]` (hello
  `hint=6 nomes=1`, notepad `hint=620 nomes=50`, `ruins=0`).

## 18. SIB-abs COM índice (loads indexados) e o "split" do NASM

Um operando de memória sem base (`ModRM mod=00 rm=100` + `SIB base=101`) tem
como endereço `disp32 + index*scale` — o `[rcx*4]` de x64 e o
`[0x40A000+eax*4]` (tabela absoluta) de x32.

- **NASM re-encoda a forma.** `lea eax, [abs 0x2+rax*2]` monta como
  `8D 44 00 02` = `lea eax, [rax+rax+0x2]` (base=rax + index=rax scale 1,
  disp8) — **4 bytes** em vez dos **7** da forma SIB-abs. Ou seja: o NASM
  prefere a forma "splitada" quando `index*2 == base+index` com o mesmo
  registrador (só scale 2), encurtando a instrução e mudando os bytes.
  Solução: **`nosplit`** na expressão — força a forma exata
  (`[nosplit abs 0x2+rax*2]` → `8D 04 45 02 00 00 00`).
- **`abs` vem PRIMEIRO em x64.** `[rcx*4+abs 0x10]` é *expression syntax
  error*; o correto é `[nosplit abs 0x10+rcx*4]`. Em x32 não há `abs`
  (`[nosplit 0x40A000+eax*4]`).
- **disp32 é obrigatório nesta forma** (não há variante sem disp para
  base=101), então difere de `.fo_disp` (base+index), que cai em `db` quando o
  disp é 0 porque ali o NASM encurtaria `[reg+0x0]` → `[reg]`. Se o disp32 for
  0, a emissão omite o disp (`[nosplit rcx*4]`) — o encoding continua com
  disp32=0.
- **Bug colateral corrigido:** em x32 o caminho `.fo_abs32` era tomado antes
  de checar `has_sib` e **descartava o índice**; agora a checagem de SIB vem
  primeiro e o índice é emitido.
- **Verificação:** fixture `tests/sibabs.asm` (`lea [idx*scale]`) + seção
  `[49]` (round-trip `-m bin -native` byte-idêntico + exit 42); notepad
  `-m bin -native` `fc /b` 0 diffs (regressão do emissor).

## 19. Runs de string com CR/LF (`-strings`) — aspas com estado

O `-strings` marcava como string só um run de ≥8 bytes **imprimíveis**
(0x20..0x7E) seguido de NUL — runs com CR/LF (as literais `"...\r\n"`, muito
comuns) eram rejeitados e saíam como `db` byte a byte.

- **`.str_run` agora aceita CR(13)/LF(10) DENTRO do run** (o **primeiro** byte
  continua tendo de ser imprimível, senão um bloco de CRs viraria "string").
  Qualquer outro não-imprimível (fora CR/LF/NUL) rejeita o run.
- **`dex_emit_qstr` fecha/reabre as aspas** em volta de cada escape, com um
  estado `open`: byte cru reabre com `, "` (vírgula + aspa) se estiver fechado;
  escape fecha (se aberto) e emite `, 13`/`, 10`/`, 34`; no fim fecha se preciso
  e emite `, 0`. Resultado: **uma linha NASM**, sem `""` (que era o artefato de
  dois escapes seguidos, ex.: `\r\n`).
  ```
  db "alpha-one", 13, 10, 0
  db "say ", 34, "hi", 34, " ok", 13, 10, 0
  ```
- **Armadilha:** `al` é volátil — o byte cru tem de ser **recarregado** de
  `[r12+r14]` depois dos `call` de reabertura (senão o 1º byte de cada
  segmento virava lixo).
- **Só afeta o texto** (o bin ignora `-strings` com aviso): bytes preservados;
  prova = `[21]` (round-trip comportamental) + `[50]` (linha exata + nasm).

## 20. Índice simbólico em x32 (SIB-abs): `[nosplit label_<VA>+eax*4]`

`jmp dword [jtab+eax*4]` (tabela de switch absoluta, padrão x32) tem o
endereço `disp32 + index*scale`, com o disp32 sendo a **VA** da tabela.

- **Só x32 é simbolizável.** A VA precisa caber em 32 bits: em x32 (base
  ~0x400000) cabe; em x64 (base 0x140000000) o disp32 nunca é uma VA da
  imagem (e em `-f bin` um label absoluto precisaria de `+C`, que o emissor
  não tem). Então o emissor só simboliza com `addr_mode == 1` (x32).
- **O scanner registra a VA (não o índice).** `.cs_abs32sib` (x32) aceita
  `mod=00 rm=100`, `SIB base=101` (sem base), disp32 = VA, e insere a **RVA**
  no R (mesmo R dos refs RIP; chaveado por RVA e consumido pelo data walker,
  que emite `label_<VA>`). Sem isso o emissor não teria como saber o VA.
  **Armadilha real:** o campo *base* do SIB são os **bits 2-0** — extraí-lo
  com `shr 5` (bits 7-5) fazia o check `base==101` nunca casar (o valor saía
  sempre `0x2008` cru).
- **Canal emissor↔rebuild = DADOS, não função.** Os drivers de teste
  (`codegen_check`, `[12]`) linkam `emit_nasm.obj` **sem** `rebuild.obj`;
  um `extern` de função novo (ou `global` no rebuild) quebra o link da suíte.
  Solução: `emit_nasm.asm` **define** `g_abs_vas`/`g_abs_n`/`g_abs_base` (0 =
  desligado) e o `rebuild` só **escreve** neles (R ordenado + image_base); o
  emissor faz a busca binária. Qualquer linker que inclua `emit_nasm.obj`
  fecha.
- **Verificação:** `tests/absidx.asm` (switch real + load indexado) + `[51]`
  (forma simbólica + round-trip `-native` → exit 42). x64 segue numérico
  (`tests/sibabs.asm` + `[49]`).

## 21. Spans de ponteiro em x32 = 4 bytes (`dd`) — jump-to-code

O pré-scan de ponteiros (`.collect_strs` passada B) e o emissor de spans
(`.wds_emit_span`) eram **8 bytes** (`dq`), então em x32 as tabelas de ponteiro
(`dd VA`) ficavam `db` byte a byte; o x32 até forçava `g_spanflags=1` ("corpos
db") e o pré-scan era gated em `arch == X64`.

Agora o **stride vem do arch** (8 = `dq`/qword; 4 = `dd`/dword):

- `.collect_strs` passada B: lê `dword` em x32 (zero-estendido) e valida pelo
  mesmo `.ptr_tgt_ok`/`.code_tgt_ok`.
- `.wds_emit_span`: `stride` em `[rbp-88]`, leitura dword/qword, diretiva
  `s_dqpre`/`s_dd4`, avanço `o += stride`.
- `.wds_plain` (sem `-strings`): a linha que punha `g_spanflags=1` p/ x32 foi
  removida — ambos os archs usam chunks com spans.
- Resultado em x32: a tabela de switch aponta p/ **código** via D-7 →
  `dd label_401017` (antes `db 0x17, 0x10, 0x40, 0x00`).
- **Verificação:** `tests/absidx.asm` + `[51]` (grep `dd label_401017` +
  round-trip exit 42); `[30]`–`[33]` (x32) e a suíte lenta seguem verdes.

## 22. `-s <seção>` × reemissão simbólica da `.pdata`/`.xdata` (SEH)

Com `-s <seção>` o contrato é "só essa seção é desassemblada; as demais saem
`db`". O caminho `asm`/`win64 -native` já aplicava isso às seções comuns, mas
**furava a exceção da R-5.4**: `.pdata`/`.xdata` eram reemitidas
simbolicamente (`dd label_<code VA> wrt ..imagebase`) **independentemente do
filtro**. Como a `.text` filtrada-fora vira `db` e não ganha `label_` por-VA, a
`.pdata` referenciava `label_<VA>` **nunca definido** → o `nasm -f win64`
abortava com 122 `symbol not defined` + 113 `label changed during code
generation` (234 erros em `tests/exc.exe -s .rdata`). Sem `-s` o mesmo binário
monta 0 erros (não tem relação com D-19/D-20: o defeito é do filtro).

Correção (`src/gen/rebuild.asm`, `.walk_data`): com `section_filter != 0` a
exceção `.pdata`/`.xdata` é **pulada** e as duas caem no caminho `db` comum
(`.wd_plain`) — direção segura do **D-17** ("na dúvida, db; nunca símbolo
indefinido") e exatamente o contrato do `-s`. Efeito: `.pdata`/`.xdata` saem
`section .pdata rdata` + `db` byte-fiel; `-s .text` continua assemblando (o
entry está na seção percorrida) e o caminho `-m bin` (que percorre tudo e
rotula cada instrução) fica intacto.

Limite honesto: `-s <seção>` que **exclui a seção do entrypoint** combinado com
`-r` (rebuild via link) segue impossível por natureza — o `global
label_<entry>` do cabeçalho referencia um símbolo não definido (a seção do
entry virou `db`), então o link falha com `LNK2001`/`exit 5`. Sem `-r` a saída
monta normalmente; `-s .text -r` (entry preservado) segue linkando OK.

- **Verificação:** `tests/exc.exe -s .rdata -native` → 0 erros (antes 234);
  `-s .rdata -m bin -native` `fc /b` 0; suíte `[52]` (7 checks) + `run_slow`.
- **Armadilha de ambiente:** o `nasm` do `PATH` era o 2.16.01 do Strawberry
  (`C:\Strawberry\c\bin`), não o do projeto (`C:\Nasm\nasm.exe`, 3.01). Com o
  2.16 o mesmo `.asm` acusa 19 `mismatch in operand sizes` **falsos**. Screens
  manuais devem usar `C:\Nasm\nasm.exe`.

## 23. `UNWIND_INFO` em qualquer seção também no win64 (D-19, fatia 1)

O caminho `bin` já reemitia o `UNWIND_INFO` simbólico onde quer que ele
morasse (`.uw_bitmap`/`.uw_emit`, R-5.4 estendido), mas o caminho
`asm`/`win64 -native` só o fazia para uma seção literalmente chamada `.xdata`
(`.emit_xdata_sec`). Em PEs do MS link o `.xdata` é **fundido na `.rdata`**,
então a `.pdata` emitia `dd label_<unwind VA> wrt ..imagebase` para 193 alvos
(386 referências) que **nunca ganhavam label** → `nasm -f win64` abortava com
386 `symbol not defined` (`notepad.exe -native`).

Correção: `.walk_data_sec` calcula `.uw_bitmap` (só sem `-s`) e, se a seção tem
inícios de UNWIND_INFO, usa o novo caminho `.wds_plain_uw`: a fatia
`[cur, próximo início)` vai ao `.wds_chunks` (**preserva R-labels/spans** —
essencial, pois a `.text` referencia VAs da `.rdata` via RIP) e cada início
marcado vai ao `.uw_emit` (simbólico via `.pd_field`; win64 = `wrt
..imagebase`). Novo `.uw_next_bit` (ecx=limit, edx=start → próximo offset
marcado no bitmap). `g_uwbm` guarda o bitmap e é liberado ao fim da seção.

Regra: com `-s` ativo o caminho fica **desligado** (os handlers referenciados
pelo unwind podem estar em seção filtrada-fora, sem label) — mesma direção
D-17/D-21. Trocar `.wds_chunks` por `.emit_xdata_sec` para a seção **não**
serve: perdem-se as R-labels e a `.text` fica com `[rel label_...]`
indefinido (tentado e descartado com erro: 48.840 `symbol not defined`).

- **Verificação:** `notepad.exe -native` → nasm **0 erros** (antes 386);
  `-m bin -native` do notepad segue byte-idêntico; `[53]` (5 checks);
  win64 de hello/var64/exc/tiny/loop/strings/jtable/no_relocs = 0 erros.
- **Nota:** `notepad.exe -native -r` já **linka** (exit 0, `np_rt.exe`
  353.280 B vs 360.448 B do original); o comportamento do exe reconstruído é a
  **fatia 2** (D-19: `dex_patch_dirs` cego + seções fundidas pelo link).

## 24. D-19 fatia 2a — DataDirectories remapeados por (seção, offset)

O `link.exe` **reordena/funde** seções. Ex. (`exc.exe`): original
`.text .data .rdata /4 .pdata .xdata .bss .idata .CRT .tls .reloc …`;
rebuildado `.text .rdata .data .pdata .idata _4 .bss .CRT .reloc …` → a
`.idata` saiu de `0x10000` para `0xE000`. O `dex_patch_dirs` copiava a RVA
**crua**, então o IMPORT dir (`0x10000`) passou a apontar para a **`.bss`**
nova → o loader rejeita com **`0xC000007B`** (`STATUS_INVALID_IMAGE_FORMAT`);
o `-overview` do rebuildado mostrava `Imports: 0`.

Correção: novo `.pd_remap` (local de `dex_patch_dirs`) — acha a seção
**original** que contém a RVA, guarda o `offset` e devolve
`VirtualAddress` da seção **rebuildada homônima** + `offset` (nome comparado
com a sanitização do gerador: `/NNN` → `_NNN`). Se não houver seção homônima
ou o offset cair fora, o dir **não** é copiado (fica 0 — nunca uma RVA velha).
Guarda preservada: só patcheia quando o slot rebuildado é `(0,0)`.

Efeito medido (`exc.exe -native -r`): o erro mudou de **`0xC000007B`**
(imagem inválida) para **`0xC0000005`** (AV) — a imagem agora **carrega**;
falta a **fatia 2b** (as RVAs *internas* do `.idata` copiado continuam
absolutas: `OFT=0x10130`, `Name=0x10AD4`, `FirstThunk=0x103C8` → lixo).
Por isso 2a **sozinha não** fecha o comportamento.

Exceção documentada: **SECURITY (dir 4)** e **DEBUG (dir 6)** são
"regeneráveis" — o `link.exe` produz o próprio DEBUG dir (válido; o
certificado não é copiado por design) — o oráculo não exige
`(seção, offset)` iguais para eles, só que continuem válidos.

- **Verificação:** `tests/pe_dirs.py` (oráculo estrutural) — `exc` 5/5 e
  `hello` 3/3 dirs OK; suíte `[54]` (4 checks); `run_tests.bat` **385/385**;
  `run_slow.bat` **7/7**; `-m bin` intacto.

## 25. D-22 — `-s <seção>` + `-r`: entry label via `equ`

Quando `-s` aponta para uma seção diferente da seção do entrypoint, o gerador
win64/win32 emite a seção do entry como dados (`db`/chunks) — contrato do
filtro. O cabeçalho do `.asm` só declarava `global label_<entry>`, mas a
definição `label_<entry>:` só nascia no walker de código; sem ela, o
`link.exe` abortava com `LNK2001: unresolved external symbol
label_<entry>` (exit 5) — mesmo com a imagem gerada estando correta.

Fix: `.emit_entry_alias` (`src/gen/rebuild.asm`) localiza a seção que contém
o `entry_point` e, no fim do arquivo, emite:

```text
label_<entryVA> equ label_<secVA> + 0x<delta>
```

`label_<secVA>` é o `lab0` que toda seção emitida já produz (db/chunks/bss),
então a expressão é constante e não há forward reference. Guardas:
`delta == 0` não emite (o label da seção já é o entry) e `-s` na seção do
entry não emite (o walker define o label; evita duplicata). `-m bin` não é
afetado (não usa `/ENTRY`).

- **Verificação:** `[55]` (6 checks): `exc -s .rdata -native -r` e `-r` (db)
  linkam; `-s .text` sem `equ` redundante; `tiny32 -s .rdata -r` (x32,
  delta 0). Suíte **391/391**; `run_slow.bat` **7/7**.

## 26. Import table simbólica no `win64 -native` (D-19 fatia 2b)

O `link.exe` reordena/funde seções, então copiar a `.idata` como `db`
congelava as RVAs do layout antigo (`OFT=0x10130`, `Name=0x10AD4`,
`FirstThunk=0x103C8` no `exc.exe` → `0xC0000005`). A fatia 2a acertou o
ponteiro do DataDirectory; a 2b torna a tabela inteira simbólica:

| Elemento | win64 (`-native`) | bin (`-m bin -native`) |
|---|---|---|
| campo do descritor (OFT/Name/FT) | `dd label_<VA> wrt ..imagebase` | `dd label_<VA> + 0x<C>` |
| thunk ILT/IAT (by-name) | `dd label_<VA> wrt ..imagebase, 0` | `dq label_<VA> + 0x<C>` |
| thunk ordinal/bound | `dq 0x<v>` | `dq 0x<v>` |
| `IMAGE_IMPORT_BY_NAME` | `dw <hint>` + `db "<nome>", 0` | idem |
| nome da DLL | `db "<dll>", 0` | idem |

O slot da IAT tem 8 bytes mas o valor pré-load é uma **RVA de 32 bits
zero-estendida**, por isso `dd label ... wrt ..imagebase, 0` (duas dwords) e
não `dq label` (que daria VA de 64 bits).

Implementação: o walker de eventos do bin (`.gb_db_slots`) é reusado; a
grafia vem de `g_unwind_bin` (0 = win64) e os gaps usam `.wds_chunks`
(R-labels/spans preservados); com `-strings`, `.wds_gap_win` reemite os runs
como qstr e só degrada p/ chunks quando há alvo R no interior do run. A
seleção é por metadado (`.imp_sec_has`); `-s`/`-no-imports` seguem `db`
(D-17).

**Bug de parser encontrado no caminho:** `dex_pe_parse_imports .fill`
gravava `di` (r10d) em `[rbp-72]` **depois** de três `call`s; como `r10d` é
volátil, o valor já era lixo e `.thunk_end` restaurava lixo — o laço morria
no 1º descritor. Sintoma: `exc.exe` com `imports_count=1` (correto 69);
`var64.exe` mascarado em 14 (correto 62). Fix: spill de `di` no topo de
`.fill`, antes dos calls. O gate `[16]` passou a exigir 62 e `[56]` trava 69.

**Nomes `__imp_` duplicados:** o parser corrigido expôs PEs que importam o
mesmo nome em dois slots IAT (gcc: `_fileno`, `_open`, `_read`, `_close`).
O label `__imp_<dll>_<func>` colidia ("inconsistently redefined" no
`nasm -f bin`). Regra: a **1ª** ocorrência (ordem do vetor) fica com o nome
puro; as seguintes recebem `_<iat_rva hex>` (`__imp_..._fileno_1f8b80`),
calculado por `dex_imp_name_dup`/`dex_imp_append_rva` e usado **igualmente**
pelo walker (refs) e por `dex_emit_imp_label` (definições). `[14]` cobre os
dois casos com um `fake_imp` de 3 entradas.

- **Verificação:** `[56]` 9 checks; suíte **402/402**; `pe_impdesc.py ...
  win64` no `exc` = `descs=15 simbolicos=42 thunks=138 sym=138 hint=138
  nomes=14 ruins=0`; `nasm -f win64` 0 erros; `link` 0; o rebuildado
  `-overview` mostra `imports_count=69` (14 DLLs) e `pe_dirs.py` 5/5;
  `hello -native -r` segue `hi`. Limite honesto: o `.exe` win64 do `exc`
  ainda dá `0xC0000005` (fatia 2 — fusão de seções/`.bss`/`.tls`); o
  `-m bin -native` segue exit 42. ADR: `docs/adr/0003-win64-import-table-simbolica.md`.

## 27. D-19 fatia 2c — `disp32` RIP-relative em `db` congela no link

A causa do `0xC0000005` do `win64 -native` **não** é `.tls` nem `.CRT`: é o
`db` que preserva bytes de uma instrução com operando RIP-relative. O disp32
é uma constante do layout antigo; quando o `link.exe` move a seção alvo, a
referência passa a apontar para outro lugar — ou para zeros da `.bss`.

Prova (`tests/exc.exe -native -r` → `tests/out/d19_2c.exe`):

```
1400028D0  mov rax, [rip+0xdb69]   ; slot da IAT: orig 0x140010440 (.idata+0x440)
1400028D7  call rax                ; AV de execução em 0x0
```

- No `.asm`, `label_1400028D0` sai `db 0x48, 0x8B, 0x05, 0x69, 0xDB, 0x00, 0x00`
  (`D-2`: "`mov`-from-IAT segue `db`; kinds 3/4 não existem").
- O rebuild põe a `.idata` em `0xE000` (era `0x10000`), então `0x10440` cai na
  `.bss` nova (zeros) → `mov rax, 0` → `call rax` → `0xC0000005`.
- `dbg_probe.py`: `EXC=0xC0000005`, acesso de **execução em 0x0**,
  return address `0x1400028D8` (`.text+0x18D8`), `rcx=0x140010140` (`.bss+0x140`).
- `rip_audit.py` (dimensiona a classe): `exc` **42** sites falsos
  (`.idata` 23, `.rdata` 19; `mov` 23, `movsd` 18, `movq` 1); `var64` **47**
  (`.idata` 23, `.rdata` 19, `.rodata` 5 — mesmo AV, `call` para 0);
  `notepad` **1252** (`.data` 1252; `mov` 900, `lea` 132, `cmp` 96, ...);
  `hello` **0** (por isso `hello -native -r` sempre funcionou).

Mecanismo correto (provado em sonda, `tests/out/rel32.asm`): o nasm emite
uma **relocação REL32** para `dd label - $ - 4` no COFF x64 e o linker
recalcula o disp. Ex.: `mov rax,[rip+0x2ff9]` resolveu para `.data+0x0`
depois de o link mover a seção. Logo, uma instrução que hoje cai em `db`
pode ser emitida como `db <prefixo>` + `dd label_<alvo> - $ - 4` +
`db <sufixo>` — sem pós-patch e sem semântica por mnemônico (serve para
`movsd`, `movdqu`, `lock cmpxchg`, ... ao mesmo tempo).

Segundo defeito (independente do AV): seção sem bytes saía como
`section .bss data` (progbits). Consequências: `-w+zeroing` do nasm (cada
`resb` vira zero no arquivo) e `LNK4078: multiple '.bss' sections found with
different attributes (C0300040)`; a `.bss` reconstruída fica
`CNT_INITDATA` com `rawsize=0xC00` em vez de `CNT_UNINIT`/`raw=0`. A classe
também pode divergir entre reaberturas (no `var64`: `.bss` **e** `.idata`).
Regra: seção com `IMAGE_SCN_CNT_UNINITIALIZED_DATA` (ou `raw==0 && vsize>0`)
sai `nobits`; a classe (`code`/`data`/`rdata`) é decidida **uma vez** por
nome de seção e reusada em todas as reaberturas.

O que **não** era o problema (verificado): a TLS Directory do `exc` já é
reemitida simbolicamente — `Start/End` → `.rdata+0x1968` (o link fundiu a
`.tls` na `.rdata`), `AddressOfIndex` → `.bss+0xD0`,
`AddressOfCallBacks` → `.CRT+0x38`. `LNK4210` (`.CRT` existe) é aviso do
link, não a falha.

Ferramentas da fatia (oráculos, nunca executam entrada não-confiável):
`tests/secdump.py` (seções/headers COFF+PE, `--diff` com flags),
`tests/dbg_probe.py` (depurador via `WaitForDebugEvent`: exceção fatal, RIP,
AV op/acesso, registradores, pilha e resolução `módulo+offset`),
`tests/rip_audit.py` (disp32 congelado, por seção-alvo/mnemônico),
`tests/label_drift.py` (comprimento por label via listing do nasm) e
`tests/ptr_audit.py` (qword VA congelado).

## 28. D-19 fatia 2c — fix: disp32 RIP relocável, REX exato, `bss` nobits

Implementação do que a §27 diagnosticou, em `src/disasm/emit_nasm.asm`
(`dex_emit_insn` kind 5) e `src/gen/rebuild.asm` (`.wcs_emit_db` decide,
`section` classe).

**Emissão.** Quando a instrução cai em `db` e tem `disp32` RIP-relative com
alvo rotulado, o emissor imprime o campo como relocação:

```
label_1400028D0:
    db 0x48, 0x8B, 0x05
    dd label_140010440 - $ - 4  ; mov
```

Se houver imediato depois do disp, a expressão vira `- $ - 4 - 0x<imm>`
(o disp é relativo ao **fim** da instrução) e o imediato sai em `db` na
linha seguinte. O nasm emite `IMAGE_REL_AMD64_REL32` e o `link.exe`
recalcula. `-m bin` fica fora do kind 5 de propósito: lá o layout é
preservado, então o disp congelado já está correto (`fc /b` intacto).

Escolha do alvo (direção segura, D-17): só emite `dd` quando o label
existe — alvo de dados via `.ptr_tgt_ok` (R) ou alvo de código via
`.code_tgt_ok` (bit D). Sem label, `db` puro (limite medido pelo
`rip_audit.py`: `notepad` 1238 casos).

**Segundo bug, achado pelo `label_drift.py`:** `call|jmp [mem]` com
REX.W/B saía 1 byte menor (o nasm descarta o REX redundante) e deslocava
todos os labels seguintes — o ponteiro do `.CRT` do `exc` caía em
`label_1400018C0 - 1`. Guard: `has_rex != 0` nesses kinds → `db` (bytes
preservados) + kind 5 (disp relocalizado).

**Terceiro:** seção sem bytes no arquivo (`.bss`) saía `section .bss data`
(progbits) → `-w+zeroing` em cada `resb` e `LNK4078`. Agora
`CNT_UNINIT`/`raw==0 && vsize>0` → classe `bss` (nobits). O `link.exe`
funde a `.bss` na `.data` com `vsize` além do `raw` — o loader zero-fill,
que é exatamente a semântica original.

Avisos que **permanecem** e são do link, não do gerador: `LNK4078` de
`.idata` (o `link.exe` sintetiza a própria seção de imports além da nossa;
a nossa é a que o DataDirectory aponta e o loader resolve — `var64` roda) e
`LNK4210` (`.CRT` de MinGW não é init-array do MSVC).

**Resultado medido:** `exc` 42→0 sites congelados, `label_drift` 0,
`.CRT` byte-idêntico, `var64.exe -native -r` **roda exit 0** (era
`0xC0000005`); `notepad` 14 corrigíveis → 0 (1238 seguem sem label pelo
`.data` tail). **Limite novo:** as tabelas de exceção C++ do GCC
(`.xdata`/LSDA + seções `/NNN`) usam encodings pcrel; movidas pelo link,
os offsets relativos não têm relocação e o unwinder salta para endereço
inválido (`exc` agora falha dentro de `libstdc++-6.dll`). O caminho fiel
para esse PE segue `-m bin -native` (exit 42).

## 29. D-19 fatia 2c-3 - tail de `.data` com `vsize > raw` (2026-10-22)

O loader de PE mapeia `VirtualSize` bytes de uma seção, mas só lê
`SizeOfRawData` do arquivo; o resto é zero-fill. O gerador win64 emitia
apenas os bytes do arquivo (`raw`), então o tail `[raw, vsize)` não existia
no `.asm`. Consequência no `notepad.exe`: 1238 referências RIP-relative do
`.text` para `.data+0x12xx..0x26xx` caíam em `db` sem label (`rip_audit`:
`corrigiveis=0`, `sem_label=1238`) e dois qwords de `.rdata` para o tail
ficavam congelados (`ptr_audit`). O `.data` reconstruído encolhia para
`vsize=0x400`.

Correção em `src/gen/rebuild.asm`:

1. `.ptr_tgt_ok` aceita `off < vsize` (não só `raw`) quando o modo é link;
   em `-m bin` continua `raw` (o layout é preservado e não pode crescer).
2. Novo `.wds_tail` emite `times 0x<N> db 0` para o tail, com
   `label_<VA>:` em cada alvo R dentro de `[raw, vsize)`. O label do início
   já foi emitido pelos chunks/`lab0`; alvo exatamente em `raw` ganha label
   (boundary do emitido) e gap zero é omitido.
3. `.wds_ok` chama `.wds_tail` só no modo link, seção não-executável e
   `vsize > emitido`; seções de código não têm tail decodificável.
4. `rip_audit.py` passou a considerar apenas blocos `db` em seção de código
   (o `notepad` tem 702 blocos em dados que parecem instruções; um deles
   apontava para `.rsrc` e era falso positivo).

Resultado: `notepad` `.data` sai `vsize=0x2740`, `raw>=vsize`, 1238 refs
com label (`rip_audit` 0 falsos; `ptr_audit` 0 congelados). Fixture novo
`tests/taildata.asm` + `tests/taildata_patch.py` (reduz `SizeOfRawData` de
`.data` para `0x400`) + `tests/taildata_check.py`: o original patchado e o
reconstruído saem 42, e o `.asm` contém os labels `m1`/`m2` do tail.
`-m bin -native` do fixture continua byte-idêntico.

Limite: seções executáveis com `vsize > raw` não recebem tail (não há
instruções para decodificar); `.data` com `vsize > raw` em `-m bin` não
cresce (byte-fiel).

## 30. D-19 fatia 2c-2 - EH C++ do GCC é pcrel; recusa honesta no win64 (2026-10-22)

O `exc.exe` (MinGW-w64 C++) continua sem comportamento funcional no
`win64 -native -r` depois da 2c/2c-3: o AV agora ocorre dentro de
`libstdc++-6.dll`, com `.text` exato e `.xdata` byte-idêntico. A causa é a
personalidade `__gxx_personality_seh0` + LSDA/`/NNN` com deslocamentos
**posicionais** (`pcrel`) que o `link.exe` não relocaliza ao mover seções.

Decisão (ADR-0004): detectar as personalidades GCC/`__gcc_personality_*` na
import table e **recusar** `-native -r` no modo link com exit 4
(`dexter: -native -r refused: GCC C++ exception tables are
position-sensitive (pcrel); use -m bin`). A geração pura (`-native` sem
`-r`) continua; `-m bin -native -r` segue fiel (exit 42). A detecção usa os
imports já parseados — `-no-imports` a desativa (limite declarado).

Consequência para o corpus: `exc` deixa de ser o fixture de rebuild win64;
os gates de link usam `var64` (5 DataDirectories) e `notepad` (PE MSVC real,
1238 refs de `.data` cobertas pela 2c-3). O parser de imports de `exc` segue
travado em 69 via `-overview -json` (geração pura).

## 31. SIB-abs com índice em x64 — disp32 sinal-estendido e correção `+C` no bin (2026-10-22)

`[disp32 + idx*scale]` (ModRM mod=00, r/m=100, SIB base=101) é o **absoluto
com índice**. Em x32 o disp32 é uma VA de 32 bits e já saía simbólico
(`[nosplit label_<VA>+eax*4]`, 1.2.379). Em x64 a regra de encoding muda:

1. **O disp32 é sinal-estendido pela CPU**, não zero-estendido. Logo, um
   disp32 só endereça a imagem quando o valor é positivo e a `ImageBase`
   cabe em 31 bits (`/BASE:0x400000`). Com base `0x140000000` o mesmo disp32
   aponta para `0x00000000_xxxxxxxx` — fora do módulo. Nesse caso o operando
   continua numérico (`[nosplit abs 0x..]`), byte-exato e honesto: não é uma
   referência à imagem.
2. O coletor (`.cs_abs64sib` em `src/gen/rebuild.asm`) usa `movsxd` e só
   entra no R quando `sign_ext(disp32) >= ImageBase`. O gate de entrada é
   `mod00 + rm100 + has_sib`, avaliado **antes** do teste `modrm&C7 == 05`
   (rm=101/RIP) — a ordem invertida descartava todo SIB-abs.
3. O emissor (`.fo_sibabs` em `src/disasm/emit_nasm.asm`) aceita ambos os
   modos: `movsxd` p/ x64, `mov eax` p/ x32, e emite
   `[nosplit abs label_<VA>+<idx>[*<scale>]]`. Sonda `nasm -l`: a forma
   simbólica e a numérica geram **os mesmos bytes** (com índice o NASM não
   pode escolher RIP), em `-f win64` e `-f bin`.
4. **No `-m bin` o label vale FILE OFFSET** (não há `org`; o layout é o do
   arquivo). O disp32 precisa de `C = VA - off`, com `off = rva_to_offset(rva)`:
   sai `label_<VA> + 0x<C>+<idx>*<scale>`. O canal é o array `g_abs_corr`
   (paralelo a `g_abs_vas`/`g_abs_n`/`g_abs_base`), preenchido por
   `dex_generate_bin`; no win64 fica 0 (o linker resolve labels como VAs).
5. Efeito colateral obrigatório: o bin emitia dados como um `db` único, sem
   semear labels. Novo `.gb_rchunks` fatia `[k0,k1)` nos alvos R e emite
   `label_<VA>:` antes dos bytes (verbatim), aplicado à seção de dados sem
   imports, aos **gaps** e ao **resto** de `.gb_db_slots`. Sem isso o `.asm`
   referenciaria um símbolo inexistente.

Prova: fixture `tests/absidx64.asm` (`jmp qword [jtab+rcx*8]`,
`mov eax,[jtab2+rdx*4]`, `lea r8,[jtab3+rdx*2]`) ligado com
`/BASE:0x400000 /DYNAMICBASE:NO`; seção `[59]` (12 checks) valida o texto
simbólico nos dois modos (`tests/absidx64_check.py`), o `nasm -f win64` do
`.asm` gerado, o rebuild win64 (exit 42) e o `-m bin -native -r`
**byte-idêntico** (exit 42). Regressão: notepad/exc/var64/hello seguem
`fc /b` 0 no bin; suíte 438/438 e lenta 7/7.

Limite declarado: figura como `abs 0x..` (sem símbolo) quando a base não
cabe em 31 bits — ali a forma não referencia o módulo.

## 32. x87 nativo — forma de operando em tabela, grafia NASM e o que o NASM não expressa (2026-10-22)

R-2.7 já dava o **nome** do x87 (tabela verificada contra capstone 5.0.7),
mas toda instrução `D8-DF` saía em `db`: faltava a forma de operando.
A 2a fecha as 2048 codificações (8 opcodes × 256 ModRM) com prova de bytes.

**Fatos do NASM 3.01** (sondas `-f bin -l`, cada um custou uma hipótese):

1. `tbyte` não é keyword; 80 bits é **`tword`** (`fstp tword [rax]` = DB 38).
2. `feni`/`fdisi` emitem `9B` (FWAIT) + opcode = 3 bytes. As formas de 2
   bytes são `fneni`/`fndisi` (DB E0/E1).
3. Capstone diz `fcompi`/`fucompi`; o NASM só conhece `fcomip`/`fucomip`.
4. `fstpnce` (D9 D8-DF, 8 codificações) **não existe no NASM**.
5. `fadd st0, st0` é ambíguo (o NASM escolhe DC C0). A forma de **um**
   operando (`fadd st0`) fixa D8 C0; logo as formas D8 saem `fadd st<i>`.
6. Em x32, absoluto fora da imagem já caía em `db` (`mov ecx,[0x100]`
   também) — é limite do modo x32, não do x87.

**Desenho**: `x87.asm` passa a ser dono da forma (`x87_shape[64]` por
opcode × grupo; `x87_memsz[64]` por opcode × reg; `dex_x87_form`). A
semântica monta `DexOp` de verdade: novo kind `DEX_OP_ST` (`st<i>`),
`ax` como REG/size 2 e o operando de memória pelo `.build_rm` (ModRM/SIB/
disp/seg + regras de forma do emissor). O emissor ganha `st<i>`, `tword`
e o tamanho "sem keyword" (`DEX_MEM_NOSZ`: `fldenv`/`fnstenv`/`frstor`/
`fnsave`). Os nomes no comentário passam a ser os do NASM (`fneni`,
`fndisi`, `fucomip`, `fcomip`) — mesma palavra válida no texto e no rótulo.

**Prova**:
- `tests/x87nat.asm` (x64) e `tests/x87nat32.asm` (x32), gerados por
  `tests/x87_forms_gen.py`: 2048 instruções, uma `db` por linha, payload
  inalcançável (exit 42), endereçamentos cobrindo `[reg]`, `[reg+disp8]`,
  `[reg+idx*4+disp32]` e (x64) RIP+disp32 = próxima instrução.
- `tests/expected/x87nat.tsv`: classificação por codificação
  (`native`, `native32`, mnemônico).
- `tests/x87_native_check.py`: no x64 monta o `.asm` inteiro com
  `nasm -f bin` e compara **byte a byte** com o `.exe`; no x32 monta o
  payload isolado e compara com os bytes do fixture. Em ambos confere a
  ordem/classificação das 2048.
- Resultado: x64 **1796 nativas**, x32 **1736 nativas**, 244 encodings
  inválidos (db sem mnemônico) e 8 `fstpnce` (db com mnemônico). x32 tem
  ainda 60 `db` por absoluto fora da imagem (limite do modo). `[60]` (15
  checks) trava tudo; round-trip `-m bin -native -r` byte-idêntico e
  comportamento 42 nos dois modos.
- Regressão: suíte 453/453, lenta 7/7; `[39]` teve 2 hashes de golden
  regenerados por causa da grafia NASM (DB/DF) — sem mudança de forma.

## 33. VEX2 nativo — tabela derivada (capstone + NASM), flags de decode e os bugs reais (2026-10-22)

O mapa `0F` sob VEX2 (`C5`) tem **371 entradas válidas** — não é uma regra
"legacy com `v`". A tabela é **derivada**, não escrita à mão:
`tools/gen_vex2.py` monta alvos `C5` canônicos (reg/reg, memória, com e sem
`vvvv`, com e sem imm) e pergunta ao **NASM** qual texto reencoda os bytes
exatos; o capstone identifica o mnemônico e as classes dos operandos.
Resultado: 337 entradas com forma (RVM 220, RM 75, MR 28, RVMI 5, RMI 7,
2 sem operando) e 34 sem forma — 24 delas são escalares com `L=1`
(*reservado*: o NASM normaliza para `L=0` e os bytes mudariam) e 10 são
variações que não fecham. `src/disasm/vex2_tbl.inc` é gerado e versionado
(o build **não** depende de capstone).

**Formato do descritor (20 B)**: `dq mnemônico`, `db nops|flags` e quatro
pares `papel,classe`. Papéis: R=ModRM.reg, V=vvvv, M=ModRM.rm, I=imm8.
Classes: V16/V32, G32/G64, K (k0-7), M/M4/M8 (memória), I8. Flags:
bit3 = ModRM presente, bit4 = imm8, bit6 = sem forma (db), bit7 = `vvvv`
precisa ser 0 (encoding "não usa vvvv" — o campo é invertido: 1111⇔0).
A semântica monta `DexOp` reais (`DEX_OP_VEC`/`DEX_OP_MASK`, novo) e a
memória reusa `.build_rm`; o imm8 sai pelo novo `Insn.vex_imm8` (o modelo
`DexOp` cobre até 3 registradores/memória).

**Bugs reais encontrados e corrigidos no caminho**:

1. `dex_tbl2_flag[0xF2] == 0` (legado): o decoder VEX não lia o ModRM de
   `vpslld` e o sweep desalinhava (apareciam `aad`, `retf`, `jmp` no meio do
   payload). O decoder VEX2 passou a usar os flags **da própria tabela**
   (`dex_vex2_flags`), com a legada só como fallback — vale também para as
   entradas sem forma.
2. `dex_vex2_flags` clobbra `r8` (ABI) e o caller o usava como índice da
   tabela legada → leitura fora da tabela → `SizeOf` de imm errado → **AV**
   (`0xC0000005`) na geração de `C5 EE 10 CB`. Fix: `push r8`/`pop r8` em
   volta da chamada (reproduzido em fixture mínimo antes do fix).
3. `.vex_set` decidia `vex` vs `evex` por `eax` (enc), que os campos do
   prefixo destroem; passou a ler `Insn.enc`. (Comentário saía `; evex`.)
4. Cobertura: as entradas que **não usam vvvv** (loads/stores/movmsk/
   compares) exigem o campo `1111` (lógico 0). O gerador do fixture usava
   vvvv=2/11 e o NASM normalizava → as variantes eram descartadas e 112
   entradas não eram testadas. Fix: vvvv=0 nessas entradas → 1442
   instruções no fixture (era 1044).

**Prova**: `tests/vex2nat.asm` (1442 instruções, uma `db` por linha, exit
42) + manifesto `tests/expected/vex2nat.tsv`; `tests/vex2_native_check.py`
monta o `.asm` inteiro com `nasm -f bin` e compara **byte a byte** com o
`.exe`, além de conferir nativa/db por instrução. Resultado: **1418 nativas
+ 24 db declaradas**; `-m bin -native -r` byte-idêntico (exit 42) e
`-native -r` win64 linka e roda 42. Suíte **464/464**, lenta 7/7, CI 441/441.

## 34. VEX3 nativo (2c) — tabela derivada com `{vex3}` e grupos ModRM.reg=/N (2026-12-16)

VEX3 (`C4`) cobre mapas `0F`/`0F38`/`0F3A`, `W=0/1`, `L=0/1`, `pp=0..3` e
extensões `R/X/B` de memória. `tools/gen_vex3.py` deriva a tabela
`src/disasm/vex3_tbl.inc` com capstone + NASM como juiz, usando o decorador
NASM **`{vex3}`** no texto candidato — sem ele o NASM reencoda `C4` do mapa
0F/W=0 como `C5` (VEX2) e o teste `fc /b` quebraria. Resultado: **1347
linhas** (1363 descritores, 16 grupos `/N`, 623 db declaradas; 221 `vvvv`
unused + 503 used). As 623 db são W/L reservados ou ignorados pelo NASM
(ex.: `W=1` em instrução WIG) e FMA4/is4 com o 4º registrador no `imm8`
(`vpermil2ps`, `vblendvps`, `vfmaddps` etc., fora do modelo de 3 DexOps +
imm8).

**Grupos `/N`**: `0F 71/72/73` (shifts com imm8: dest no `vvvv`, fonte em
`rm`, `/2,/4,/6,...`) e `0F AE /2,/3` (`vldmxcsr`/`vstmxcsr`), além de
BMI (`0F38 F3 /1,/2,/3` = `blsr`/`blsmsk`/`blsi`). A chave primária
`(mm,pp,W,L,op)` aponta um descritor-cabeçalho (flag `0x20`) cujo `dq` é uma
tabela de 8 ponteiros escolhida por `(ModRM>>3)&7`; os flags de decode
(ModRM/imm) do cabeçalho são uniformes por opcode. Sem tratar grupos, esses
opcodes caíam em `db` (e o mesmo bug existe no gerador VEX2 2b —
`gen_vex2.py` não varria `/N`; registrado na próxima fila).

**Bugs reais encontrados e corrigidos no caminho**:

1. **`vcvtsi2ss W=1` com memória**: o fixture reencodou `C4 E1 EA 2A ...`
   como `C4 E1 6A ...` (W=0) porque o emissor omitia o keyword de memória
   quando havia REG nos operandos (regra legada). Em VEX/EVEX o tamanho pode
   ser ambíguo: `.build_rm`/semântica passam a mapear classes G32/G64 (e
   M1/M2/M4/M8) para `DexOp.size`, e `.fo_mem` emite `dword`/`qword` mesmo
   com REG presente (`NOSZ` continua sem keyword).
2. **Base/índice estendidos**: `.build_rm` só olhava `REX.B/X`; em VEX3
   `vex_b`/`vex_x` (0/8) são a extensão. Corrigido nos caminhos 64/32 bits
   (base, índice SIB, rm reg).
3. **Compare pseudo-mnemônico**: capstone decodifica `0F C2` com imm `0x1B`
   como `vcmpfalse_osps` e esconde o imm na lista de operandos; o NASM
   aceita o pseudo-mnemônico sem imm explícito. O gerador marca `imm=1` no
   TSV (decode) e o fixture anexa o byte no encoding sem imprimir imediato
   (senão sairia `vcmp... xmm1,xmm2,xmm3, 0x1B`, rejeitado pelo NASM).
4. **Fallback legado 38/3A**: após chamar `dex_vex3_flags`, `rcx` era
   clobberado; o caminho legado passou a usar `r8d` preservado (senão um
   encoding fora da tabela desalinharia o sweep).
5. **Corpus `vex.asm` (`[39]`)**: checks antigos exigiam `db` para VEX3;
   atualizados para as linhas nativas `{vex3} vfmadd213ps` / `{vex3}
   vpermilps`, e `vex3.obj` entrou no link do driver `imp_check`.

**Prova**: fixture `tests/vex3nat.asm` (5017 instruções, uma `db` por
linha, exit 42) + manifesto `tests/expected/vex3nat.tsv` + oráculo
`tests/vex3_native_check.py` (nasm `-f bin` do `.asm` gerado == `.exe` byte
a byte; 4394 nativas + 623 db); `-m bin -native -r` byte-idêntico (exit 42)
e `-native -r` win64 exit 42. Suíte **481/481** (1.2.440).




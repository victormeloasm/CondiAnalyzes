# SYNC.X86_64 — pacote final de análise

## Aviso

Material destinado exclusivamente a engenharia reversa, análise de malware,
threat intelligence, ensino e documentação defensiva.

Não execute e não conecte a redes reais.

## Conteúdo

- `sync_x86_64_final_complete_analysis.c`
  - exportação completa do Ghidra preservada;
  - funções, parâmetros, variáveis locais e globais renomeados onde possível;
  - `.data` e `.rodata` validadas novamente contra o ELF;
  - S-boxes reais, tabelas decodificadas, C2 e porta incluídos;
  - runtime/libc estáticos mantidos;
  - nenhum handler ausente inventado.

- `sync_x86_64_exact_data_report.txt`
  - resumo das seções, hashes, alfabetos e strings.

- `sync_x86_64_symbol_map.csv`
  - mapa de símbolos originais para nomes analíticos.

- `x64_installer_original_for_analysis.sh.txt`
  - instalador/persistência mantido como artefato separado.

## Binário

SHA-256: `2df09bfb9a61837bdc68cd2c895e4802deb2148198d76e4b5988bc90c01980c4`

C2 principal validado no ELF: `nexthosting.eu.orgB:1222`

## Sobre “completo”

“Completo” significa completo em relação às evidências disponíveis: exportação
do Ghidra, ELF e instalador. Não significa recuperação do fonte original.

Os quinze handlers aparecem como endereços `LAB_*` na exportação. Seus corpos
não foram exportados como funções; por isso não foram fabricados. O corpo de
`0x0040660c`, analisado separadamente, é uma rotina UDP/FiveM-like.

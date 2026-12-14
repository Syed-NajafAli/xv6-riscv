// Safe Extension Capsule (SEC): a tiny verified bytecode VM for kernel
// extensions. Extensions never run as native kernel code; they are
// validated once, then interpreted with a fuel limit and restricted helpers.
#ifndef SEC_H
#define SEC_H

#define SEC_MAXINSN   64   // max instructions per extension
#define SEC_NREGS     8    // r0..r7
#define SEC_MEMWORDS  8    // private memory words per capsule
#define SEC_NCOUNTERS 32   // counters per capsule (indexed by helper)
#define SEC_MAXCAP    4    // max capsules system-wide
#define SEC_FUEL      256  // max instructions executed per invocation
#define SEC_MAXLOG    8    // max log lines per capsule

// Opcodes
#define SEC_NOP   0   // nop
#define SEC_MOVI  1   // dst = imm
#define SEC_MOV   2   // dst = src
#define SEC_ADD   3   // dst += src
#define SEC_SUB   4   // dst -= src
#define SEC_AND   5   // dst &= src
#define SEC_JMP   6   // pc += imm
#define SEC_JEQ   7   // if dst == src: pc += imm
#define SEC_JNE   8   // if dst != src: pc += imm
#define SEC_JLT   9   // if dst <  src: pc += imm (unsigned)
#define SEC_LD    10  // dst = mem[imm]
#define SEC_ST    11  // mem[imm] = src
#define SEC_CALL  12  // r0 = helper(imm)(r1, r2)
#define SEC_EXIT  13  // stop, return r0
#define SEC_NOPS  14  // number of valid opcodes

// Helpers (restricted kernel API)
#define SEC_H_GETPID      1  // needs SEC_P_PROC
#define SEC_H_GETTICKS    2  // needs SEC_P_TIME
#define SEC_H_COUNTER_INC 3  // needs SEC_P_COUNTER: counters[r1] += r2
#define SEC_H_COUNTER_GET 4  // needs SEC_P_COUNTER: r0 = counters[r1]
#define SEC_H_LOG         5  // needs SEC_P_LOG: print r1 (rate limited)
#define SEC_NHELPERS      6

// Permission bits
#define SEC_P_PROC    0x1
#define SEC_P_TIME    0x2
#define SEC_P_COUNTER 0x4
#define SEC_P_LOG     0x8
#define SEC_P_ALL     0xF

// Error codes returned by sec_register()/sec_stats()/sec_unregister()
#define SEC_E_ARG     (-1)  // bad argument / bad user pointer
#define SEC_E_TOOLONG (-2)  // program too long or empty
#define SEC_E_OPCODE  (-3)  // unknown opcode
#define SEC_E_REG     (-4)  // register index out of range
#define SEC_E_JUMP    (-5)  // jump target outside program
#define SEC_E_MEM     (-6)  // private memory index out of range
#define SEC_E_HELPER  (-7)  // helper unknown or not permitted
#define SEC_E_NOSLOT  (-8)  // no free capsule slot
#define SEC_E_NOEXIT  (-9)  // program does not end with EXIT
#define SEC_E_PERM    (-10) // caller does not own this capsule
#define SEC_E_PERMS   (-11) // invalid permission bits

// One instruction: 8 bytes, fixed size.
struct sec_insn {
  uchar op;
  uchar dst;
  uchar src;
  uchar pad;
  int imm;
};

// Statistics copied to user space by sec_stats().
struct sec_stat {
  uint64 runs;        // times the extension was invoked
  uint64 fuel_used;   // total instructions executed
  uint64 faults;      // runtime faults (fuel exhausted, bad access, ...)
  uint64 logs;        // log lines emitted
  uint64 counters[SEC_NCOUNTERS];
};

#ifdef SEC_KERNEL
#define SEC_FREE    0
#define SEC_LOADING 1
#define SEC_ACTIVE  2

struct sec_capsule {
  int state;
  int owner;                 // pid of the owning process
  uint perms;                // granted permission bits
  int ninsn;
  struct sec_insn code[SEC_MAXINSN];
  uint64 mem[SEC_MEMWORDS];  // private memory
  struct sec_stat st;
};

extern struct sec_capsule sec_table[SEC_MAXCAP];

// sec.c
void   sec_init(void);
void   sec_hook(int pid, int sysnum);
void   sec_proc_exit(int pid);
// sec_api.c
uint64 sec_helper(struct sec_capsule *c, int id, uint64 a1, uint64 a2, int *fault);
#endif

#endif

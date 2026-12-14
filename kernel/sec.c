// Safe Extension Capsule (SEC) core: registry, verifier, interpreter, syscalls.
#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "defs.h"
#define SEC_KERNEL
#include "sec.h"

struct sec_capsule sec_table[SEC_MAXCAP];
static struct spinlock sec_lock;

void
sec_init(void)
{
  initlock(&sec_lock, "sec");
}

// Which helper needs which permission (for static verification).
static uint
helper_perm(int id)
{
  switch (id) {
  case SEC_H_GETPID:      return SEC_P_PROC;
  case SEC_H_GETTICKS:    return SEC_P_TIME;
  case SEC_H_COUNTER_INC:
  case SEC_H_COUNTER_GET: return SEC_P_COUNTER;
  case SEC_H_LOG:         return SEC_P_LOG;
  }
  return 0;
}

// Static verifier: returns 0 if the program is acceptable, else SEC_E_*.
// Guarantees: valid opcodes, valid registers, in-range jumps and memory
// slots, only permitted helpers, program ends with EXIT.
static int
sec_verify(struct sec_capsule *c)
{
  int n = c->ninsn;
  if (n <= 0 || n > SEC_MAXINSN)
    return SEC_E_TOOLONG;
  if (c->code[n - 1].op != SEC_EXIT)
    return SEC_E_NOEXIT;

  for (int i = 0; i < n; i++) {
    struct sec_insn *in = &c->code[i];
    if (in->op >= SEC_NOPS)
      return SEC_E_OPCODE;
    if (in->dst >= SEC_NREGS || in->src >= SEC_NREGS)
      return SEC_E_REG;
    switch (in->op) {
    case SEC_JMP: case SEC_JEQ: case SEC_JNE: case SEC_JLT: {
      long tgt = (long)i + 1 + in->imm;
      if (tgt < 0 || tgt >= n)
        return SEC_E_JUMP;
      break;
    }
    case SEC_LD: case SEC_ST:
      if (in->imm < 0 || in->imm >= SEC_MEMWORDS)
        return SEC_E_MEM;
      break;
    case SEC_CALL: {
      uint need;
      if (in->imm < 1 || in->imm >= SEC_NHELPERS)
        return SEC_E_HELPER;
      need = helper_perm(in->imm);
      if ((c->perms & need) != need)
        return SEC_E_HELPER;
      break;
    }
    }
  }
  return 0;
}

// Interpreter. Caller holds sec_lock. Runs with a fuel limit so an
// extension can never hang the kernel.
static void
sec_run(struct sec_capsule *c, int sysnum)
{
  uint64 r[SEC_NREGS];
  int pc = 0, fuel = SEC_FUEL, fault = 0;

  for (int i = 0; i < SEC_NREGS; i++)
    r[i] = 0;
  r[1] = sysnum;     // context: syscall number
  r[2] = c->owner;   // context: pid

  c->st.runs++;
  while (!fault) {
    struct sec_insn *in;
    if (fuel-- <= 0 || pc < 0 || pc >= c->ninsn) {
      fault = 1;
      break;
    }
    in = &c->code[pc++];
    c->st.fuel_used++;
    switch (in->op) {
    case SEC_NOP:  break;
    case SEC_MOVI: r[in->dst] = (uint64)(long)in->imm; break;
    case SEC_MOV:  r[in->dst] = r[in->src]; break;
    case SEC_ADD:  r[in->dst] += r[in->src]; break;
    case SEC_SUB:  r[in->dst] -= r[in->src]; break;
    case SEC_AND:  r[in->dst] &= r[in->src]; break;
    case SEC_JMP:  pc += in->imm; break;
    case SEC_JEQ:  if (r[in->dst] == r[in->src]) pc += in->imm; break;
    case SEC_JNE:  if (r[in->dst] != r[in->src]) pc += in->imm; break;
    case SEC_JLT:  if (r[in->dst] <  r[in->src]) pc += in->imm; break;
    case SEC_LD:   r[in->dst] = c->mem[in->imm]; break;
    case SEC_ST:   c->mem[in->imm] = r[in->src]; break;
    case SEC_CALL: r[0] = sec_helper(c, in->imm, r[1], r[2], &fault); break;
    case SEC_EXIT: return;
    default:       fault = 1; break;
    }
  }
  c->st.faults++;
}

// Called from syscall() before dispatch. A capsule only observes
// syscalls made by its own owner process (isolation between processes).
void
sec_hook(int pid, int sysnum)
{
  acquire(&sec_lock);
  for (int i = 0; i < SEC_MAXCAP; i++) {
    struct sec_capsule *c = &sec_table[i];
    if (c->state == SEC_ACTIVE && c->owner == pid)
      sec_run(c, sysnum);
  }
  release(&sec_lock);
}

// Called when a process exits: free its capsules.
void
sec_proc_exit(int pid)
{
  acquire(&sec_lock);
  for (int i = 0; i < SEC_MAXCAP; i++) {
    struct sec_capsule *c = &sec_table[i];
    if (c->state != SEC_FREE && c->owner == pid)
      c->state = SEC_FREE;
  }
  release(&sec_lock);
}

// int sec_register(struct sec_insn *prog, int n, int perms)
// Returns capsule id (>= 0) or a negative SEC_E_* code.
uint64
sys_sec_register(void)
{
  uint64 uprog;
  int n, perms, id = -1, rc;
  struct proc *p = myproc();
  struct sec_capsule *c;

  argaddr(0, &uprog);
  argint(1, &n);
  argint(2, &perms);

  if (n <= 0 || n > SEC_MAXINSN)
    return SEC_E_TOOLONG;
  if (perms & ~SEC_P_ALL)
    return SEC_E_PERMS;

  // Reserve a slot.
  acquire(&sec_lock);
  for (int i = 0; i < SEC_MAXCAP; i++) {
    if (sec_table[i].state == SEC_FREE) {
      id = i;
      sec_table[i].state = SEC_LOADING;
      sec_table[i].owner = p->pid;
      break;
    }
  }
  release(&sec_lock);
  if (id < 0)
    return SEC_E_NOSLOT;
  c = &sec_table[id];

  // Slot is ours (LOADING): fill it without holding the lock.
  c->perms = perms;
  c->ninsn = n;
  memset(c->code, 0, sizeof(c->code));
  memset(c->mem, 0, sizeof(c->mem));
  memset(&c->st, 0, sizeof(c->st));
  if (copyin(p->pagetable, p->sz, (char *)c->code, uprog,
             n * sizeof(struct sec_insn)) < 0) {
    rc = SEC_E_ARG;
    goto bad;
  }
  rc = sec_verify(c);
  if (rc < 0)
    goto bad;

  acquire(&sec_lock);
  c->state = SEC_ACTIVE;
  release(&sec_lock);
  return id;

bad:
  acquire(&sec_lock);
  c->state = SEC_FREE;
  release(&sec_lock);
  return rc;
}

// int sec_stats(int id, struct sec_stat *dst)
uint64
sys_sec_stats(void)
{
  int id;
  uint64 dst;
  struct sec_stat tmp;
  struct proc *p = myproc();
  struct sec_capsule *c;

  argint(0, &id);
  argaddr(1, &dst);
  if (id < 0 || id >= SEC_MAXCAP)
    return SEC_E_ARG;
  c = &sec_table[id];

  acquire(&sec_lock);
  if (c->state != SEC_ACTIVE || c->owner != p->pid) {
    release(&sec_lock);
    return SEC_E_PERM;
  }
  tmp = c->st;   // snapshot under lock (small struct)
  release(&sec_lock);

  if (copyout(p->pagetable, p->sz, dst, (char *)&tmp, sizeof(tmp)) < 0)
    return SEC_E_ARG;
  return 0;
}

// int sec_unregister(int id)
uint64
sys_sec_unregister(void)
{
  int id;
  struct proc *p = myproc();
  struct sec_capsule *c;

  argint(0, &id);
  if (id < 0 || id >= SEC_MAXCAP)
    return SEC_E_ARG;
  c = &sec_table[id];
  acquire(&sec_lock);
  if (c->state != SEC_ACTIVE || c->owner != p->pid) {
    release(&sec_lock);
    return SEC_E_PERM;
  }
  c->state = SEC_FREE;
  release(&sec_lock);
  return 0;
}

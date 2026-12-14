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
// Fail closed on unknown helper IDs.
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
  return ~0U;
}

// Validate padding and unused instruction fields per opcode.
static int
sec_verify_insn_fields(const struct sec_insn *in)
{
  if (in->pad != 0)
    return SEC_E_PAD;

  switch (in->op) {
  case SEC_NOP:
  case SEC_EXIT:
    if (in->dst != 0 || in->src != 0 || in->imm != 0)
      return SEC_E_PAD;
    break;
  case SEC_JMP:
  case SEC_CALL:
    if (in->dst != 0 || in->src != 0)
      return SEC_E_PAD;
    break;
  case SEC_MOV:
  case SEC_ADD:
  case SEC_SUB:
  case SEC_AND:
    if (in->imm != 0)
      return SEC_E_PAD;
    break;
  case SEC_MOVI:
  case SEC_LD:
    if (in->src != 0)
      return SEC_E_PAD;
    break;
  case SEC_ST:
    if (in->dst != 0)
      return SEC_E_PAD;
    break;
  case SEC_JEQ:
  case SEC_JNE:
  case SEC_JLT:
    break;
  default:
    return SEC_E_OPCODE;
  }
  return 0;
}

// Static verifier: returns 0 if the program is acceptable, else SEC_E_*.
// Guarantees: valid opcodes, valid registers, zero padding/unused fields,
// in-range jumps and memory slots, only permitted helpers, reachable code,
// and program ends with EXIT.
static int
sec_verify(const struct sec_insn *code, int n, uint perms)
{
  int has_backedge = 0;

  if (n <= 0 || n > SEC_MAXINSN)
    return SEC_E_TOOLONG;
  if (code[n - 1].op != SEC_EXIT)
    return SEC_E_NOEXIT;

  for (int i = 0; i < n; i++) {
    const struct sec_insn *in = &code[i];
    if (in->op >= SEC_NOPS)
      return SEC_E_OPCODE;
    if (in->dst >= SEC_NREGS || in->src >= SEC_NREGS)
      return SEC_E_REG;
    if (sec_verify_insn_fields(in) < 0)
      return SEC_E_PAD;
    switch (in->op) {
    case SEC_JMP: case SEC_JEQ: case SEC_JNE: case SEC_JLT: {
      long tgt = (long)i + 1 + in->imm;
      if (tgt < 0 || tgt >= n)
        return SEC_E_JUMP;
      if (tgt <= i)
        has_backedge = 1;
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
      if ((perms & need) != need)
        return SEC_E_HELPER;
      break;
    }
    }
  }

  // Reachability analysis from pc = 0 (64-bit bitmask covers SEC_MAXINSN <= 64).
  uint64 visited = 1ULL;
  uint64 work = 1ULL;
  while (work != 0) {
    for (int i = 0; i < n; i++) {
      uint64 bit = 1ULL << i;
      if (!(work & bit))
        continue;
      work &= ~bit;
      const struct sec_insn *in = &code[i];
      if (in->op == SEC_EXIT)
        continue;
      if (in->op == SEC_JMP) {
        int tgt = i + 1 + in->imm;
        uint64 tbit = 1ULL << tgt;
        if (!(visited & tbit)) {
          visited |= tbit;
          work |= tbit;
        }
        continue;
      }
      // Fall-through (i < n - 1 is guaranteed since code[n - 1].op == SEC_EXIT).
      uint64 nbit = 1ULL << (i + 1);
      if (!(visited & nbit)) {
        visited |= nbit;
        work |= nbit;
      }
      if (in->op == SEC_JEQ || in->op == SEC_JNE || in->op == SEC_JLT) {
        int tgt = i + 1 + in->imm;
        uint64 tbit = 1ULL << tgt;
        if (!(visited & tbit)) {
          visited |= tbit;
          work |= tbit;
        }
      }
    }
  }

  // Reject any unreachable instruction in 0..n-2. Allow trailing SEC_EXIT at
  // n-1 to be unreachable only when an intentional reachable backward loop exists.
  for (int i = 0; i < n - 1; i++) {
    if (!(visited & (1ULL << i)))
      return SEC_E_DEADCODE;
  }
  if (!(visited & (1ULL << (n - 1))) && !has_backedge)
    return SEC_E_DEADCODE;

  return 0;
}

// Interpreter. Caller holds sec_lock. Runs with a fuel limit so an
// extension can never hang the kernel.
static void
sec_run(struct sec_capsule *c, int sysnum, struct sec_pending_logs *plogs)
{
  uint64 r[SEC_NREGS];
  int pc = 0, exec_pc = 0, fuel = SEC_FUEL, fault = SEC_FAULT_NONE;

  for (int i = 0; i < SEC_NREGS; i++)
    r[i] = 0;
  r[1] = (uint64)(long)sysnum; // context: syscall number
  if (c->perms & SEC_P_PROC)
    r[2] = (uint64)c->owner;   // context: pid (only when SEC_P_PROC granted)

  c->st.runs++;
  while (fault == SEC_FAULT_NONE) {
    struct sec_insn *in;
    exec_pc = pc;
    if (fuel-- <= 0) {
      fault = SEC_FAULT_FUEL;
      c->st.fuel_exhaustions++;
      break;
    }
    if (pc < 0 || pc >= c->ninsn) {
      fault = SEC_FAULT_PC;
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
    case SEC_CALL: r[0] = sec_helper(c, in->imm, r[1], r[2], &fault, plogs); break;
    case SEC_EXIT: return;
    default:       fault = SEC_FAULT_OPCODE; break;
    }
  }
  c->st.faults++;
  c->st.last_fault = fault;
  c->st.last_fault_pc = exec_pc;
  c->st.last_fault_sysnum = sysnum;
  if (c->st.faults >= SEC_FAULT_LIMIT)
    c->state = SEC_FAULTED;
}

// Called from syscall() before dispatch. A capsule only observes
// syscalls made by its own owner process (isolation between processes).
void
sec_hook(struct proc *p, int sysnum)
{
  struct sec_pending_logs plogs;

  if (p == 0 || __atomic_load_n(&p->sec_count, __ATOMIC_ACQUIRE) == 0)
    return;

  plogs.count = 0;
  acquire(&sec_lock);
  for (int i = 0; i < SEC_MAXCAP; i++) {
    struct sec_capsule *c = &sec_table[i];
    if (c->state == SEC_ACTIVE && c->owner == p->pid)
      sec_run(c, sysnum, &plogs);
  }
  release(&sec_lock);

  for (int i = 0; i < plogs.count; i++) {
    printk("[sec] pid %d extension log: %ld\n",
           plogs.entries[i].pid, (long)plogs.entries[i].val);
  }
}

// Called when a process exits or commits exec(): free its capsules.
void
sec_proc_exit(struct proc *p)
{
  if (p == 0)
    return;

  acquire(&sec_lock);
  for (int i = 0; i < SEC_MAXCAP; i++) {
    struct sec_capsule *c = &sec_table[i];
    if (c->state != SEC_FREE && c->owner == p->pid)
      memset(c, 0, sizeof(*c));
  }
  __atomic_store_n(&p->sec_count, 0, __ATOMIC_RELEASE);
  release(&sec_lock);
}

// int sec_register(struct sec_insn *prog, int n, int perms)
// Returns capsule id (>= 0) or a negative SEC_E_* code.
uint64
sys_sec_register(void)
{
  uint64 uprog, un, uperms;
  int n, id = -1, owned = 0, rc;
  uint perms;
  struct proc *p = myproc();
  struct sec_capsule *c;
  struct sec_insn prog[SEC_MAXINSN];

  argaddr(0, &uprog);
  argaddr(1, &un);
  argaddr(2, &uperms);

  if (un == 0 || un > SEC_MAXINSN)
    return SEC_E_TOOLONG;
  if (uperms & ~(uint64)SEC_P_ALL)
    return SEC_E_PERMS;

  n = (int)un;
  perms = (uint)uperms;
  memset(prog, 0, sizeof(prog));
  if (copyin(p->pagetable, p->sz, (char *)prog, uprog,
             n * sizeof(struct sec_insn)) < 0)
    return SEC_E_ARG;

  rc = sec_verify(prog, n, perms);
  if (rc < 0)
    return rc;

  acquire(&sec_lock);
  for (int i = 0; i < SEC_MAXCAP; i++) {
    if (sec_table[i].state != SEC_FREE && sec_table[i].owner == p->pid)
      owned++;
    else if (sec_table[i].state == SEC_FREE && id < 0)
      id = i;
  }
  if (owned >= SEC_PROC_MAXCAP || id < 0) {
    release(&sec_lock);
    return SEC_E_NOSLOT;
  }

  c = &sec_table[id];
  memset(c, 0, sizeof(*c));
  c->state = SEC_ACTIVE;
  c->owner = p->pid;
  c->perms = perms;
  c->ninsn = n;
  memmove(c->code, prog, n * sizeof(struct sec_insn));
  c->st.state = SEC_ACTIVE;
  c->st.last_fault = SEC_FAULT_NONE;
  c->st.last_fault_pc = -1;
  c->st.last_fault_sysnum = -1;
  __atomic_store_n(&p->sec_count, owned + 1, __ATOMIC_RELEASE);
  release(&sec_lock);
  return id;
}

// int sec_stats(int id, struct sec_stat *dst)
uint64
sys_sec_stats(void)
{
  uint64 uid, dst;
  struct sec_stat tmp;
  struct proc *p = myproc();
  struct sec_capsule *c;

  argaddr(0, &uid);
  argaddr(1, &dst);
  if (uid >= SEC_MAXCAP)
    return SEC_E_ARG;
  c = &sec_table[uid];

  acquire(&sec_lock);
  if ((c->state != SEC_ACTIVE && c->state != SEC_FAULTED) ||
      c->owner != p->pid) {
    release(&sec_lock);
    return SEC_E_PERM;
  }
  tmp = c->st; // snapshot under lock
  tmp.state = c->state;
  release(&sec_lock);

  if (copyout(p->pagetable, p->sz, dst, (char *)&tmp, sizeof(tmp)) < 0)
    return SEC_E_ARG;
  return 0;
}

// int sec_unregister(int id)
uint64
sys_sec_unregister(void)
{
  uint64 uid;
  struct proc *p = myproc();
  struct sec_capsule *c;

  argaddr(0, &uid);
  if (uid >= SEC_MAXCAP)
    return SEC_E_ARG;
  c = &sec_table[uid];

  acquire(&sec_lock);
  if ((c->state != SEC_ACTIVE && c->state != SEC_FAULTED) ||
      c->owner != p->pid) {
    release(&sec_lock);
    return SEC_E_PERM;
  }
  memset(c, 0, sizeof(*c));
  int cur = __atomic_load_n(&p->sec_count, __ATOMIC_RELAXED);
  if (cur > 0)
    __atomic_store_n(&p->sec_count, cur - 1, __ATOMIC_RELEASE);
  release(&sec_lock);
  return 0;
}

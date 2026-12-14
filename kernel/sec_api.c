// SEC restricted kernel API: the ONLY kernel functionality an extension
// can reach. Each helper re-checks permissions at run time (defense in
// depth, on top of the verifier) and validates every argument.
#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "defs.h"
#define SEC_KERNEL
#include "sec.h"

uint64
sec_helper(struct sec_capsule *c, int id, uint64 a1, uint64 a2,
           int *fault, struct sec_pending_logs *plogs)
{
  uint64 t;

  switch (id) {
  case SEC_H_GETPID:
    if (!(c->perms & SEC_P_PROC)) {
      *fault = SEC_FAULT_PERM;
      return 0;
    }
    return c->owner;

  case SEC_H_GETTICKS:
    if (!(c->perms & SEC_P_TIME)) {
      *fault = SEC_FAULT_PERM;
      return 0;
    }
    acquire(&tickslock);
    t = ticks;
    release(&tickslock);
    return t;

  case SEC_H_COUNTER_INC:
    if (!(c->perms & SEC_P_COUNTER)) {
      *fault = SEC_FAULT_PERM;
      return 0;
    }
    if (a1 >= SEC_NCOUNTERS) {
      *fault = SEC_FAULT_ARG;
      return 0;
    }
    if (a2 > (uint64)-1 - c->st.counters[a1]) {
      *fault = SEC_FAULT_OVERFLOW;
      return 0;
    }
    c->st.counters[a1] += a2;
    return c->st.counters[a1];

  case SEC_H_COUNTER_GET:
    if (!(c->perms & SEC_P_COUNTER)) {
      *fault = SEC_FAULT_PERM;
      return 0;
    }
    if (a1 >= SEC_NCOUNTERS) {
      *fault = SEC_FAULT_ARG;
      return 0;
    }
    return c->st.counters[a1];

  case SEC_H_LOG:
    if (!(c->perms & SEC_P_LOG)) {
      *fault = SEC_FAULT_PERM;
      return 0;
    }
    if (c->st.logs >= SEC_MAXLOG) // rate limit: silently drop
      return 0;
    c->st.log_vals[c->st.logs] = a1;
    c->st.logs++;
    if (plogs && plogs->count < SEC_PENDING_MAX) {
      plogs->entries[plogs->count].pid = c->owner;
      plogs->entries[plogs->count].val = a1;
      plogs->count++;
    }
    return 0;
  }
  *fault = SEC_FAULT_ARG;
  return 0;
}

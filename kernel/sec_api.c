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
sec_helper(struct sec_capsule *c, int id, uint64 a1, uint64 a2, int *fault)
{
  uint64 t;

  switch (id) {
  case SEC_H_GETPID:
    if (!(c->perms & SEC_P_PROC)) goto deny;
    return c->owner;

  case SEC_H_GETTICKS:
    if (!(c->perms & SEC_P_TIME)) goto deny;
    acquire(&tickslock);
    t = ticks;
    release(&tickslock);
    return t;

  case SEC_H_COUNTER_INC:
    if (!(c->perms & SEC_P_COUNTER)) goto deny;
    if (a1 >= SEC_NCOUNTERS) goto deny;
    c->st.counters[a1] += a2;
    return c->st.counters[a1];

  case SEC_H_COUNTER_GET:
    if (!(c->perms & SEC_P_COUNTER)) goto deny;
    if (a1 >= SEC_NCOUNTERS) goto deny;
    return c->st.counters[a1];

  case SEC_H_LOG:
    if (!(c->perms & SEC_P_LOG)) goto deny;
    if (c->st.logs >= SEC_MAXLOG)   // rate limit: silently drop
      return 0;
    c->st.logs++;
    printk("[sec] pid %d extension log: %ld\n", c->owner, (long)a1);
    return 0;
  }
deny:
  *fault = 1;
  return 0;
}

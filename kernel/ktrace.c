#include "types.h"
#include "param.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "defs.h"

// Bounded kernel event history. Writers never sleep; old events are
// overwritten when the ring is full.
#define KTRACE_CAPACITY 256

struct ktrace_event {
  uint tick;
  int pid;
  int syscall_no;
  int result;
};

static struct {
  struct spinlock lock;
  uint next;
  uint count;
  struct ktrace_event events[KTRACE_CAPACITY];
} ktrace;

void
ktraceinit(void)
{
  initlock(&ktrace.lock, "ktrace");
  ktrace.next = 0;
  ktrace.count = 0;
}

// Record a completed system call. This function is intentionally small so
// tracing overhead remains bounded and predictable.
void
ktrace_record(int pid, int syscall_no, int result)
{
  struct ktrace_event *e;
  uint now;

  acquire(&tickslock);
  now = ticks;
  release(&tickslock);

  acquire(&ktrace.lock);
  e = &ktrace.events[ktrace.next];
  e->tick = now;
  e->pid = pid;
  e->syscall_no = syscall_no;
  e->result = result;
  ktrace.next = (ktrace.next + 1) % KTRACE_CAPACITY;
  if (ktrace.count < KTRACE_CAPACITY)
    ktrace.count++;
  release(&ktrace.lock);
}

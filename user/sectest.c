// sectest: demo + tests for Safe Extension Capsule (SEC).
#include "kernel/types.h"
#include "kernel/sec.h"
#include "kernel/syscall.h"
#include "user/user.h"

#define I(o, d, s, i) { (o), (d), (s), 0, (i) }
#define N(a) ((int)(sizeof(a) / sizeof((a)[0])))

static int failures = 0;

static void
check(int cond, const char *what)
{
  printf("  [%s] %s\n", cond ? "PASS" : "FAIL", what);
  if (!cond)
    failures++;
}

static void
expect_reject(const char *what, struct sec_insn *p, int n, int perms, int err)
{
  int r = sec_register(p, n, perms);
  if (r >= 0)
    sec_unregister(r);
  printf("  [%s] reject: %s (got %d, want %d)\n", r == err ? "PASS" : "FAIL",
         what, r, err);
  if (r != err)
    failures++;
}

int
main(void)
{
  struct sec_stat st;
  int id, i;

  printf("== SEC test 1: monitoring extension counts syscalls ==\n");
  {
    // counters[syscall_num] += 1   (r1 = syscall number on entry)
    struct sec_insn mon[] = {
      I(SEC_MOVI, 2, 0, 1),
      I(SEC_CALL, 0, 0, SEC_H_COUNTER_INC),
      I(SEC_EXIT, 0, 0, 0),
    };
    id = sec_register(mon, N(mon), SEC_P_COUNTER);
    check(id >= 0, "valid extension accepted");
    for (i = 0; i < 10; i++)
      getpid();
    check(sec_stats(id, &st) == 0, "sec_stats works for owner");
    printf("  getpid count seen by extension = %d\n",
           (int)st.counters[SYS_getpid]);
    check(st.counters[SYS_getpid] == 10, "counted exactly 10 getpid calls");
    check(st.faults == 0, "no faults");
    check(st.runs >= 10, "extension ran on each syscall");
    sec_unregister(id);
  }

  printf("== SEC test 2: verifier rejects bad extensions ==\n");
  {
    struct sec_insn badop[]   = { I(99, 0, 0, 0), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn badreg[]  = { I(SEC_MOV, 9, 0, 0), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn badjmp[]  = { I(SEC_JMP, 0, 0, 50), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn badmem[]  = { I(SEC_LD, 0, 0, 100), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn badhelp[] = { I(SEC_CALL, 0, 0, SEC_H_GETPID),
                                  I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn unkhelp[] = { I(SEC_CALL, 0, 0, 77), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn noexit[]  = { I(SEC_NOP, 0, 0, 0) };
    struct sec_insn big[SEC_MAXINSN + 1];
    for (i = 0; i < N(big); i++) {
      big[i].op = SEC_NOP; big[i].dst = big[i].src = big[i].pad = 0;
      big[i].imm = 0;
    }
    expect_reject("unknown opcode", badop, 2, 0, SEC_E_OPCODE);
    expect_reject("register out of range", badreg, 2, 0, SEC_E_REG);
    expect_reject("jump outside program", badjmp, 2, 0, SEC_E_JUMP);
    expect_reject("memory index out of range", badmem, 2, 0, SEC_E_MEM);
    expect_reject("helper without permission", badhelp, 2, 0, SEC_E_HELPER);
    expect_reject("unknown helper", unkhelp, 2, SEC_P_ALL, SEC_E_HELPER);
    expect_reject("missing EXIT", noexit, 1, 0, SEC_E_NOEXIT);
    expect_reject("too many instructions", big, N(big), 0, SEC_E_TOOLONG);
    expect_reject("invalid permission bits", noexit, 1, 0x100, SEC_E_PERMS);
    expect_reject("bad user pointer", (struct sec_insn *)0x7fffffff0, 2, 0,
                  SEC_E_ARG);
  }

  printf("== SEC test 3: infinite loop is stopped by fuel limit ==\n");
  {
    struct sec_insn loop[] = { I(SEC_JMP, 0, 0, -1), I(SEC_EXIT, 0, 0, 0) };
    id = sec_register(loop, N(loop), 0);
    check(id >= 0, "loop passes verifier (runtime-limited)");
    getpid();   // kernel must not hang here
    check(sec_stats(id, &st) == 0, "kernel still alive after loop");
    check(st.faults >= 1, "fault recorded (fuel exhausted)");
    check(st.fuel_used <= st.runs * SEC_FUEL, "fuel bounded per run");
    sec_unregister(id);
  }

  printf("== SEC test 4: runtime violation is contained ==\n");
  {
    // counter index 1000 is out of range -> fault, kernel unaffected
    struct sec_insn oob[] = {
      I(SEC_MOVI, 1, 0, 1000),
      I(SEC_MOVI, 2, 0, 1),
      I(SEC_CALL, 0, 0, SEC_H_COUNTER_INC),
      I(SEC_EXIT, 0, 0, 0),
    };
    id = sec_register(oob, N(oob), SEC_P_COUNTER);
    getpid();
    check(sec_stats(id, &st) == 0 && st.faults >= 1,
          "out-of-range counter access faulted safely");
    sec_unregister(id);
  }

  printf("== SEC test 5: private memory + log rate limit ==\n");
  {
    struct sec_insn mem[] = {
      I(SEC_MOVI, 3, 0, 5),
      I(SEC_ST, 0, 3, 0),
      I(SEC_LD, 1, 0, 0),          // r1 = 5 via private memory
      I(SEC_MOVI, 2, 0, 3),
      I(SEC_CALL, 0, 0, SEC_H_COUNTER_INC),   // counters[5] += 3
      I(SEC_MOVI, 1, 0, 42),
      I(SEC_CALL, 0, 0, SEC_H_LOG),
      I(SEC_EXIT, 0, 0, 0),
    };
    id = sec_register(mem, N(mem), SEC_P_COUNTER | SEC_P_LOG);
    for (i = 0; i < 20; i++)
      getpid();
    sec_stats(id, &st);
    check(st.counters[5] == 3 * st.runs, "private memory load/store works");
    check(st.logs == SEC_MAXLOG, "log output rate-limited to 8 lines");
    sec_unregister(id);
  }

  printf("== SEC test 6: isolation between processes ==\n");
  {
    struct sec_insn nop[] = { I(SEC_EXIT, 0, 0, 0) };
    int pid;
    id = sec_register(nop, N(nop), 0);
    pid = fork();
    if (pid == 0) {
      int r = sec_stats(id, &st);
      int u = sec_unregister(id);
      exit(r == SEC_E_PERM && u == SEC_E_PERM ? 0 : 1);
    }
    int status;
    wait(&status);
    check(status == 0, "other process cannot read/remove my capsule");
    sec_unregister(id);
  }

  printf("== SEC test 7: capsule slots are limited ==\n");
  {
    struct sec_insn nop[] = { I(SEC_EXIT, 0, 0, 0) };
    int ids[SEC_MAXCAP], ok = 1;
    for (i = 0; i < SEC_MAXCAP; i++) {
      ids[i] = sec_register(nop, N(nop), 0);
      if (ids[i] < 0) ok = 0;
    }
    check(ok, "can fill all slots");
    check(sec_register(nop, N(nop), 0) == SEC_E_NOSLOT, "extra one rejected");
    for (i = 0; i < SEC_MAXCAP; i++)
      sec_unregister(ids[i]);
    check(sec_register(nop, N(nop), 0) >= 0, "slot reusable after unregister");
  }

  printf("\n%s (%d failure%s)\n", failures ? "SEC TESTS FAILED" : "ALL SEC TESTS PASSED",
         failures, failures == 1 ? "" : "s");
  exit(failures ? 1 : 0);
}

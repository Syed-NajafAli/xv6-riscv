// sectest: demo + tests for Safe Extension Capsule (SEC).
#include "kernel/types.h"
#include "kernel/sec.h"
#include "kernel/syscall.h"
#include "user/user.h"

#define I(o, d, s, i) { (o), (d), (s), 0, (i) }
#define IP(o, d, s, p, i) { (o), (d), (s), (p), (i) }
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

// Helper mode invoked via exec() in Test 12 to prove capsules from the
// pre-exec image were cleaned up on the same PID.
static void
run_exec_check(void)
{
  struct sec_insn nop[] = { I(SEC_EXIT, 0, 0, 0) };
  int ids[SEC_PROC_MAXCAP];
  int ok = 1;
  for (int i = 0; i < SEC_PROC_MAXCAP; i++) {
    ids[i] = sec_register(nop, N(nop), 0);
    if (ids[i] < 0)
      ok = 0;
  }
  for (int i = 0; i < SEC_PROC_MAXCAP; i++) {
    if (ids[i] >= 0)
      sec_unregister(ids[i]);
  }
  exit(ok ? 0 : 1);
}

int
main(int argc, char *argv[])
{
  struct sec_stat st;
  int id, i;

  if (argc >= 2 && strcmp(argv[1], "--exec-check") == 0)
    run_exec_check();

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
    check(st.log_vals[0] == 42 && st.log_vals[SEC_MAXLOG - 1] == 42,
          "log payloads recorded in sec_stat");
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

  printf("== SEC test 7: per-process quota + global capsule slots ==\n");
  {
    struct sec_insn nop[] = { I(SEC_EXIT, 0, 0, 0) };
    int pids[SEC_PROC_MAXCAP], ok = 1;
    for (i = 0; i < SEC_PROC_MAXCAP; i++) {
      pids[i] = sec_register(nop, N(nop), 0);
      if (pids[i] < 0) ok = 0;
    }
    check(ok, "single process can fill per-process quota");
    check(sec_register(nop, N(nop), 0) == SEC_E_NOSLOT,
          "extra slot in same process rejected");

    int p2c[2];
    pipe(p2c);
    int child = fork();
    if (child == 0) {
      close(p2c[0]);
      int cids[SEC_PROC_MAXCAP], cok = 1;
      for (i = 0; i < SEC_PROC_MAXCAP; i++) {
        cids[i] = sec_register(nop, N(nop), 0);
        if (cids[i] < 0) cok = 0;
      }
      int extra = sec_register(nop, N(nop), 0);
      // With parent (2) + child (2), all SEC_MAXCAP (4) global slots are full.
      int third = fork();
      if (third == 0) {
        int g = sec_register(nop, N(nop), 0);
        exit(g == SEC_E_NOSLOT ? 0 : 1);
      }
      int tstat = 1;
      wait(&tstat);
      int res = (cok && extra == SEC_E_NOSLOT && tstat == 0) ? 0 : 1;
      write(p2c[1], &res, sizeof(res));
      close(p2c[1]);
      for (i = 0; i < SEC_PROC_MAXCAP; i++) {
        if (cids[i] >= 0) sec_unregister(cids[i]);
      }
      exit(0);
    }
    close(p2c[1]);
    int cres = 1;
    read(p2c[0], &cres, sizeof(cres));
    close(p2c[0]);
    int cstat = 1;
    wait(&cstat);
    check(cres == 0 && cstat == 0,
          "second process fills global SEC_MAXCAP and blocks third process");

    for (i = 0; i < SEC_PROC_MAXCAP; i++)
      sec_unregister(pids[i]);
    int r_reuse = sec_register(nop, N(nop), 0);
    check(r_reuse >= 0, "slot reusable after unregister and child exit");
    if (r_reuse >= 0)
      sec_unregister(r_reuse);
  }

  printf("== SEC test 8: permission enforcement and r2 isolation ==\n");
  {
    // Without SEC_P_PROC, r2 must be 0 on entry (must not leak PID).
    struct sec_insn leak_r2[] = {
      I(SEC_MOVI, 1, 0, 0),
      I(SEC_CALL, 0, 0, SEC_H_COUNTER_INC), // counters[0] += r2
      I(SEC_EXIT, 0, 0, 0),
    };
    id = sec_register(leak_r2, N(leak_r2), SEC_P_COUNTER);
    check(id >= 0, "counter-only capsule registered");
    getpid();
    check(sec_stats(id, &st) == 0 && st.counters[0] == 0,
          "r2 does not leak PID without SEC_P_PROC");
    sec_unregister(id);

    // With SEC_P_PROC, SEC_H_GETPID returns owner PID.
    struct sec_insn with_proc[] = {
      I(SEC_CALL, 0, 0, SEC_H_GETPID),
      I(SEC_MOV, 2, 0, 0),
      I(SEC_MOVI, 1, 0, 1),
      I(SEC_CALL, 0, 0, SEC_H_COUNTER_INC),
      I(SEC_EXIT, 0, 0, 0),
    };
    id = sec_register(with_proc, N(with_proc), SEC_P_PROC | SEC_P_COUNTER);
    int myp = 0;
    int got_st = -1;
    if (id >= 0) {
      myp = getpid();
      got_st = sec_stats(id, &st);
      sec_unregister(id);
    }
    check(id >= 0, "SEC_P_PROC capsule registered");
    check(got_st == 0 && st.counters[1] == (uint64)myp,
          "SEC_H_GETPID returns owner PID when SEC_P_PROC granted");

    // SEC_H_GETTICKS rejected without SEC_P_TIME, allowed with SEC_P_TIME.
    struct sec_insn ticks_prog[] = {
      I(SEC_CALL, 0, 0, SEC_H_GETTICKS),
      I(SEC_EXIT, 0, 0, 0),
    };
    expect_reject("GETTICKS without SEC_P_TIME", ticks_prog, N(ticks_prog),
                  SEC_P_PROC, SEC_E_HELPER);
    id = sec_register(ticks_prog, N(ticks_prog), SEC_P_TIME);
    int tick_st = -1;
    if (id >= 0) {
      getpid();
      tick_st = sec_stats(id, &st);
      sec_unregister(id);
    }
    check(id >= 0, "GETTICKS accepted with SEC_P_TIME");
    check(tick_st == 0 && st.faults == 0 && st.runs == 1,
          "GETTICKS executes cleanly");
  }

  printf("== SEC test 9: hardened verifier and branch/ALU semantics ==\n");
  {
    struct sec_insn badsrc[]  = { I(SEC_MOV, 0, 9, 0), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn backoob[] = { I(SEC_JMP, 0, 0, -2), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn jeqoob[]  = { I(SEC_JEQ, 0, 0, 5), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn negmem[]  = { I(SEC_LD, 0, 0, -1), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn stoob[]   = { I(SEC_ST, 0, 0, SEC_MEMWORDS),
                                  I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn call0[]   = { I(SEC_CALL, 0, 0, 0), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn callneg[] = { I(SEC_CALL, 0, 0, -1), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn badpad[]  = { IP(SEC_NOP, 0, 0, 1, 0), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn badunused[] = { I(SEC_NOP, 0, 0, 5), I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn dead1[]   = { I(SEC_EXIT, 0, 0, 0),
                                  I(SEC_MOVI, 1, 0, 1),
                                  I(SEC_EXIT, 0, 0, 0) };
    struct sec_insn dead2[]   = { I(SEC_JMP, 0, 0, 1),
                                  I(SEC_NOP, 0, 0, 0),
                                  I(SEC_EXIT, 0, 0, 0) };

    expect_reject("src register out of range", badsrc, N(badsrc), 0, SEC_E_REG);
    expect_reject("backward jump before 0", backoob, N(backoob), 0, SEC_E_JUMP);
    expect_reject("JEQ target out of range", jeqoob, N(jeqoob), 0, SEC_E_JUMP);
    expect_reject("negative LD offset", negmem, N(negmem), 0, SEC_E_MEM);
    expect_reject("ST offset out of range", stoob, N(stoob), 0, SEC_E_MEM);
    expect_reject("helper id 0", call0, N(call0), SEC_P_ALL, SEC_E_HELPER);
    expect_reject("negative helper id", callneg, N(callneg), SEC_P_ALL, SEC_E_HELPER);
    expect_reject("zero length program", badsrc, 0, 0, SEC_E_TOOLONG);
    expect_reject("negative length program", badsrc, -1, 0, SEC_E_TOOLONG);
    expect_reject("non-zero padding", badpad, N(badpad), 0, SEC_E_PAD);
    expect_reject("non-zero unused operand", badunused, N(badunused), 0, SEC_E_PAD);
    expect_reject("dead code after EXIT", dead1, N(dead1), 0, SEC_E_DEADCODE);
    expect_reject("unreachable code skipped by JMP", dead2, N(dead2), 0, SEC_E_DEADCODE);

    // Conditional branches + ALU + SEC_H_COUNTER_GET + unsigned JLT.
    struct sec_insn alu_br[] = {
      I(SEC_MOVI, 3, 0, 1),
      I(SEC_MOVI, 4, 0, -1),          // 0xffffffffffffffff (unsigned > 1)
      I(SEC_JLT, 3, 4, 1),            // taken (1 < -1ULL unsigned)
      I(SEC_MOVI, 3, 0, 99),          // skipped if JLT taken
      I(SEC_MOVI, 5, 0, 1),
      I(SEC_JEQ, 3, 5, 1),            // taken (r3 == 1)
      I(SEC_MOVI, 3, 0, 88),          // skipped if JEQ taken
      I(SEC_MOVI, 6, 0, 2),
      I(SEC_ADD, 3, 6, 0),            // r3 = 3
      I(SEC_SUB, 3, 5, 0),            // r3 = 2
      I(SEC_MOVI, 7, 0, 3),
      I(SEC_AND, 3, 7, 0),            // r3 = 2 & 3 = 2
      I(SEC_JNE, 3, 5, 1),            // taken (2 != 1)
      I(SEC_MOVI, 3, 0, 77),          // skipped
      I(SEC_MOVI, 1, 0, 2),
      I(SEC_MOV, 2, 3, 0),
      I(SEC_CALL, 0, 0, SEC_H_COUNTER_INC), // counters[2] += 2
      I(SEC_MOVI, 1, 0, 2),
      I(SEC_CALL, 0, 0, SEC_H_COUNTER_GET), // r0 = counters[2]
      I(SEC_ST, 0, 0, 0),
      I(SEC_EXIT, 0, 0, 0),
    };
    id = sec_register(alu_br, N(alu_br), SEC_P_COUNTER);
    int alu_st = -1;
    if (id >= 0) {
      getpid();
      getpid();
      alu_st = sec_stats(id, &st);
      sec_unregister(id);
    }
    check(id >= 0, "valid ALU/branch capsule accepted");
    check(alu_st == 0 && st.faults == 0 && st.counters[2] == 4,
          "JEQ/JNE/JLT/ADD/SUB/AND/COUNTER_GET work correctly");
  }

  printf("== SEC test 10: fuel exhaustion, fault reporting, and quarantine ==\n");
  {
    struct sec_insn loop[] = { I(SEC_JMP, 0, 0, -1), I(SEC_EXIT, 0, 0, 0) };
    struct sec_stat st1, st2, st3;
    int r1 = -1, r2 = -1, r3 = -1;
    id = sec_register(loop, N(loop), 0);
    if (id >= 0) {
      getpid();
      r1 = sec_stats(id, &st1);
      for (i = 1; i < SEC_FAULT_LIMIT; i++)
        getpid();
      r2 = sec_stats(id, &st2);
      for (i = 0; i < 5; i++)
        getpid();
      r3 = sec_stats(id, &st3);
      sec_unregister(id);
    }
    check(id >= 0, "loop capsule registered");
    check(r1 == 0 &&
          st1.runs == 1 &&
          st1.faults == 1 &&
          st1.fuel_exhaustions == 1 &&
          st1.last_fault == SEC_FAULT_FUEL &&
          st1.last_fault_pc == 0 &&
          st1.last_fault_sysnum == SYS_getpid &&
          st1.state == SEC_ACTIVE,
          "first fuel fault records exact reason, pc, sysnum, and ACTIVE state");
    check(r2 == 0 &&
          st2.faults == SEC_FAULT_LIMIT &&
          st2.fuel_exhaustions == SEC_FAULT_LIMIT &&
          st2.state == SEC_FAULTED,
          "capsule quarantined into SEC_FAULTED after SEC_FAULT_LIMIT faults");
    check(r3 == 0 &&
          st3.runs == st2.runs &&
          st3.faults == st2.faults &&
          st3.state == SEC_FAULTED,
          "quarantined capsule never executes again");

    // Check helper overflow fault location & reason.
    struct sec_insn ovf[] = {
      I(SEC_MOVI, 1, 0, 0),
      I(SEC_MOVI, 2, 0, -1), // 0xffffffffffffffff
      I(SEC_CALL, 0, 0, SEC_H_COUNTER_INC),
      I(SEC_EXIT, 0, 0, 0),
    };
    id = sec_register(ovf, N(ovf), SEC_P_COUNTER);
    int rovf = -1;
    if (id >= 0) {
      getpid(); // counters[0] = 0xffffffffffffffff
      getpid(); // overflow!
      rovf = sec_stats(id, &st);
      sec_unregister(id);
    }
    check(id >= 0, "overflow test capsule registered");
    check(rovf == 0 &&
          st.faults == 1 &&
          st.last_fault == SEC_FAULT_OVERFLOW &&
          st.last_fault_pc == 2,
          "counter overflow faults with SEC_FAULT_OVERFLOW at pc=2");
  }

  printf("== SEC test 11: syscall arg & pointer validation ==\n");
  {
    struct sec_insn nop[] = { I(SEC_EXIT, 0, 0, 0) };
    id = sec_register(nop, N(nop), 0);
    check(sec_stats(id, (struct sec_stat *)0) == SEC_E_ARG,
          "sec_stats rejects read-only NULL text pointer");
    check(sec_stats(id, (struct sec_stat *)0x7fffffff0) == SEC_E_ARG,
          "sec_stats rejects unmapped user pointer");
    check(sec_stats(-1, &st) == SEC_E_ARG, "sec_stats rejects id -1");
    check(sec_stats(SEC_MAXCAP, &st) == SEC_E_ARG,
          "sec_stats rejects id == SEC_MAXCAP");
    check(sec_unregister(-1) == SEC_E_ARG, "sec_unregister rejects id -1");
    check(sec_unregister(SEC_MAXCAP) == SEC_E_ARG,
          "sec_unregister rejects id == SEC_MAXCAP");
    check(sec_unregister(id) == 0, "sec_unregister succeeds for owner");
    check(sec_unregister(id) == SEC_E_PERM,
          "double sec_unregister rejected");
    check(sec_stats(id, &st) == SEC_E_PERM,
          "sec_stats on freed capsule rejected");
  }

  printf("== SEC test 12: lifecycle on exit, kill, failed exec, and exec ==\n");
  {
    struct sec_insn mon[] = {
      I(SEC_MOVI, 2, 0, 1),
      I(SEC_CALL, 0, 0, SEC_H_COUNTER_INC),
      I(SEC_EXIT, 0, 0, 0),
    };
    struct sec_insn nop[] = { I(SEC_EXIT, 0, 0, 0) };

    // (a) Exit without unregister frees slots.
    int c1 = fork();
    if (c1 == 0) {
      for (i = 0; i < SEC_PROC_MAXCAP; i++)
        sec_register(nop, N(nop), 0);
      exit(0);
    }
    wait(0);
    int c2 = fork();
    if (c2 == 0) {
      for (i = 0; i < SEC_PROC_MAXCAP; i++)
        sec_register(nop, N(nop), 0);
      pause(100);
      exit(0);
    }
    pause(5);
    kill(c2);
    wait(0);
    int ids[SEC_PROC_MAXCAP];
    int reclaimed = 1;
    for (i = 0; i < SEC_PROC_MAXCAP; i++) {
      ids[i] = sec_register(nop, N(nop), 0);
      if (ids[i] < 0) reclaimed = 0;
    }
    check(reclaimed, "slots reclaimed on exit and kill without unregister");
    for (i = 0; i < SEC_PROC_MAXCAP; i++) {
      if (ids[i] >= 0) sec_unregister(ids[i]);
    }

    // (b) Failed exec preserves existing capsules.
    id = sec_register(mon, N(mon), SEC_P_COUNTER);
    char *badargv[] = { "no_such_binary", 0 };
    int er = exec("/no_such_binary", badargv);
    getpid();
    check(er < 0 && sec_stats(id, &st) == 0 && st.counters[SYS_getpid] == 1,
          "failed exec preserves existing active capsules");
    sec_unregister(id);

    // (c) Successful exec cleans up capsules owned by that PID.
    int c3 = fork();
    if (c3 == 0) {
      for (i = 0; i < SEC_PROC_MAXCAP; i++)
        sec_register(nop, N(nop), 0);
      char *exargv[] = { "sectest", "--exec-check", 0 };
      exec("/sectest", exargv);
      exit(1);
    }
    int exstat = 1;
    wait(&exstat);
    check(exstat == 0, "successful exec cleans up previous image capsules");
  }

  printf("== SEC test 13: multiprocess concurrency stress ==\n");
  {
    struct sec_insn stress[] = {
      I(SEC_MOVI, 2, 0, 1),
      I(SEC_CALL, 0, 0, SEC_H_COUNTER_INC),
      I(SEC_CALL, 0, 0, SEC_H_GETTICKS),
      I(SEC_MOVI, 1, 0, 7),
      I(SEC_CALL, 0, 0, SEC_H_LOG),
      I(SEC_EXIT, 0, 0, 0),
    };
    int nworkers = 4;
    int wpids[4];
    for (int w = 0; w < nworkers; w++) {
      wpids[w] = fork();
      if (wpids[w] == 0) {
        int ok = 1;
        for (int round = 0; round < 3; round++) {
          int wid = sec_register(stress, N(stress),
                                 SEC_P_COUNTER | SEC_P_TIME | SEC_P_LOG);
          if (wid >= 0) {
            for (int k = 0; k < 15; k++)
              getpid();
            struct sec_stat wst;
            if (sec_stats(wid, &wst) != 0 ||
                wst.counters[SYS_getpid] != 15 ||
                wst.logs != SEC_MAXLOG ||
                wst.log_vals[0] != 7 ||
                wst.faults != 0)
              ok = 0;
            if (sec_unregister(wid) != 0)
              ok = 0;
          } else if (wid != SEC_E_NOSLOT) {
            ok = 0;
          }
          pause(1);
        }
        exit(ok ? 0 : 1);
      }
    }
    int all_ok = 1;
    for (int w = 0; w < nworkers; w++) {
      int st_w = 1;
      wait(&st_w);
      if (st_w != 0)
        all_ok = 0;
    }
    check(all_ok, "concurrent multicore SEC register/run/log/unregister stable");
  }

  printf("\n%s (%d failure%s)\n", failures ? "SEC TESTS FAILED" : "ALL SEC TESTS PASSED",
         failures, failures == 1 ? "" : "s");
  exit(failures ? 1 : 0);
}

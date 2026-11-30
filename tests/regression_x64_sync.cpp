#include "dobby.h"
#include "Interceptor.h"

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <linux/membarrier.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <thread>
#include <initializer_list>
#include <unistd.h>

namespace {
using Fn = int (*)();
constexpr uint8_t kOriginal[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0xb8, 7, 0, 0, 0, 0x41, 0x5f, 0x5d, 0xc3};
bool deny_support = false;
int query_errno = 0;
bool deny_registration = false;
int sync_calls = 0, sync_successes = 0, sync_failures_left = 0, queries = 0;

int Replacement() {
  return 99;
}

DobbyHookResult Result() {
  DobbyHookResult result{};
  result.struct_size = sizeof(result);
  return result;
}

bool Check(bool okay, const char *name) {
  printf("%s: %s\n", name, okay ? "PASS" : "FAIL");
  return okay;
}
} // namespace

extern "C" long __real_syscall(long number, ...);
extern "C" long __wrap_syscall(long number, ...) {
  va_list ap;
  va_start(ap, number);
  long result = -1;
  switch (number) {
  case SYS_membarrier: {
    const long cmd = va_arg(ap, long);
    const long flags = va_arg(ap, long);
    const long cpu = va_arg(ap, long);
    if (cmd == MEMBARRIER_CMD_QUERY) {
      ++queries;
      if (query_errno) {
        errno = query_errno;
        break;
      }
      if (deny_support) {
        result = 0;
        break;
      }
    }
    if (cmd == MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE && deny_registration) {
      errno = EPERM;
      break;
    }
    if (cmd == MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE) {
      ++sync_calls;
      if (sync_failures_left > 0) {
        --sync_failures_left;
        errno = EIO;
        break;
      }
      result = __real_syscall(number, cmd, flags, cpu);
      if (result == 0)
        ++sync_successes;
      break;
    }
    result = __real_syscall(number, cmd, flags, cpu);
    break;
  }
  case SYS_mprotect: {
    const long addr = va_arg(ap, long);
    const long length = va_arg(ap, long);
    const long prot = va_arg(ap, long);
    const long extra = va_arg(ap, long);
    result = __real_syscall(number, addr, length, prot, extra);
    break;
  }
  case SYS_openat: {
    const int dir = va_arg(ap, int);
    const char *path = va_arg(ap, const char *);
    const int flags = va_arg(ap, int);
    const int mode = va_arg(ap, int);
    result = __real_syscall(number, dir, path, flags, mode);
    break;
  }
  case SYS_read: {
    const int fd = va_arg(ap, int);
    char *buf = va_arg(ap, char *);
    const size_t size = va_arg(ap, size_t);
    result = __real_syscall(number, fd, buf, size);
    break;
  }
  case SYS_close:
    result = __real_syscall(number, va_arg(ap, int));
    break;
  case SYS_gettid:
    result = __real_syscall(number);
    break;
  default:
    fprintf(stderr, "unexpected wrapped syscall %ld\n", number);
    abort();
  }
  va_end(ap);
  return result;
}

int main() {
  const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
  auto *code = static_cast<uint8_t *>(mmap(nullptr, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  if (code == MAP_FAILED)
    return 2;
  memset(code, 0x90, page);
  memcpy(code, kOriginal, sizeof(kOriginal));
  if (mprotect(code, page, PROT_READ | PROT_EXEC) != 0)
    return 2;
  const auto target = reinterpret_cast<Fn>(code);
  const DobbyHookOptions options{sizeof(options),
                                 DOBBY_BRANCH_FORCE_LONG,
                                 DOBBY_HOOK_VALIDATE_BACKUP,
                                 0,
                                 code,
                                 reinterpret_cast<dobby_dummy_func_t>(Replacement)};
  const auto unchanged = [&] { return memcmp(code, kOriginal, sizeof(kOriginal)) == 0 && target() == 7; };
  // No target execution overlaps a text write in this fixture. A successful
  // sync-core syscall is not evidence that an arbitrary multi-byte write is safe.
  bool ok = true;
  auto r = Result();
  auto required = options;
  required.flags |= DOBBY_HOOK_REQUIRE_SYNC_CORE;
  deny_support = true;
  ok &= Check(DobbyPrepareHook(&required, &r) == RT_FAILED && r.status == DOBBY_HOOK_SYNC_UNAVAILABLE && !r.handle &&
                  !r.original && !r.ever_published && unchanged(),
              "missing SYNC_CORE fails before Prepare");
  for (int error : {0, ENOSYS}) {
    query_errno = error;
    int calls_before = sync_calls;
    r = Result();
    if (!Check(DobbyPrepareHook(&options, &r) == RT_SUCCESS && r.sync_mode == DOBBY_SYNC_CACHE_ONLY && r.original &&
                   reinterpret_cast<Fn>(r.original)() == 7,
               "old kernel permits validated cache-only Prepare"))
      return 1;
    auto compat_ticket = r.handle;
    deny_support = false;
    query_errno = 0;
    ok &= Check(DobbyCommitHook(compat_ticket, &r) == RT_SUCCESS && r.sync_mode == DOBBY_SYNC_CACHE_ONLY &&
                    target() == 99 && sync_calls == calls_before,
                "cache-only mode pinned across Commit");
    ok &= Check(DobbyDestroyHook(compat_ticket, &r) == RT_SUCCESS && r.sync_mode == DOBBY_SYNC_CACHE_ONLY &&
                    unchanged() && sync_calls == calls_before,
                "cache-only mode pinned across Destroy");
    deny_support = true;
  }
  deny_support = false;
  query_errno = EPERM;
  r = Result();
  ok &= Check(DobbyPrepareHook(&options, &r) == RT_FAILED && r.status == DOBBY_HOOK_SYNC_UNAVAILABLE && !r.handle &&
                  unchanged(),
              "query permission failure does not downgrade");
  query_errno = 0;
  deny_registration = true;
  r = Result();
  ok &= Check(DobbyPrepareHook(&options, &r) == RT_FAILED && r.status == DOBBY_HOOK_SYNC_UNAVAILABLE && !r.handle &&
                  unchanged(),
              "registration failure does not downgrade");
  deny_registration = false;

  // Generated code must not be returned if its own synchronization fails.
  sync_failures_left = 1;
  int generation_before = sync_calls;
  r = Result();
  ok &= Check(DobbyPrepareHook(&options, &r) == RT_FAILED && !r.handle && !r.original && !r.ever_published &&
                  sync_calls == generation_before + 2 && unchanged() && Interceptor::SharedInstance()->count() == 0,
              "failed backup generation remains unpublished");

  int before = sync_calls;
  int successful = sync_successes;
  r = Result();
  if (!Check(DobbyPrepareHook(&options, &r) == RT_SUCCESS && r.handle && r.original && r.sync_mode == DOBBY_SYNC_CORE &&
                 sync_calls > before && sync_successes - successful == sync_calls - before && unchanged(),
             "Prepare synchronizes generated backup without lease"))
    return 1;
  auto ticket = r.handle;
  auto backup = reinterpret_cast<Fn>(r.original);
  before = sync_calls;
  successful = sync_successes;
  int rc = RT_FAILED;
  // The mode is selected from the transaction, not inherited from the
  // thread that prepared it.
  std::thread committer([&] { rc = DobbyCommitHook(ticket, &r); });
  committer.join();
  if (!Check(rc == RT_SUCCESS && sync_calls == before + 1 && sync_successes == successful + 1 && target() == 99 &&
                 backup() == 7,
             "Commit synchronizes on another thread"))
    return 1;
  before = sync_calls;
  successful = sync_successes;
  std::thread remover([&] { rc = DobbyDestroyHook(ticket, &r); });
  remover.join();
  if (!Check(rc == RT_SUCCESS && r.restored_and_synchronized && sync_calls == before + 1 &&
                 sync_successes == successful + 1 && unchanged(),
             "Destroy synchronizes on another thread"))
    return 1;

  r = Result();
  if (DobbyPrepareHook(&options, &r) != RT_SUCCESS)
    return 1;
  ticket = r.handle;
  before = sync_calls;
  deny_support = true;
  ok &= Check(DobbyCommitHook(ticket, &r) == RT_FAILED && r.status == DOBBY_HOOK_SYNC_UNAVAILABLE &&
                  r.handle == ticket && !r.ever_published && sync_calls == before && unchanged(),
              "Commit rejects lost synchronization support");
  deny_support = false;
  ok &= Check(DobbyAbortHook(ticket, &r) == RT_SUCCESS, "abort never-published ticket");

  for (int failures : {1, 2}) {
    r = Result();
    if (DobbyPrepareHook(&options, &r) != RT_SUCCESS)
      return 1;
    ticket = r.handle;
    backup = reinterpret_cast<Fn>(r.original);
    before = sync_calls;
    successful = sync_successes;
    sync_failures_left = failures;
    rc = DobbyCommitHook(ticket, &r);
    ok &= Check(rc == RT_FAILED && r.ever_published && sync_calls == before + 2 &&
                    sync_successes == successful + 2 - failures && unchanged() && backup() == 7,
                failures == 1 ? "failed install synchronizes rollback" : "failed rollback synchronization");
    if (failures == 1) {
      ok &= Check(r.status == DOBBY_HOOK_SYNC_FAILED && !r.handle && r.restored_and_synchronized,
                  "fully synchronized rollback releases ticket");
    } else {
      ok &= Check(r.status == DOBBY_HOOK_RECOVERY_REQUIRED && r.cause == DOBBY_HOOK_SYNC_FAILED && r.handle == ticket &&
                      !r.restored_and_synchronized,
                  "unsynchronized rollback retains ticket");
      before = sync_calls;
      successful = sync_successes;
      ok &= Check(DobbyRecoverHook(ticket, &r) == RT_SUCCESS && r.restored_and_synchronized &&
                      sync_calls == before + 1 && sync_successes == successful + 1 && unchanged(),
                  "Recover synchronizes retained restoration");
    }
  }

  r = Result();
  if (DobbyPrepareHook(&options, &r) != RT_SUCCESS)
    return 1;
  ticket = r.handle;
  if (DobbyCommitHook(ticket, &r) != RT_SUCCESS)
    return 1;
  before = sync_calls;
  deny_support = true;
  ok &= Check(DobbyDestroyHook(ticket, &r) == RT_FAILED && r.cause == DOBBY_HOOK_SYNC_UNAVAILABLE &&
                  r.handle == ticket && !r.restored_and_synchronized && sync_calls == before && target() == 99,
              "Destroy rejects missing sync support without writing");
  deny_support = false;
  before = sync_calls;
  successful = sync_successes;
  sync_failures_left = 1;
  ok &= Check(DobbyDestroyHook(ticket, &r) == RT_FAILED && r.status == DOBBY_HOOK_RECOVERY_REQUIRED &&
                  r.cause == DOBBY_HOOK_SYNC_FAILED && r.handle == ticket && !r.restored_and_synchronized &&
                  sync_calls == before + 2 && sync_successes == successful + 1 && target() == 99,
              "failed Destroy synchronizes its rollback to installed entry");
  before = sync_calls;
  successful = sync_successes;
  ok &= Check(DobbyRecoverHook(ticket, &r) == RT_SUCCESS && r.restored_and_synchronized && sync_calls == before + 1 &&
                  sync_successes == successful + 1 && unchanged(),
              "Recover after failed Destroy");

  // The address-based API must preserve the transaction's synchronization
  // policy even when the caller removes it without using its ticket.
  r = Result();
  if (DobbyPrepareHook(&options, &r) != RT_SUCCESS || DobbyCommitHook(r.handle, &r) != RT_SUCCESS)
    return 1;
  before = sync_calls;
  successful = sync_successes;
  ok &= Check(DobbyDestroy(code) == RT_SUCCESS && sync_calls == before + 1 && sync_successes == successful + 1 &&
                  unchanged(),
              "address-based Destroy synchronizes validated transaction");

  auto strict = options;
  strict.flags |= DOBBY_HOOK_REQUIRE_CONCURRENT_SAFE;
  r = Result();
  ok &= Check(DobbyPrepareHook(&strict, &r) == RT_FAILED && r.status == DOBBY_HOOK_CONCURRENCY_UNSUPPORTED &&
                  !r.handle && unchanged(),
              "SYNC_CORE does not bypass required quiescence");

  before = sync_calls;
  const int before_queries = queries;
  deny_support = true;
  dobby_dummy_func_t original = nullptr;
  if (!Check(DobbyHook(code, options.replacement, &original) == RT_SUCCESS && original && target() == 99,
             "legacy x64 still installs without SYNC_CORE"))
    return 1;
  ok &= Check(DobbyDestroy(code) == RT_SUCCESS && unchanged() && sync_calls == before && queries == before_queries,
              "legacy x64 remains unsynchronized; scoped mode did not leak");
  deny_support = false;
  ok &= Check(Interceptor::SharedInstance()->count() == 0, "no retained transactions");
  munmap(code, page);
  printf("x64 validated sync-core: %s\n", ok ? "PASS" : "FAIL");
  return ok ? 0 : 1;
}

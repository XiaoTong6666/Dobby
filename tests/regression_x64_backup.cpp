#include "dobby.h"
#include "Interceptor.h"
#include "InterceptRouting/InterceptRouting.h"

#include <cstdio>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>

namespace {
using Fn = int (*)();
int Replacement() {
  return 99;
}
bool corrupt_tail = false;
void *entry_address = nullptr;
bool corrupted = false;
bool corrupt_rip_displacement = false;
bool Check(bool condition, const char *message) {
  if (!condition)
    fprintf(stderr, "FAIL: %s\n", message);
  return condition;
}
DobbyHookResult Result() {
  DobbyHookResult r{};
  r.struct_size = sizeof(r);
  return r;
}
// This executable has exactly one thread, no signal handler calls the
// fixture, and it owns all execution into the mmap'd target. Not a provider
// for arbitrary MediaProvider or other unmanaged processes.
int Acquire(void *, void *target, uint32_t size) {
  return target == entry_address && size >= 6 && size <= 32;
}
void Release(void *) {
}
} // namespace

extern "C" MemoryOperationError __real_DobbyCodePatch(void *, uint8_t *, uint32_t);
extern "C" MemoryOperationError __wrap_DobbyCodePatch(void *address, uint8_t *bytes, uint32_t size) {
  if (corrupt_rip_displacement && address != entry_address && size == 20 && bytes[0] == 0x8b && bytes[1] == 0x05 &&
      memcmp(bytes + 6, "\xff\x25\0\0\0\0", 6) == 0) {
    uint8_t copy[20];
    memcpy(copy, bytes, sizeof(copy));
    copy[2] ^= 1;
    corrupt_rip_displacement = false;
    corrupted = true;
    return __real_DobbyCodePatch(address, copy, size);
  }
  if (corrupt_tail && address != entry_address && size >= 20 && memcmp(bytes + size - 14, "\xff\x25\0\0\0\0", 6) == 0) {
    uint8_t copy[256];
    if (size <= sizeof(copy)) {
      memcpy(copy, bytes, size);
      memcpy(copy + size - 8, &entry_address, sizeof(entry_address));
      corrupt_tail = false;
      corrupted = true;
      return __real_DobbyCodePatch(address, copy, size);
    }
  }
  return __real_DobbyCodePatch(address, bytes, size);
}

int main() {
  const size_t page = sysconf(_SC_PAGESIZE);
  auto *code = static_cast<uint8_t *>(
      mmap(nullptr, page * 2, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  if (code == MAP_FAILED)
    return 2;
  if (mprotect(code + page, page, PROT_NONE) != 0)
    return 2;
  entry_address = code;
  DobbyHookOptionsQuiescentV2 options{};
  options.base = {sizeof(options),
                  DOBBY_BRANCH_FORCE_LONG,
                  DOBBY_HOOK_REQUIRE_CONCURRENT_SAFE | DOBBY_HOOK_VALIDATE_BACKUP,
                  0,
                  code,
                  reinterpret_cast<dobby_dummy_func_t>(Replacement)};
  options.acquire = Acquire;
  options.release = Release;
  bool ok = true;
  auto load = [&](const uint8_t *sample, size_t size) {
    memset(code, 0x90, 64);
    memcpy(code, sample, size);
  };
  auto pass = [&](const char *name, const uint8_t *sample, size_t size, int value) {
    load(sample, size);
    auto r = Result();
    if (!Check(DobbyPrepareHook(&options.base, &r) == RT_SUCCESS && r.handle && r.original, name)) {
      fprintf(stderr, "status=%u cause=%u\n", r.status, r.cause);
      return false;
    }
    auto ticket = r.handle;
    auto backup = reinterpret_cast<Fn>(r.original);
    bool good = Check(reinterpret_cast<Fn>(code)() == value && backup() == value, "before commit");
    good &= Check(DobbyCommitHook(ticket, &r) == RT_SUCCESS, "commit");
    if (r.status == DOBBY_HOOK_OK) {
      good &= Check(reinterpret_cast<Fn>(code)() == 99 && backup() == value, "after commit");
      good &= Check(DobbyDestroyHook(ticket, &r) == RT_SUCCESS, "destroy");
    }
    good &= Check(memcmp(code, sample, size) == 0 && reinterpret_cast<Fn>(code)() == value, "restore");
    printf("%s %s\n", name, good ? "PASS" : "FAIL");
    return good;
  };
  auto reject = [&](const char *name, const uint8_t *sample, size_t size, DobbyHookStatus status) {
    load(sample, size);
    auto r = Result();
    bool good = Check(DobbyPrepareHook(&options.base, &r) == RT_FAILED && r.status == status && !r.handle &&
                          !r.original && !r.ever_published && memcmp(code, sample, size) == 0,
                      name);
    if (!good)
      fprintf(stderr, "status=%u expected=%u\n", r.status, status);
    if (r.handle) {
      auto abort = Result();
      DobbyAbortHook(r.handle, &abort);
    }
    return good;
  };

  // Same six-byte prologue seen at all seven real MediaProvider targets.
  const uint8_t prologue[] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0xb8, 7, 0, 0, 0, 0x41, 0x5f, 0x5d, 0xc3};
  ok &= pass("real entry shape", prologue, sizeof(prologue), 7);
  const uint8_t short_branch[] = {0x31, 0xc0, 0x74, 0x02, 0x90, 0x90, 0xb8, 7, 0, 0, 0, 0xc3};
  ok &= pass("conditional to resume", short_branch, sizeof(short_branch), 7);
  const uint8_t inner_branch[] = {0x31, 0xc0, 0x74, 0x01, 0x90, 0x90, 0xb8, 7, 0, 0, 0, 0xc3};
  ok &= pass("conditional to relocated instruction boundary", inner_branch, sizeof(inner_branch), 7);
  const uint8_t rip[] = {0x8b, 0x05, 0x0a, 0,    0,    0,    0xc3, 0x90, 0x90, 0x90,
                         0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 7,    0,    0,    0};
  ok &= pass("RIP-relative satellite", rip, sizeof(rip), 7);
  const uint8_t mid_insn[] = {0xeb, 0x01, 0x48, 0x89, 0xe5, 0x90, 0xc3};
  ok &= reject("jump into stolen instruction", mid_insn, sizeof(mid_insn), DOBBY_HOOK_BACKUP_INVALID);
  const uint8_t cycle[] = {0xeb, 0xfe, 0x90, 0x90, 0x90, 0x90, 0xc3};
  ok &= reject("cycle into entry", cycle, sizeof(cycle), DOBBY_HOOK_BACKUP_INVALID);
  const uint8_t foreign[] = {0xff, 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
  ok &= reject("unproven GOT jump", foreign, sizeof(foreign), DOBBY_HOOK_TARGET_UNSUPPORTED);
  const uint8_t near_jcc[] = {0x0f, 0x84, 0, 0, 0, 0, 0xc3};
  ok &= reject("unsupported near Jcc", near_jcc, sizeof(near_jcc), DOBBY_HOOK_TARGET_UNSUPPORTED);
  const uint8_t endbr[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x90, 0x90, 0xc3};
  ok &= reject("unsupported ENDBR64", endbr, sizeof(endbr), DOBBY_HOOK_TARGET_UNSUPPORTED);
  const uint8_t rip_entry[] = {0x8b, 0x05, 0xfa, 0xff, 0xff, 0xff, 0xc3};
  ok &= reject("RIP load overlaps patch", rip_entry, sizeof(rip_entry), DOBBY_HOOK_BACKUP_INVALID);

  corrupt_tail = true;
  ok &= reject("corrupted emitted resume", prologue, sizeof(prologue), DOBBY_HOOK_BACKUP_INVALID);
  ok &= Check(corrupted, "fault injection actually ran");
  corrupted = false;
  corrupt_rip_displacement = true;
  ok &= reject("corrupted RIP satellite displacement", rip, sizeof(rip), DOBBY_HOOK_BACKUP_INVALID);
  ok &= Check(corrupted, "RIP fault injection actually ran");
  ok &= Check(Interceptor::SharedInstance()->count() == 0, "rejected plans retain no registry entry");

  const uint8_t resume_rip_entry[] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x8b, 0x05, 0xf4, 0xff, 0xff, 0xff, 0xc3};
  ok &= reject("resume RIP load overlaps patch", resume_rip_entry, sizeof(resume_rip_entry), DOBBY_HOOK_BACKUP_INVALID);

  // Mutate generated code after successful Prepare. Commit must reject before
  // publishing the entry, retain the ticket, and allow an explicit Abort.
  load(prologue, sizeof(prologue));
  auto late = Result();
  if (Check(DobbyPrepareHook(&options.base, &late) == RT_SUCCESS, "prepare late corruption")) {
    const auto ticket = late.handle;
    auto *backup = reinterpret_cast<uint8_t *>(late.original);
    uint8_t bad[14] = {0xff, 0x25, 0, 0, 0, 0};
    memcpy(bad + 6, &entry_address, sizeof(entry_address));
    ok &= Check(__real_DobbyCodePatch(backup + 6, bad, sizeof(bad)) == kMemoryOperationSuccess,
                "inject late backup corruption");
    late = Result();
    ok &= Check(DobbyCommitHook(ticket, &late) == RT_FAILED && late.status == DOBBY_HOOK_BACKUP_INVALID &&
                    late.handle == ticket && !late.ever_published && memcmp(code, prologue, sizeof(prologue)) == 0,
                "commit rejects changed backup");
    auto abort = Result();
    ok &= Check(DobbyAbortHook(ticket, &abort) == RT_SUCCESS, "abort changed backup");
  } else {
    ok = false;
  }

  load(prologue, sizeof(prologue));
  late = Result();
  if (Check(DobbyPrepareHook(&options.base, &late) == RT_SUCCESS, "prepare near slot corruption")) {
    const auto ticket = late.handle;
    auto *entry = Interceptor::SharedInstance()->find(reinterpret_cast<addr_t>(code));
    if (Check(entry && entry->routing, "lookup prepared entry")) {
      const auto *jump = entry->routing->GetTrampolineBuffer()->GetBuffer();
      int32_t delta = 0;
      memcpy(&delta, jump + 2, sizeof(delta));
      auto *slot = reinterpret_cast<uint8_t *>(reinterpret_cast<addr_t>(code) + 6 + delta);
      addr_t prior = 0, wrong = reinterpret_cast<addr_t>(code);
      memcpy(&prior, slot, sizeof(prior));
      memcpy(slot, &wrong, sizeof(wrong));
      late = Result();
      ok &= Check(DobbyCommitHook(ticket, &late) == RT_FAILED && late.status == DOBBY_HOOK_BACKUP_INVALID &&
                      late.handle == ticket && !late.ever_published && memcmp(code, prologue, sizeof(prologue)) == 0,
                  "commit rejects changed entry slot");
      memcpy(slot, &prior, sizeof(prior));
    } else {
      ok = false;
    }
    auto abort = Result();
    ok &= Check(DobbyAbortHook(ticket, &abort) == RT_SUCCESS, "abort changed slot");
  } else {
    ok = false;
  }

  load(prologue, sizeof(prologue));
  auto unmanaged = options.base;
  unmanaged.struct_size = sizeof(unmanaged);
  auto r = Result();
  ok &= Check(DobbyPrepareHook(&unmanaged, &r) == RT_FAILED && r.status == DOBBY_HOOK_CONCURRENCY_UNSUPPORTED &&
                  !r.handle,
              "validated backup cannot bypass exclusive lease");
  options.base.target = code + page - 6;
  memset(code + page - 6, 0x90, 6);
  r = Result();
  ok &=
      Check(DobbyPrepareHook(&options.base, &r) == RT_FAILED && r.status == DOBBY_HOOK_TARGET_UNSUPPORTED && !r.handle,
            "guard-page entry");
  munmap(code, page * 2);
  printf("x64 strict backup validation: %s\n", ok ? "PASS" : "FAIL");
  return ok ? 0 : 1;
}

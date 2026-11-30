#pragma once

#include "dobby.h"
#include "InterceptEntry.h"
#include "PlatformUnifiedInterface/ExecMemory/CodePatchTool.h"

// Select once before preparing generated code and preserve that decision
// for every later transaction phase, including recovery on another thread.
class DobbyScopedInstructionSync {
public:
  DobbyScopedInstructionSync(uint32_t flags, bool has_lease) {
    bool require = has_lease || (flags & DOBBY_HOOK_REQUIRE_SYNC_CORE);
#if (defined(__aarch64__) || defined(__x86_64__)) && (defined(__ANDROID__) || defined(__linux__))
    require |= (flags & DOBBY_HOOK_REQUIRE_CONCURRENT_SAFE) != 0;
#endif
#if defined(__aarch64__)
    const bool prefer = true;
#else
    const bool prefer = (flags & DOBBY_HOOK_VALIDATE_BACKUP) != 0;
#endif
    ready_ = DobbySelectInstructionSync(prefer, require, mode_);
    previous_ = DobbyExchangeInstructionSync(mode_);
  }

  explicit DobbyScopedInstructionSync(const InterceptEntry *entry)
      : mode_(entry->sync_mode), previous_(DobbyExchangeInstructionSync(mode_)),
        ready_(mode_ != DOBBY_SYNC_UNSPECIFIED) {
  }

  DobbyScopedInstructionSync(const DobbyScopedInstructionSync &) = delete;
  DobbyScopedInstructionSync &operator=(const DobbyScopedInstructionSync &) = delete;
  ~DobbyScopedInstructionSync() {
    DobbyExchangeInstructionSync(previous_);
  }

  bool Ready() const {
    return ready_ && DobbyEnsureInstructionSync();
  }
  uint8_t Mode() const {
    return mode_;
  }

private:
  uint8_t mode_ = DOBBY_SYNC_UNSPECIFIED;
  uint8_t previous_ = DOBBY_SYNC_UNSPECIFIED;
  bool ready_ = false;
};

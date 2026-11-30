#pragma once

#include "dobby.h"
#include "InterceptEntry.h"
#include "PlatformUnifiedInterface/ExecMemory/CodePatchTool.h"

// Instruction-stream synchronization and execution exclusion are separate
// properties. A validated x64 backup opts into SYNC_CORE even without a
// lease; it does not make a multi-byte entry write concurrent-safe.
// Keep the mode across code generation, physical writes and their rollbacks.
class DobbyScopedInstructionSync {
public:
  DobbyScopedInstructionSync(uint32_t flags, bool has_lease)
      : enabled_((flags & DOBBY_HOOK_VALIDATE_BACKUP) != 0 || has_lease),
        previous_(enabled_ ? DobbyExchangeInstructionSync(true) : false) {
  }

  explicit DobbyScopedInstructionSync(const InterceptEntry *entry)
      : DobbyScopedInstructionSync(entry->hook_flags, entry->quiescence_acquire != nullptr) {
  }

  DobbyScopedInstructionSync(const DobbyScopedInstructionSync &) = delete;
  DobbyScopedInstructionSync &operator=(const DobbyScopedInstructionSync &) = delete;

  ~DobbyScopedInstructionSync() {
    if (enabled_)
      DobbyExchangeInstructionSync(previous_);
  }

private:
  bool enabled_;
  bool previous_;
};

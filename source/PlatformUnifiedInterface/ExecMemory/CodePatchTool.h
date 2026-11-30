#pragma once

MemoryOperationError DobbyCodePatch(void *address, uint8_t *buffer, uint32_t buffer_size);

// AArch64 Linux/Android always requires SYNC_CORE. On x64 the requirement
// is scoped to an opted-in hook transaction; legacy writes remain unchanged.
#if (defined(__aarch64__) || defined(__x86_64__)) && (defined(__ANDROID__) || defined(__linux__))
bool DobbyEnsureInstructionSync();
#else
inline bool DobbyEnsureInstructionSync() {
  return true;
}
#endif

#if defined(__x86_64__) && (defined(__ANDROID__) || defined(__linux__))
// Return the previous thread-local mode so nested transactions restore it.
bool DobbyExchangeInstructionSync(bool required);
#else
inline bool DobbyExchangeInstructionSync(bool) {
  return false;
}
#endif

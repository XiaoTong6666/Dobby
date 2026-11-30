#pragma once

MemoryOperationError DobbyCodePatch(void *address, uint8_t *buffer, uint32_t buffer_size);

// Select before publication. Only absent kernel capability permits fallback;
// a failed registration or a failed barrier is not an absent capability.
#if (defined(__aarch64__) || defined(__x86_64__)) && (defined(__ANDROID__) || defined(__linux__))
bool DobbySelectInstructionSync(bool prefer, bool require, uint8_t &mode);
bool DobbyEnsureInstructionSync();
uint8_t DobbyExchangeInstructionSync(uint8_t mode);
#else
inline bool DobbySelectInstructionSync(bool, bool require, uint8_t &mode) {
  mode = require ? DOBBY_SYNC_UNSPECIFIED : DOBBY_SYNC_CACHE_ONLY;
  return !require;
}
inline bool DobbyEnsureInstructionSync() {
  return true;
}
inline uint8_t DobbyExchangeInstructionSync(uint8_t) {
  return DOBBY_SYNC_UNSPECIFIED;
}
#endif

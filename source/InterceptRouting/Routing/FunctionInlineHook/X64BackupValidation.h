#pragma once

#if defined(TARGET_ARCH_X64) && !defined(BUILDING_KERNEL) && (defined(__ANDROID__) || defined(__linux__))
#include "InstructionRelocation/x86/x86_insn_decode/x86_insn_decode.h"
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <cstring>

namespace x64_backup {

// Deliberately restricted to independently decoded, legacy integer instructions
// and the exact trampoline forms emitted by our x64 relocator. This is not a
// general x86 disassembler or a proof of arbitrary callee behavior.
enum class Result { Valid, Invalid, Unsupported };
enum class Kind { Copy, RipData, Jump, Conditional, Return };
struct Insn {
  size_t offset = 0, size = 0, relocated_offset = 0, emitted = 0, displacement = 0;
  Kind kind = Kind::Copy;
  addr_t target = 0;
  uint8_t condition = 0;
};
struct Plan {
  std::array<uint8_t, 32> bytes{};
  std::array<Insn, 16> insns{};
  size_t count = 0, stolen = 0, emitted = 0;
};

// No stdio or heap allocation while Commit holds a cooperative lease.
// Parse only the fixed prefix of each maps line, never its unbounded pathname.
inline bool ReadHex(const char *&p, const char *end, addr_t &value) {
  value = 0;
  const char *begin = p;
  while (p < end) {
    const unsigned char c = *p;
    const unsigned digit = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : 16;
    if (digit == 16)
      break;
    if (value > (UINTPTR_MAX - digit) / 16)
      return false;
    value = value * 16 + digit;
    ++p;
  }
  return p != begin;
}

inline bool MappingPrefixMatches(const char *line, size_t length, addr_t addr, size_t size, bool executable) {
  const char *p = line, *end = line + length;
  addr_t begin = 0, limit = 0;
  if (!ReadHex(p, end, begin) || p == end || *p++ != '-' || !ReadHex(p, end, limit) || p == end || *p++ != ' ' ||
      end - p < 4)
    return false;
  return addr >= begin && addr < limit && size <= limit - addr && p[0] == 'r' && (!executable || p[2] == 'x');
}

inline bool ReadableMapping(addr_t addr, size_t size, bool executable) {
  if (!addr || !size || addr > UINTPTR_MAX - size)
    return false;
  const int fd = static_cast<int>(syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY | O_CLOEXEC, 0));
  if (fd < 0)
    return false;
  bool found = false;
  char buffer[4096], prefix[96];
  size_t used = 0;
  for (;;) {
    const auto n = syscall(SYS_read, fd, buffer, sizeof(buffer));
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      break;
    for (long i = 0; i < n; ++i) {
      if (buffer[i] == '\n') {
        if (MappingPrefixMatches(prefix, used, addr, size, executable)) {
          found = true;
          break;
        }
        used = 0;
      } else if (used < sizeof(prefix)) {
        prefix[used++] = buffer[i];
      }
    }
    if (found)
      break;
  }
  syscall(SYS_close, fd);
  return found;
}

inline bool ReadableExec(addr_t addr, size_t size) {
  return ReadableMapping(addr, size, true);
}

inline bool AddSigned(addr_t base, int64_t displacement, addr_t &out) {
  if (displacement < 0) {
    const uint64_t magnitude = static_cast<uint64_t>(-(displacement + 1)) + 1;
    if (magnitude > base)
      return false;
    out = base - magnitude;
  } else {
    if (static_cast<uint64_t>(displacement) > UINTPTR_MAX - base)
      return false;
    out = base + static_cast<uint64_t>(displacement);
  }
  return true;
}

inline int32_t ReadI32(const uint8_t *p) {
  int32_t value;
  memcpy(&value, p, sizeof(value));
  return value;
}

// Independent bounded length decoder for a conservative subset. Do not infer
// a control-flow class from the old decoder's primary_opcode (0F xx aliases
// one-byte opcodes). Unsupported prefixes, indirect control flow, VEX/EVEX,
// CALL, LOOP and near Jcc are intentionally refused by the strict path.
inline bool Decode(const uint8_t *p, size_t available, addr_t pc, Insn &out) {
  if (!available)
    return false;
  out = {};
  size_t i = 0;
  uint8_t rex = 0;
  if ((p[i] & 0xf0) == 0x40) {
    rex = p[i++];
    if (i == available)
      return false;
  }
  const uint8_t op = p[i++];
  size_t imm = 0;
  bool modrm = false;
  if (op == 0x90 || (op >= 0x50 && op <= 0x5f)) {
    // REX.B + 90 is XCHG, not NOP; still a copied instruction.
  } else if (op == 0xc3 && !rex) {
    out.kind = Kind::Return;
  } else if (!rex && (op == 0xeb || op == 0xe9 || (op >= 0x70 && op <= 0x7f))) {
    imm = op == 0xe9 ? 4 : 1;
    out.kind = op >= 0x70 && op <= 0x7f ? Kind::Conditional : Kind::Jump;
    out.condition = op;
  } else if (op >= 0xb8 && op <= 0xbf && !(rex & 8)) {
    imm = 4;
  } else if (!rex && (op == 0x68 || op == 0x6a)) {
    imm = op == 0x68 ? 4 : 1;
  } else {
    switch (op) {
    case 0x89:
    case 0x8b:
    case 0x8d:
    case 0x85:
    case 0x31:
    case 0x33:
    case 0x39:
    case 0x3b:
    case 0x01:
    case 0x03:
    case 0x29:
    case 0x2b:
      modrm = true;
      break;
    case 0x81:
    case 0x83:
      modrm = true;
      imm = op == 0x81 ? 4 : 1;
      break;
    default:
      return false;
    }
  }
  if (modrm) {
    if (i >= available)
      return false;
    const uint8_t m = p[i++];
    const unsigned mode = m >> 6, rm = m & 7;
    if (op == 0x8d && mode == 3)
      return false;
    if (mode != 3) {
      size_t disp = mode == 1 ? 1 : mode == 2 ? 4 : 0;
      if (rm == 4) {
        if (i >= available)
          return false;
        const uint8_t sib = p[i++];
        if (mode == 0 && (sib & 7) == 5)
          disp = 4;
      } else if (mode == 0 && rm == 5) {
        // Only load/LEA forms whose emitted satellite can be independently
        // verified. Reject stores and arbitrary indirect branches.
        if (op != 0x8b && op != 0x8d)
          return false;
        out.kind = Kind::RipData;
        out.displacement = i;
        disp = 4;
      }
      if (disp > available - i)
        return false;
      i += disp;
    }
  }
  if (imm > available - i || i + imm > 15)
    return false;
  i += imm;
  if (pc > UINTPTR_MAX - i)
    return false;
  if (out.kind == Kind::Jump || out.kind == Kind::Conditional) {
    const int64_t delta = imm == 1 ? static_cast<int8_t>(p[i - 1]) : ReadI32(p + i - 4);
    if (!AddSigned(pc + i, delta, out.target))
      return false;
  } else if (out.kind == Kind::RipData) {
    if (!AddSigned(pc + i, ReadI32(p + out.displacement), out.target))
      return false;
  }
  out.size = i;
  out.emitted = out.kind == Kind::Conditional ? 18 : out.kind == Kind::Jump || out.kind == Kind::RipData ? 14 : i;
  return true;
}

inline Result Prepare(addr_t target, addr_t replacement, Plan &plan) {
  // Current normal x64 entry trampoline is FF 25 disp32 (six bytes).
  // Validate against the actual routing size again after DispatchRouting.
  constexpr size_t patch = 6;
  plan = {};
  if (!target || !replacement || target > UINTPTR_MAX - plan.bytes.size() || !ReadableExec(replacement, 1))
    return Result::Invalid;
  while (plan.stolen < patch) {
    if (plan.count == plan.insns.size() || !ReadableExec(target + plan.stolen, 15))
      return Result::Unsupported;
    uint8_t input[15];
    memcpy(input, reinterpret_cast<const void *>(target + plan.stolen), sizeof(input));
    Insn in{};
    if (!Decode(input, sizeof(input), target + plan.stolen, in) || in.kind == Kind::Return)
      return Result::Unsupported;
    // Cross-check the length and RIP displacement the legacy relocator will use.
    x86_insn_decode_t decoded{};
    x86_options_t options{};
    options.mode = 64;
    x86_insn_decode(&decoded, input, &options);
    if (decoded.length != in.size ||
        ((decoded.flags & X86_INSN_DECODE_FLAG_IP_RELATIVE) != 0) != (in.kind == Kind::RipData) ||
        (in.kind == Kind::RipData && decoded.displacement_offset != in.displacement))
      return Result::Unsupported;
    if (in.size > plan.bytes.size() - plan.stolen)
      return Result::Unsupported;
    in.offset = plan.stolen;
    in.relocated_offset = plan.emitted;
    memcpy(plan.bytes.data() + plan.stolen, input, in.size);
    plan.stolen += in.size;
    plan.emitted += in.emitted;
    plan.insns[plan.count++] = in;
  }
  if (target > UINTPTR_MAX - plan.stolen)
    return Result::Invalid;
  const addr_t end = target + plan.stolen;
  for (size_t i = 0; i < plan.count; ++i) {
    const auto &in = plan.insns[i];
    if (in.kind == Kind::RipData) {
      // Even a load beginning just before the entry could overlap stolen bytes.
      if (in.target == replacement || (in.target < end && (in.target >= target || target - in.target < 8)))
        return Result::Invalid;
    } else if (in.kind == Kind::Jump || in.kind == Kind::Conditional) {
      if (in.target == replacement || in.target <= target + in.offset)
        return Result::Invalid;
      if (in.target == end)
        continue;
      bool boundary = false;
      for (size_t j = i + 1; j < plan.count; ++j)
        boundary |= in.target == target + plan.insns[j].offset;
      if (!boundary)
        return in.target >= target && in.target < end ? Result::Invalid : Result::Unsupported;
    }
  }
  // Reject a resume that immediately redirects control flow. We cannot prove
  // arbitrary PLT/GOT chains or foreign entry thunks immutable here.
  if (!ReadableExec(end, 15))
    return Result::Unsupported;
  Insn resume{};
  if (!Decode(reinterpret_cast<const uint8_t *>(end), 15, end, resume) ||
      (resume.kind != Kind::Copy && resume.kind != Kind::Return && resume.kind != Kind::RipData))
    return Result::Unsupported;
  if (resume.kind == Kind::RipData &&
      (resume.target == replacement ||
       (resume.target < end && (resume.target >= target || target - resume.target < 8))))
    return Result::Invalid;
  return Result::Valid;
}

inline bool AbsoluteJump(const uint8_t *p, addr_t &target) {
  static constexpr uint8_t prefix[] = {0xff, 0x25, 0, 0, 0, 0};
  if (memcmp(p, prefix, sizeof(prefix)) != 0)
    return false;
  memcpy(&target, p + sizeof(prefix), sizeof(target));
  return true;
}

inline Result Validate(const InterceptEntry *entry, addr_t replacement, const Plan &plan) {
  if (!entry || !entry->routing || !entry->routing->GetTrampolineBuffer())
    return Result::Invalid;
  const addr_t original = entry->patched_addr, backup = entry->relocated_addr;
  if (entry->origin_insn_size != plan.stolen || entry->relocated_size != plan.emitted + 14 ||
      entry->routing->GetTrampolineBuffer()->GetBufferSize() != 6 ||
      memcmp(entry->origin_insns, plan.bytes.data(), plan.stolen) != 0 || !ReadableExec(original, plan.stolen) ||
      memcmp(reinterpret_cast<const void *>(original), plan.bytes.data(), plan.stolen) != 0 ||
      !ReadableExec(backup, entry->relocated_size))
    return Result::Invalid;
  const addr_t resume = original + plan.stolen;
  if (replacement == resume)
    return Result::Invalid;
  const addr_t backup_end = backup + entry->relocated_size;
  // The entry FF 25 disp32 points at a separate near-data slot, not at an
  // inline literal. Verify that exact slot and its value, independently of
  // the backup's own FF 25 00 00 00 00 + imm64 jumps. A foreign GOT/PLT
  // chain is never accepted as a substitute for a Dobby-generated edge.
  const auto *entry_jump = entry->routing->GetTrampolineBuffer()->GetBuffer();
  addr_t slot = 0, destination = 0;
  if (entry_jump[0] != 0xff || entry_jump[1] != 0x25 || !AddSigned(original + 6, ReadI32(entry_jump + 2), slot) ||
      !ReadableMapping(slot, sizeof(addr_t), false) || (slot < resume && original < slot + sizeof(addr_t)) ||
      (slot < backup_end && backup < slot + sizeof(addr_t)))
    return Result::Invalid;
  memcpy(&destination, reinterpret_cast<const void *>(slot), sizeof(destination));
  if (destination != replacement)
    return Result::Invalid;
  if ((backup < resume && original < backup_end) || (replacement >= backup && replacement < backup_end) ||
      (replacement >= original && replacement < resume))
    return Result::Invalid;
  const auto *code = reinterpret_cast<const uint8_t *>(backup);
  for (size_t i = 0; i < plan.count; ++i) {
    const auto &in = plan.insns[i];
    const auto *p = code + in.relocated_offset;
    const auto *src = plan.bytes.data() + in.offset;
    if (in.kind == Kind::Copy) {
      if (memcmp(p, src, in.size) != 0)
        return Result::Invalid;
    } else if (in.kind == Kind::RipData) {
      addr_t satellite = 0;
      if (!AbsoluteJump(p, satellite) || satellite > UINTPTR_MAX - in.size - 14 ||
          (satellite < resume && original < satellite + in.size + 14) ||
          (satellite < backup_end && backup < satellite + in.size + 14) ||
          (replacement >= satellite && replacement < satellite + in.size + 14) ||
          (slot < satellite + in.size + 14 && satellite < slot + sizeof(addr_t)) ||
          !ReadableExec(satellite, in.size + 14))
        return Result::Invalid;
      const auto *s = reinterpret_cast<const uint8_t *>(satellite);
      const size_t d = in.displacement;
      addr_t effective = 0, next = 0;
      if (memcmp(s, src, d) != 0 || memcmp(s + d + 4, src + d + 4, in.size - d - 4) != 0 ||
          !AddSigned(satellite + in.size, ReadI32(s + d), effective) || effective != in.target ||
          !AbsoluteJump(s + in.size, next) || next != backup + in.relocated_offset + in.emitted)
        return Result::Invalid;
    } else {
      addr_t expected = resume;
      if (in.target != resume) {
        bool found = false;
        for (size_t j = i + 1; j < plan.count; ++j) {
          if (in.target == original + plan.insns[j].offset) {
            expected = backup + plan.insns[j].relocated_offset;
            found = true;
            break;
          }
        }
        if (!found)
          return Result::Invalid;
      }
      if (in.kind == Kind::Conditional) {
        if (p[0] != in.condition || p[1] != 2 || p[2] != 0xeb || p[3] != 14)
          return Result::Invalid;
        p += 4;
      }
      addr_t actual = 0;
      if (!AbsoluteJump(p, actual) || actual != expected)
        return Result::Invalid;
    }
  }
  addr_t actual = 0;
  if (!AbsoluteJump(code + plan.emitted, actual) || actual != resume)
    return Result::Invalid;
  // Every admitted edge is a forward edge to an instruction boundary or the
  // exact resume. There is no branch into inline literals or back into entry.
  return Result::Valid;
}

} // namespace x64_backup
#endif

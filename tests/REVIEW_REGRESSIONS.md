# Dobby correctness review regressions

The three new counterexamples are exercised independently. A successful
near-branch test is not evidence that the normal long-patch path is correct.

## Host

Build the standalone tests and, when Capstone/Unicorn are available, the
existing instruction emulator tests:

    cmake -S . -B build-review -G Ninja -DDOBBY_GENERATE_SHARED=OFF \
      -DDOBBY_REGRESSION_TESTS=ON -DDOBBY_SELF_HOOK_REVIEW_TEST=ON \
      -DBUILD_TEST=ON
    cmake --build build-review
    ctest --test-dir build-review --output-on-failure

The review_self_hook_free and review_self_hook_mprotect tests install Hooks
on libc memory functions themselves. They assert that no invocation reaches
the replacement before the original pointer is published. Legacy DobbyHook
now publishes that pointer before Commit; an ordinary failed install retracts
it to null, while a RECOVERY_REQUIRED failure keeps it callable until
address-based Destroy completes recovery.
The regression_patch_large_scratch test exercises
patch metadata spanning more than 64 memory pages.

The command below is an intentional *unsafe reproducer*, not part of the
passing suite: on x64, concurrent execution during an unsynchronized long
(multi-instruction) inline patch can crash.

    build-review/dobby_regression_lifecycle execute-race-long

A registry mutex or successful build does not fix this.

## x64 cooperative execution lease (Linux and Android)

The opt-in `DobbyHookOptionsQuiescentV2` provides an exclusive, *host-proven*
lease. The host's acquire callback must block all possible entrants and new
threads, wait for in-flight calls to leave the overwritten instruction range,
and verify no saved PC is inside it. Dobby holds the lease across Commit,
rollback, cross-core sync and Destroy. The callback and user_data must outlive
any retained physical Hook until successful recovery.

The `regression_x64_exclusive_patch_lease` CTest uses a real reader/writer
gate for all fixture entrants, 150 install/destroy cycles and failure
injection after a physical patch was already published. It also verifies:
an unmanaged safe-request is rejected without writes; acquire refusal
preserves Prepared ownership; Destroy refusal retains the installed Handle;
Recover obtains another lease before restoring the original bytes; all
leases balance after cleanup.

On an x86_64 Android emulator the equivalent opt-in test is built with
`-DDOBBY_ANDROID_X64_QUIESCENCE_TEST=ON` and runs as
`dobby_android_x64_quiescence_review`. This **does not** establish generic
stop-the-world or safety for legacy `DobbyHook` in a process with unknown
entrants. In particular, a running linker or MediaProvider FUSE daemon
cannot claim a cooperative lease without owning all calling threads.

## Android ARM64

Build the opt-in fixture and run each mode in a fresh process:

    cmake -S . -B build-android-review -G Ninja \
      -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
      -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-28 \
      -DDOBBY_GENERATE_SHARED=OFF -DDOBBY_ANDROID_ARM64_REVIEW_TEST=ON
    cmake --build build-android-review --target \
      dobby_android_arm64_review dobby_android_sync_failure_review
    tests/run_android_arm64_review.sh \
      build-android-review/dobby_android_arm64_review SERIAL

Run the script separately for native AArch64 and for a translated ARM64 guest
on an x86_64 emulator. The script displays ABI and native-bridge properties.

The strict transaction cases additionally verify the fail-closed contract used
by high-risk system hooks such as Android loader entrypoints:

- `strict-prepatched` modifies a file-backed entry before Prepare and requires
  `DOBBY_HOOK_TARGET_PREPATCHED` without a ticket or physical write.
- `strict-prepatched-late` leaves the first instruction pristine but changes
  the second instruction, proving strict mode fingerprints beyond the 4-byte
  near-patch width instead of trusting only the entry word.
- `strict-target-changed-late` mutates only the second instruction after a
  successful Prepare and requires Commit to return `DOBBY_HOOK_TARGET_CHANGED`
  without publishing the replacement.
- `strict-backup-cycle` feeds a self-branching original into backup generation
  and requires `DOBBY_HOOK_BACKUP_INVALID` before publication.
- `strict-resume-cycle` uses a normal first instruction whose resume address
  immediately branches back into the patched entry. This models the dangerous
  `replacement -> original -> resume -> patched entry` recursion class and must
  also fail as `DOBBY_HOOK_BACKUP_INVALID`.
- `strict-bti` verifies the landing-pad-aware patch-site model: a leading BTI
  remains untouched, the physical near branch is installed at `target+4`, the
  returned original executes the instruction after BTI, and Destroy restores
  the physical patch site without modifying the landing pad.
- `strict-bti-ownership` verifies that one prepared BTI hook reserves both the
  logical entry and its `target+4` physical patch site, so a second caller
  cannot bypass ownership by addressing either side of the split target.
- `strict-bti-foreign-destroy` replaces Dobby's active `target+4` branch with
  a foreign instruction and requires Destroy to return `TARGET_CHANGED`
  without restoring over the foreign writer; after the Dobby branch is put
  back, Destroy must succeed normally.
- `strict-pac-landing` presents `PACIASP` and `PACIBSP` at the logical entry.
  They are valid BTI-C landing pads but also mutate LR, so Dobby must return
  `DOBBY_HOOK_TARGET_UNSUPPORTED` instead of treating them like marker-only
  BTI and blindly moving the physical patch to `target+4`.
- `strict-resume-conditional` covers `CBZ`, `B.cond`, and `TBZ` resume paths
  whose taken edge jumps back into the patched entry. The verifier must walk
  both taken and fall-through edges and reject each cycle as
  `DOBBY_HOOK_BACKUP_INVALID`.
- `strict-resume-pauth` covers `RETAA`, `RETAB`, `ERETAA`, and `ERETAB` at the
  resume frontier. Authenticated or privileged control flow cannot be proven
  safe by the bounded static verifier and must fail closed as
  `DOBBY_HOOK_TARGET_UNSUPPORTED`.

`DOBBY_HOOK_REQUIRE_PRISTINE_ENTRY` intentionally requires a verifiable
file-backed executable mapping. Anonymous/JIT code is not "assumed pristine";
generic hook adapters should request this flag only when they know their target
comes from a stable ELF image. `DOBBY_HOOK_VALIDATE_BACKUP` is independent and
can still protect anonymous/JIT targets from a provable backup control-flow
cycle.

Android's 16 KiB app-compat linker path is an intentional strict-mode
limitation. When bionic has to copy an incompatible ELF `PT_LOAD` into an
anonymous compatibility mapping instead of directly mmapping the backing
file, `/proc/self/maps` no longer provides a normal file-backed mapping that
`DOBBY_HOOK_REQUIRE_PRISTINE_ENTRY` can authenticate. Such a target therefore
returns `DOBBY_HOOK_TARGET_UNVERIFIABLE`; do not whitelist the anonymous VMA
without a separate loader-aware proof tying it back to the original ELF
file/offset. Callers such as loader observers should fall back without an
inline patch.

adr-data must reject a default long Hook when preserving the returned
address would expose overwritten literal data. Both near modes must preserve
address identity and contents. literal-left-overlap checks an eight-byte
load beginning before the overwritten entry but intersecting it.
adr-left-overlap rejects a backward ADR even with a four-byte patch: ADR
has no consumer access-width metadata and the returned pointer can expose
bytes written by the Hook.

rollback-* injects failure of the original page's mprotect restore, then
checks unchanged bytes, unpublished original, successful retry and Destroy.
cross-core pins two execution threads to different CPUs and compares exact
old/new results after 160 install/remove API returns. It requires Linux
MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE; a successful local cache clear
alone is not sufficient. execute-race is separate: it only accepts old or
new values while the four-byte entry update is in flight.
sync-failure intentionally fails the cross-core barrier twice. It requires
the failed install to retain metadata even if local bytes match the original,
reject duplicate installs, and release that metadata only after explicit
Destroy successfully re-synchronizes the original instruction stream.

On AArch64 Linux/Android, the default prefers kernel sync-core membarrier
support (Linux 4.16 or a suitable vendor backport). Missing capability permits
cache-only compatibility unless DOBBY_HOOK_REQUIRE_SYNC_CORE or
DOBBY_HOOK_REQUIRE_CONCURRENT_SAFE is requested.
Cache-only mode is not proof of cross-core execution synchronization.

This establishes the synchronized single-instruction path on tested
systems, not the safety of long patches under concurrent execution or
permission to replace a native bridge's privately owned PROT_NONE mapping.

## Opt-in PACIASP/PACIBSP near Inline Hook experiment (2026-11-04)

The opt-in flag DOBBY_HOOK_EXPERIMENTAL_PAC_SP, used with
DOBBY_HOOK_PRESERVE_LANDING_PAD | DOBBY_HOOK_VALIDATE_BACKUP and
DOBBY_BRANCH_REQUIRE_NEAR, preserves the original PAC-SP instruction, patches
the next instruction, and uses PAC-aware replacement/original gateways.
Without opt-in, strict-pac-landing still rejects PACIASP/PACIBSP.

Run dobby_android_arm64_review pac-aware to exercise both A-key and B-key
function entries, 200 replacement/original round trips, and restoration.
Run dobby_android_arm64_review pac-aware-backup-cycle to verify that the
backup verifier still checks the caller's original replacement address,
not just the PAC gateway that forwards to it.
The full run_android_arm64_review.sh includes this case.

The Android 17 x86_64 AVD with ARM64 native translation ran this test,
but hardware-enforced PAC authentication and BTI are not verified here.

## Strict x64 backup validation

On Linux/Android x86_64, `DOBBY_HOOK_VALIDATE_BACKUP` now independently
decodes a bounded legacy integer instruction subset before relocation, then
validates the emitted bytes and literal targets against the original
instruction boundaries. A supported RIP-relative MOV load/LEA must retain
its effective address in the generated satellite and return to the exact
next relocated instruction. Forward direct jumps/short Jcc may only target a
known later relocated boundary or the exact resume address. No branch into
stolen bytes, inline literals, replacement or an unverified thunk is accepted.

This is intentionally not a full x86-64 decoder, whole-function CFG proof,
CET/IBT implementation or process-wide execution lease. Calls, backward
branches, near Jcc, unknown prefixes, ENDBR64, arbitrary indirect control
flow and unsupported resume instructions fail closed. The caller must keep
target mappings and code alive/stable; the maps check is not a lifetime pin.
The entry trampoline must resolve its own near-data slot to the exact
replacement address. Commit rechecks the backup, entry slot and resume
frontier before writing target bytes, under the trusted lease when requested. The verifier
uses a bounded, allocation-free maps prefix reader in this phase.
ELF pristine verification and concurrent-safe publication remain independent
checks. No change to legacy behavior is implied.

References used in the design: Linux 5.15 `arch/x86/kernel/uprobes.c`
(instruction validity and RIP-relative fixups), `arch/x86/kernel/alternative.c`
(SMP text patch synchronization), Bionic `linker/linker_relocate.cpp`
(R_X86_64_PC32), glibc `sysdeps/x86_64/dl-machine.h` (runtime ELF
relocations/PLT). Loader relocation is not evidence that an indirect
trampoline destination or a multi-byte live text write is safe.

Run `regression_x64_strict_backup` in the host CTest suite or build the
`dobby_android_x64_backup_review` executable with the existing
`DOBBY_ANDROID_X64_QUIESCENCE_TEST` option. The fixture covers actual
MediaProvider entry shape, exact resume, internal forward branch,
RIP-relative roundtrip, deliberate generated-code corruption before and
after Prepare, corrupted near-data slot, boundary rejection and refusal
without a managed lease.

## Validated x64 instruction synchronization

Linux/Android x64 transactions opting into DOBBY_HOOK_VALIDATE_BACKUP,
now prefer kernel SYNC_CORE; a trusted quiescence lease still requires it
throughout Prepare (generated code), Commit, Destroy and Recover, including
physical rollback writes. The shared patch backend registers and checks the
capability before modifying code. Missing support selects cache-only mode unless explicitly required. If a write's
synchronization fails, a successful synchronized rollback can release the
transaction; an unsynchronized rollback retains its ownership for recovery.

The requirement is derived from the transaction on each calling thread and
the scoped mode restores its previous value. Legacy x64 hooks without these
options are unchanged. SYNC_CORE does not prevent execution inside the stolen
instruction span during a multi-byte write; REQUIRE_CONCURRENT_SAFE still
requires a valid lease. A caller choosing only backup validation remains
responsible for the execution conditions of the patch and restoration.

Run regression_x64_validated_sync_core in CTest or build
dobby_android_x64_sync_review with DOBBY_ANDROID_X64_QUIESCENCE_TEST=ON.
The fixture counts real membarrier syscalls and injects unavailable support
and synchronization failures; it verifies the generated backup, separate
Commit/Destroy threads, ticket and address-based removal, rollback,
retained ownership/recovery and unchanged legacy behavior. The fixture
does not execute the target concurrently with a multi-byte text write.


### Older kernel compatibility

ARM64 defaults to SYNC_CORE when advertised, otherwise ClearCache. Validated
x64 transactions use the same preference; x64 legacy hooks remain cache-only.
DOBBY_HOOK_REQUIRE_SYNC_CORE, strict concurrent-safe mode and the trusted
x64 lease never downgrade. ARM64 REQUIRE_NEAR still enforces one aligned
four-byte instruction without the strict concurrent-safe flag.
Only missing capability bits or ENOSYS permit fallback; query errors other
than ENOSYS, registration failures and barrier failures remain errors.
The selected mode is pinned to the transaction through Commit/Destroy/Recover.
DobbyHookResult.sync_mode uses one formerly reserved byte and distinguishes
CACHE_ONLY from CORE; restored_and_synchronized refers to restoration under
that selected mode, not an unconditional remote pipeline guarantee.
Run the ARM64 sync fixture with --compat (injected missing support),
--compat-real (actual missing support) and --unsupported on old kernels.

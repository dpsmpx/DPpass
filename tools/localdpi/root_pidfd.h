#ifndef DPPASS_ROOT_PIDFD_H
#define DPPASS_ROOT_PIDFD_H

#include <stdint.h>
#include <sys/types.h>

enum dppass_pidfd_result {
    DPPASS_PIDFD_EXITED = 0,
    DPPASS_PIDFD_UNSUPPORTED,
    DPPASS_PIDFD_UNPROVEN,
    DPPASS_PIDFD_TIMEOUT,
    DPPASS_PIDFD_LIVE
};

/*
 * Experimental Linux primitive. Caller must validate generation and the
 * persisted child record under the lifecycle lock. No metadata is modified.
 * Script mode also requires the exact interpreter executable and argv.
 * No fallback to numeric-PID signaling on unsupported kernels.
 */
enum dppass_pidfd_result dppass_pidfd_stop_executable(
    pid_t pid, uint64_t start_ticks, const char *boot_id,
    const char *executable, int timeout_ms);

// Check the pinned executable without sending any signal.
enum dppass_pidfd_result dppass_pidfd_check_executable(
    pid_t pid, uint64_t start_ticks, const char *boot_id, const char *executable);

/* Interpreter must be its canonical /proc/<pid>/exe path. Script mode
 * only accepts argv = {"sh" or interpreter, script}, with no extras. */
enum dppass_pidfd_result dppass_pidfd_stop_script(
    pid_t pid, uint64_t start_ticks, const char *boot_id,
    const char *interpreter, const char *script, int timeout_ms);

// Shared, pure validation for the CLI and direct library callers.
int dppass_pidfd_valid_boot_id(const char *boot_id);
int dppass_pidfd_valid_path(const char *path);

// Pure parser for a single namespace-relative PID in proc status.
int dppass_pidfd_namespace_status(const char *status, pid_t pid);

// Probe availability with a self pidfd and signal zero, not TERM.
// EXITED (=0) denotes success. On failure reason receives a static token.
enum dppass_pidfd_result dppass_pidfd_probe(const char **reason);

// No-signal same-boot absence/death check; caller validates persisted PID,
// generation and boot. A live task, including a reused PID, is unproven.
enum dppass_pidfd_result dppass_pidfd_absent(pid_t pid, const char *boot_id);

// No-signal proof of absence, death or reuse of a persisted same-boot PID.
// Caller validates generation, saved start ticks and boot before use.
enum dppass_pidfd_result dppass_pidfd_gone(pid_t pid, uint64_t ticks, const char *boot_id);

#endif

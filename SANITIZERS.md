# Memory Sanitizers Guide

This document explains how to use AddressSanitizer, MemorySanitizer, UndefinedBehaviorSanitizer, and ThreadSanitizer with sniproxy. Sanitizer support is built into `./configure`; GitHub Actions runs ASAN, UBSAN and MSAN on branch pushes and pull requests via `.github/workflows/sanitizers.yml`, and Valgrind via `.github/workflows/valgrind.yml`.

## Quick facts
- Configure flags: `--enable-asan`, `--enable-msan`, `--enable-ubsan`, `--enable-tsan`; `--enable-asan --enable-ubsan` is supported for combined coverage.
- Mutual exclusions: ASAN, MSAN, and TSAN cannot be combined. Configure fails fast with `Cannot enable multiple memory sanitizers (ASAN/MSAN/TSAN) simultaneously`.
- Hardening: when a sanitizer is enabled, configure drops every hardening flag it added (`_FORTIFY_SOURCE`, stack protector, PIE, RELRO and the others), since some of them conflict.
- CI coverage: four jobs (ASAN, UBSAN, ASAN+UBSAN, MSAN) run on pushes to any branch and on pull requests; there is no TSAN job. MSAN builds and caches instrumented dependencies, so a run without the cache takes about 20 minutes, while cached runs finish in about 2 minutes.
- CI toolchain: clang plus libev, pcre2, c-ares, OpenSSL (LibreSSL for MSAN), libbsd, libseccomp except for MSAN, autotools. The UBSAN job runs the tests with the seccomp sandbox on, the ASAN ones only `seccomp_test`, see [below](#sniproxy-built-with-asan-hangs-at-exit). Every test runs, `bad_request_test` included, and the UBSAN and ASAN+UBSAN jobs then run the tests that need root, `binder_test`, `log_path_test` and `transparent_proxy_test`, with sudo, and fail when one of them skips.
- Valgrind: `.github/workflows/valgrind.yml` runs thirteen of the unit test binaries under memcheck on the same triggers, then sniproxy itself, with its helper processes, through a request, a reload and a connection dump, and uploads the logs.

## Available Sanitizers

### AddressSanitizer (ASAN)
Detects:
- Use-after-free
- Heap/stack/global buffer overflow
- Use-after-return/scope
- Memory leaks
- Invalid pointer dereferences

### MemorySanitizer (MSAN)
Detects:
- Use of uninitialized memory
- Reading uninitialized variables
Note: requires all code (including libraries) to be built with MSAN instrumentation.

### UndefinedBehaviorSanitizer (UBSAN)
Detects:
- Integer overflow and invalid shifts
- Division by zero
- Null pointer dereference and misaligned pointer access
- Many other undefined behaviors

### ThreadSanitizer (TSAN)
Detects:
- Data races and deadlocks
- Use of destroyed mutexes
Note: TSAN cannot be used simultaneously with ASAN or MSAN. Every sniproxy process is single threaded, so it has little to check here.

## Local Development Usage

Use `clang` for best sanitizer support. configure does not check that the compiler accepts the sanitizer flags, so an unsupported one only fails once `make` runs.

### Quick Start with AddressSanitizer

```bash
./autogen.sh
./configure --enable-asan
make -j$(nproc)
SNIPROXY_DISABLE_SECCOMP=1 make check
```

The seccomp sandbox does not let ASAN look for leaks, see
[below](#sniproxy-built-with-asan-hangs-at-exit).

### UndefinedBehaviorSanitizer

```bash
./configure --enable-ubsan
make -j$(nproc)
make check
```

### Combined ASAN + UBSAN (Recommended)

```bash
./configure --enable-asan --enable-ubsan
make -j$(nproc)
SNIPROXY_DISABLE_SECCOMP=1 make check
```

### ThreadSanitizer

Without the seccomp sandbox, which forbids the thread TSAN starts in each process:

```bash
./configure --enable-tsan --disable-seccomp
make -j$(nproc)
make check
```

### MemorySanitizer (Advanced)

MSAN needs clang, since gcc has no MemorySanitizer, and instrumented versions of all dependencies (libmd, libev, PCRE2, c-ares, LibreSSL, libbsd).

```bash
CC=clang ./configure --enable-msan
make -j$(nproc)
make check
```

For local use, build instrumented libraries and point `PKG_CONFIG_PATH`, `CFLAGS`, `CXXFLAGS`, and `LDFLAGS` at them as shown in `.github/workflows/sanitizers.yml`. Expect the first build of the instrumented toolchain to take a while (about 20 minutes on a CI runner); reuse the same prefix to avoid rebuilding.

## CI/CD Usage

- Workflow: `.github/workflows/sanitizers.yml`
- Triggers: pushes to any branch, and pull requests
- Jobs:
  - **AddressSanitizer**: `./configure --enable-asan`
  - **UndefinedBehaviorSanitizer**: `./configure --enable-ubsan`
  - **ASAN+UBSAN**: `./configure --enable-asan --enable-ubsan`
  - **MemorySanitizer**: builds and caches instrumented dependencies, then runs a plain `./configure` with `-fsanitize=memory` in `CFLAGS` and `LDFLAGS` rather than `--enable-msan`, so the hardening flags stay on in that job
- Each job builds with `make -j$(nproc)` and runs `make check`, uploading `tests/*.log` on failure.

MSAN does not see what assembly and some functions of glibc write, so `.github/msan-libs.sh` builds LibreSSL without assembly and hardening and with its own `arc4random`. Otherwise every TLS handshake is reported.

MSAN caching: `.github/msan-libs.sh` builds the libraries, and the cache key is its checksum; a run without the cache compiles all instrumented libraries (about 20 minutes), while cache hits finish in about 2 minutes.

## Environment Variables

### AddressSanitizer Options

```bash
export ASAN_OPTIONS="detect_leaks=1:check_initialization_order=1:strict_init_order=1:detect_stack_use_after_return=1:detect_invalid_pointer_pairs=2:strict_string_checks=1"
```

### UndefinedBehaviorSanitizer Options

```bash
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
```

### ThreadSanitizer Options

```bash
export TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1"
```

### MemorySanitizer Options

```bash
export MSAN_OPTIONS="halt_on_error=1:print_stats=1:exitcode=1"
```

## Manual Builds (Without configure flags)

If you prefer to manually specify flags:

### AddressSanitizer

```bash
CC=clang \
CFLAGS="-fsanitize=address -fno-omit-frame-pointer -g -O1" \
LDFLAGS="-fsanitize=address" \
./configure --disable-hardening

make -j$(nproc)
SNIPROXY_DISABLE_SECCOMP=1 make check
```

### UndefinedBehaviorSanitizer

```bash
CC=clang \
CFLAGS="-fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g -O1" \
LDFLAGS="-fsanitize=undefined" \
./configure --disable-hardening

make -j$(nproc)
make check
```

### ThreadSanitizer

```bash
CC=clang \
CFLAGS="-fsanitize=thread -fno-omit-frame-pointer -g -O1" \
LDFLAGS="-fsanitize=thread" \
./configure --disable-hardening --disable-seccomp

make -j$(nproc)
make check
```

## Interpreting Results

### No Errors
If the tests pass without any sanitizer output, the sanitizer found nothing on the code paths the tests exercise; code the tests do not reach is not checked.

### AddressSanitizer Error Example
```
==12345==ERROR: AddressSanitizer: heap-use-after-free on address 0x...
    #0 0x... in function_name src/file.c:123
    #1 0x... in caller src/file.c:456
```

This indicates memory was accessed after being freed. The stack trace shows where the access occurred.

### UndefinedBehaviorSanitizer Error Example
```
src/file.c:123:45: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
```

This indicates undefined behavior - in this case, integer overflow.

### MemorySanitizer Error Example
```
==12345==WARNING: MemorySanitizer: use-of-uninitialized-value
    #0 0x... in function_name src/file.c:123
```

This indicates a variable was read before being initialized.

## Best Practices

1. Run sanitizers regularly (CI already does)
2. Fix issues immediately to avoid regressions
3. Combine ASAN + UBSAN for broad coverage
4. Test with realistic workloads so sanitizers exercise real code paths
5. Minimize false positives; use suppression files only after investigation

## Performance Impact

Sanitizers add runtime overhead:
- **ASAN**: ~2x slowdown, 2-3x memory usage
- **UBSAN**: ~20% slowdown
- **TSAN**: ~5-15x slowdown, 5-10x memory usage
- **MSAN**: ~3x slowdown, ~2x memory usage

For CI/CD, this is acceptable. For production, build without sanitizers.

## Troubleshooting

### Sanitizer library not found

On Debian and Ubuntu the gcc runtimes (`libasanN`, `libubsan1`, `libtsanN`, whose numbers follow the gcc version) come in with the compiler through `libgcc-N-dev`, so installing `gcc` is normally enough. Otherwise use clang, which bundles them:

```bash
CC=clang ./configure --enable-asan
```

### Conflicts with hardening flags
Hardening flags are disabled automatically when sanitizers are enabled. configure says so with `WARNING: Clearing hardening flags due to sanitizer usage (some flags conflict)`.

### Incompatible sanitizer combination
ASAN/MSAN/TSAN are mutually exclusive; configure aborts with `Cannot enable multiple memory sanitizers (ASAN/MSAN/TSAN) simultaneously` if you try to combine them.

### Tests fail with sanitizers but pass normally
This is expected: sanitizers reveal bugs that don't always cause immediate failures. Investigate and fix the issues.

### sniproxy built with ASAN hangs at exit
When libseccomp is installed the seccomp sandbox is built, and LeakSanitizer's exit check starts a tracer that calls ptrace(2), which the filter kills with SIGSYS. The process then spins at full CPU and ignores SIGTERM. Turn leak checking off, or the sandbox:

```bash
export ASAN_OPTIONS=detect_leaks=0
# or
export SNIPROXY_DISABLE_SECCOMP=1
```

### Valgrind reports uninitialised values in the main process
A "Conditional jump or move depends on uninitialised value(s)" at an address without a symbol comes from the code PCRE2's JIT compiler generates for the table patterns, not from sniproxy: it goes away when JIT compilation is made to fail. valgrind cannot run under the seccomp filters either, so set `SNIPROXY_DISABLE_SECCOMP=1`, as the Valgrind workflow does.

## References

- [AddressSanitizer Documentation](https://clang.llvm.org/docs/AddressSanitizer.html)
- [MemorySanitizer Documentation](https://clang.llvm.org/docs/MemorySanitizer.html)
- [UndefinedBehaviorSanitizer Documentation](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html)
- [ThreadSanitizer Documentation](https://clang.llvm.org/docs/ThreadSanitizer.html)
- [Google Sanitizers Wiki](https://github.com/google/sanitizers/wiki)

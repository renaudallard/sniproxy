Name: sniproxy
Version: 0.28.1
Release: 1%{?dist}
Summary: Proxy routing TLS, DTLS, HTTP, XMPP and Minecraft by hostname

Group: System Environment/Daemons
License: BSD
URL: https://github.com/renaudallard/sniproxy
Source0: %{name}-%{version}.tar.gz
BuildRoot: %{_tmppath}/%{name}-%{version}-%{release}-root-%(%{__id_u} -n)

BuildRequires: gcc, make, autoconf, automake, curl, libev-devel, pcre2-devel, gettext-devel, c-ares-devel, openssl-devel, libbsd-devel, libseccomp-devel, pkgconfig, systemd-rpm-macros
# A minimal SUSE system has no daemon user; elsewhere it always exists, and
# no package provides these names
%if 0%{?suse_version}
Requires(pre): user(daemon)
Requires(pre): group(daemon)
%endif

%description
Proxies incoming TLS, DTLS, HTTP, XMPP and Minecraft connections based on the
hostname contained in the initial request of the session. This enables HTTPS
name-based virtual hosting to separate backend servers without installing the
private key on the proxy machine.


%prep
%setup -q


%build
%configure --enable-seccomp CFLAGS="%{optflags} -I/usr/include/libev"
make %{?_smp_mflags}


%install
rm -rf $RPM_BUILD_ROOT
make install DESTDIR=$RPM_BUILD_ROOT
install -D -m 0644 scripts/sniproxy.service $RPM_BUILD_ROOT%{_unitdir}/sniproxy.service
install -D -m 0640 scripts/sniproxy.conf $RPM_BUILD_ROOT%{_sysconfdir}/sniproxy.conf
install -D -m 0644 scripts/sniproxy.logrotate $RPM_BUILD_ROOT%{_sysconfdir}/logrotate.d/sniproxy
install -d -m 0750 $RPM_BUILD_ROOT%{_localstatedir}/log/sniproxy


%clean
rm -rf $RPM_BUILD_ROOT


%files
%defattr(-,root,root,-)
%{_sbindir}/sniproxy
%license COPYING COPYING.huffman
%{_mandir}/man8/sniproxy.8.gz
%{_mandir}/man5/sniproxy.conf.5.gz
%{_unitdir}/sniproxy.service
# 0640 root:daemon: sniproxy refuses a config readable by others, and the
# daemon user it drops to must read it again on reload (the unit passes -g)
%config(noreplace) %attr(0640,root,daemon) %{_sysconfdir}/sniproxy.conf
%config(noreplace) %{_sysconfdir}/logrotate.d/sniproxy
%dir %attr(0750,root,daemon) %{_localstatedir}/log/sniproxy

%post
if [ -x /usr/bin/systemctl ]; then
    /usr/bin/systemctl daemon-reload >/dev/null 2>&1 || :
    # On an upgrade the new program takes over
    [ $1 -gt 1 ] && /usr/bin/systemctl try-restart sniproxy.service >/dev/null 2>&1 || :
fi

%preun
if [ $1 -eq 0 ] && [ -x /usr/bin/systemctl ]; then
    /usr/bin/systemctl --no-reload --quiet disable --now sniproxy.service >/dev/null 2>&1 || :
fi

%postun
if [ -x /usr/bin/systemctl ]; then
    /usr/bin/systemctl daemon-reload >/dev/null 2>&1 || :
fi



%changelog
* Fri Jan 01 2027 Renaud Allard <renaud@allard.it> 0.28.1-1
- Fixes from a check of the whole code of 0.28.0. A start as root is more
  careful with a symbolic link on the way to a log file. See NEWS.

* Fri Jan 01 2027 Renaud Allard <renaud@allard.it> 0.28.0-1
- Fixes from three checks of the whole code of 0.27.0. Some mistakes in a
  configuration are now refused, and the upgrade restarts sniproxy: check
  yours first. See NEWS.

* Fri Dec 25 2026 Renaud Allard <renaud@allard.it> 0.27.0-1
- Fixes from a check of the whole code of 0.26.0. An upgrade now
  restarts a running sniproxy, and the unit works with systemd before
  257 and can reload. See NEWS.

* Thu Nov 05 2026 Renaud Allard <renaud@allard.it> 0.26.0-1
- Fixes from a security review of 0.25.0. The log directory now belongs
  to root, and a name a client asks a '*' entry for no longer gets the
  search domains. See NEWS.

* Wed Nov 04 2026 Renaud Allard <renaud@allard.it> 0.25.0-1
- Fixes from two security reviews of 0.24.2. New resolver directive
  cache_ttl; the c-ares query cache is now off unless it is set. See
  NEWS.

* Mon Nov 02 2026 Renaud Allard <renaud@allard.it> 0.24.2-1
- New -i flag: a configuration file that no one may write, as in the
  Nix store, may be readable by anyone. See NEWS.

* Fri Oct 23 2026 Renaud Allard <renaud@allard.it> 0.24.1-1
- New idle_timeout directive: the 60 second idle timeout of TCP
  connections can be changed or turned off. See NEWS.

* Fri Oct 23 2026 Renaud Allard <renaud@allard.it> 0.24.0-1
- Fixes from a security review of 0.23.1: a DTLS loop on source client
  listeners, forged ICMP errors and rate limiter floods against DTLS,
  tighter binder and resolver sandboxes, capabilities kept by a start
  without root. See NEWS.

* Wed Oct 21 2026 Renaud Allard <renaud@allard.it> 0.23.1-1
- Fixes from a security review of 0.23.0: a DTLS loop through '*'
  entries, CONNECT routing, the seed of the per-IP tables, tighter
  seccomp filters, multicast binds by the binder. See NEWS.

* Tue Oct 20 2026 Renaud Allard <renaud@allard.it> 0.23.0-1
- Fixes from a security review of 0.22.1: a crash a compromised resolver
  could cause, tighter sandboxes, DTLS and rate limiter floods, the
  binary PROXY header on http listeners. See NEWS.

* Tue Oct 13 2026 Renaud Allard <renaud@allard.it> 0.22.1-1
- Fixes from a review of 0.22.0: DNS lookups no longer fail after the
  clock is set forward, a lost answer is given up before the client's
  idle timeout, tighter HTTP request checks. See NEWS.

* Sun Oct 11 2026 Renaud Allard <renaud@allard.it> 0.22.0-1
- Fixes from three reviews of 0.21.1: lookups no longer hang when an
  answer is lost, safer log file hand-over at a root start, stricter
  -T and HTTP request checks. See NEWS.

* Sat Oct 10 2026 Renaud Allard <renaud@allard.it> 0.21.1-1
- Resolver lookups and answers are no longer lost on FreeBSD 15. See
  NEWS.

* Fri Oct 09 2026 Renaud Allard <renaud@allard.it> 0.21.0-1
- Fixes from a review of 0.20.0: no sleep before each poll by default,
  the seccomp sandbox on openSUSE and SUSE, forged DTLS sources can no
  longer fill the rate limiter. See NEWS.

* Fri Oct 09 2026 Renaud Allard <renaud@allard.it> 0.20.0-1
- Fixes from a security review of 0.19.2: -T can no longer be bypassed
  through the fallback, DTLS lookups have their own DNS limits, the
  Linux binder runs as the configured user. See NEWS.

* Thu Oct 08 2026 Renaud Allard <renaud@allard.it> 0.19.2-1
- The resolver watches every socket c-ares opens, so lookups no longer
  time out after a nameserver failure with c-ares 1.34.6. See NEWS.

* Wed Oct 07 2026 Renaud Allard <renaud@allard.it> 0.19.1-1
- UDP sessions are limited per IP apart from TCP connections, so forged
  datagrams no longer lock a victim out of TCP; the session hash is keyed.
- A ClientHello whose version cannot be checked is refused rather than
  sent to the fallback, and the sandboxes are tightened. See NEWS.

* Wed Oct 07 2026 Renaud Allard <renaud@allard.it> 0.19.0-1
- Resolver: DNS-over-TLS uses TLS with c-ares before 1.24, and a dot://
  server given by name no longer crashes or stops the resolver.
- Connections: large TLS extensions, ClientHellos split over records and
  large HTTP/2 header blocks are routed; dtls replies come from the
  address the client sent to.
- Configurations and PROXY headers that were silently mishandled are now
  refused. See NEWS for the full list.

* Fri Sep 25 2026 Renaud Allard <renaud@allard.it> 0.18.0-1
- Connections: pass a TCP half-close on instead of closing both sides, and
  tell the client when its backend refuses or fails.
- Routing: fix backend_affinity with two records, refuse numeric names as
  a wildcard target, count dtls sessions against max_connections.
- Logger and packaging: fixes for daemon starts, busy loggers and the
  systemd unit; the SELinux policy is removed. See NEWS for the full list.

* Fri Sep 25 2026 Renaud Allard <renaud@allard.it> 0.17.0-1
- Reload: keep listeners that share an address with another of a different
  socket type, and close dropped listeners before adding new ones.
- Connections: close idle ones only after the full idle timeout; on Linux
  stop other users from binding a dtls listener's address.
- Logger: restart a logger that is stuck or lost, and reopen log files
  correctly on rotation, on FreeBSD and OpenBSD too.
- Limits: base the default connection ceiling on the file limit in force,
  counting two descriptors per connection.
- Config: refuse relative unix paths, unix nameservers and a directive
  missing its argument at the end of the file. See NEWS for the full list.

* Mon Mar 02 2026 Renaud Allard <renaud@allard.it> 0.9.23-1
- Security: Normalize IPv4-mapped IPv6 addresses in rate limiter so the
  same client gets one bucket regardless of address family.
- Security: Log warning when SNIPROXY_DISABLE_SECCOMP environment variable
  bypasses the seccomp sandbox.
- Security: Verify privilege drop succeeded in logger child process with
  getuid/geteuid/getgid/getegid checks.
- Reliability: Register new listener addresses with the binder allowlist
  on config reload so privileged port binding works after SIGHUP.
- Reliability: Warn when user or group directive changes on config reload
  since privilege drop is irreversible.

* Sun Mar 01 2026 Renaud Allard <renaud@allard.it> 0.9.22-1
- Resolver: Fix deadlock on send failure, fix timer rescheduling, and use
  _exit() for seccomp failure in child.
- Binder: Reject invalid sockaddr with short length.
- Listener: Always set socket to nonblocking mode.
- Logger: Fix fd leak in NEW_SINK handler, use _exit() for seccomp failure
  in child, and fix dead retry loop in logger_send_privileges.
- Config: Fix connection_buffer_limit, client_buffer_limit,
  server_buffer_limit, and http_max_headers directives being non-functional.
- HTTP/2: Fix broken HPACK Huffman decoder (wrong bit extraction and
  internal node/leaf confusion).
- Testing: Fix dead round-trip in ipc_crypto fuzz harness.

* Wed Feb 25 2026 Renaud Allard <renaud@allard.it> 0.9.20-1
- Memory: Halve server buffer initial size (64KB to 32KB), shrink spliced
  connection buffers to 4KB, reduce buffer pool max cache from 12MB to 6MB,
  lower rate limit free list cap from 8192 to 2048 entries, and shrink table
  cache from 1024 to 256 entries.
- SO_SPLICE: Shrink user-space buffers when activating kernel splice and
  stop the libev idle timer since the kernel manages its own idle timeout.
- Reliability: Suppress expected EPROTO warnings when unsplicing connections
  that were already terminated by the peer.

* Fri Feb 06 2026 Renaud Allard <renaud@allard.it> 0.9.19-1
- Performance: SO_SPLICE zero-copy forwarding on OpenBSD, PCRE2 JIT regex
  compilation, HPACK ring buffer for O(1) dynamic table inserts, TCP_NODELAY
  on client and server sockets, table hostname cache increased to 1024 entries,
  redundant ev_io and buffer zeroing eliminated, TLS extension parsing merged
  into a single pass.
- Security: Enforce TLS extension count limit across all parsing paths,
  explicitly unsplice before closing idle spliced connections, and log SO_SPLICE
  cleanup failures.
- Bug fixes: Fix data corruption in buffer_coalesce, double close of FDs in
  ipc_crypto_recv_msg and logger, errno clobbered in resolver_ipc_cb,
  reload_tables skipping consecutive removals, accept_listener_arg returning
  success on invalid argument, listeners_reload ignoring init_listener failure,
  ambiguous prefix matching in resolver mode and syslog facility lookup, NULL
  dereference in hpack_add_entry on malloc failure, overlapping memcpy in
  address port stripping, and blocking nanosleep in connect path.
- API: Getter/setter functions for connection timeouts, TLS extension limits,
  HTTP/2 frame and header count limits, and XMPP max header length.

* Fri Jan 02 2026 Renaud Allard <renaud@allard.it> 0.9.18-1
- XMPP: Add protocol = xmpp support that parses the stream 'to' attribute to
  route XMPP (including STARTTLS) connections by hostname; includes parser tests
  and a fuzz harness.
- Fuzzing: Disable ASan ODR indicators in fuzz builds and mark stub HTTP/TLS
  protocol pointers weak in the listener ACL harness to avoid
  multiple-definition link errors when linking the real implementations.

* Fri Dec 19 2025 Renaud Allard <renaud@allard.it> 0.9.17-1
- Security: Limit IPC generation gaps to 16 so forged UINT32_MAX generations
  cannot force billions of rekeys and DoS ipc_crypto receivers.
- Packaging/CI: release-packages workflow downloads autoconf 2.71 from GNU and
  kernel mirrors before ftp.gnu.org to avoid bootstrap timeouts.

* Tue Dec 16 2025 Renaud Allard <renaud@allard.it> 0.9.16-1
- IPC crypto: Protocol bumped to IPC2 with an authenticated generation field
  so rekeys are deterministic, receivers auto-resync after missed epochs,
  stale-generation frames are rejected to block replay-driven hangs, and
  time-based rekeys keep working even with sparse traffic.
- Tests: ipc_crypto debug/time-based rekey harnesses cover the IPC2 protocol
  and auto-resync behavior.

* Mon Dec 15 2025 Renaud Allard <renaud@allard.it> 0.9.15-1
- Security: Binder requests are restricted to validated AF_INET/AF_INET6/AF_UNIX
  stream sockets under the listener allowlist, and seccomp profiles are
  process-specific to tighten syscall exposure.
- TLS/DNS: DoT upstreams accept a configurable minimum TLS version with tls1.2
  as default, and too-old ClientHello versions are rejected instead of routed
  to fallback backends.
- Reliability: IPC replay protection enforces monotonic counters, logger child
  health checks detect stalls, backend regex cache initialization failures no
  longer crash the process, and rate-limit OOM paths reject connections with
  clearer backoff.

* Wed Dec 03 2025 Renaud Allard <renaud@allard.it> 0.9.14-1
- Enforce DoT IP entries to require a TLS hostname or '/insecure'; improve
  logging of fatal exit paths.

* Tue Nov 25 2025 Renaud Allard <renaud@allard.it> 0.9.13-1
- Packaging/CI: Rocky builds now detect releases via mirrors and Docker tags,
  build both latest and previous majors with consistent jobs, fall back to
  microdnf when dnf is missing, and the openSUSE autoconf download uses a
  mirrored source.
- Testing: Buffer tests create/destroy a dedicated libev loop and fix the leak
  that broke Valgrind runs; the Valgrind workflow builds from tests/ and
  surfaces failures.
- Bug fix: Resolve a use-after-free when configuration files have incorrect
  permissions.

* Mon Nov 24 2025 Renaud Allard <renaud@allard.it> 0.9.12-1
- Build: rpmbuild now preserves %{optflags} while appending the libev include
  path, drops the unused perl BuildRequires, and the release-packages workflow
  can be run manually to generate RPM/DEB artifacts on demand.
- Packaging: distribution tarballs ship the missing hostname_sanitize.h so
  builds from released archives no longer fail, and the %{_bindir}/sniproxy
  wrapper is removed so only the real daemon is installed.
- Tests: Added a resolver response fuzz harness, exposed fuzz-only resolver
  helpers, expanded the libev stub to cover timers/signals/loop lifecycle, and
  fixed a leak in the resolver fuzz harness to keep fuzz runs stable.

* Sun Nov 23 2025 Renaud Allard <renaud@allard.it> 0.9.11-1
- Security: HTTP parsing now enforces a configurable http_max_headers limit,
  TLS ClientHello parsing bounds extension counts up front, and ipc_crypto
  failure paths perform dummy decrypts with dedicated zero_tag buffers to
  mask timing when packets are rejected.
- Configuration: all absolute-path directives are canonicalized and the parser
  gained typed cleanup hooks so resolver/log/logger/listener contexts free
  their previous allocations on error; the long-deprecated sniproxy-cfg helper
  and man page were removed to avoid shipping a stale binary.
- Tooling/Tests: ship a hardened scripts/sniproxy.service template, drop the
  sniproxy wrapper so only %{_sbindir}/sniproxy is installed everywhere, add
  RPM/DEB builds to the release workflow, and expand the fuzz suite with
  address/table/listener ACL/ipc harnesses that default to error-only logs,
  while dropping the unused perl BuildRequires so rpmbuild no longer depends
  on perl just to assemble the package.

* Sat Nov 22 2025 Renaud Allard <renaud@allard.it> 0.9.10-1
- Security: get_secure_temp_dir() now runs lstat() checks for /var/run and
  /tmp fallbacks before opening directories with O_NOFOLLOW, preventing
  attacker-supplied symlinks.
- Robustness: Unix socket address parsing forcibly null-terminates sun_path
  and cfg_tokenizer always null-terminates buffers before returning errors.
- DNS: Configuration reloads propagate the per-client DNS concurrency limit
  alongside the global cap so throttles stay aligned.

* Fri Nov 21 2025 Renaud Allard <renaud@allard.it> 0.9.9-1
- Security: PROXY header generation now enforces buffer space, logs clients
  when the header cannot be appended, and refuses to forward; sockaddr parsing
  clamps copy_sockaddr_to_storage, validates sa_len, and backend caches reject
  lengths that would overflow allocations.
- Networking: Per-client DNS concurrency limits complement the global cap,
  defaults now sit at 16 per client and 512 overall, both caps can be tuned via
  resolver max_concurrent_queries(_per_client), and the address parser handles
  trailing ports via centralized logic with bounded recursion.
- Crypto: ipc_crypto_seal validates header/tag overhead, blocks SIZE_MAX-length
  frames, and halts when the send counter reaches UINT64_MAX, while derive_key
  rejects HKDF labels over 1024 bytes.
- Reliability: Buffer helpers assert read/write offsets never exceed capacity
  and setup_write_iov stops when a buffer reports an impossible length.

* Thu Nov 20 2025 Renaud Allard <renaud@allard.it> 0.9.8-1
- Security: remove legacy PCRE1 fallback, require libpcre2 everywhere, and
  harden fuzz/test builds with explicit PCRE2 detection.
- Security: configuration reloads now re-validate file permissions, temporary
  connection dumps use `mkostemp` with CLOEXEC/NOFOLLOW, HKDF buffers zeroize
  and reject oversized labels, and resolver cancellation adds a memory fence.
- Hardening: enforce absolute config paths and treat resolver search domains as
  literal suffixes without hostname validation.
- Build/docs: README, architecture notes, Debian/RPM metadata, and tools all
  reflect the libpcre2 requirement.
- Networking: resolver blocks can now specify DNS-over-TLS upstreams via
  `dot://address/hostname` entries with certificate validation.

* Wed Nov 19 2025 Renaud Allard <renaud@allard.it> 0.9.7-1
- DNS: enable DNSSEC validation in relaxed mode by default so wildcard tables
  and fallback targets benefit from authenticated data without manual config.
- Security: sniproxy now refuses to load config files that are
  group/world accessible by checking permissions on the opened descriptor,
  covering both startup and reload paths.
- Documentation: README and man pages now describe the new DNSSEC default and
  stricter configuration-permission requirements.

* Tue Nov 18 2025 Renaud Allard <renaud@allard.it> 0.9.6-1
- Security: strengthen per-IP rate limiting with FNV-1a hashing, collision
  cutoffs, and strict HTTP header/TLS extension caps plus IPC payload limits.
- DNS: arc4random() query IDs, mutex-guarded restarts, and query handle
  assertions prevent leaks and use-after-free bugs.
- Reliability: shrink candidate queues cap at 4096 entries with active trimming,
  buffer growth failures now close connections, and log duration math clamps
  negatives from time jumps.
- Hardening: secure_memzero, PID file sanity checks, and buffer pool magic
  numbers detect corruption before dereferencing nodes.

* Sat Nov 15 2025 Renaud Allard <renaud@allard.it> 0.9.5-1
- Performance: cache ev_now and add hysteresis to idle timers and buffer growth
- Reliability: resolver crash handler avoids spurious write warnings
- CI: fuzz workflow auto-selects clang/libFuzzer toolchains with better diagnostics

* Fri Nov 14 2025 Renaud Allard <renaud@allard.it> 0.9.4-1
- Security: configs with group/world permissions now abort startup
- Resource: per-connection buffer limits added
- IPC: helper children no longer inherit unintended fds

* Wed Nov 12 2025 Renaud Allard <renaud@allard.it> 0.9.3-1
- Fail hard when privilege dropping does not remove root privileges
- Warn when configuration files are readable or executable by group/others

* Mon Nov 10 2025 Renaud Allard <renaud@allard.it> 0.9.2-1
- Harden resolver restarts and keep pending DNS queries alive
- Restart binder helper on IPC failures and fix partial read handling
- Retry outbound connects on transient EADDRNOTAVAIL errors

* Sun Nov 9 2025 Renaud Allard <renaud@allard.it> 0.9.1-1
- Prepare 0.9.1 release

* Sat Nov 8 2025 Renaud Allard <renaud@allard.it> 0.9.0-1
- Major performance and security release
- Security: DNS query IDs use PRNG (xorshift32) instead of linear counter
- Security: c-ares resolver hardening (async-signal-safe, integer overflow protection)
- Security: TLS parser improvements (reject invalid ClientHello variants)
- Performance: Per-backend pattern match caching (skip repeated PCRE2 evaluations)
- Performance: HTTP/2 HPACK optimization (precomputed lengths, binary search)
- Performance: Optimized buffer shrink decisions (periodic timer)
- Performance: Connection memory tracking and accounting
- Performance: Rate limit hash table optimization (IPv4 fast path, LRU)
- Performance: Protocol parser optimizations (TLS, HTTP, HTTP/2)
- Performance: PROXY v1 header composition optimization

* Thu Sep 4 2025 Renaud Allard <renaud@allard.it> 0.8.6-1
- Prepare 0.8.6 release

* Wed Sep 4 2024 Dustin Lundquist <dustin@null-ptr.net> 0.7.0-1
- Deprecate project
- Cleanup autoconf
- Require autoconf 2.71
- Require explicit --enable-dns for DNS resolution functionality
- Add support for libpcre2 as an alternative to the older libpcre3
- Relax HTTP header parsing to accept CRLF or plain LF
- Fix missing stdlib.h include
- Fix various warnings reported by gcc 14 and clang 19 compilers

* Thu Mar 16 2023 Dustin Lundquist <dustin@null-ptr.net> 0.6.1-1
- Fix buffer overflow in address module
- Fix tests

* Wed Dec 5 2018 Dustin Lundquist <dustin@null-ptr.net> 0.6.0-1
- PROXY v1 protocol support
- SO_REUSEPORT support on Linux 3.9 and later
- Listener ipv6_only directive to accept only IPv6 connections
- TCP keepalive

* Wed Apr 26 2017 Dustin Lundquist <dustin@null-ptr.net> 0.5.0-1
- Transparent proxy support
- Use accept4() on Linix
- Run as group specified in config

* Tue Apr 7 2015 Dustin Lundquist <dustin@null-ptr.net> 0.4.0-1
- Improve DNS resolver:
  Support for AAAA records
  Configuration options
- Global access log
- Man page for sniproxy.conf
- Reject IP literals as hostnames for wildcard backends

* Fri Sep 26 2014 Dustin Lundquist <dustin@null-ptr.net> 0.3.6-1
- Improve logging:
  Fix negative connection duration in access log
  Include log rotate script
  Reopen log files on SIGHUP
  Share file handle to same log file between listeners
  Avoid unnecessary reconnection to syslog socket
  Cache timestamp string for current second
- Man page
- Packaging improvements:
  passes lintian and rpm-lint

* Wed Aug 13 2014 Dustin Lundquist <dustin@null-ptr.net> 0.3.5-1
- Configuration reloading on SIGHUP
- SSL 2.0 connection handling: do not treat as an error, use fallback
  address if configured.
- Fix buffer_coalesce error
- Spawn privileged child to bind sockets to privileged ports on reload
- Add -V flag to return sniproxy version
- Use libev for timestamps to improve portability
- Include several for BSD compatibility
- Large file support (for log files)

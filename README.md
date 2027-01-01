<p align="center">
  <img src="sniproxy-banner-dark.svg" alt="sniproxy: hardened SNI routing" width="640"/>
</p>

<h3 align="center">Hardened SNI Proxy</h3>

<p align="center">
  <em>Route HTTP, TLS, DTLS, XMPP and Minecraft connections by hostname, without decrypting traffic.</em>
</p>

<p align="center">
  <a href="https://github.com/renaudallard/sniproxy/releases/latest">
    <img src="https://img.shields.io/github/v/release/renaudallard/sniproxy?label=version&style=flat-square&sort=semver" alt="Latest release"/>
  </a>
  <a href="https://github.com/renaudallard/sniproxy/releases">
    <img src="https://img.shields.io/github/downloads/renaudallard/sniproxy/total?style=flat-square&label=downloads" alt="Downloads"/>
  </a>
  <a href="https://github.com/renaudallard/sniproxy/actions/workflows/build-and-fuzz.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/renaudallard/sniproxy/build-and-fuzz.yml?style=flat-square&label=build%20%26%20fuzz" alt="Build and Fuzz"/>
  </a>
  <a href="https://github.com/renaudallard/sniproxy/actions/workflows/sanitizers.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/renaudallard/sniproxy/sanitizers.yml?style=flat-square&label=sanitizers" alt="Sanitizers"/>
  </a>
  <a href="https://github.com/renaudallard/sniproxy/actions/workflows/valgrind.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/renaudallard/sniproxy/valgrind.yml?style=flat-square&label=valgrind" alt="Valgrind"/>
  </a>
  <a href="https://github.com/renaudallard/sniproxy/actions/workflows/continuous-fuzzing.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/renaudallard/sniproxy/continuous-fuzzing.yml?style=flat-square&label=continuous%20fuzzing" alt="Continuous Fuzzing"/>
  </a>
  <a href="./COPYING">
    <img src="https://img.shields.io/github/license/renaudallard/sniproxy?style=flat-square" alt="License"/>
  </a>
  <a href="https://www.paypal.me/RenaudAllard">
    <img src="https://img.shields.io/badge/PayPal-Donate-blue.svg?logo=paypal&style=flat-square" alt="PayPal"/>
  </a>
</p>

---

SNIProxy inspects the **first packet** of an inbound connection, extracts the
client-requested hostname (SNI for TLS/DTLS, `Host` for HTTP, `:authority` for
HTTP/2, the stream `to` attribute for XMPP, the handshake server address for
Minecraft), and forwards the connection to a backend selected by hostname
pattern. The encrypted payload is **never decrypted**, so no private key
material is ever installed on the proxy host. This makes name-based virtual
hosting work for HTTPS the same way it does for HTTP.

The fork is a hardened, production-oriented continuation of the original
sniproxy by Dustin Lundquist, with privilege separation, encrypted IPC,
per-platform sandboxing (pledge/unveil, Capsicum, seccomp), continuous
fuzzing, and active maintenance.

> Primary platform: **OpenBSD**. Best-effort support on Linux, FreeBSD and macOS.

## Highlights

- **Name-based proxying without decryption**: TLS/DTLS SNI, HTTP/1 Host,
  HTTP/2 HPACK `:authority`, XMPP stream `to`, Minecraft handshake. No
  certificates or private keys on the proxy.
- **Five protocols, one binary**: TLS, DTLS (UDP), HTTP/1 + HTTP/2, XMPP
  (with STARTTLS), Minecraft Java Edition (FML and BungeeCord markers
  ignored when routing).
- **Pattern matching**: exact hostnames or PCRE2 (JIT-compiled where
  available), per-table backend selection with optional client-IP affinity.
- **Wildcard backends**: route to the dynamically resolved hostname the
  client asked for (`*:443`).
- **TCP half-close**: a client or backend that shuts down its sending
  side has that passed on once its data is through, while the other
  direction goes on, as `nc -N` or `shutdown(SHUT_WR)` expects. A
  backend that refuses the connection, or is not found or does not accept
  it within `idle_timeout`, gets the client the protocol's error (503 for HTTP),
  and one that fails mid answer gets it reset.
- **HAProxy PROXY protocol**: emit v1 or v2 headers to backends; accept v1
  or v2 from upstream load balancers on listeners with
  `proxy_protocol on` (the version is auto-detected), which should admit
  only the load balancer, as the header is taken from any peer. TCP only:
  a dtls listener refuses `proxy_protocol` and a PROXY fallback, and
  ignores, with a warning, the PROXY option of the table entries it
  uses.
- **Privilege separation**: four cooperating processes:
  `sniproxy-mainloop`, `sniproxy-binder`, `sniproxy-logger`,
  `sniproxy-resolver`. All IPC is encrypted with ChaCha20-Poly1305.
- **Per-platform sandboxing**: pledge(2) + unveil(2) on OpenBSD, Capsicum
  on FreeBSD (capability mode for the logger), seccomp BPF on Linux.
- **DTLS source check**: a new UDP session is held until a second
  datagram repeating its ClientHello arrives from the same source
  address and port before any backend traffic is sent, so a single
  spoofed packet reaches no backend.
  When the session table is full, the session that has waited longest
  for its second datagram, if any, makes room for the new one, which
  only helps against floods below about 16000 first datagrams a second.
- **Per-IP rate limiting**: token buckets in a hash table keyed with an
  arc4random seed cap new TCP connections and UDP sessions; a full chain
  forgets its least recently seen source, and sources first seen in a
  datagram may only fill half of one.
- **Backend ACLs**: `deny_except` or `allow_except` CIDR policies stop
  abuse as an open proxy to reach internal hosts.
- **Listener ACLs**: the same CIDR policies, applied to inbound clients
  (unix socket listeners rely on the permissions of their directory).
- **DNS-over-TLS upstreams**: `nameserver dot://9.9.9.9/dns.quad9.net/tls1.2`
  inside the `resolver` block; IP literals require a TLS hostname or an
  explicit `/insecure`. TLS 1.2 is enforced by default.
- **Hot reload**: SIGHUP re-reads the config and updates listeners and
  tables in place without dropping live connections; connections that
  are already routed keep their backend. Hostname backends are resolved
  for every new connection, so DNS changes need no reload.
- **Timeouts**: a client has 5 seconds to send its request, and a
  connection with no data moving either way is closed after
  `idle_timeout` seconds (60 by default, 0 disables it).
- **Zero-copy on OpenBSD**: SO_SPLICE moves data in the kernel after the
  handshake is parsed, user buffers shrink to 4 KiB and the idle timer
  checks the kernel byte counters, so one silent direction does not end
  a live connection.
- **Bounded memory**: per-connection buffer caps and a global soft limit
  that aggressively trims idle buffers stop slow clients from pinning
  unbounded RAM in sniproxy; the kernel's socket buffers come on top, and
  `per_ip_max_connections` limits how many a client can have. An HTTP/1 request is only parsed again once a new line
  arrives, so a client trickling a large request does not make every byte
  cost a pass over all of it.
- **Continuous fuzzing**: dedicated harnesses for TLS, DTLS, HTTP/1,
  HTTP/2, XMPP, Minecraft, hostname, address, config, config tokenizer,
  table lookup, listener ACL, IPC crypto, IPC messages, IPC state and
  resolver responses run in CI and on a separate continuous-fuzzing job.

## Protocol support

| Protocol | Hostname source | Notes |
| --- | --- | --- |
| TLS 1.0&ndash;1.3 | SNI extension in ClientHello | TLS 1.2+ enforced by default; `-T 1.0/1.1/1.2/1.3` overrides |
| DTLS | SNI extension in UDP ClientHello | Session held until a second datagram repeating the same ClientHello arrives from the same source; a ClientHello fragmented over several datagrams goes to the fallback, unless it repeats one that was whole, while a renegotiation hello or a DTLS record other than an epoch 0 handshake drops the session; unix socket backends and fallbacks are refused |
| HTTP/1.x | `Host:` request header, or the host of an absolute-form or CONNECT target, which `Host:` must then name | Header count capped by `http_max_headers` (default 100) |
| HTTP/2 | HPACK `:authority` pseudo-header of the first request | Bounded HPACK table (64 KiB, freed after each parse); later requests are not searched; a cleartext client that waits for the server's SETTINGS first, as most gRPC clients do, cannot be routed |
| XMPP | `to` attribute on `<stream:stream>` | STARTTLS negotiation passes through untouched |
| Minecraft (Java Edition) | Server address in handshake packet | FML and BungeeCord NUL-delimited trailers ignored when routing, forwarded unchanged |

## Architecture

SNIProxy runs as four cooperating processes:

1. **`sniproxy-mainloop`**: accepts connections, parses the first protocol
   header, picks a backend and forwards bidirectionally.
2. **`sniproxy-binder`**: keeps the privilege to bind so that a
   listener added by a SIGHUP reload can still bind a privileged port
   once the main loop has dropped its privileges; the initial listeners
   are bound by the main loop before it drops root. A binder restarted
   after it died, or after it left a request unanswered for 30 seconds
   or gave an answer that could not be read, runs without that privilege,
   as it is forked from the main loop, until sniproxy is restarted. It idles
   otherwise, binds only the addresses of listeners sniproxy has had,
   the first 4096 of them, and only binds Unix
   socket paths whose directory really lies under `/run` or `/var/run`,
   symlinks resolved. It learns those addresses from the main loop, as a
   reload may add any, so a compromised main loop can have it bind any
   free port, and learn from it whether a directory is there under
   `/run` or `/var/run` where its user cannot look, and whether a name
   in it is taken. Why a directory cannot be used the binder does not
   say, except on OpenBSD, where unveil(2) shows it no more than the
   main loop.
   On Linux it does not keep root: it switches to the
   configured user with only the `CAP_NET_BIND_SERVICE` capability, and
   `CAP_DAC_OVERRIDE` as well when a Unix socket listener at startup
   is under `/run` or `/var/run`, so a Unix socket listener a reload adds
   in a directory that user cannot write needs one already configured
   there, or a restart. Its seccomp filter lets it open directories
   only, list none, connect nowhere, create no Unix datagram socket,
   move no descriptor, set only the socket options a listener needs and
   send to no address of its choosing, so that
   with `CAP_DAC_OVERRIDE` a compromised binder cannot read root's files
   or reach root's Unix sockets, such as a container engine's, nor send
   from a privileged port, except on i386, s390x, ppc64le and other
   systems where socket(), setsockopt(), sendto() and sendmsg() can go
   through socketcall(2); it could
   still create a socket node in any directory, and read what any path
   leads to, the size, owner and mode of a file or the target of a
   symbolic link, as its own log lines and realpath() need stat and
   readlink. It
   connects to syslog before its filter. It hands its few log lines to
   the main process, which writes them to the error log after `binder:`;
   those it logs before its channel to the main process is set up go to
   syslog, and with the default stderr log to standard error.
   Elsewhere it stays root, but creates each IP socket as the configured
   user and only binds it as root, so the kernel refuses it an address
   another user's socket holds, as it would refuse that user: a
   compromised main loop cannot have it take over the port of another
   service. It never binds a multicast group, whose ports the kernel
   lets root share with any user's socket. Only there, and on the
   systems with socketcall(2), could a compromised binder hold up the
   main loop for good, through the flags or options of a listening socket
   it handed over. On Linux, where the binder may not listen itself, the
   main loop takes no socket from it that is bound to another IP address
   or port than it asked for.
3. **`sniproxy-logger`**: writes the log files. The main loop sends it
   log lines over an encrypted, authenticated Unix socket.
4. **`sniproxy-resolver`**: runs c-ares for async DNS and DNS-over-TLS.
   The main loop caps the queries in flight, overall and per client, and
   restarts the resolver if it exits. At its fourth death in quick
   succession the next attempt waits a second, and each one after
   that twice as long, up to 30 seconds, until a resolver keeps running.
   A resolver that sends more than 1000 frames in a second that answer
   nothing, as a compromised one flooding the main loop would, is
   replaced the same way, and so is one that hangs, once it has sent
   nothing for 50 seconds while a lookup waited.

On Linux these are the process names that `pgrep` and `ps -o comm`
show, truncated to 15 characters; the command line `ps -ef` shows is
only rewritten for the logger, or for every process when sniproxy is
linked with libbsd. On OpenBSD every process keeps the command name
`sniproxy`, and `ps` shows the helpers as `sniproxy: sniproxy-logger`
and so on, while the main process keeps its command line so that rc.d
can find it. On macOS, where sniproxy does not rename its processes,
all four keep the command line it was started with.

All IPC channels are encrypted with ChaCha20-Poly1305. The master key is
generated once in the parent and inherited across
`fork()`, and each channel's keys are derived from it with a fresh salt
when its child starts, so children never have to read key material from
disk. A child keeps the keys of its own channel only: it wipes the master
key and those of the channels to the other children. The logger drops
root once the
listeners are bound and the resolver is started after that, so both run
unprivileged; the binder keeps the privilege to bind, which is its
purpose, as root or, on Linux, as capabilities. On a platform
that provides one (pledge/unveil, Capsicum, or seccomp), each process
enters its sandbox before it handles client traffic; on FreeBSD only the
logger enters capability mode (see Installation).

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design and process
boundaries, and [SANITIZERS.md](SANITIZERS.md) for how to build under
ASan/MSan/UBSan/TSan.

## Quick start

```nginx
user daemon
group daemon

pidfile /var/run/sniproxy.pid

error_log {
    filename /var/log/sniproxy/error.log
    priority notice
}

listener 0.0.0.0:443 {
    protocol tls
    table https_hosts

    # Used when the ClientHello has no usable SNI, cannot be parsed,
    # names a host that matches no table entry, or names an IP literal
    # that a '*' entry matches
    fallback 192.0.2.50:443

    access_log {
        filename /var/log/sniproxy/access.log
    }
}

table https_hosts {
    # Exact host. Bare hostnames are taken literally, so this matches
    # "example.com" only, never "sub.example.com".
    example.com         192.0.2.10:443

    # PCRE2 regular expression. The config parser consumes one
    # backslash, so double them, and end with $: a regex is not
    # anchored and would also match "example.net.attacker.org".
    # Begin one that starts with a group with ^, see "Security and
    # hardening".
    .*\\.example\\.net$     192.0.2.11:443

    # Wildcard backend: connect to whatever the client asked for
    .*\\.cdn\\.example$     *:443
}
```

The file must belong to root, or to the user that starts sniproxy, and
grant nothing to others. A reload reads it as the user sniproxy runs as, so
give it to that user's group and use `-g`: `chgrp daemon /etc/sniproxy.conf`
and `chmod 640 /etc/sniproxy.conf`. Without `-g` the mode has to be 600.
Only the packages make the log directory: without them, run
`install -d -g daemon -m 750 /var/log/sniproxy`. Validate with
`sniproxy -t -g -c /etc/sniproxy.conf`, then start in foreground with
`sniproxy -f -g -c /etc/sniproxy.conf`.

## Usage

```
sniproxy [-c <config>] [-f] [-g] [-i] [-t] [-n <max fd>] [-V] [-T <min TLS>] [-d]
    -c  configuration file (default: /etc/sniproxy.conf)
    -f  run in foreground
    -g  allow group-readable (0640) config for SIGHUP reload
    -i  allow a read-only config readable by all (immutable stores such as Nix)
    -t  test configuration and exit
    -n  override file descriptor limit
    -V  print version and exit
    -T  minimum accepted TLS ClientHello version (1.0|1.1|1.2|1.3, default 1.2)
    -d  enable verbose resolver debug tracing
```

## Installation

Every [release](https://github.com/renaudallard/sniproxy/releases)
carries prebuilt packages made by the
[Release Packages](https://github.com/renaudallard/sniproxy/actions/workflows/release-packages.yml)
workflow: x86_64 `.deb` packages for Debian stable and oldstable and
for two Ubuntu releases, x86_64 `.rpm` packages for Fedora, the two
latest Rocky Linux releases, openSUSE Leap and SUSE Linux Enterprise
15, an x86_64 `.apk` for Alpine, a FreeBSD amd64 tarball and a macOS
arm64 tarball. The packages are not signed: `apk` installs a downloaded one
with `--allow-untrusted`, `zypper` with `--allow-unsigned-rpm`, and on
Fedora use `dnf`, as `rpm` refuses it.

The `.deb`, `.rpm` and `.apk` packages install a default
`/etc/sniproxy.conf` (mode 0640, group `daemon`), the `/var/log/sniproxy`
directory, owned by `root:daemon` with mode 0750 so that the `daemon` user,
which owns the log files but may not read them, cannot remove or replace
them either, and a logrotate file, which rotates with copytruncate for the
same reason. Nor can that user create a log file there, so a reload is
refused when the configuration names a new one: run `sniproxy -t -g -c
/etc/sniproxy.conf` as root first, which creates it. An upgrade of the
`.apk` leaves an existing directory as it is; packages up to 0.25.0 made it
`daemon:adm` and that of 0.26.0 `root:adm`, which
`chown root:daemon /var/log/sniproxy` puts right, with
the group sniproxy runs as if it is another. An upgrade of the `.rpm` sets
the directory to `root:daemon` each time: with another user give it its
group again, or a reload cannot reopen the logs.

A configuration file left by another package of sniproxy keeps its mode,
and one that all may read is refused: give it to root and the group
sniproxy runs as, `daemon` by default, with mode 0640. The `.deb` does that
itself for a `root:root` file of mode 0644, as in Debian's own package up
to 0.7.0.

The `.deb` and `.rpm` packages add a systemd unit and the `.apk` an OpenRC
service, neither enabled. Both start sniproxy as root, which binds its
listeners and drops to the `user` in the configuration, and pass `-g` so
that user can read the configuration again on reload. The systemd unit
makes the file system read-only apart from `/var/log/sniproxy` and
`/run/sniproxy`, so a unix socket listener has to be in `/run/sniproxy`
there. It has a `/tmp` of its own too, so a log file named there is found
under `/tmp/systemd-private-*-sniproxy.service-*/tmp`. Enable the unit with
`systemctl enable --now sniproxy`, or the OpenRC service with `rc-update
add sniproxy` and `rc-service sniproxy start`; its options go in
`/etc/conf.d/sniproxy` (`SNIPROXY_CONFIG`, `SNIPROXY_OPTS`). On a Debian
host without systemd, the `.deb` init script is installed disabled as well:
enable it with `update-rc.d sniproxy enable` and start it with `service
sniproxy start`.

### Coming from sniproxy 0.7.0 or older

Try the configuration with `sniproxy -t -g -c /etc/sniproxy.conf` first. It
names what is refused now, such as:

- a file that others than root may read; `-g` allows 0640
- a log file that is a symbolic link, as `/dev/stdout` is, or a relative path
- a table without an entry or defined twice, `protocol https`, a misspelled
  syslog facility, and `user root`

What it does not tell:

- A table entry without regex characters matches that name only:
  `example.com` no longer takes `www.example.com`. For both write
  `^(.*\\.)?example\\.com$`, with each backslash doubled, as a single one is
  removed: `example\.com` is the plain name again.
- A connection without traffic is closed after 60 seconds (`idle_timeout`),
  and a client has 5 seconds to send its request.
- One address may open 30 connections a second (`per_ip_connection_rate`),
  which is few for a NAT, a load balancer or a CDN.
- TLS clients that offer nothing later than 1.1 are refused; `-T 1.0` lets
  them in.
- Names a `*` entry looks up are found in `/etc/hosts` too, so that
  `localhost` leads to the proxy itself. Keep clients out of there with a
  `backend_acl`.
- New log files can be read by root only, and the pid file has mode 0600.
- The main process is named `sniproxy-mainloop`, on Linux cut to
  `sniproxy-mainlo`. An init script that stops it with
  `start-stop-daemon --name sniproxy`, as that of Debian's package up to
  0.7.0, does not find it: use `--exec` or the pid file. Nor does
  `pgrep -x sniproxy`.
- A systemd unit with `Type=forking` needs a `PIDFile=`, as systemd cannot
  tell the main process from its helpers. Simpler is `Type=simple` with `-f`.

### Prerequisites

- autoconf 2.71 or later and automake
- libev, libpcre2-8, c-ares, OpenSSL (or LibreSSL) development headers.
  sniproxy does not start with OpenSSL in FIPS mode, which has no
  ChaCha20-Poly1305
- On Linux, libseccomp: optional, but without it the build has no
  seccomp sandbox (configure warns when it is missing, and fails with
  `--enable-seccomp`, which the packages use; it finds the header
  through pkg-config where it is not in the default path, as on
  openSUSE; `--disable-seccomp` leaves it out)
- libbsd, only where libc lacks `arc4random` or `strlcpy`, such as
  glibc before 2.38 (OpenBSD, FreeBSD and macOS have both)
- Perl and cURL for the test suite

### From source

```sh
./autogen.sh && ./configure && make check && sudo make install
```

Lines written to log files and stderr are stamped with the local time,
as `2026-10-06 18:42:07`; syslog adds its own stamp.
`./configure --enable-rfc3339-timestamps` stamps them in UTC instead, in
the RFC 3339 form `2026-10-06T16:42:07Z`.

sniproxy refuses a configuration file that others may read, unless no one
may write it (0444) and `-i` is given.
`./configure --enable-world-readable-config` builds one that accepts
modes up to 0644 without any option, for systems whose files in `/etc`
are readable by all. A file that group or others may write is still
refused.

### Debian / Ubuntu

```sh
sudo apt-get install build-essential debhelper dpkg-dev fakeroot pkgconf \
    libev-dev libpcre2-dev libc-ares-dev libssl-dev libbsd-dev \
    libseccomp-dev
dpkg-buildpackage -us -uc -b
sudo dpkg -i ../sniproxy_<version>_<arch>.deb
```

The build runs autoreconf itself, so there is no need for `autogen.sh`.

### Alpine

```sh
doas apk add build-base abuild autoconf automake libtool pkgconf \
    libev-dev pcre2-dev c-ares-dev openssl-dev libbsd-dev libseccomp-dev
doas addgroup "$USER" abuild # then log in again
abuild-keygen -a -i -n
./autogen.sh && ./configure && make dist
mkdir -p ~/aports/sniproxy
cp alpine/APKBUILD sniproxy-<version>.tar.gz ~/aports/sniproxy/
cd ~/aports/sniproxy
sed -i -e 's/^pkgver=.*/pkgver=<version>/' \
    -e 's/^source=.*/source="sniproxy-<version>.tar.gz"/' APKBUILD
abuild checksum && abuild -r
doas apk add ~/packages/aports/<arch>/sniproxy-<version>-r0.apk
```

abuild refuses to run as root, and the APKBUILD carries a placeholder
version that the two `sed` expressions replace, as the release workflow
does.

### Fedora / RHEL

```sh
sudo dnf install gcc make rpm-build autoconf automake curl gettext-devel \
    libev-devel pcre2-devel c-ares-devel openssl-devel libbsd-devel \
    libseccomp-devel systemd-rpm-macros
./autogen.sh && ./configure && make dist
rpmbuild --define "_sourcedir $(pwd)" -ba redhat/sniproxy.spec
sudo dnf install ~/rpmbuild/RPMS/<arch>/sniproxy-<version>-1.<dist>.<arch>.rpm
```

On RHEL and its rebuilds, enable EPEL and CRB first (`libbsd-devel`
comes from EPEL); RHEL 9 also ships autoconf 2.69, older than the 2.71
that `configure.ac` requires.

### FreeBSD

```sh
pkg install autoconf automake libtool pkgconf libev pcre2 c-ares
./autogen.sh && ./configure LDFLAGS="-L/usr/local/lib" CPPFLAGS="-I/usr/local/include" && make
sudo make install
sudo cp scripts/sniproxy.rc /usr/local/etc/rc.d/sniproxy
sudo sysrc sniproxy_enable=YES
sudo service sniproxy start
```

In a jail without a network stack of its own, 127.0.0.1 stands for the
jail's address: name that as the nameserver, as answers to a question sent
to 127.0.0.1 come from the other address and are not taken.

The rc script runs sniproxy with `-c /usr/local/etc/sniproxy.conf`
(change it with `sysrc sniproxy_config=...`), and its `stop` and
`reload` find the process through `/var/run/sniproxy.pid`, so the
config needs `pidfile /var/run/sniproxy.pid`. It passes `-g`
(`sniproxy_flags`), as a reload reads the config as the configured
user: give the file that user's group, for example
`chown root:daemon /usr/local/etc/sniproxy.conf` and `chmod 640`.

Only the logger runs in Capsicum capability mode. The main process and
the resolver have to connect() to backends and nameservers, which
capability mode does not permit, so they only get limited rights on
their IPC descriptors; the binder is not confined.
`SNIPROXY_DISABLE_CAPSICUM=1` turns Capsicum off.

### macOS (best effort)

```sh
brew install libev pcre2 c-ares openssl autoconf automake
./autogen.sh
inc= lib=
for dep in libev pcre2 c-ares openssl; do
    inc="$inc -I$(brew --prefix $dep)/include"
    lib="$lib -L$(brew --prefix $dep)/lib"
done
./configure CPPFLAGS="$inc" LDFLAGS="$lib" && make
```

configure only looks in the compiler's default paths, so it has to be
told where Homebrew keeps each library, as the CI macOS jobs do.

## Configuration

A config file has a small set of **global** directives followed by one or
more `listener <addr>` and `table <name>` blocks. SIGHUP triggers a
zero-downtime reload. A few settings only change on restart, and the
reload logs a warning when it ignores one: `user`, `group`, `pidfile`,
and, for listeners that already exist, `tcp_fastopen`, `reuseport` and
`ipv6_v6only`. So does a `source client` added by a reload when sniproxy
was started as root with no listener using it. A listener that a reload
cannot open, for instance because its address is in use, is tried again,
after 2 seconds first and up to a minute apart later; on OpenBSD this also
happens to one that moves between a specific and the wildcard address, until
the connections it had accepted are gone or sniproxy is restarted. When
`/etc/resolv.conf` or a setting of the `resolver` block, other than its two
limits, has changed, a reload starts a new resolver process, which reads
them and takes over the lookups under way.
The resolver and binder processes take a raised `error_log` priority, or a
change between stderr, syslog and a file, only when they are started
again. SIGUSR1 dumps the live connection table to a temporary
`connections-XXXXXXXX` file under `$XDG_RUNTIME_DIR/sniproxy`,
`/var/run/sniproxy`, or `/tmp/sniproxy-<uid>` (tried in that order,
without the first on OpenBSD, where unveil leaves it hidden), which must
belong to the user sniproxy runs as and be closed to others, and is
checked again when it was replaced since the last dump; after a root start
it has mode 0200, as the log files do, so read it as root. Under the
packaged systemd unit, `/run/sniproxy` belongs to root and `/tmp` is
private to the service, so the logged `/tmp/sniproxy-<uid>` path is found
on the host under `/tmp/systemd-private-*-sniproxy.service-*/tmp`. Both
signals are meant for the main process; the helper processes ignore them,
so signalling them all, as `pkill -HUP sniproxy` does, is safe.

### Global directives

```nginx
user daemon
group daemon
pidfile /var/run/sniproxy.pid

# Let libev batch I/O readiness and timer wakeups (seconds). A
# non-zero io_collect_interval delays every read by at least one
# clock tick, 10 ms on OpenBSD; its default is 0.
io_collect_interval      0
timeout_collect_interval 0.005

# Cap simultaneous TCP connections; a DTLS session with its backend
# socket open counts as half of one. 0 (the default) derives it from
# the file descriptor limit: 20% of it, at least 256 descriptors or
# half of a smaller limit, is kept in reserve, and each connection
# takes two of the rest.
max_connections 20000

# Per-IP token-bucket rate, for TCP connections and for UDP sessions
# apart (default 30/s; 0 disables).
per_ip_connection_rate 50

# Per-IP cap on simultaneous connections, and on UDP sessions apart
# (default 0, disabled).
per_ip_max_connections 100

# Prefix length used to group native IPv6 clients for every limit keyed on
# the client address, so a client cannot rotate addresses within its
# allocation to evade them. This covers the two per-IP limits above plus
# max_concurrent_queries_per_client and the backend_affinity hash, so
# clients sharing a prefix also share a DNS query budget and a backend.
# Default 64; set to 128 to key on the exact address.
per_ip_ipv6_prefix 64

# Per-side buffer caps. connection_buffer_limit sets both sides; for
# each side the directive that comes last wins. Defaults: 1 MiB each.
connection_buffer_limit 4M
# client_buffer_limit   4M
# server_buffer_limit   8M

# Cap accepted HTTP/1 headers per request (default 100). HTTP/2
# requests have a fixed limit of 100.
http_max_headers 200

# Close a TCP connection after this many seconds with no data moving
# either way (default 60, 0 disables it). A client always has 5 seconds
# to send its request.
idle_timeout 3600

# Only connect to backends in these ranges, so a wildcard backend cannot
# be used to reach arbitrary hosts. allow_except does the opposite:
# everything except the listed ranges, e.g. to keep a wildcard backend
# out of internal address space, which then has to list loopback
# (127.0.0.0/8, ::1/128), link-local (169.254.0.0/16, fe80::/10), IPv6
# unique local (fc00::/7) and shared (100.64.0.0/10) addresses and the
# host's own public addresses too, and behind NAT64 the translation
# prefix when it reaches private IPv4 addresses, such as 64:ff9b:1::/48.
# Unix socket backends match no range, and 0.0.0.0, :: and multicast
# addresses are always refused.
backend_acl deny_except {
    10.0.0.0/8
    172.16.0.0/12
    192.168.0.0/16
}

# Enable TCP Fast Open (Linux 3.7+/4.11+, FreeBSD 12+). On a platform
# built without TFO support, such as OpenBSD, this line is a
# configuration error.
tcp_fastopen on
```

### Resolver block

```nginx
resolver {
    # ipv4_only | ipv6_only | ipv4_first | ipv6_first | default
    mode ipv4_first

    # DNS-over-TLS upstream.
    # IP literals require either a TLS verification hostname after the
    # slash, or an explicit "/insecure" to opt out of verification.
    # The optional third segment pins the minimum TLS version
    # (tls1.2 default, tls1.3 if your OpenSSL supports it).
    nameserver dot://9.9.9.9/dns.quad9.net/tls1.2

    # Or cleartext upstreams. Do not mix them with dot:// entries: c-ares
    # uses all servers as one failover pool, so once the dot:// server
    # fails a query, others go out as unauthenticated DNS, over TCP only.
    # nameserver 8.8.8.8
    # nameserver 2001:4860:4860::8888

    # Lookups in flight, overall and per client (0 turns the per-client
    # limit off); these values are the defaults. Every connection that
    # waits for a lookup counts, even for the same name, so raise the
    # second one for many clients behind one address. DTLS sessions may use
    # at most half of max_concurrent_queries (the one lookup when it is
    # 1), and count apart from TCP connections against the per-client
    # limit, as their source addresses may be forged.
    max_concurrent_queries 512
    max_concurrent_queries_per_client 16

    # off | relaxed (default); this does not validate DNSSEC,
    # see "DNS resolution" below
    dnssec_validation relaxed

    # Seconds c-ares may cache an answer, 0 (default) turns the cache
    # off. With '*' entries every name clients send is kept that long.
    # cache_ttl 60
}
```

**Security note**: prefer IP literals with an explicit TLS hostname for
DoT servers. A hostname-only entry is looked up in cleartext, over TCP,
through the servers in `/etc/resolv.conf` when the resolver process
starts (after it has entered its sandbox), which reveals the name and
lets anyone who can
tamper with that lookup break name resolution.
The certificate must still hold the name as a subject alternative name,
so a forged answer cannot redirect queries to another server. Up to four
of the addresses found are used, those the host can reach first, and
queries move on to the next one when a server does not answer:

```nginx
# Recommended
nameserver dot://9.9.9.9/dns.quad9.net

# Less secure: needs cleartext DNS before DoT becomes available
nameserver dot://dns.quad9.net
```

Each DoT lookup not answered from the c-ares cache, off unless
`cache_ttl` is set, opens a new connection, with its TCP and TLS
handshakes, and closes it once answered; lookups under way at the same
time share one. Connections are not kept open between lookups, as some
servers drop such a connection with a query on it still unanswered. A
connection on which nothing comes back for 5 seconds is closed, and its
lookups are sent again on a new one.

### Listener and table

```nginx
listener [::]:443 {
    protocol tls
    table secure_hosts

    # Multi-process scale-out via SO_REUSEPORT
    reuseport yes

    # Preserve the client source IP on outbound (IP_TRANSPARENT, Linux
    # only). The main process keeps CAP_NET_RAW for it after dropping
    # root; replies must be routed back to sniproxy by the host.
    source client

    # Add a debug line with the size and parser result of each request
    # that fails to parse (the contents are not logged). dtls listeners
    # ignore it and log their parse failures at debug level only.
    bad_requests log

    # Allow listener: every CIDR not listed is blocked
    acl deny_except {
        10.0.0.0/8
        2001:db8::/32
    }

    # Fallback for requests with no hostname, that cannot be parsed, or
    # that match no table entry, sent with a PROXY v1 header. When a
    # matching backend's name fails to resolve, the connection is closed
    # instead, as it is when the -T check refuses or cannot read the
    # ClientHello, for a renegotiation hello, a first TLS record other
    # than a handshake, a ClientHello larger than the client buffer, a
    # hostname whose match against a pattern fails, and when memory runs
    # out. A dtls listener drops a session whose ClientHello attempts a
    # renegotiation, or whose datagram is a DTLS record other than an
    # epoch 0 handshake.
    fallback 192.0.2.50:443
    fallback proxy_protocol
    # ...or v2:
    # fallback proxy_protocol_v2
}

table secure_hosts {
    # Per-backend PROXY protocol
    secure.example.com  192.0.2.20:443 proxy_protocol
    other.example.com   192.0.2.21:443 proxy_protocol_v2

    # A unix socket backend: listeners and fallbacks also take an
    # absolute path prefixed with unix: (not on dtls listeners)
    app.example.com     unix:/run/app/https.sock

    # Same client IP reaches the same backend when DNS returns several
    # records for the name. The hash is seeded per process, so the
    # mapping changes on restart and differs between reuseport workers.
    # TCP only. Without it, and for DTLS, a record is picked at random.
    # A name with both A and AAAA records also needs a resolver mode:
    # in the default one the first family to answer is used.
    backend_affinity on
    .*\\.cdn\\.example\\.com$ *:443
}
```

All listener `acl` blocks must use the same policy: mixing
`allow_except` and `deny_except` across listeners aborts startup. The
`backend_acl` policy is independent of them. On a `dtls` listener the
`acl` only checks the datagrams' source address, which can be forged,
so rely on ingress filtering to keep forged sources out. IPv4 and IPv6 networks
can be mixed in the same block; IPv4-mapped IPv6 connections are matched
against the IPv4 CIDRs, and a CIDR written in that form
(`::ffff:192.0.2.0/120`) is read as the IPv4 one it stands for. With a `backend_acl`, a backend address of
0.0.0.0 or `::` is refused whatever the policy, since connecting to it
reaches the local host, so a hostname resolving to it cannot get around
a block of the loopback range. Multicast addresses (224.0.0.0/4,
`ff00::/8`) are refused even without a `backend_acl`: a DTLS session to
one would send its client's datagrams to every member of the group. A
listener refuses a connection, and a `dtls` listener opens no session
for datagrams, that come from the backend socket of a connection or
session that a `'*'` entry routed, so that a client cannot have such an
entry lead back to sniproxy and chain connections without end, charged
to this host's address rather than its own; an explicit entry may still
lead to another listener. A connection is only refused when it also goes
to the address that backend socket connected to, as another socket of
this host may use the same port towards another address, so a TCP loop
through a NAT on this host, which changes that address, is not caught,
and only the per-IP limits and `max_connections` bound it. On a `source
client` listener the backend socket takes the client's address and
port, and a backend that leads back to the session's own listener,
whatever the route, would send the same datagrams round one session for
ever: a session of a `source client` listener drops a datagram that
comes back to it, as it arrives at the address and port the session
sends to, where a client cannot send since a listener only takes
datagrams for addresses of this host. For the same reason a gateway that
takes DTLS traffic addressed to other hosts, with a local route, cannot
use a `source client` dtls listener: such datagrams would be dropped. A
loop through a NAT on this host is not caught, and only the per-IP
session rate bounds it.

### XMPP

```nginx
listener 0.0.0.0:5222 {
    protocol xmpp
    table xmpp_servers
    fallback 192.0.2.50:5222
}

table xmpp_servers {
    example.com      192.0.2.10:5222
    chat.example.org 192.0.2.11:5222
    .*\\.xmpp\\.net$ *:5222
}
```

The proxy extracts the `to` attribute from the opening `<stream:stream>`
element, whatever prefix the stream namespace is given, or none, and
routes accordingly. The STARTTLS negotiation that follows is
transparent. Hostnames are validated (alphanumeric, dot, hyphen,
underscore, bracketed IPv6, no label that starts or ends with a hyphen or
an underscore); control characters, path traversal and
injection metacharacters are rejected. Maximum hostname length is 253
bytes, maximum stream header size is 4096 bytes. Internationalized
domains cannot be routed: XMPP clients send their labels in UTF-8 (RFC
7622), which is refused, so such a stream goes to the fallback.

### Minecraft

```nginx
listener 0.0.0.0:25565 {
    protocol minecraft
    table minecraft_servers
    fallback 192.0.2.50:25565
}

table minecraft_servers {
    mc.example.com   192.0.2.10:25565
    play.example.org 192.0.2.11:25565
    .*\\.mc\\.net$   *:25565
}
```

The handshake packet is the very first data in the TCP stream, so
sniproxy reads it, cuts the server address at the first NUL byte to
drop any Forge Mod Loader or BungeeCord forwarding trailer, and routes
on what is left. The packet itself reaches the backend unchanged,
trailer included. The server list ping of clients before 1.7 is not a
handshake: the 1.6 form, which names the server in a plugin message
sniproxy does not read, goes to the fallback, while the older ones, a
lone FE or FE 01, cannot be told from the start of a handshake and are
closed after the 5 second request timeout.

As the trailer reaches the backend unchanged, any player can send one
with the address and UUID of its choosing: a backend with BungeeCord
forwarding enabled (`bungeecord: true` in spigot.yml) trusts it, so it
must only be reachable through a BungeeCord or Velocity proxy, never
through a sniproxy listener open to players.

## Security and hardening

SNIProxy is built with defense-in-depth as a design goal, not an
afterthought.

- **TLS 1.2+ by default**: older clients can be re-enabled with
  `-T 1.1` or `-T 1.0`, or TLS 1.3 required with `-T 1.3`. The flag
  applies to every TLS listener and is checked against the
  supported_versions extension too, when a ClientHello sends one, as
  that is where a server takes the version from. A ClientHello whose
  version cannot be read is refused rather than sent to the fallback.
  dtls listeners do not check the version.
- **Cryptographically random seeds**: the per-IP hashes (rate limiter,
  connection counts, DNS client tracking, backend affinity) and the UDP
  session table are keyed with an arc4random seed, backend affinity
  with one of its own; a full chain of the rate limiter forgets its
  least recently seen source, one of the connection counts refuses new
  clients, and sources first seen in a datagram may fill only half of a
  chain in either, so that forged ones cannot crowd out TCP clients.
  Request IDs between the main loop and the resolver come from
  arc4random as well.
- **Bounded parsers**: TLS rejects SSL 2.0/3.0 ClientHellos and NUL
  bytes in server names; HTTP caps headers (default 100); TLS extension
  count is capped at 64 on every code path; the HTTP/2 HPACK table
  is bounded (64 KiB) and freed after each parse, and a request header
  block that is larger, or whose fields decode to more, is routed on the
  fields that fit in the first 64 KiB. A server name, `:authority`,
  XMPP `to` or Minecraft address ending in white space is refused rather
  than trimmed, so that sniproxy routes on the name the backend gets; an
  HTTP/1 `Host` header may still end in spaces and tabs, as HTTP allows.
  An HTTP/1 request with a second `Host` header is invalid. So is one
  with white space between `Host` and the colon or ahead of the first
  header, with a carriage return within a line, with a line that has no
  colon and does not continue the one before, or with a `Host` header
  continued on the next line, as some servers would find another host
  there. An HTTP/2 request whose `:authority` and `host` differ is
  invalid as well.
- **Regex DoS mitigation**: PCRE2 match limits scale with the lengths
  of the hostname and of the pattern, so a crafted SNI cannot trigger
  catastrophic backtracking while large alternations still match, also
  those behind a `.*`, which cost the most. A hostname that runs into
  the limit is refused rather than tried against the next entries or
  sent to the fallback. The JIT of PCRE2 does not count the alternatives
  it tries, so with it a pattern that can match the same text in many
  ways and also holds a group of hundreds of alternatives can still take
  seconds to refuse a hostname. PCRE2 counts anew for each place in the hostname
  it tries: begin a pattern that starts with a repeated or optional group
  with `^`, as in `^(.*\\.)?example\\.com$`. Without it a long hostname
  takes a hundred times longer, and a few clients can keep the processor
  busy.
- **DTLS amplification defense**: a new UDP session is held until a
  second datagram arrives from the same source address and port within
  30 seconds, and nothing is sent to the client or a backend before that.
  Real DTLS clients retransmit by design (RFC 6347 section 4.2.4), so a
  single spoofed packet never reaches a backend, and the second datagram
  must repeat the ClientHello of the first, with the same random, or
  carry none when the first did. One with another ClientHello, forged or
  from a client that starts over, is held in place of the first, so it
  too has to be repeated before it chooses where a session goes; any
  other is dropped. No HelloVerifyRequest is sent, so an
  attacker who sends two matching spoofed packets does get through; from
  there it is the backend's own DTLS cookie exchange that limits
  amplification.
  A session ends after 30 seconds without a datagram from its client,
  whatever its backend sends, and an ICMP error about its backend, which
  anyone can forge, does not end it: a session keeps the backend address
  it started with as long as its client sends, even once that backend no
  longer answers. This includes a client that starts over from the same
  port with a ClientHello for another host: its session has to end first.
  A DTLS record other than an epoch 0 handshake, as a
  client sends after such a pause, opens no session and is not sent to
  the fallback, where the client's next ClientHello would follow it; it
  does not count against the per-IP session rate either, so such a
  client does not keep others behind its address from opening sessions.
  This holds when the fallback is the DTLS server too: a client whose
  session ended, after a pause or a change of address, has to handshake
  again, even with a connection ID (RFC 9146). Other UDP traffic, such as STUN, OpenVPN
  or NTP, still goes to the fallback, and so do DTLS 1.3 records after
  the handshake, whose header cannot be told apart from theirs.
- **Privilege separation**: the privileged binder, the log writer
  and the resolver are each their own process, communicating over
  encrypted Unix sockets with framed, length-checked messages. What a
  connection buffer passed on is zeroed as it goes, and one restarted
  at run time, forked from the main process, first zeroes the copy it
  gets of what connections still have buffered.
- **Strict config and pidfile checks**: config files must be owned by
  the user that reads them or by root: root for a start as root, root or
  the configured user for a reload after the privilege drop, and root or
  the user sniproxy is started as when that is not root. They must not
  be accessible to group or others (`-g` allows group read only, `-i`
  any read of a file no one may write, as on the Nix store, and a build
  with `--enable-world-readable-config` any read); the
  `pidfile` and log file paths must be absolute, with no `..`
  component; resolver search domains
  are treated as literal suffixes, not re-parsed by the system resolver.
  Pidfiles refuse to be written over stale sockets, FIFOs or symlinks,
  and log files must be regular files with a single link: a symlink,
  FIFO or hard link at a log path is refused rather than opened as root,
  and so is a symlink among its directories that root does not own. One
  in a directory that others than root may write to is followed on Linux
  only, and not when it has a second name. On
  a root start an existing log file in a directory that others than root
  may write to must already belong to the user sniproxy runs as, so that
  a link to a file of root's, put there and removed again around the
  single-link check, is not handed over. A root start also refuses a
  pidfile or a Unix socket listener whose path leads through a
  directory, above the one holding it, that others than root may write
  to, through its group too, or through a symlink root does not own: root creates and removes
  these by path, which such a user could make lead to any directory.
- **Privilege drop verification**: startup aborts if the real or
  effective user or group ID is still 0 after `setuid()`. On Linux the
  main process keeps CAP_NET_RAW, and only when a listener uses
  `source client`, whether it was started as root or with capabilities
  given to its file or inherited as ambient ones; the seccomp filter
  keeps it from using it for raw or packet sockets, or to give a socket
  a firewall mark or a priority above 6 with setsockopt(), except on
  i386, s390x, ppc64le and other systems where socket() and setsockopt()
  can go through socketcall(2). It can still make a socket transparent,
  which is what `source client` needs it for, and a compromised main
  process could still give its sockets the IPv4 options that need the
  capability, IPv6 hop-by-hop and destination
  options, and the datagrams it sends a firewall mark or any priority in
  the control messages of sendmsg(), which a filter cannot read. The
  binder keeps CAP_NET_BIND_SERVICE, and CAP_DAC_OVERRIDE with a Unix
  socket listener under `/run` or `/var/run`, however sniproxy came by
  them; the logger and resolver keep none.
- **OpenBSD sandboxing**: every process runs under pledge(2), and the
  main loop and the logger narrow their promises again once startup is
  done. unveil(2) limits the main loop, and the binder and resolver it
  forks afterwards, to the paths they need, which include
  `/etc/resolv.conf` and `/etc/hosts`, read only, for the resolver, the
  log files, the pidfile and listening, backend and fallback Unix
  socket paths themselves rather than their directories, and the
  connection dump directory, made at startup for the user sniproxy
  runs as. That
  view is fixed at startup, so a Unix socket path that a reload names
  outside it only works after a restart, and a reload cannot follow a
  configuration file symlink repointed to a file outside it. The
  logger is forked before that and unveils only its own log files just
  before it drops privileges, so a log file first named by a reload is
  only opened after a restart, and its lines are lost until then. A logger restarted by the health check
  runs within the main loop's view and promises instead. pledge(2)
  cannot let the resolver connect to its nameservers without letting it
  bind and accept as well, so a compromised resolver could take the
  clients of a listener that belongs to the same user, as one bound
  after the privilege drop does.
- **FreeBSD sandboxing**: the logger enters Capsicum capability mode
  with its log directories pre-opened for `openat()`. The main process
  and the resolver stay out of it, since capability mode forbids
  connect(2) and they must reach backends and nameservers; the rights on
  their IPC descriptors are limited with cap_rights_limit(2) instead.
  The binder, which binds by path, runs without Capsicum, and only the
  main process's end of its IPC socket is limited.
  `SNIPROXY_DISABLE_CAPSICUM=1` turns Capsicum off for debugging.
  The logger cannot connect to syslog again from there: restart sniproxy
  after syslogd has been restarted, or its syslog lines are lost.
- **Linux sandboxing**: seccomp BPF filters per process type, when
  built with libseccomp (configure uses it if it finds it, and the build
  has no seccomp otherwise, with a warning; `--enable-seccomp` makes a
  missing libseccomp an error, and `--disable-seccomp` leaves it out).
  The filters cover 32-bit systems (i386, armhf) as well, whose libc
  calls variants such as mmap2 and fcntl64, and refuse the TIOCSTI and
  TIOCLINUX ioctls, so that a process
  started with `-f` cannot push input into the operator's terminal. The main process may
  fork but not create namespaces, and opens no netlink socket, so that
  a compromised process cannot reach kernel interfaces such as
  nf_tables from a user namespace of its own. In it and in the resolver
  a NETLINK_ROUTE socket, which libc may ask for on its own, fails, and
  any other netlink socket kills the process. IP sockets are limited to
  TCP and UDP, so that SCTP, L2TP and the like are neither loaded nor
  reached. Where socket(2) can go through socketcall(2), as on i386,
  s390x and ppc64le, any socket stays allowed. Only the main
  process may listen and accept, and only it and the binder may bind:
  the helpers run as the same user, and could otherwise join a
  `reuseport` listener and take its clients. For the same reason the
  resolver may not set SO_REUSEPORT or SO_REUSEADDR, with which a socket
  that sends before it is bound can be given the port of such a
  listener, except where setsockopt() can go through socketcall(2). No
  helper may send another process a signal, nor have the kernel do so by
  making it the owner of a descriptor. Nor may the binder make a socket
  blocking: the main process shares that flag for the listening sockets
  it was given, and would wait in accept(). The binder may only
  receive and send with sendmsg() on its IPC socket, descriptor 0, which
  it may neither close nor replace, and read nothing, so that a socket
  it binds to a `reuseport` dtls listener's address does not simply
  give it that listener's datagrams, except where recvmsg() can go
  through socketcall(2). The listener loses what goes to such a socket
  all the same: a compromised binder can keep most clients of a
  `reuseport` dtls listener, or of one it bound itself for a reload,
  from being served. The filter cannot prevent that, as the binder has
  to set SO_REUSEPORT and to bind. A dtls listener the main process
  bound without `reuseport` is out of its reach, and so are TCP
  listeners, as the binder may not listen.
  `SNIPROXY_DISABLE_SECCOMP=1` turns it off for debugging. A helper
  killed by its filter, or on OpenBSD by a pledge violation, is logged
  by the main process as "process N was killed by signal S" before it
  is restarted. In daemon mode the first logger, forked before sniproxy
  detaches, is not a child of the main process: its death is not logged.
  A logger that a log line finds gone is restarted a second later,
  logging that it was lost, with a delay that doubles up to 30 seconds
  while its replacements are lost too; when nothing is logged the
  health check restarts it within 30 seconds, logging that it could not
  be pinged. The main process writes the log files itself in the
  meantime, unless the logger stopped answering, as when the file system
  of a log file hangs: the lines are then dropped, and counted, until that
  logger is gone and another one runs, and a reload reopens the log files
  only once that one answers. Before the hang is noticed, within a minute, a
  reload waits for the file system. A line is also dropped, and counted,
  when the logger does not keep up or the kernel has no memory to pass it
  on, and on Linux when there is no logger and the syslog daemon has stopped
  reading. Lines that a log file has no room for are counted too, and the count
  is written to that file once it has room again, unless the logger or
  sniproxy ends before. Lines the lost logger
  had been sent but not written yet are lost without being counted.
  Every process
  is also made non-dumpable, so that another process of the same user,
  a compromised helper included, cannot read or write its memory through
  `/proc`; as a consequence no core file is written.
- **macOS has no sandbox**: `sandbox_init(3)` and its named profiles
  are deprecated, and a process opting into one is killed outright when
  built against the macOS 27.0 SDK or later, so adopting them would buy a
  hard failure rather than protection. Apple's replacement, App Sandbox,
  is built around entitlements and a per-application container and does
  not fit a daemon that binds a privileged port and writes system logs.
  Everything that does not need kernel support still applies: privilege
  separation, the privilege drop, encrypted IPC and the resource limits.
- **Continuous fuzzing**: protocol fuzzers under `tests/fuzz/` run in
  CI and on a dedicated continuous-fuzzing job. The job only files an
  issue when a real crash/leak/timeout artifact is produced (build
  errors are not treated as false-positive crashes).

Run the regression suite with:

```sh
make check
```

One of its tests sends odd HTTP requests through sniproxy and checks that
the server finds the same host in them, with Perl's HTTP::Daemon, python3,
node and php, or those of them that are installed.

ASan, MSan, UBSan and a combined ASan+UBSan build all run on every push
and pull request via the
[Sanitizers](https://github.com/renaudallard/sniproxy/actions/workflows/sanitizers.yml)
workflow. TSan is available locally through a configure flag (see
[SANITIZERS.md](SANITIZERS.md)).

## DNS resolution

Hostnames in table entries and fallbacks, and the name a client asked
for when it matches a wildcard backend, are resolved by a dedicated
`sniproxy-resolver` child built on [c-ares](https://c-ares.org).
That gives:

- **Process isolation** for DNS code paths
- **Configurable nameservers and search domains** independent of the
  system resolver; the search domains are never appended to a name a
  client asks a `*` entry for
- **IPv4/IPv6 preference modes** for mixed-stack deployments
- **Concurrency caps**, globally and per client, to bound resolver memory
- **No answer cache by default**: c-ares 1.31 and later cache every
  answer for up to an hour with no limit on entries, so through a '*'
  entry each name a client sends would stay in memory. `cache_ttl`
  turns the cache back on for at most that many seconds (c-ares 1.23
  or later)
- **Burst tolerance**: when many new names arrive faster than the
  resolver process reads them, the lookups wait in order for room on
  the channel to it instead of failing with a 503

A query is sent up to five times to each server, waiting at most 2
seconds for the first answer and 3 for the later ones, so one that always
needs longer than that cannot be used over UDP. Built with c-ares older
than 1.22 it is sent up to three times, waiting 2, 4 and 8 seconds, or
once, waiting 5 seconds, over DNS over TLS. Answers too long for UDP are
asked for over TCP; a connection on which nothing comes back for 5 seconds
is closed, and its lookups are sent again on a new one. With c-ares older
than 1.22 a lookup is sent only once over a connection, and fails after 2
seconds with a single name server. The `timeout` and
`attempts` options of `/etc/resolv.conf` are not used.

sniproxy does not validate DNSSEC itself. `dnssec_validation relaxed`
(the default) only turns on EDNS0 in c-ares, and `off` leaves c-ares at
its defaults. Nothing checks the AD flag, since c-ares cannot report
it, so `strict` is accepted for existing configurations but treated
as `relaxed`, with a warning when the configuration is read.

For production, run a local validating resolver (Unbound, dnsmasq) and
point sniproxy at it. That is what provides DNSSEC protection, and it
also reduces spoofing exposure and upstream query volume. With c-ares
1.20 or later each query sent over UDP has a socket, and so a source
port, of its own, which a forged reply has to guess as well as the
query ID; older versions reuse one socket for all of them. A lookup
then takes up to two descriptors of the resolver process, one for each
address family. On Linux that process may have 1024 fewer open than `-n`
allows, when that is 4096 or more.

## Performance

- **Event-driven I/O** via libev; thousands of concurrent connections per
  process.
- **Per-connection buffers**: each connection starts with a 16 KiB
  client buffer and a 32 KiB server buffer, which grow on demand up to
  the configured caps. Idle buffers shrink back, the client one down to
  8 KiB and the server one to its initial 32 KiB.
- **Memory-pressure trimming**: a global soft limit of 64 MiB drives an
  aggressive shrink pass against idle buffers before total RAM balloons.
  Once buffers take 64 MiB more than the smallest ones all connections
  need, about 40 KiB each, server buffers stop growing and client buffers
  grow to 64 KiB at most, so a larger request goes to the fallback or is
  refused until the pressure is gone.
- **TCP_NODELAY** on both sides to avoid Nagle coalescing delays.
- **Listen queue**: as many new connections wait to be accepted as the
  system allows: `net.core.somaxconn` on Linux, `kern.somaxconn` on
  OpenBSD and `kern.ipc.soacceptqueue` on FreeBSD. The BSDs start with
  128, which a burst of clients can exceed.
- **SO_SPLICE zero-copy on OpenBSD**: once the handshake is parsed the
  kernel splices client and server sockets directly; user-space buffers
  shrink to 4 KiB and the idle timer polls the kernel byte counters of
  both directions before closing a quiet connection.
- **JIT regex**: PCRE2 JIT compilation is used where available. The
  packaged systemd unit forbids writable executable memory
  (`MemoryDenyWriteExecute`), so patterns are matched by the PCRE2
  interpreter there.
- **HPACK ring buffer**: HTTP/2 dynamic table inserts are O(1).
- **SO_REUSEPORT**: run several sniproxy instances on the same port;
  on Linux 3.9+ the kernel spreads new connections across them. Linux
  only lets sockets share a port when the same user created them, so
  sniproxy creates its listeners there as the user it runs as, even when
  started as root: instances sharing a port must run as the same user.
  On the BSDs and macOS the listeners of a start as root are root's, and
  a reload, which is not, cannot add one on a port such an instance has.
  An instance that starts or stops breaks DTLS sessions of the others,
  whose clients have to handshake again.
- **Hot reload**: SIGHUP updates routing tables in place; connections
  that are already routed keep their backend. Only the DTLS sessions of a
  listener that is removed, or whose address is changed, end.

## Troubleshooting

**"Address already in use" on start**

A previous instance or another service is bound to the listener address.
Inspect with `ss -tlnp` or `netstat -tlnp`. For multi-worker setups, set
`reuseport yes` on the listener. When the configuration has an `error_log`
that names a file or syslog, the reason is only there, also with `-f`.

**In a container it ends without a word, or its messages are nowhere**

Most containers have no syslog daemon, and a log file may not be a symbolic
link, as `/dev/stdout` is. Run `sniproxy -f` without an `error_log` block:
its messages then go to standard error, which the engine collects. An access
log needs a file, on a volume for instance. Started as root without the usual
capabilities (`--cap-drop ALL`), sniproxy needs `NET_BIND_SERVICE`, `SETUID`
and `SETGID`, and `CHOWN` and `DAC_OVERRIDE` for log files. Where the kernel has no IPv6, write
`listen 0.0.0.0 80` in place of `listen 80`.

**Clients behind one address are refused now and then**

Each address may open 30 connections a second by default. The error log
then has the notice `Per-IP connection rate (30 a second) exceeded`, at
most once a second. Raise `per_ip_connection_rate` when many users share
an address.

**Connections are not routed (or hit the fallback)**

- Confirm the listener references the right `table <name>`.
- Verify the pattern is a valid regex when it contains metacharacters
  (`.*\\.example\\.com$`, not `*.example.com`). The config parser
  consumes one backslash, so a backslash meant for the regex must be
  doubled; `sniproxy -t` prints each pattern as it will be compiled.
  Bare hostnames match exactly, regexes are not anchored.
- An IPv6 address in an HTTP Host header is looked up with its
  brackets: match it with `^\\[2001:db8::1\\]$`, since a bare
  `2001:db8::1` never matches and `[2001:db8::1]` is a character class.
- Check the error log: on a TCP listener a request without a hostname,
  or one that fails to parse, is logged as a warning with the client
  address. A dtls listener logs no warning for them, since the source of
  a datagram may be forged: the parse failure is a debug line, and a
  session no fallback takes is ended with the notice "UDP: no backend".

**DNS is not working**

- Check that the resolver process is alive: on Linux `pgrep -l sniproxy`
  lists every sniproxy process by name, truncated to 15 characters, so
  it shows up there as `sniproxy-resolv`. On OpenBSD and FreeBSD, where
  they are all named `sniproxy`, `pgrep -lf sniproxy-resolver` finds it. On
  macOS the processes cannot be told apart by name; the next step shows
  whether the resolver answers.
- Run in the foreground with `-d` (see Debug mode below) to trace each
  lookup.
- Verify the `resolver { nameserver ... }` config and network
  reachability.

**Memory keeps climbing**

- Look for connections stuck in DNS resolution with a flaky upstream;
  lower `max_concurrent_queries` and `max_concurrent_queries_per_client`.
- Lower `connection_buffer_limit` or `server_buffer_limit`: a connection
  whose client reads slower than its backend sends can buffer up to that
  much, although buffers stop growing once all connections together use
  64 MiB more than their smallest buffers, client ones at 64 KiB.
- With glibc, and on FreeBSD, the resident size stays at what the busiest
  moment needed: the C library keeps the freed memory for the next one.

**Permission errors on start**

- The configured `user`/`group` must exist.
- The config file must be owned by root, or by the user sniproxy is
  started as when that is not root, and grant no permission to group
  or others; `-g` allows group read, and `-i` allows a file that no one
  may write, such as a 0444 file in the Nix store, to be read by anyone,
  as does a build with `--enable-world-readable-config` for any file.
- Log files are created at startup, before privileges are dropped, and
  handed over to that user, which may append to them but not read them:
  they lose their owner's read permission, and files created later have
  mode 0200. Nor can a process running as that user give the permission
  back: on Linux the main and logger filters then refuse an `fchmod()`
  with the owner's read bit, and on OpenBSD neither process keeps the
  `fattr` promise, so log rotation has to create the new file there with
  mode 0200 or 0240, or the log gets a warning. Read them as root, or
  give them the group that is to read them and mode 0240: a start keeps
  the group of a file that user already owns. If logs are rotated by
  renaming them,
  the log directory must be writable by that user so SIGHUP can create the
  new file. A log path that is a symlink, a FIFO or a file with more than
  one hard link is refused ("Too many links" for the latter), and on a
  root start so is one with a symlink among its directories that root
  does not own, or does not follow for the directory it is in, or an
  existing file that user does not own in a directory
  others than root may write to. The files go to that user as soon as that
  is checked, so a start that fails later leaves none of root's behind,
  and `-t` run as root hands them over too. Where any user may hard link
  another's files, as on the BSDs, keep the log directory writable only by
  root and that user: a third user who may write to it can link one of
  that user's files at the log path for the moment of the checks, and have
  the log written to that file.
- On OpenBSD, the directories holding the log files and the pidfile
  must already exist before launch, because unveil cannot reveal what is
  not there. The files themselves may be missing. So may the directory of
  a Unix socket backend, with a warning, but that backend then answers
  only after a restart.

**HTTP/2 connection coalescing routes to the wrong backend**

HTTP/2 clients (browsers) will reuse a single TLS connection for any
second hostname when (1) the two names resolve to the same IP and (2)
the server certificate is valid for both (typical wildcard cert
`*.example.com`). Since every name proxied by sniproxy resolves to the
sniproxy IP, condition (1) is always satisfied. If the backend serves a
shared cert, the browser will multiplex requests for different names
over one connection, and sniproxy routes once per TCP connection from
the SNI and cannot see the encrypted HTTP/2 frames, so subsequent
requests are sent to the wrong backend.

Symptoms: 404s, CORS failures, "Access denied" responses, or content
from the wrong site. Restarting the browser clears it temporarily.

Workarounds (in order of cleanness):

1. **Per-domain certificates** on the backends instead of wildcards
   (Let's Encrypt makes this trivial). This is the most effective fix.
2. **Backends return HTTP 421 (Misdirected Request)** for hostnames they
   do not serve. RFC 9110 allows a client that gets a 421 to retry the
   request on another connection.
3. **Separate IPs per backend** so the browser's IP-match check fails
   (IPv6 makes this easy).
4. **Disable HTTP/2 on backends** by stripping `h2` from ALPN. Loses
   HTTP/2 performance but eliminates coalescing.

For third-party services where you control neither the cert nor the
backend (CDNs, hosted SaaS), there is no in-proxy workaround; use a
TLS-terminating reverse proxy for those names.

**A table limits which backends a client reaches, not which hosts**

sniproxy routes a connection on the hostname of its first request and
then passes the rest on untouched. Later requests on the same
connection, whether HTTP/1 keep-alive or pipelined requests, other
HTTP/2 streams or an h2c upgrade, reach the same backend whatever host
they name, and over TLS sniproxy cannot see them at all. A client can
therefore reach every virtual host of a backend the table sends it to,
including hosts the table does not route: a backend that serves such
hosts must refuse them itself, for instance with HTTP 421 (Misdirected
Request), whatever server name the connection has. Comparing the host
with that name is not enough: a TLS 1.3 client can be asked for a second
ClientHello and name another host in it, which sniproxy does not look at
and which some TLS libraries, OpenSSL and GnuTLS among them, then use.

A proxy in front of an `http` listener does the same without any ill will
when it shares its connections to sniproxy between hosts: a request then
goes to the backend of the host that opened the connection. In HAProxy use
`option http-server-close`, and in nginx a `proxy_pass` to the address of
sniproxy rather than to an `upstream` block, which keeps connections by
default since 1.29.7.

### Debug mode

```sh
sniproxy -f -g -d -c /etc/sniproxy.conf
```

`-f` keeps the process in the foreground; `-d` turns on verbose resolver
tracing, logged at notice priority, so an error log set to warning or
stricter drops it. The resolver process writes it to stderr, or with an
`error_log` block hands its messages to the main process, which writes
them there after `resolver:`. The main process writes at most 100 such
messages a second, those of the binder and the resolver together, and logs
how many it dropped; the resolver itself hands over no more than 200 a
second.

## How it compares

All five of these can route a connection by the name the client asked
for without decrypting it. They differ in what else they are, and in
what they bring to that job.

| | sniproxy (this fork) | sniproxy (upstream) | HAProxy | nginx `stream` | Envoy |
| --- | --- | --- | --- | --- | --- |
| Routes by name, no decryption | yes | yes | yes (`req.ssl_sni`, `mode tcp`) | yes (`ssl_preread`) | yes (TLS inspector) |
| Protocols routed by name | TLS, HTTP/1, HTTP/2, XMPP, Minecraft, DTLS | TLS, HTTP | TLS, HTTP | TLS (SNI, ALPN) | TLS, HTTP |
| Name-based UDP / DTLS | yes, with a source address check | no | no | no, `ssl_preread` is TCP only | no |
| Process model | 4 processes, separate privileges | 2 processes (main + privileged binder) | single process, threaded (optional master) | master + workers | single process, threaded |
| Sandbox shipped with it | pledge/unveil, Capsicum, seccomp | privilege drop | chroot, privilege drop | privilege drop (`user`) | left to the deployment |
| Encrypted IPC between its own processes | ChaCha20-Poly1305 | no | no | no | n/a |
| What else it is | an SNI router | an SNI router | a full L4/L7 load balancer | a web server and L4 proxy | a full service proxy |

The table covers the name-routing path only. HAProxy, nginx and Envoy
are general-purpose proxies with far larger feature sets, and on a host
where you already run one of them, adding sniproxy buys you little. It
earns its own process when you want name-based routing on its own, with
a small attack surface, on a machine that terminates no TLS at all.

Third-party cells come from each project's own documentation or source
code:
[ssl_preread](https://nginx.org/en/docs/stream/ngx_stream_ssl_preread_module.html),
[HAProxy configuration manual](https://docs.haproxy.org/3.0/configuration.html),
[HAProxy management guide](https://docs.haproxy.org/3.0/management.html),
[Envoy TLS inspector](https://www.envoyproxy.io/docs/envoy/latest/configuration/listeners/listener_filters/tls_inspector),
[Envoy UDP proxy](https://www.envoyproxy.io/docs/envoy/latest/configuration/listeners/udp_filters/udp_proxy),
[upstream sniproxy](https://github.com/dlundquist/sniproxy).

## Project status

SNIProxy is actively maintained with a focus on security, stability and
standards compliance. Recent releases have mostly carried fixes from
repeated audits of the whole source tree, in the resolver and
DNS-over-TLS, configuration handling, the per-IP limits and logging,
along with sandboxing fixes for OpenBSD, FreeBSD and Linux.

Common deployments:

- Name-based HTTPS virtual hosting without TLS termination
- TLS / SSL load balancing by SNI across backend pools
- Multi-tenant hosting (multiple domains, distinct backend
  infrastructure, single public IP)
- CDN origin selection by hostname
- XMPP federation routing with STARTTLS passthrough
- Multi-server Minecraft Java Edition hosting behind one IP and port
- DTLS routing by hostname, without decryption, for clients that send
  SNI, such as CoAP over DTLS (WebRTC and OpenConnect clients send none,
  so they can only be sent to the fallback)
- Local development HTTPS routing
- Lightweight SNI routing on IoT and embedded systems

## Contributing

Contributions are welcome. Areas of particular interest:

- Additional protocol parsers
- Performance work
- Additional fuzz harnesses or sanitizer coverage
- Documentation
- Bug reports with reproducers

Please build with the sanitizers and run `make check` locally before
opening a pull request, as [SANITIZERS.md](SANITIZERS.md) shows. The ASan, MSan, UBSan and Valgrind workflows
run automatically on every push and pull request.

## Resources

- **Source**: https://github.com/renaudallard/sniproxy
- **Architecture**: [ARCHITECTURE.md](ARCHITECTURE.md)
- **Sanitizers**: [SANITIZERS.md](SANITIZERS.md)
- **Issues**: GitHub Issues
- **License**: BSD 2-Clause, see [COPYING](COPYING); the HTTP/2
  Huffman code is under the MIT license, see
  [COPYING.huffman](COPYING.huffman)
- **Donate**: [PayPal](https://www.paypal.me/RenaudAllard)

## Credits

Current maintainer: **Renaud Allard** &lt;renaud@allard.it&gt;

Original author: **Dustin Lundquist** &lt;dustin@null-ptr.net&gt;

Contributors: Chris Lundquist, Igor Novgorodov, Nikos Mavrogiannopoulos,
Vit Herman, Remi Gacogne, Pieter Lexis, Oldrich Jedlicka, Nick Kugaevsky,
Manuel Kasper, Lars Reemts, Bearnard Hibbins, Robin Balyan, Andrej Manduch,
Andreas Loibl, Aaron Schrab, Zhang Sen, Udit Raikwar, Thomas Nordquist,
Theophile Helleboid, Sebastian Wiedenroth, RickieL, Pierre-Olivier Mercier,
Peter van Dijk, Naveen Nathan, Marc Haber, Kirill Ponomarev, John Wang,
imlonghao, Christopher Galtenberg, Bram Gotink, Arni Birgisson.

Built on:

- [libev](http://software.schmorp.de/pkg/libev.html): event loop
- [PCRE2](https://www.pcre.org/): regular expressions
- [c-ares](https://c-ares.org): asynchronous DNS
- [OpenSSL](https://www.openssl.org/) or [LibreSSL](https://www.libressl.org/):
  IPC encryption and DNS-over-TLS
- [libseccomp](https://github.com/seccomp/libseccomp): seccomp filters
  on Linux
- [libbsd](https://libbsd.freedesktop.org/): `arc4random` and `strlcpy`
  where libc lacks them

All production testing is performed on OpenBSD. Patches and bug reports
for other platforms are welcome.

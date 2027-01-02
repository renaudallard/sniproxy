# SNIProxy Architecture

## Overview

SNIProxy is a transparent proxy that routes TCP and UDP connections based on
hostname extraction from protocol headers: TLS SNI, DTLS SNI, HTTP Host,
HTTP/2 :authority, XMPP stream `to`, and Minecraft handshake server address.
It operates at Layer 4 (transport) while inspecting Layer 7 (application)
protocol headers to make routing decisions.

## Component Diagram

          +---------------+
          |Config:        |
          |  config_file  |
          |  username     |
          |  group        |
          |  pidfile      |
          |  resolver     |
          |  access_log   |
          +---------------+
            |          \----------\
            v                     |
    +-----------+                 v
    |Listener:  |+            +-------+             +------------+
    |  socket   ||            |Table: |+            |Backend:    |+
    |  protocol ||--has one-->|  name ||--has many->|  pattern*  ||+
    |  address  ||            +-------+|            |  address   |||
    |  fallback ||             +-------+            |  port      |||
    |  source   ||                                  +------------+||
    +-----------+|                                   +------------+|
     +-----------+                                    +------------+
        ^                                                 ^
        |             +-------------+                     |
        |             |Connection:  |+                    |
        \-references--|  state      ||+                   |
                      |  listener   |||                   |
                      |  hostname   |||                   |
                      |  client     |||                   |
                      |    socket   |||                   |
                      |    buffer   |||                   |
                      |  server     |||--selected from----/
                      |    socket   |||
                      |    buffer   |||
                      |  query      |||
                      +-------------+||
                       +-------------+|
                        +-------------+
                              |
                              v
                        +----------+
                        |Resolver: |
                        |  mode    |
                        |  queries |
                        +----------+

## Core Components

### Config

The Config structure holds global configuration and references to all listeners
and tables.

**Configuration fields:**
- `filename`: Path to configuration file
- `user`, `group`: User/group to drop privileges to
- `pidfile`: PID file path
- `resolver`: DNS resolver configuration
  - `nameservers`: List of DNS servers
  - `search`: DNS search domains
  - `mode`: IPv4/IPv6 preference (default, IPv4-only, IPv6-only, IPv4-first, IPv6-first)
  - `max_concurrent_queries`: Limit for concurrent DNS queries (default 512)
- `access_log`: Global access logger
- `listeners`: List of all configured listeners
- `tables`: List of all routing tables

**Runtime behavior:**
- Configuration can be reloaded without dropping connections
- Uses reference counting for safe config updates

### Listener

Listeners are listening service ports that accept incoming client connections.
Each listener operates independently with its own event loop watchers.

**Configuration fields:**
- `address`: Listening address and port
- `protocol`: Protocol parser (TLS, DTLS, HTTP, XMPP, Minecraft); the HTTP
  parser also recognises HTTP/2 prior-knowledge requests by their preface
- `table_name`: Name of routing table to use
- `fallback_address`: Default backend when no match found
- `source_address`: Source address for outbound connections
- `access_log`: Per-listener access log (overrides global)
- `log_bad_requests`: Whether to add a debug line with the size and parser
  result, not the contents, of requests the parser rejects; incomplete,
  oversized and hostname-less requests only get their usual warning
- `reuseport`: Enable SO_REUSEPORT for parallel accept
- `transparent_proxy`: Enable IP_TRANSPARENT for source IP preservation
- `ipv6_v6only`: Enable IPV6_V6ONLY socket option
- `fallback_use_proxy_header`: Send PROXY protocol header to fallback

**Runtime fields:**
- `reference_count`: For safe removal during reload
- `watcher`: the event loop's watcher for accept events
- `backoff_timer`: Pauses accepting when the process runs out of file
  descriptors (EMFILE or ENFILE), for 2 seconds doubling up to 60
- `table`: Resolved pointer to routing table

**Operations:**
- Accepts incoming connections
- Extracts hostname from protocol headers
- Looks up backend in routing table
- Creates connection object for proxying

### Table

Tables contain routing rules that map hostnames to backend addresses.

**Configuration fields:**
- `name`: Unique table identifier
- `backend_affinity`: Choose among several resolved addresses by client
  address instead of at random

**Runtime fields:**
- `reference_count`: For safe updates during reload
- `backends`: Ordered list of backend patterns

**Lookup behavior:**
- Backends are evaluated in order
- First matching pattern wins
- Literal hostnames are compared as they are, other patterns are PCRE2
  regular expressions
- Regex match limits scale with hostname and pattern length to prevent ReDoS

### Backend

Backends represent destination servers with pattern-based routing rules.

**Configuration fields:**
- `pattern`: Hostname pattern (literal or regex)
- `address`: Backend server address (hostname or IP:port)
- `use_proxy_header`: Send a PROXY protocol v1 or v2 header to this backend

**Runtime fields:**
- `literal`, `literal_len`: A literal hostname in lower case and without
  trailing dots, as the parsers give the names they look up
- `pattern_re`: Any other pattern as a compiled PCRE2 regex, case
  insensitive, and JIT compiled when possible
- `pattern_match_data`: PCRE2 match data structure

**Pattern matching:**
- Literal hostnames (no metacharacter other than '.'): compared byte by
  byte, so they only match that hostname
- Other patterns: compiled as they are, as unanchored PCRE2 regular
  expressions rather than glob wildcards
- All patterns match case insensitively
- Security: Regex match limits bound the work at each place in the hostname
  a pattern is tried at; one that starts with a repeated group needs a `^`
- NUL bytes in patterns are rejected

### Connection

Connections represent active proxied sessions between client and server.

**State machine:**
```
NEW -> ACCEPTED -> PARSED -+-> RESOLVING -> RESOLVED -> CONNECTED
                           |                   ^            |
                           +-------------------+            v
                             IP address backend      SERVER_CLOSED or
                             or fallback              CLIENT_CLOSED
                                                            |
                                                            v
                                                         CLOSED
```

A backend or fallback given as a hostname goes through RESOLVING, an IP
address or unix socket straight to RESOLVED. Before CONNECTED a connection
can be aborted (unparsable request without a fallback, failed lookup,
backend refused by `backend_acl`): the protocol's abort message is queued
for the client and it enters SERVER_CLOSED. So is a backend that fails
before it has sent anything or ended its data, such as one refusing the
connection. An HTTP client may still be sending its body then: sniproxy
ends its own side after the message and drops what comes for at most 2
seconds, as closing the socket would reset the connection, which can lose
the message. One that fails after answering, or after ending its data,
sets `reset_client`: the client is reset once the data it sent has been
written to the client's socket, so that it can tell the answer was cut
short. So is one whose connection reaches `idle_timeout` with part of the
answer still in the server buffer. On OpenBSD a spliced connection whose
backend fails goes back to user space for this: what the backend sent that
the kernel had not moved on yet is read from its socket first.

A peer that shuts down its sending side (a FIN) does not close the
connection: the flags `client_eof` or `server_eof` record it and its
socket is no longer read, but it stays open for the other direction.
Once everything that peer sent has gone out, sniproxy shuts down its
own sending side towards the other peer (`server_shut`, `client_shut`),
and the connection closes when both directions have ended. A client
that ends its data before CONNECTED still has its request routed; one
whose request is incomplete at that point gets the abort message, and
one that sent nothing is closed. On OpenBSD the end of one spliced
direction ends only that splice, and sniproxy passes the FIN on itself,
as the kernel does not.

**States:**
- `NEW`: Before successful accept
- `ACCEPTED`: Client connection established
- `PARSED`: Hostname extracted from protocol headers
- `RESOLVING`: DNS lookup in progress (if backend is hostname)
- `RESOLVED`: Backend address obtained
- `CONNECTED`: Bidirectional proxy active; the SIGUSR1 dump says
  CONNECTING until the backend has accepted the connection
- `SERVER_CLOSED`: Server socket closed after an error or abort,
  draining server-to-client buffer
- `CLIENT_CLOSED`: Client socket closed after an error, draining
  client-to-server buffer
- `CLOSED`: Both sockets closed, connection can be freed

**Fields:**
- `client`: Client socket, buffer, and address info
- `server`: Server socket, buffer, and address info
- `listener`: Reference to parent listener
- `hostname`: Extracted hostname from protocol headers (with length)
- `query_handle`: DNS resolution handle (if needed)
- `idle_timer`: Connection timeout watcher
- `idle_timeout`: The `idle_timeout` in force when the connection was
  accepted, so a reload leaves existing connections alone
- `established_timestamp`: For the duration in the access log, from accept
  to close on the monotonic clock
- `use_proxy_header`: Whether to send PROXY header to backend
- **Memory tracking (0.9.0)**: Connections participate in global memory accounting,
  tracking both connection structure size and associated buffer memory for
  operational visibility

**Client and Server sub-structures:**
- `addr`, and `local_addr` of the client: Socket addresses
- `addr_len`, and `local_addr_len` of the client: Address lengths
- `watcher`: the event loop's watcher of the socket
- `buffer`: Dynamic ring buffer for data

### Buffer

Dynamic ring buffers for efficient data transfer with minimal copying.

**Fields:**
- `buffer`: Underlying memory (power-of-2 size for efficient modulo)
- `min_size`: Minimum buffer size
- `size_mask`: Bit mask for buffer size (e.g., 8191 for 8KB buffer)
- `head`: Index of first byte
- `len`: Number of bytes in buffer
- `max_size`: Hard cap to prevent unbounded growth
- `last_recv`, `last_send`: Timestamps for timeout detection
- `tx_bytes`, `rx_bytes`: Transfer statistics

**Features:**
- Power-of-2 sizing for fast modulo operations
- Growth up to max_size in two places: the server buffer doubles while the
  client reads slower than the backend sends, as long as connections use
  no more than 64 MiB beyond the smallest buffers they need, and the
  client buffer grows to hold a request that is still being parsed. When a
  buffer cannot grow, sniproxy stops reading from that side instead
- Shrinking when underutilized
- Zero-copy operations where possible
- Overflow protection: `buf->len + min_room` wraparound detection
- **Performance optimization (0.9.0)**: Buffers are shrunk by a timer that runs
  every second rather than on each I/O event; an event only moves the
  connection within a deadline-ordered queue of shrink candidates, and only
  when both of its buffers are empty and one is larger than its minimum
- **Memory tracking (0.9.0)**: A global memory observer, called on every buffer
  allocation, resize and free, tracks total buffer memory across all
  connections. Above 64 MiB it also shrinks idle buffers, at most every 0.25
  seconds
- **Reliability (0.9.6)**: A buffer never grows past its limit
  (`client_buffer_limit` or `server_buffer_limit`, 1 MiB by default and
  1 GiB at most), except that a client buffer may double once to take an
  outgoing PROXY header when the request filled it. A full server buffer at its limit stops reads from the
  backend, and a request that outgrows the client buffer is handled as
  unparsable.

### Event loop

**Files**: `src/loop.c`, `src/loop.h`

Waits on descriptors, runs timers and hands signals to the main process,
over epoll on Linux and kqueue elsewhere.

- A watcher is part of the structure it belongs to, and the timers are
  kept in a heap linked through them: the loop allocates nothing, so
  starting a watcher or a timer cannot fail.
- In a pass the sockets that can be written to come first, then those
  that can be read, then the timers that are due. A relay so makes room
  in its buffers before it takes more in.
- When the kernel refuses to watch a descriptor, for want of memory or at
  the user's limit of watches, the watcher stays active and the kernel is
  asked again each second. The main process logs when that begins and
  when it ends.
- A signal is noted by its handler, which writes to a pipe the loop
  watches. What was noted is looked at after every wait, so a signal is
  acted on even while the kernel does not watch that pipe.
- Times are seconds on a clock that setting the time does not change.

### Protocol

Protocol handlers parse application-layer headers to extract hostnames.

**Structure:**
- `name`: Protocol identifier ("tls", "dtls", "http", "xmpp", "minecraft")
- `default_port`: Default port for protocol
- `sock_type`: Socket type (SOCK_STREAM for TCP, SOCK_DGRAM for UDP)
- `parse_packet`: Function pointer to header parser
- `abort_message`: Message sent to client on parse failure
- `abort_message_len`: Length of abort message
- `request_may_complete`: Optional, whether new data can have completed a
  request that the last parse found incomplete

**Supported protocols:**

1. **TLS**: Extracts SNI from ClientHello (TCP)
   - Parses TLS 1.0 through 1.3 ClientHellos, but refuses those below TLS 1.2
     unless `-T` lowers the minimum
   - Validates extension format
   - Limits ClientHello extension lists to 64 entries (0.9.6) to stop CPU
     exhaustion from thousands of tiny extensions
   - Rejects embedded NUL bytes in server names
   - Minimum client version can be configured with `-T`
   - Detects and rejects client renegotiation attempts

2. **DTLS**: Extracts SNI from DTLS ClientHello (UDP)
   - Parses DTLS 1.0 and 1.2 record layer format
   - Shares SNI extension parsing with TLS via `sni_parse.h`
   - Cannot read SNI from a fragmented ClientHello, which is treated as a
     request without a hostname, unless it repeats one that was whole: it
     goes to the fallback, or is dropped when there is none
   - Per-session connected server sockets with idle timeout
   - Supports source address binding and transparent proxy mode

3. **HTTP**: Extracts the hostname from HTTP/1.x requests
   - Reads the Host header, or the host of an absolute-form or CONNECT
     target, which the Host header must then name
   - Case-insensitive header matching
   - Rejects a second Host header, and one with white space ahead of its
     colon, and strips a port from the value
   - Rejects a bare CR within a line, and a line led by white space ahead
     of the first header or right after Host
   - Enforces a header count limit (0.9.6), `HTTP_DEFAULT_MAX_HEADERS` (100)
     unless `http_max_headers` sets another value from 1 to 4096, to prevent
     CPU exhaustion from adversarial header floods

4. **HTTP/2**: Extracts :authority pseudo-header from HTTP/2 requests, as part
   of the HTTP protocol when a request starts with the HTTP/2 preface
   - Parses client preface and SETTINGS frames
   - HPACK decompression with dynamic table
   - Handles HEADERS and CONTINUATION frames
   - Huffman decoding support
   - The static HPACK table holds precomputed name and value lengths
   - Security limits:
     - Header block: only its first 64KB is decoded; a larger block is
       routed on the fields found there
     - Max dynamic table size: 64KB; the table is freed after each parse
     - Prevents memory exhaustion attacks
     - A request whose `:authority` and `host` differ is refused

5. **XMPP**: Extracts `to` attribute from stream opening
   - Parses initial `<stream:stream to="...">` element
   - Supports STARTTLS negotiation (transparent to proxy)
   - Maximum header size: 4096 bytes

6. **Minecraft**: Extracts server address from handshake packet
   - Parses VarInt-framed handshake packet
   - Strips FML markers and BungeeCord data after NUL bytes
   - Default port: 25565

### Resolver

Asynchronous DNS resolver for backend addresses specified as hostnames.

**Features:**
- Configurable nameservers and search domains
- IPv4/IPv6 preference modes
- Concurrent query limiting to prevent resource exhaustion
- Queries that find the socketpair to the resolver process full wait in
  a FIFO and are sent once the socket has room. Where a full datagram
  socket still polls writable (macOS 15), a wakeup that sends nothing
  switches to a 10 ms retry timer instead.
- On macOS that socket is a datagram one, for want of `SOCK_SEQPACKET`,
  and the kernel does not wake its watcher when the other end is closed.
  The main process looks at the socket when a child of it ended, so a
  resolver process that died is replaced at once, and the resolver
  process looks once a minute, so one whose main process was killed
  leaves.
- Runs on the event loop, with one of its own in the resolver process
- DNS-over-TLS upstreams via `dot://address/hostname` entries with certificate
  verification against the system trust store
- **Security enhancements (0.9.0 -> 0.9.6)**: The IDs that match resolver
  requests and results between the main process and the resolver process
  moved from linear counters to xorshift32 and now to arc4random(), unique
  among queries in flight; the IDs in the DNS packets themselves come from
  c-ares. A slot of the DNS query limits belongs to the lookup's callback
  data, so it is released exactly once, when the lookup ends.
- **Robustness (0.9.0 -> 0.9.6)**: Async-signal-safe signal handlers and
  overflow guards remain, and resolver restart/shutdown now uses dedicated
  release helpers to prevent counter drift or use-after-free bugs during
  teardown.
- **DNSSEC default (0.9.7)**: Resolver blocks default to `dnssec_validation
  relaxed`, which only turns on EDNS0 in c-ares. Nothing requests or checks
  the AD flag, which c-ares cannot report, and `strict` is accepted but
  treated as relaxed.
- **Search domains (0.9.8)**: Entries are treated as literal suffixes appended
  during lookups; they are no longer parsed as hostnames, avoiding surprise
  validation failures for split-horizon environments.

**Modes:**
- `RESOLV_MODE_DEFAULT`: No `mode` configured; A and AAAA are queried in
  parallel and the first family to answer with an address the host has a
  route to is used
- `RESOLV_MODE_IPV4_ONLY`: A records only
- `RESOLV_MODE_IPV6_ONLY`: AAAA records only
- `RESOLV_MODE_IPV4_FIRST`: Prefer A records, answering as soon as they arrive
- `RESOLV_MODE_IPV6_FIRST`: Prefer AAAA records, answering as soon as they arrive

In all but the two `_ONLY` modes the other family is used when the host has
no route to the first address found, which a connect() on a UDP socket tells.

### Logger

Flexible logging system supporting syslog and file-based logging.

**Features:**
- Per-listener access logs
- Global error log
- Standard syslog severity levels (emerg through debug)
- Log rotation support via SIGHUP
- Privilege separation: logger process runs as configured user/group

**Log levels:**
- `LOG_EMERG` (0) through `LOG_DEBUG` (7)
- Configurable minimum priority filtering

### Address

Abstraction for network addresses supporting both IP addresses and hostnames.

**Types:**
- Numeric IPv4/IPv6 addresses with port
- Hostnames with port (requires DNS resolution)
- Unix domain sockets (if configured)
- Wildcard `*`, optionally with a port, valid only as a table backend,
  where it means the hostname the client asked for; listeners and
  fallbacks refuse it

**Features:**
- Unified representation for configuration and runtime
- Comparison and display functions
- Port manipulation
- Address family detection

## Data Flow

### Connection Establishment

1. **Accept**: Listener accepts new client connection
   - Creates Connection object in NEW state
   - Transitions to ACCEPTED
   - Sets up client I/O watcher

2. **Parse**: Read initial data from client
   - Protocol parser extracts hostname
   - Sanitizes hostname: rejects control characters, spaces, non-ASCII
     bytes and anything but letters, digits, '-', '_' and '.', lowercases
     it and strips a trailing dot
   - Validates hostname length and format, with labels of at most 63 bytes
     that neither start nor end with '-' or '_'
   - Transitions to PARSED

3. **Lookup**: Find backend for hostname
   - Queries listener's routing table
   - Evaluates backend patterns in order
   - Uses fallback address if no match, and refuses the client when memory
     runs out
   - Records whether to use a PROXY header, and then puts it in front of the
     buffered client data

4. **Resolve**: Obtain backend IP address
   - If backend is IP address: transitions to RESOLVED immediately
   - If backend is hostname:
     - Transitions to RESOLVING
     - Submits DNS query with callback
     - Waits asynchronously for result
     - Transitions to RESOLVED on completion

5. **Connect**: Establish server connection
   - Checks the backend address against `backend_acl`, closing the
     connection if it is denied
   - Creates outbound socket
   - Optionally binds to source address
   - Initiates non-blocking connect and transitions to CONNECTED at once
   - Once the socket is writable, sends the buffered client data, which
     starts with the PROXY header when there is one

### Data Transfer

Once CONNECTED, the connection enters steady-state proxying:

1. **Client -> Server**: When client data available
   - `buffer_recv()` from client socket into client buffer
   - `buffer_send()` from client buffer to server socket
   - Handle EAGAIN/EWOULDBLOCK for non-blocking I/O

2. **Server -> Client**: When server data available
   - `buffer_recv()` from server socket into server buffer
   - `buffer_send()` from server buffer to client socket
   - Handle EAGAIN/EWOULDBLOCK for non-blocking I/O

3. **Flow control**: event loop watchers
   - Enable read watcher when buffer has room
   - Enable write watcher when buffer has data
   - Disable watchers when not needed (reduce CPU usage)

### Connection Teardown

1. **Half close**: One peer shuts down its sending side
   - Its socket stays open and is no longer read
   - Once its data has been flushed, the other peer's socket is shut
     down for writing, and the other direction goes on
   - When both directions have ended, both sockets are closed

2. **Partial close**: One side fails or is aborted
   - Transitions to SERVER_CLOSED or CLIENT_CLOSED
   - Continues flushing remaining buffer data
   - Closes other socket when buffer empty

3. **Full close**: Both sides closed
   - Transitions to CLOSED
   - Logs connection statistics (duration, bytes transferred)
   - Frees all resources (buffers, watchers, query handles)
   - Removes from connection list

## Security Features

### Input Validation

- **Hostname sanitization**: Rejects hostnames containing control characters
  or other unexpected bytes rather than removing them, validates length
- **NUL byte rejection**: The TLS, DTLS, HTTP, HTTP/2 and XMPP parsers reject
  embedded NUL bytes; the Minecraft parser cuts the address at the first NUL,
  after which FML and BungeeCord add their own data
- **Buffer overflow protection**: Strict bounds checking in all parsers
  - TLS: Validates ClientHello structure and extension lengths
  - HTTP: Limits the header count and the Host value length
  - HTTP/2: Frame size limits, a limit on the header block decoded

### Denial of Service Protection

- **Regex DoS prevention**:
  - Match limits scale with hostname and pattern length
  - Per-request limits injected into PCRE2 contexts
  - Prevents catastrophic backtracking

- **Request guardrails (0.9.6)**:
  - The HTTP/1 parser enforces `http_max_headers` (default 100) and the
    HTTP/2 one a fixed 100, so attacker-controlled header floods cannot
    pin CPU in linear scans
  - TLS ClientHello parsers cap extension lists at 64 entries to avoid walking
    unbounded extension tables

- **Memory limits**:
  - Buffer max_size prevents unbounded growth
  - HTTP/2 dynamic table size cap (64 KiB; the table is freed after each parse)
  - DNS query concurrency limits
  - A full buffer at its limit stops reads from that side rather than
    growing further (0.9.6)

- **Rate limiting**:
  - Per-IP connection rate limiting with token bucket algorithm
  - **Performance optimization (0.9.0)**: IPv4 fast path with cached 32-bit address
    comparison, and a bucket that is hit moves to the front of its hash chain.
    At most once a minute a sweep drops buckets idle for more than 300
    seconds; a full chain, or a table holding some 524288 buckets, gives
    the bucket at the end of the chain, the one seen least recently, to a
    new source
  - **Collision defense (0.9.6)**: the 65536 buckets are hashed with an
    arc4random() seed (a multiply-xorshift mix for IPv4, a SplitMix64-derived
    mixer over the masked prefix for IPv6). Entries with equal hashes are
    told apart by their address, and no chain grows beyond 32 entries, so
    collision spraying costs at most 32 comparisons a lookup. Sources first
    seen in a datagram may only start an entry in the first half of a
    chain, and at most 65536 such entries exist; a new DTLS session from
    a source left without one is not rate limited. Backend affinity
    hashes with a seed of its own, so the backend a client reaches tells
    it nothing about this one
  - Accept backoff when file descriptors run out, from the first EMFILE or
    ENFILE, growing from 2 to 60 seconds
  - Idle connection timeouts (`idle_timeout`, 60 seconds by default) and
    a 5 second limit for the client to send its request
- **Configuration hardening (0.9.7)**: sniproxy refuses to load
  configuration files that grant any permission to group or other users,
  except group read when started with `-g`, read by all when no one may
  write the file and it is started with `-i`, and any read when built with
  `--enable-world-readable-config`, ensuring accidental chmod
  mistakes do not leak secrets when starting or reloading the daemon.
- **Configuration hardening (0.9.8)**: Reloads repeat the permission checks,
  all configured paths must be absolute, and temporary connection dumps are
  created with O_CREAT|O_EXCL and O_CLOEXEC, which refuses to follow a
  symlink.

### PROXY Protocol Support

SNIProxy can prepend PROXY protocol v1/v2 headers to backend connections,
preserving original client IP and port. Configurable per backend in a table,
and for each listener's fallback.

**Use cases:**
- Passing client source info to backend servers
- Integration with HAProxy and other PROXY-aware services
- Required for fallback backends when transparent proxy unavailable

**Performance optimization (0.9.0)**: PROXY v1 header composition uses single-pass
buffer assembly, reducing the number of buffer operations required

### Privilege Separation

- Binds to privileged ports as root
- Drops to configured user/group after initialization
- The binder keeps root for listeners a reload adds, except on Linux,
  where it runs as the configured user with CAP_NET_BIND_SERVICE (and
  CAP_DAC_OVERRIDE when a unix socket listener under /run or /var/run is
  configured at startup; its seccomp filter lets it open directories
  only, connect nowhere, create no unix datagram socket, move no
  descriptor and send to no address of its choosing, so that capability
  does not let it read files or reach the unix sockets of root, only
  stat them and read symbolic links, but where socket(), sendto() and
  sendmsg() can go through socketcall(2), as on i386, s390x and ppc64le)
- On Linux, IP listeners are created as the configured user even when
  bound as root, so that they can share a port through SO_REUSEPORT with
  those the binder or another instance creates
- Logger process runs with reduced privileges
- Separate processes communicate via unix socketpairs with ChaCha20-Poly1305 encryption

## Configuration and Reload

### Initial Load

1. Set the soft limit of open files, then parse the configuration file,
   creating tables and backends (compiling their regexes) and the loggers;
   the logger process is forked here
2. On OpenBSD, unveil the paths the process needs and pledge
3. Daemonize and write the pidfile, unless running with `-f`
4. Start the binder process
5. Apply the hard limit of open files and the connection limits
6. Create listeners, bind sockets
7. Drop privileges
8. Start the resolver process
9. Install the seccomp filter (Linux) or limit descriptor rights
   (FreeBSD), then enter the event loop

### Reload (SIGHUP)

1. Parse the new configuration file; if it fails to parse or fails the
   permission check, the running configuration is kept
2. Swap the backend list of each existing table for the new one in place,
   and add new tables
3. Compare listeners by address and socket type, TCP or UDP:
   - Listeners the new configuration drops are stopped first, so that a
     new listener can take their port, as 0.0.0.0:443 does after
     127.0.0.1:443
   - Same address and type: updated in place, keeping the socket;
     `tcp_fastopen`, `reuseport` and `ipv6_v6only` changes are ignored
     with a warning
   - New listeners: bound and started
4. Apply the other global settings (limits, buffer caps, backend ACL,
   logs) and start a new resolver process when its settings or
   `/etc/resolv.conf` changed; user, group and pidfile wait for a restart
5. Use reference counting to defer freeing old objects
6. Connections that are already routed keep their backend; those still
   waiting for their request are routed with the new tables, and new
   buffer limits apply to existing connections
7. New connections use the new configuration

## Performance Considerations

- **Event-driven**: its own loop over epoll (Linux) or kqueue
- **Minimal copying**: Ring buffers and vectored I/O; SO_SPLICE zero-copy on OpenBSD
- **SO_REUSEPORT**: Multiple processes can accept on same port
- **No buffer pooling**: buffer blocks and connection structures are
  allocated and freed each time; bytes are zeroed as they are consumed
  and a block before it is freed. This takes 1 to 20 percent of the CPU
  time of relaying, most on small ARM boards, and keeps what clients sent
  out of a helper that is started again
- **Compiled regexes**: One-time compilation, cached for all lookups

### Performance Optimizations in 0.9.0

- **Table-level hostname cache**: 256-entry FNV-1a hash cache at the table level
  eliminates repeated PCRE2 regex evaluations for the same hostname
- **HTTP/2 HPACK**: Precomputed static table entry lengths avoid strlen calls
- **Buffer management**: A once-per-second shrink timer does the resizing; I/O
  callbacks only keep the connection's place in the shrink candidate queue
- **Rate limiting**: IPv4 fast path with 32-bit integer comparison and
  move-to-front hash chains improves high-volume connection acceptance
- **Protocol parsers**: TLS, HTTP, and HTTP/2 parsers use compile-time length
  constants and optimized data structures to minimize per-request overhead
- **PROXY protocol**: Single-pass header composition reduces buffer operations
- **Memory accounting**: Global tracking costs one observer call per buffer
  allocation, resize or free, and shrinks idle buffers under memory pressure

## Testing

The codebase includes comprehensive tests:
- Unit tests for all major components (buffer, TLS, DTLS, HTTP, HTTP/2, XMPP,
  Minecraft, table, address, config, resolver, binder, seccomp)
- Fuzz tests for the TLS, DTLS, HTTP/1, HTTP/2, XMPP and Minecraft parsers,
  hostnames, addresses, the configuration and its tokenizer, table lookups,
  listener ACLs, IPC messages and encryption, and resolver responses
- Integration tests for end-to-end listener and routing validation
- Address and configuration parsing tests

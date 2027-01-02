AM_CPPFLAGS = -I$(top_srcdir)/src -g $(PCRE2_CFLAGS) $(LIBSECCOMP_CFLAGS) $(HARDEN_CPPFLAGS)
# The tests check with assert()
AM_CFLAGS = -fno-strict-aliasing -Wall -Wextra -Wpedantic -Wwrite-strings $(HARDEN_CFLAGS) $(SANITIZER_CFLAGS)
AM_LDFLAGS = $(HARDEN_LDFLAGS) $(SANITIZER_LDFLAGS)

.NOTPARALLEL:

# These need neither root, a network, perl nor curl
UNIT_TESTS = address_test \
             buffer_test \
             loop_test \
             cfg_tokenizer_test \
             table_test \
             http_test \
             tls_test \
             dtls_test \
             xmpp_test \
             minecraft_test \
             config_test \
             ipc_crypto_msg_test \
             ipc_crypto_rekey_test \
             ipc_crypto_time_rekey_test

TESTS = $(UNIT_TESTS) \
        binder_test \
        logger_send_test \
        seccomp_test

TESTS += functional_test \
         access_test \
         hostname_test \
         wildcard_test \
         wildcard_loop_test \
         bad_request_test \
         bind_source_test \
         connection_reset_test \
         daemon_test \
         dtls_proxy_test \
         fallback_test \
         fd_limit_test \
         half_close_test \
         http_servers_test \
         idle_timeout_test \
         ipv6_v6only_test \
         log_path_test \
         proxy_accept_test \
         proxy_header_test \
         rate_limit_test \
         relay_test \
         reload_test \
         reuseport_test \
         slow_client_test \
         tls_policy_test \
         transparent_proxy_test
TESTS += dot_test \
         silent_dns_test \
         resolv_test \
         resolv_fault_test \
         bad_dns_request_test \
         resolver_death_test

# For the builds of packages
.PHONY: unit-check
unit-check:
	$(MAKE) $(AM_MAKEFLAGS) check TESTS="$(UNIT_TESTS)"

# The tests that skip without root, for a run as root. One that skips there
# all the same, for lack of something else it needs, has tested nothing,
# which fails the run.
ROOT_TESTS = binder_test log_path_test transparent_proxy_test
.PHONY: root-check
root-check:
	$(MAKE) $(AM_MAKEFLAGS) check TESTS="$(ROOT_TESTS)"
	@for t in $(ROOT_TESTS); do \
		if grep '^:test-result: SKIP' $$t.trs > /dev/null; then \
			echo "$$t was skipped" >&2; exit 1; \
		fi; \
	done

# Every test goes through check_output.sh, which also fails it when a
# helper process crashed or a sanitizer reported something.
LOG_COMPILER = $(SHELL) $(srcdir)/check_output.sh

# Perl integration tests and their harness modules are not built, so
# automake does not distribute them automatically.
EXTRA_DIST = check_output.sh \
             access_test \
             functional_test \
             hostname_test \
             wildcard_test \
             wildcard_loop_test \
             bad_request_test \
             bind_source_test \
             connection_reset_test \
             daemon_test \
             dtls_proxy_test \
             fallback_test \
             fd_limit_test \
             half_close_test \
             http_servers_test \
             idle_timeout_test \
             ipv6_v6only_test \
             log_path_test \
             proxy_accept_test \
             proxy_header_test \
             rate_limit_test \
             relay_test \
             reload_test \
             reuseport_test \
             slow_client_test \
             tls_policy_test \
             transparent_proxy_test \
             bad_dns_request_test \
             resolver_death_test \
             TestUtils.pm \
             TestHTTPD.pm \
             README.md

# The tests build their own objects of the src/ files: shared with src/,
# the objects would get the dependency files of whichever Makefile built
# them last, under target names the other one does not recognize, and a
# changed header would then not rebuild them.
check_PROGRAMS = http_test \
                 tls_test \
                 dtls_test \
                 xmpp_test \
                 minecraft_test \
                 table_test \
                 binder_test \
                 buffer_test \
                 loop_test \
                 cfg_tokenizer_test \
                 address_test \
                 dot_test \
                 silent_dns_test \
                 resolv_test \
                 resolv_fault_test \
                 config_test \
                 seccomp_test \
                 ipc_crypto_msg_test \
                 ipc_crypto_rekey_test \
                 ipc_crypto_time_rekey_test \
                 logger_send_test

http_test_SOURCES = http_test.c \
                    ../src/http.c \
                    ../src/http2.c \
                    ../src/http2_huffman.c

tls_test_SOURCES = tls_test.c \
                   ../src/tls.c \
                   ../src/logger.c \
                   ../src/ipc_crypto.c \
                   ../src/seccomp.c \
                   ../src/capsicum.c \
                   ../src/loop.c

tls_test_LDADD = $(LIBSSL_LIBS) $(LIBCRYPTO_LIBS) $(LIBSECCOMP_LIBS)

dtls_test_SOURCES = dtls_test.c \
                    ../src/dtls.c \
                    ../src/logger.c \
                    ../src/ipc_crypto.c \
                    ../src/seccomp.c \
                    ../src/capsicum.c \
                    ../src/loop.c

dtls_test_LDADD = $(LIBSSL_LIBS) $(LIBCRYPTO_LIBS) $(LIBSECCOMP_LIBS)

xmpp_test_SOURCES = xmpp_test.c \
                    ../src/xmpp.c

minecraft_test_SOURCES = minecraft_test.c \
                         ../src/minecraft.c

binder_test_SOURCES = binder_test.c \
                      failing_ipc_crypto.c \
                      failing_ipc_crypto.h \
                      ../src/binder.c \
                      ../src/logger.c \
                      ../src/seccomp.c \
                      ../src/capsicum.c \
                      ../src/loop.c

binder_test_LDADD = $(LIBSECCOMP_LIBS)

loop_test_SOURCES = loop_test.c \
                    ../src/loop.c

buffer_test_SOURCES = buffer_test.c \
                      ../src/buffer.c \
                      ../src/loop.c

address_test_SOURCES = address_test.c \
                      ../src/address.c

cfg_tokenizer_test_SOURCES = cfg_tokenizer_test.c \
                             ../src/cfg_tokenizer.c

config_test_SOURCES = config_test.c \
                      ../src/binder.c \
                      ../src/config.c \
                      ../src/cfg_parser.c \
                      ../src/cfg_tokenizer.c \
                      ../src/backend.c \
                      ../src/table.c \
                      ../src/listener.c \
                      ../src/connection.c \
                      ../src/buffer.c \
                      ../src/dtls.c \
                      ../src/logger.c \
                      ../src/ipc_crypto.c \
                      ../src/resolv.c \
                      ../src/resolv.h \
                      ../src/tls.c \
                      ../src/http.c \
                      ../src/http2.c \
                      ../src/http2_huffman.c \
                      ../src/udp_connection.c \
                      ../src/xmpp.c \
                      ../src/minecraft.c \
                      ../src/seccomp.c \
                      ../src/capsicum.c \
                      ../src/loop.c

config_test_LDADD = $(PCRE2_LIBS) $(LIBSSL_LIBS) $(LIBCRYPTO_LIBS) $(LIBSECCOMP_LIBS)

dot_test_SOURCES = dot_test.c \
                   ../src/resolv.c \
                   ../src/address.c \
                   ../src/logger.c \
                   ../src/ipc_crypto.c \
                   ../src/seccomp.c \
                   ../src/capsicum.c \
                   ../src/loop.c

dot_test_LDADD = $(LIBSSL_LIBS) $(LIBCRYPTO_LIBS) $(LIBSECCOMP_LIBS)

silent_dns_test_SOURCES = silent_dns_test.c \
                          ../src/resolv.c \
                          ../src/address.c \
                          ../src/logger.c \
                          ../src/ipc_crypto.c \
                          ../src/seccomp.c \
                          ../src/capsicum.c \
                          ../src/loop.c

silent_dns_test_LDADD = $(LIBSSL_LIBS) $(LIBCRYPTO_LIBS) $(LIBSECCOMP_LIBS)

resolv_test_SOURCES = resolv_test.c \
                      ../src/resolv.c \
                      ../src/address.c \
                      ../src/logger.c \
                      ../src/ipc_crypto.c \
                      ../src/seccomp.c \
                      ../src/capsicum.c \
                      ../src/loop.c

resolv_test_LDADD = $(LIBSSL_LIBS) $(LIBCRYPTO_LIBS) $(LIBSECCOMP_LIBS)

# This one includes ../src/resolv.c
resolv_fault_test_SOURCES = resolv_fault_test.c \
                            ../src/address.c \
                            ../src/logger.c \
                            ../src/ipc_crypto.c \
                            ../src/seccomp.c \
                            ../src/capsicum.c \
                            ../src/loop.c

resolv_fault_test_LDADD = $(LIBSSL_LIBS) $(LIBCRYPTO_LIBS) $(LIBSECCOMP_LIBS)

table_test_SOURCES = table_test.c \
                      ../src/backend.c \
                      ../src/table.c \
                      ../src/address.c \
                      ../src/logger.c \
                      ../src/ipc_crypto.c \
                      ../src/seccomp.c \
                      ../src/capsicum.c \
                      ../src/loop.c

table_test_LDADD = $(PCRE2_LIBS) $(LIBSECCOMP_LIBS)

seccomp_test_SOURCES = seccomp_test.c \
                       ../src/seccomp.c

seccomp_test_LDADD = $(LIBSECCOMP_LIBS) -lpthread

ipc_crypto_msg_test_SOURCES = ipc_crypto_msg_test.c \
                              ../src/ipc_crypto.c

ipc_crypto_msg_test_LDADD = $(LIBCRYPTO_LIBS) $(LIBBSD_LIBS)

ipc_crypto_rekey_test_SOURCES = ipc_crypto_rekey_test.c \
                                 ../src/ipc_crypto.c

ipc_crypto_rekey_test_LDADD = $(LIBCRYPTO_LIBS) $(LIBBSD_LIBS)

ipc_crypto_time_rekey_test_SOURCES = ipc_crypto_time_rekey_test.c \
                                      ../src/ipc_crypto.c

ipc_crypto_time_rekey_test_LDADD = $(LIBCRYPTO_LIBS) $(LIBBSD_LIBS)

logger_send_test_SOURCES = logger_send_test.c \
                           failing_ipc_crypto.c \
                           failing_ipc_crypto.h \
                           ../src/logger.c \
                           ../src/seccomp.c \
                           ../src/capsicum.c \
                           ../src/loop.c

logger_send_test_LDADD = $(LIBCRYPTO_LIBS) $(LIBSECCOMP_LIBS)

http_test_CPPFLAGS = $(AM_CPPFLAGS)
tls_test_CPPFLAGS = $(AM_CPPFLAGS)
dtls_test_CPPFLAGS = $(AM_CPPFLAGS)
xmpp_test_CPPFLAGS = $(AM_CPPFLAGS)
minecraft_test_CPPFLAGS = $(AM_CPPFLAGS)
table_test_CPPFLAGS = $(AM_CPPFLAGS)
binder_test_CPPFLAGS = $(AM_CPPFLAGS)
buffer_test_CPPFLAGS = $(AM_CPPFLAGS)
cfg_tokenizer_test_CPPFLAGS = $(AM_CPPFLAGS)
address_test_CPPFLAGS = $(AM_CPPFLAGS)
dot_test_CPPFLAGS = $(AM_CPPFLAGS)
silent_dns_test_CPPFLAGS = $(AM_CPPFLAGS)
resolv_test_CPPFLAGS = $(AM_CPPFLAGS)
resolv_fault_test_CPPFLAGS = $(AM_CPPFLAGS)
config_test_CPPFLAGS = $(AM_CPPFLAGS)
seccomp_test_CPPFLAGS = $(AM_CPPFLAGS)
ipc_crypto_msg_test_CPPFLAGS = $(AM_CPPFLAGS)
ipc_crypto_rekey_test_CPPFLAGS = $(AM_CPPFLAGS)
ipc_crypto_time_rekey_test_CPPFLAGS = $(AM_CPPFLAGS)
logger_send_test_CPPFLAGS = $(AM_CPPFLAGS)

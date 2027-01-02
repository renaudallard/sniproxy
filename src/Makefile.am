AM_CPPFLAGS = $(HARDEN_CPPFLAGS) $(LIBSECCOMP_CFLAGS) \
              -DDEFAULT_DNSSEC_VALIDATION_MODE=DNSSEC_VALIDATION_RELAXED
AM_CFLAGS = -fno-strict-aliasing -Wall -Wextra -Wpedantic -Wwrite-strings $(HARDEN_CFLAGS) $(SANITIZER_CFLAGS)
AM_LDFLAGS = $(HARDEN_LDFLAGS) $(SANITIZER_LDFLAGS)
LDADD = $(LIBSSL_LIBS) $(LIBCRYPTO_LIBS) $(LIBBSD_LIBS) $(LIBSECCOMP_LIBS)

sbin_PROGRAMS = sniproxy

sniproxy_common_sources = address.c \
                          address.h \
                          backend.c \
                          backend.h \
                          binder.c \
                          binder.h \
                          buffer.c \
                          buffer.h \
                          capsicum.c \
                          capsicum.h \
                          cfg_parser.c \
                          cfg_parser.h \
                          cfg_tokenizer.c \
                          cfg_tokenizer.h \
                          config.c \
                          config.h \
                          connection.c \
                          connection.h \
                          dtls.c \
                          dtls.h \
                          http.c \
                          http.h \
                          http2.c \
                          http2.h \
                          http2_huffman.c \
                          http2_huffman.h \
                          http2_huffman_table.inc \
                          hostname_sanitize.h \
                          ipc_crypto.c \
                          ipc_crypto.h \
                          ev_util.h \
                          fd_util.h \
                          listener.c \
                          listener.h \
                          logger.c \
                          loop.c \
                          loop.h \
                          minecraft.c \
                          minecraft.h \
                          logger.h \
                          protocol.h \
                          resolv.c \
                          resolv.h \
                          seccomp.c \
                          seccomp_filter.h \
                          sni_parse.h \
                          table.c \
                          table.h \
                          tls.c \
                          tls.h \
                          udp_connection.c \
                          udp_connection.h \
                          util.h \
                          xmpp.c \
                          xmpp.h

sniproxy_SOURCES = sniproxy.c \
                   $(sniproxy_common_sources)

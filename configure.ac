#                                               -*- Autoconf -*-
# Process this file with autoconf to produce a configure script.
AC_PREREQ([2.71])
AC_INIT([sniproxy],[0.28.1])
AM_INIT_AUTOMAKE([subdir-objects])
AM_SILENT_RULES([yes])
AC_CANONICAL_HOST
AC_USE_SYSTEM_EXTENSIONS

AC_DEFUN([SNIPROXY_APPEND_CFLAG], [
  AS_VAR_PUSHDEF([cachevar], [sniproxy_cv_cflag_$2])
  AC_CACHE_CHECK([whether $CC supports $1], cachevar, [
    sniproxy_save_CFLAGS="$CFLAGS"
    # Test along with the flags already accepted: gcc rejects
    # -Werror=format-security on its own, without -Wformat.
    CFLAGS="$CFLAGS $HARDEN_CFLAGS $1"
    AC_COMPILE_IFELSE([AC_LANG_PROGRAM([], [[return 0;]])],
      [AS_VAR_SET(cachevar, [yes])],
      [AS_VAR_SET(cachevar, [no])])
    CFLAGS="$sniproxy_save_CFLAGS"
  ])
  AS_IF([test "x"AS_VAR_GET(cachevar) = xyes], [
    HARDEN_CFLAGS="$HARDEN_CFLAGS $1"
  ])
  AS_VAR_POPDEF([cachevar])
])

AC_DEFUN([SNIPROXY_APPEND_CPPFLAG], [
  AS_VAR_PUSHDEF([cachevar], [sniproxy_cv_cppflag_$2])
  AC_CACHE_CHECK([whether the compiler accepts $1], cachevar, [
    sniproxy_save_CPPFLAGS="$CPPFLAGS"
    CPPFLAGS="$CPPFLAGS $1"
    AC_COMPILE_IFELSE([AC_LANG_PROGRAM([], [[return 0;]])],
      [AS_VAR_SET(cachevar, [yes])],
      [AS_VAR_SET(cachevar, [no])])
    CPPFLAGS="$sniproxy_save_CPPFLAGS"
  ])
  AS_IF([test "x"AS_VAR_GET(cachevar) = xyes], [
    HARDEN_CPPFLAGS="$HARDEN_CPPFLAGS $1"
  ])
  AS_VAR_POPDEF([cachevar])
])

AC_DEFUN([SNIPROXY_APPEND_LDFLAG], [
  AS_VAR_PUSHDEF([cachevar], [sniproxy_cv_ldflag_$2])
  AC_CACHE_CHECK([whether the linker accepts $1], cachevar, [
    sniproxy_save_LDFLAGS="$LDFLAGS"
    LDFLAGS="$LDFLAGS $1"
    AC_LINK_IFELSE([AC_LANG_PROGRAM([], [[return 0;]])],
      [AS_VAR_SET(cachevar, [yes])],
      [AS_VAR_SET(cachevar, [no])])
    LDFLAGS="$sniproxy_save_LDFLAGS"
  ])
  AS_IF([test "x"AS_VAR_GET(cachevar) = xyes], [
    HARDEN_LDFLAGS="$HARDEN_LDFLAGS $1"
  ])
  AS_VAR_POPDEF([cachevar])
])

# Checks for programs.
AC_PROG_CC
AM_PROG_CC_C_O

AC_ARG_ENABLE([seccomp],
  [AS_HELP_STRING([--enable-seccomp],
    [Fail on Linux when libseccomp is missing instead of building without the seccomp sandbox, which --disable-seccomp asks for])],
  [enable_seccomp=$enableval],
  [enable_seccomp=auto])

AC_ARG_ENABLE([hardening],
  [AS_HELP_STRING([--disable-hardening], [Disable compiler and linker hardening flags])],
  [enable_hardening=$enableval],
  [enable_hardening=yes])

AC_ARG_ENABLE([asan],
  [AS_HELP_STRING([--enable-asan], [Enable AddressSanitizer (requires clang or gcc >= 4.8)])],
  [enable_asan=$enableval],
  [enable_asan=no])

AC_ARG_ENABLE([msan],
  [AS_HELP_STRING([--enable-msan], [Enable MemorySanitizer (requires clang and libraries built with it)])],
  [enable_msan=$enableval],
  [enable_msan=no])

AC_ARG_ENABLE([ubsan],
  [AS_HELP_STRING([--enable-ubsan], [Enable UndefinedBehaviorSanitizer])],
  [enable_ubsan=$enableval],
  [enable_ubsan=no])

AC_ARG_ENABLE([tsan],
  [AS_HELP_STRING([--enable-tsan], [Enable ThreadSanitizer (incompatible with other sanitizers)])],
  [enable_tsan=$enableval],
  [enable_tsan=no])

AC_CACHE_CHECK([whether the compiler is clang], [sniproxy_cv_cc_is_clang], [
  AC_COMPILE_IFELSE([AC_LANG_PROGRAM([], [
#ifndef __clang__
#error "not clang"
#endif
  ])],
    [sniproxy_cv_cc_is_clang=yes],
    [sniproxy_cv_cc_is_clang=no])
])

HARDEN_CFLAGS=""
HARDEN_CPPFLAGS=""
HARDEN_LDFLAGS=""

AS_IF([test "x$enable_hardening" != "xno"], [
  SNIPROXY_APPEND_CPPFLAG([-U_FORTIFY_SOURCE], [u_fortify_source])
  SNIPROXY_APPEND_CPPFLAG([-D_FORTIFY_SOURCE=2], [fortify_source])
  SNIPROXY_APPEND_CFLAG([-fstack-protector-strong], [fstack_protector_strong])
  AS_IF([test "x$sniproxy_cv_cc_is_clang" != "xyes"], [
    SNIPROXY_APPEND_CFLAG([-fstack-clash-protection], [fstack_clash_protection])
  ])
  SNIPROXY_APPEND_CFLAG([-fno-strict-overflow], [fno_strict_overflow])
  SNIPROXY_APPEND_CFLAG([-fcf-protection=full], [fcf_protection])
  SNIPROXY_APPEND_CFLAG([-Wformat], [wformat])
  SNIPROXY_APPEND_CFLAG([-Wformat-security], [wformat_security])
  SNIPROXY_APPEND_CFLAG([-Werror=format-security], [werror_format_security])
  SNIPROXY_APPEND_CFLAG([-Wshadow], [wshadow])
  SNIPROXY_APPEND_CFLAG([-Wimplicit-fallthrough], [wimplicit_fallthrough])
  SNIPROXY_APPEND_CFLAG([-Wnull-dereference], [wnull_dereference])
  SNIPROXY_APPEND_CFLAG([-Wundef], [wundef])
  SNIPROXY_APPEND_CFLAG([-fno-delete-null-pointer-checks], [fno_delete_null_pointer_checks])
  SNIPROXY_APPEND_CFLAG([-fPIE], [fpie])
  SNIPROXY_APPEND_LDFLAG([-Wl,-z,relro], [ld_relro])
  SNIPROXY_APPEND_LDFLAG([-Wl,-z,now], [ld_now])
  SNIPROXY_APPEND_LDFLAG([-Wl,-z,noexecstack], [ld_noexecstack])
  SNIPROXY_APPEND_LDFLAG([-Wl,-z,separate-code], [ld_separate_code])
  # Mach-O executables are always position independent, and clang's
  # Darwin driver ignores -pie with a warning on every link
  AS_CASE([$host_os], [darwin*], [],
    [SNIPROXY_APPEND_LDFLAG([-pie], [ld_pie])])
], [
  AC_MSG_WARN([Compiler/linker hardening disabled])
])

AC_SUBST([HARDEN_CFLAGS])
AC_SUBST([HARDEN_CPPFLAGS])
AC_SUBST([HARDEN_LDFLAGS])

# Sanitizer support
SANITIZER_CFLAGS=""
SANITIZER_LDFLAGS=""

# Check for conflicting sanitizer options
sanitizer_count=0
AS_IF([test "x$enable_asan" = "xyes"], [sanitizer_count=$((sanitizer_count + 1))])
AS_IF([test "x$enable_msan" = "xyes"], [sanitizer_count=$((sanitizer_count + 1))])
AS_IF([test "x$enable_tsan" = "xyes"], [sanitizer_count=$((sanitizer_count + 1))])

AS_IF([test $sanitizer_count -gt 1], [
  AC_MSG_ERROR([Cannot enable multiple memory sanitizers (ASAN/MSAN/TSAN) simultaneously])
])

AS_IF([test "x$enable_asan" = "xyes"], [
  AC_MSG_NOTICE([Enabling AddressSanitizer])
  SANITIZER_CFLAGS="$SANITIZER_CFLAGS -fsanitize=address -fno-omit-frame-pointer"
  SANITIZER_LDFLAGS="$SANITIZER_LDFLAGS -fsanitize=address"
])

AS_IF([test "x$enable_msan" = "xyes"], [
  AC_MSG_NOTICE([Enabling MemorySanitizer])
  AC_MSG_WARN([MemorySanitizer needs the libraries built with it too])
  SANITIZER_CFLAGS="$SANITIZER_CFLAGS -fsanitize=memory -fno-omit-frame-pointer -fsanitize-memory-track-origins"
  SANITIZER_LDFLAGS="$SANITIZER_LDFLAGS -fsanitize=memory"
])

AS_IF([test "x$enable_ubsan" = "xyes"], [
  AC_MSG_NOTICE([Enabling UndefinedBehaviorSanitizer])
  SANITIZER_CFLAGS="$SANITIZER_CFLAGS -fsanitize=undefined -fno-sanitize-recover=all"
  SANITIZER_LDFLAGS="$SANITIZER_LDFLAGS -fsanitize=undefined"
])

AS_IF([test "x$enable_tsan" = "xyes"], [
  AC_MSG_NOTICE([Enabling ThreadSanitizer])
  SANITIZER_CFLAGS="$SANITIZER_CFLAGS -fsanitize=thread -fno-omit-frame-pointer"
  SANITIZER_LDFLAGS="$SANITIZER_LDFLAGS -fsanitize=thread"
])

# Clear hardening flags if sanitizers are enabled.  _FORTIFY_SOURCE in
# particular conflicts with ASAN/MSAN.  The earlier hardening block
# already populated HARDEN_*FLAGS, so toggling enable_hardening here
# was a no-op; we have to clear the variables themselves.
AS_IF([test "x$enable_asan" = "xyes" -o "x$enable_msan" = "xyes" -o "x$enable_tsan" = "xyes" -o "x$enable_ubsan" = "xyes"], [
  AS_IF([test -n "$HARDEN_CFLAGS$HARDEN_CPPFLAGS$HARDEN_LDFLAGS"], [
    AC_MSG_WARN([Clearing hardening flags due to sanitizer usage (some flags conflict)])
    HARDEN_CFLAGS=""
    HARDEN_CPPFLAGS=""
    HARDEN_LDFLAGS=""
  ])
])

AC_SUBST([SANITIZER_CFLAGS])
AC_SUBST([SANITIZER_LDFLAGS])

# Checks for libraries.
AC_CHECK_HEADER([ev.h], [], [
  # Fedora has it in a directory of its own
  CPPFLAGS="$CPPFLAGS -I/usr/include/libev"
  AS_UNSET([ac_cv_header_ev_h])
  AC_CHECK_HEADER([ev.h], [], [AC_MSG_ERROR([libev headers are required])])
])
AC_CHECK_LIB([ev], [ev_run], [],
	     [AC_MSG_ERROR([libev is required])])
# The event loop waits with epoll on Linux and with kqueue elsewhere, and
# tells the two apart as here
AC_CHECK_DECL([__linux__],
  [AC_CHECK_HEADER([sys/epoll.h], [],
     [AC_MSG_ERROR([sys/epoll.h is required])])],
  [AC_CHECK_HEADER([sys/event.h], [],
     [AC_MSG_ERROR([kqueue is required where there is no Linux epoll])])])
AC_CHECK_HEADER([pcre2.h], [], [AC_MSG_ERROR([libpcre2 headers are required])],
  [#define PCRE2_CODE_UNIT_WIDTH 8])
AC_CHECK_LIB([pcre2-8], [pcre2_compile_8], [],
	     [AC_MSG_ERROR([libpcre2 is required])])
PCRE2_LIBS='-lpcre2-8'
PCRE2_CFLAGS=''
AC_SUBST([PCRE2_LIBS])
AC_SUBST([PCRE2_CFLAGS])

AC_CHECK_HEADERS([ares.h], [],
  [AC_MSG_ERROR([c-ares headers are required])])
AC_CHECK_HEADERS([ares_dns.h], [],
  [AC_MSG_ERROR([c-ares addrinfo headers are required])])
AC_CHECK_LIB([cares], [ares_library_init], [],
  [AC_MSG_ERROR([c-ares is required])])

AC_CHECK_HEADERS([bsd/stdlib.h bsd/string.h bsd/unistd.h])
AC_SEARCH_LIBS([arc4random], [bsd], [LIBBSD_LIBS="$ac_cv_search_arc4random"], [LIBBSD_LIBS=""])
AS_IF([test "x$LIBBSD_LIBS" = "xnone required"], [LIBBSD_LIBS=""])
AC_CHECK_FUNCS([arc4random], [],
  [AC_MSG_ERROR([arc4random() is required; install libbsd-dev or provide arc4random])])
AC_SEARCH_LIBS([strlcpy], [bsd], [
  AC_DEFINE([HAVE_STRLCPY], 1, [Define to 1 if you have the `strlcpy' function.])
  AS_IF([test "x$ac_cv_search_strlcpy" != "xnone required"], [
    AS_IF([test "x$LIBBSD_LIBS" = "x"], [
      LIBBSD_LIBS="$ac_cv_search_strlcpy"
    ], [AS_IF([test "x$LIBBSD_LIBS" != "x$ac_cv_search_strlcpy"], [
      LIBBSD_LIBS="$LIBBSD_LIBS $ac_cv_search_strlcpy"
    ])])
  ])
], [
  AC_MSG_ERROR([strlcpy() is required; install libbsd-dev])
])
AC_SEARCH_LIBS([reallocarray], [bsd], [
  AC_DEFINE([HAVE_REALLOCARRAY], 1, [Define to 1 if you have the `reallocarray' function.])
], [
  AC_MSG_WARN([reallocarray() not found; using built-in fallback])
])
AC_SUBST([LIBBSD_LIBS])

AC_SEARCH_LIBS([floor], [m])

AC_CHECK_HEADERS([openssl/evp.h openssl/rand.h openssl/sha.h], [],
  [AC_MSG_ERROR([OpenSSL/LibreSSL headers with ChaCha20-Poly1305 are required])])
AC_CHECK_LIB([crypto], [EVP_chacha20_poly1305], [],
  [AC_MSG_ERROR([libcrypto with ChaCha20-Poly1305 is required])])
LIBCRYPTO_LIBS='-lcrypto'
AC_SUBST([LIBCRYPTO_LIBS])

# DoT requires libssl in addition to libcrypto.  Check separately so a
# missing libssl produces a clear error instead of a hidden link
# failure.  -lcrypto is passed as a dependency since libssl symbols
# resolve through it.
AC_CHECK_HEADERS([openssl/ssl.h], [],
  [AC_MSG_ERROR([OpenSSL/LibreSSL ssl.h is required for DNS-over-TLS])])
AC_CHECK_LIB([ssl], [SSL_CTX_new], [],
  [AC_MSG_ERROR([libssl is required for DNS-over-TLS])],
  [-lcrypto])
LIBSSL_LIBS='-lssl'
AC_SUBST([LIBSSL_LIBS])

AC_ARG_ENABLE([rfc3339-timestamps],
  [AS_HELP_STRING([--enable-rfc3339-timestamps], [Enable RFC3339 timestamps])],
  [AS_IF([test "x$enableval" = xyes],
    [AC_DEFINE([RFC3339_TIMESTAMP], 1, [RFC3339 timestamps enabled])])])

AC_ARG_ENABLE([world-readable-config],
  [AS_HELP_STRING([--enable-world-readable-config], [Accept a configuration file that anyone may read])],
  [AS_IF([test "x$enableval" = xyes],
    [AC_DEFINE([WORLD_READABLE_CONFIG], 1, [Accept a configuration file that anyone may read])])])

# Check for libseccomp (Linux only).  Both the header and the library
# must be present; HAVE_SECCOMP gates a #include <seccomp.h> in
# seccomp.c, so defining it without the header would make compilation
# fail (some distros split header and lib packages).
LIBSECCOMP_LIBS=""
LIBSECCOMP_CFLAGS=""
case "$host_os" in
  linux*)
    sniproxy_have_seccomp=no
    AS_IF([test "x$enable_seccomp" = "xno"],
      [AC_MSG_NOTICE([building without the seccomp sandbox])], [
      # openSUSE installs the header below /usr/include/libseccomp and
      # names that directory in libseccomp.pc only.
      AC_PATH_TOOL([PKG_CONFIG], [pkg-config])
      AS_IF([test -n "$PKG_CONFIG"],
        [LIBSECCOMP_CFLAGS=`$PKG_CONFIG --cflags libseccomp 2>/dev/null`])
      sniproxy_save_CPPFLAGS="$CPPFLAGS"
      CPPFLAGS="$CPPFLAGS $LIBSECCOMP_CFLAGS"
      AC_CHECK_HEADER([seccomp.h], [sniproxy_have_seccomp_h=yes],
          [sniproxy_have_seccomp_h=no])
      CPPFLAGS="$sniproxy_save_CPPFLAGS"
      AS_IF([test "x$sniproxy_have_seccomp_h" = "xyes"], [
        AC_SEARCH_LIBS([seccomp_init], [seccomp], [
          AS_IF([test "x$ac_cv_search_seccomp_init" != "xnone required"],
            [LIBSECCOMP_LIBS="$ac_cv_search_seccomp_init"],
            [LIBSECCOMP_LIBS=""])
          AC_DEFINE([HAVE_SECCOMP], 1,
              [Define to 1 if libseccomp and seccomp.h are available])
          sniproxy_have_seccomp=yes
        ])
      ])
      AS_IF([test "x$sniproxy_have_seccomp" != "xyes"], [
        AS_IF([test "x$enable_seccomp" = "xyes"],
          [AC_MSG_ERROR([libseccomp not found and --enable-seccomp given])])
        AC_MSG_WARN([libseccomp not found: building without the seccomp sandbox])
      ])
    ])
    # Needed to keep CAP_NET_RAW for "source client" after dropping root.
    AC_CHECK_HEADERS([linux/capability.h])
    ;;
esac
AC_SUBST([LIBSECCOMP_LIBS])
AC_SUBST([LIBSECCOMP_CFLAGS])

# Check for Capsicum (FreeBSD only)
case "$host_os" in
  freebsd*)
    AC_CHECK_HEADERS([sys/capsicum.h])
    AC_CHECK_FUNCS([cap_enter cap_rights_limit])
    AS_IF([test "x$ac_cv_func_cap_enter" = xyes -a "x$ac_cv_func_cap_rights_limit" = xyes], [
      AC_DEFINE([HAVE_CAPSICUM], 1, [Define to 1 if Capsicum is available])
    ])
    ;;
esac

# macOS only declares IPV6_RECVPKTINFO and IPV6_PKTINFO with this.
case "$host_os" in
  darwin*)
    AC_DEFINE([__APPLE_USE_RFC_3542], 1,
        [Define to 1 for the IPv6 socket options of RFC 3542 on macOS])
    ;;
esac

AC_CHECK_FUNCS([accept4 closefrom daemon setproctitle setproctitle_init explicit_bzero memset_s])

# Enable large file support (so we can log more than 2GB)
AC_SYS_LARGEFILE

AC_CONFIG_FILES([Makefile
                 src/Makefile
                 man/Makefile
                 tests/Makefile
                 scripts/Makefile])

AC_OUTPUT

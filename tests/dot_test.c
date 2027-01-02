/* Lookups over TLS get an answer only from a name server whose certificate
 * is one of an authority to be trusted, and has its name, and that speaks
 * the version asked for. */

#undef NDEBUG
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "loop.h"
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include "address.h"
#include "resolv.h"

#ifdef LIBRESSL_VERSION_NUMBER
/* It does not look at SSL_CERT_FILE and SSL_CERT_DIR */
#define OWN_CAS 0
#else
#define OWN_CAS 1
#endif

static int failed;

static EVP_PKEY *
new_key(void) {
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);

    assert(ctx != NULL && EVP_PKEY_keygen_init(ctx) == 1);
    assert(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx,
                NID_X9_62_prime256v1) == 1);
    assert(EVP_PKEY_keygen(ctx, &key) == 1);
    EVP_PKEY_CTX_free(ctx);

    return key;
}

/* A certificate for dns.test that is its own authority, written to a file */
static X509 *
new_certificate(EVP_PKEY *key, const char *authority, const char *path) {
    X509 *cert = X509_new();

    assert(cert != NULL && X509_set_version(cert, 2) == 1);
    assert(ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1);
    assert(X509_gmtime_adj(X509_getm_notBefore(cert), -3600) != NULL);
    assert(X509_gmtime_adj(X509_getm_notAfter(cert), 3600) != NULL);

    X509_NAME *name = X509_NAME_new();
    assert(name != NULL && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                (const unsigned char *)authority, -1, -1, 0) == 1);
    assert(X509_set_subject_name(cert, name) == 1);
    assert(X509_set_issuer_name(cert, name) == 1);
    X509_NAME_free(name);

    X509_EXTENSION *names = X509V3_EXT_conf_nid(NULL, NULL,
            NID_subject_alt_name, "DNS:dns.test");
    assert(names != NULL && X509_add_ext(cert, names, -1) == 1);
    X509_EXTENSION_free(names);
    assert(X509_set_pubkey(cert, key) == 1);
    assert(X509_sign(cert, key, EVP_sha256()) > 0);

    FILE *file = fopen(path, "w");
    assert(file != NULL && PEM_write_X509(file, cert) == 1);
    assert(fclose(file) == 0);

    return cert;
}

/* Answer every question for an IPv4 address with 192.0.2.7 */
static void
answer(SSL *ssl) {
    static const unsigned char record[] = {
        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7
    };
    unsigned char message[2 + 512 + sizeof(record)];
    size_t len = 0;

    for (;;) {
        int n = SSL_read(ssl, message + len, (int)(2 + 512 - len));
        if (n <= 0)
            return;
        len += (size_t)n;
        if (len < 2 || len < 2 + ((size_t)message[0] << 8 | message[1]))
            continue;

        size_t end = 2 + 12;
        while (end < len && message[end] != 0)
            end += 1 + (size_t)message[end];
        end += 5;
        assert(end <= len);
        int for_ipv4 = message[end - 3] == 1;
        memset(message + 8, 0, 6);
        message[4] = 0x81; /* a response, recursion was wanted */
        message[5] = 0x80; /* and is available */
        message[9] = (unsigned char)for_ipv4;
        if (for_ipv4) {
            memcpy(message + end, record, sizeof(record));
            end += sizeof(record);
        }
        message[0] = (unsigned char)((end - 2) >> 8);
        message[1] = (unsigned char)(end - 2);
        if (SSL_write(ssl, message, (int)end) != (int)end)
            return;
        len = 0;
    }
}

/* Start a server that speaks TLS up to a version, 0 for the newest */
static pid_t
start_server(X509 *cert, EVP_PKEY *key, int max_version, unsigned int *port) {
    struct sockaddr_in sin;
    socklen_t len = sizeof(sin);
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(fd >= 0 && bind(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    assert(listen(fd, 8) == 0);
    assert(getsockname(fd, (struct sockaddr *)&sin, &len) == 0);
    *port = ntohs(sin.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid > 0) {
        close(fd);
        return pid;
    }

    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    assert(ctx != NULL && SSL_CTX_use_certificate(ctx, cert) == 1);
    assert(SSL_CTX_use_PrivateKey(ctx, key) == 1);
    assert(SSL_CTX_set_max_proto_version(ctx, max_version) == 1);
    alarm(120); /* the test may not get to stop it */
    for (;;) {
        int client = accept(fd, NULL, NULL);
        if (client < 0)
            continue;
        if (fork() == 0) {
            SSL *ssl = SSL_new(ctx);
            alarm(30);
            assert(ssl != NULL && SSL_set_fd(ssl, client) == 1);
            if (SSL_accept(ssl) == 1)
                answer(ssl);
            _exit(EXIT_SUCCESS);
        }
        close(client);
    }
}

static int answered;

static void
answer_cb(struct Address *address, void *data) {
    char text[ADDRESS_BUFFER_SIZE];

    answered = address != NULL && strcmp(display_address(address, text,
                sizeof(text)), "192.0.2.7") == 0;
    loop_stop(data);
}

/* Look a name up in a process of its own, with a variable set */
static void
check(const char *server, const char *variable, const char *value,
        int expected) {
    int status;
    pid_t pid = fork();

    assert(pid >= 0);
    if (pid == 0) {
        struct loop *loop = loop_new();
        char *name_server = strdup(server);
        char *servers[] = { name_server, NULL };

        assert(loop != NULL);
        alarm(60);
        if (variable != NULL)
            assert(setenv(variable, value, 1) == 0);
        assert(resolv_init(loop, servers, NULL, RESOLV_MODE_IPV4_ONLY, 0,
                    0) > 0);
        assert(resolv_query("name.test", RESOLV_MODE_IPV4_ONLY, 0, answer_cb,
                    NULL, loop) != NULL);
        assert(loop_run(loop, 0) == 0);
        resolv_shutdown(loop);
        exit(answered ? 0 : 1);
    }
    assert(waitpid(pid, &status, 0) == pid);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != !expected) {
        fprintf(stderr, "%s with %s=%s: status %d, expected %s\n", server,
                variable ? variable : "nothing", value ? value : "", status,
                expected ? "an answer" : "none");
        failed = 1;
    }
}

int
main(void) {
    static const char right[] = "dot_test.right", wrong[] = "dot_test.wrong";
    static const char dir[] = "dot_test.dir";
    char hashed[sizeof(dir) + 16];
    char trusted[64], misnamed[64], insecure[64], old[64], too_old[64];
    unsigned int port, old_port;

    unsetenv("SSL_CERT_FILE");
    unsetenv("SSL_CERT_DIR");

    EVP_PKEY *key = new_key();
    X509_free(new_certificate(key, "wrong", wrong));
    X509 *cert = new_certificate(key, "right", right);
    snprintf(hashed, sizeof(hashed), "%s/%08lx.0", dir,
            X509_subject_name_hash(cert));
    assert(mkdir(dir, 0755) == 0 || access(dir, W_OK) == 0);
    unlink(hashed);
    assert(link(right, hashed) == 0);

    pid_t server = start_server(cert, key, 0, &port);
    pid_t old_server = start_server(cert, key, TLS1_2_VERSION, &old_port);
    snprintf(trusted, sizeof(trusted), "dot://127.0.0.1:%u/dns.test", port);
    snprintf(misnamed, sizeof(misnamed), "dot://127.0.0.1:%u/x.test", port);
    snprintf(insecure, sizeof(insecure), "dot://127.0.0.1:%u/insecure", port);
    snprintf(old, sizeof(old), "dot://127.0.0.1:%u/insecure/tls1.2", old_port);
    snprintf(too_old, sizeof(too_old), "dot://127.0.0.1:%u/insecure/tls1.3",
            old_port);

    /* On FreeBSD a process that has changed its user, as sniproxy has when
     * it was started as root, counts as one with a set-user-ID bit */
    if (geteuid() == 0 && seteuid(65534) == 0)
        assert(seteuid(0) == 0);

    check(insecure, NULL, NULL, 1);
    check(old, NULL, NULL, 1);
    check(too_old, NULL, NULL, 0);
    check(trusted, NULL, NULL, 0);
    check(trusted, "SSL_CERT_FILE", right, OWN_CAS);
    check(trusted, "SSL_CERT_FILE", wrong, 0);
    check(trusted, "SSL_CERT_DIR", dir, OWN_CAS);
    check(misnamed, "SSL_CERT_FILE", right, 0);

    kill(server, SIGKILL);
    waitpid(server, NULL, 0);
    kill(old_server, SIGKILL);
    waitpid(old_server, NULL, 0);
    unlink(right);
    unlink(wrong);
    unlink(hashed);
    rmdir(dir);
    X509_free(cert);
    EVP_PKEY_free(key);

    return failed;
}

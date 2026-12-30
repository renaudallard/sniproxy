#include <stdint.h>
#include <stdlib.h>
#include "protocol.h"
#include "tls.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* The minimum of 1.3 has a path of its own: it looks for the
     * supported_versions extension */
    for (uint8_t minor = 3; minor <= 4; minor++) {
        char *hostname = NULL;

        tls_set_min_client_hello_version(3, minor);
        tls_protocol->parse_packet((const char *)data, size, &hostname);
        free(hostname);
    }

    return 0;
}

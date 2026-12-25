#include <stdint.h>
#include <stdlib.h>
#include "protocol.h"
#include "tls.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *hostname = NULL;

    if (tls_protocol != NULL && tls_protocol->parse_packet != NULL)
        tls_protocol->parse_packet((const char *)data, size, &hostname);

    free(hostname);
    return 0;
}

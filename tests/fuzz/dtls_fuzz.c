#include <stdint.h>
#include <stdlib.h>
#include "protocol.h"
#include "dtls.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *hostname = NULL;

    if (dtls_protocol != NULL && dtls_protocol->parse_packet != NULL)
        dtls_protocol->parse_packet((const char *)data, size, &hostname);

    free(hostname);
    return 0;
}

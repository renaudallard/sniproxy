#include <stdint.h>
#include <stdlib.h>
#include "protocol.h"
#include "http.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *hostname = NULL;

    if (http_protocol != NULL && http_protocol->parse_packet != NULL)
        http_protocol->parse_packet((const char *)data, size, &hostname);

    free(hostname);
    return 0;
}

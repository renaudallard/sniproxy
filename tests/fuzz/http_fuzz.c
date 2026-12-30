#include <stdint.h>
#include <stdlib.h>
#include "protocol.h"
#include "http.h"

static int
parse(const char *data, size_t size) {
    char *hostname = NULL;
    int result = http_protocol->parse_packet(data, size, &hostname);

    free(hostname);
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const char *request = (const char *)data;
    int result = parse(request, size);

    /* sniproxy does not parse again when request_may_complete() says that
     * what followed an incomplete part cannot have completed the request */
    const size_t parts[] = { size / 4, size / 2, size > 0 ? size - 1 : 0 };
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++)
        if (parts[i] > 0 && parse(request, parts[i]) == -1 &&
                !http_protocol->request_may_complete(request, size, parts[i]) &&
                result >= 0)
            abort();

    return 0;
}

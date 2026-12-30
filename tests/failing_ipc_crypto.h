#ifndef FAILING_IPC_CRYPTO_H
#define FAILING_IPC_CRYPTO_H

#include <sys/types.h>

enum failing_side { FAIL_MAIN, FAIL_HELPER };

void failing_sends_init(void);
void fail_sends(enum failing_side, int ms);
int failed_sends(void);
void fail_rekey(void);
pid_t last_helper(void);

#endif

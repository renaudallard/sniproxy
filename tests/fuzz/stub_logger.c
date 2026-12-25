/* The logger of the harnesses: a message is dropped, fatal() aborts */
#include <stdlib.h>
#include "logger.h"

void fatal(const char *fmt __attribute__((unused)), ...) {
    abort();
}

void err(const char *fmt __attribute__((unused)), ...) {}
void warn(const char *fmt __attribute__((unused)), ...) {}
void notice(const char *fmt __attribute__((unused)), ...) {}
void info(const char *fmt __attribute__((unused)), ...) {}
void debug(const char *fmt __attribute__((unused)), ...) {}
void log_msg(struct Logger *logger __attribute__((unused)),
        int priority __attribute__((unused)),
        const char *fmt __attribute__((unused)), ...) {}

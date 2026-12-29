/* A logger that the kernel has no memory to pass messages to for a while must
 * go on: only the lines of that time are missing, and they are counted. */

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "logger.h"
#include "failing_ipc_crypto.h"

static void
read_file(const char *path, char *text, size_t size) {
    FILE *file = fopen(path, "r");
    size_t len = 0;

    if (file != NULL) {
        len = fread(text, 1, size - 1, file);
        fclose(file);
    }
    text[len] = '\0';
}

/* The logger writes in its own time: give it five seconds */
static int
appears(const char *path, const char *line) {
    const struct timespec pause = { 0, 10 * 1000000L };
    char text[4096];

    for (int i = 0; i < 500; i++) {
        read_file(path, text, sizeof(text));
        if (strstr(text, line) != NULL)
            return 1;
        nanosleep(&pause, NULL);
    }

    return 0;
}

int
main(void) {
    char cwd[PATH_MAX - 32], path[PATH_MAX], rotated[PATH_MAX];
    char text[4096];

    /* As root the logger takes no relative path */
    assert(getcwd(cwd, sizeof(cwd)) != NULL);
    snprintf(path, sizeof(path), "%s/logger_send_test.out", cwd);
    snprintf(rotated, sizeof(rotated), "%s/logger_send_test.out.1", cwd);
    unlink(path);
    unlink(rotated);

    failing_sends_init();
    struct Logger *logger = new_file_logger(path);
    assert(logger != NULL);
    set_default_logger(logger);
    assert(logger_process_is_active());

    notice("line one");
    fail_sends(FAIL_MAIN, 60000);
    notice("line two");
    assert(failed_sends() == 1);
    fail_sends(FAIL_MAIN, 0);
    assert(logger_process_is_active());
    notice("line three");
    assert(appears(path, "1 log messages were dropped"));
    read_file(path, text, sizeof(text));
    assert(strstr(text, "line one") != NULL);
    assert(strstr(text, "line two") == NULL);
    assert(strstr(text, "line three") != NULL);

    /* A rotation is not given up at once */
    assert(rename(path, rotated) == 0);
    fail_sends(FAIL_MAIN, 40);
    reopen_loggers();
    assert(failed_sends() > 0);
    fail_sends(FAIL_MAIN, 0);
    assert(logger_process_is_active());
    notice("line four");
    assert(appears(path, "line four"));

    unlink(path);
    unlink(rotated);

    return 0;
}

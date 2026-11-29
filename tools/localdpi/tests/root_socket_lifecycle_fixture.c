#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* A native process with the socket helper's ready/exit protocol.
 * The Android lifecycle test verifies ownership with the real pidfd helper. */
int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts("dppass-root-socket/1");
        return 0;
    }
    int planned = getenv("DPPASS_SOCKET_TEST_REQUIRE_PLAN") != NULL;
    if (argc != (planned ? 4 : 3) || strcmp(argv[1], "serve") != 0)
        return 1;
    if (planned && strcmp(argv[3], "tcp-plan") != 0)
        return 1;
    puts(getenv("DPPASS_SOCKET_TEST_BAD_READY") ? "unready" : "ready");
    fflush(stdout);
    for (;;)
        pause();
}

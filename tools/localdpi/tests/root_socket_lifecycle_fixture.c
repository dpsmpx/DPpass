#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* A native process with the socket helper's ready/exit protocol.
 * The Android lifecycle test verifies ownership with the real pidfd helper. */
int main(int argc, char **argv) {
    const char *name = strrchr(argv[0], '/');
    if (strstr(name == NULL ? argv[0] : name + 1, "dppass-root-packet") != NULL) {
        if (argc == 2 && strcmp(argv[1], "--version") == 0) {
            puts("dppass-root-packet/1");
            return 0;
        }
        if (argc != 3 || strcmp(argv[1], "serve") != 0 || strcmp(argv[2], "46192") != 0)
            return 1;
        puts(getenv("DPPASS_SOCKET_TEST_BAD_READY") ? "ready" : "ready 3 1=pass 2=pass 3=pass");
        fflush(stdout);
        for (;;)
            pause();
    }
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts("dppass-root-socket/1");
        return 0;
    }
    int planned = getenv("DPPASS_SOCKET_TEST_REQUIRE_PLAN") != NULL;
    int evidence = getenv("DPPASS_SOCKET_TEST_REQUIRE_EVIDENCE") != NULL;
    if (argc != (evidence ? 7 : planned ? 4 : 3) || strcmp(argv[1], "serve") != 0)
        return 1;
    if ((planned || evidence) && strcmp(argv[3], "tcp-plan") != 0)
        return 1;
    if (evidence) {
        FILE *epoch = fopen(argv[4], "r");
        if (epoch == NULL || strcmp(argv[5], "0123456789abcdef0123456789abcdef") != 0)
            return 1;
        fclose(epoch);
        FILE *snapshot = fopen(argv[6], "w");
        if (snapshot == NULL)
            return 1;
        fputs("fixture\n", snapshot);
        fclose(snapshot);
    }
    puts(getenv("DPPASS_SOCKET_TEST_BAD_READY") ? "unready" : "ready");
    fflush(stdout);
    for (;;)
        pause();
}

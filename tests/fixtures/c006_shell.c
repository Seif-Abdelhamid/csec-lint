#include <stdlib.h>
#include <stdio.h>

void ping(const char *host) {
    char cmd[128];
    snprintf(cmd, sizeof cmd, "ping -c1 %s", host);
    system(cmd); // expect: C006
    FILE *p = popen(cmd, "r"); // expect: C006
    if (p) pclose(p);
}

void uptime(void) {
    system("uptime");
}

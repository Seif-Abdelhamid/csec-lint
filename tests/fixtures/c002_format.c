#include <stdio.h>
#include <syslog.h>

void log_user(const char *msg, FILE *f) {
    printf(msg); // expect: C002
    fprintf(f, msg); // expect: C002
    syslog(LOG_INFO, msg); // expect: C002
}

void log_user_safe(const char *msg, FILE *f) {
    printf("%s", msg);
    fprintf(f, "%s\n", msg);
    syslog(LOG_INFO, "%s", msg);
}

#include <stdio.h>
#include <string.h>

void greet(const char *name) {
    char buf[16];
    strcpy(buf, name); // expect: C001
    strcat(buf, "!"); // expect: C001
    sprintf(buf, "hi %s", name); // expect: C001
    puts(buf);
}

void greet_safe(const char *name) {
    char buf[16];
    snprintf(buf, sizeof buf, "hi %s", name);
    strncpy(buf, name, sizeof buf - 1);
    buf[sizeof buf - 1] = '\0';
    puts(buf);
}

void headers(int code, const char *method) {
    char buf[1024];
    char env[32];
    sprintf(buf, "HTTP/1.0 200 OK\r\n");
    sprintf(buf, "Content-Length: %d\r\n", code);
    strcpy(buf, "\r\n");
    sprintf(env, "REQUEST_METHOD=%s", method); // expect: C001
    strcpy(env, "a string that is much longer than thirty-two bytes"); // expect: C001
}

void paths(const char *user) {
    char url[255];
    char path[512];
    char small[64];
    snprintf(url, sizeof url, "%s", user);
    sprintf(path, "htdocs%s", url);
    sprintf(small, "htdocs%s", url); // expect: C001
}

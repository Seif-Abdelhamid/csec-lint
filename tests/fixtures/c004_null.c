#include <stdlib.h>
#include <string.h>

struct node { int v; struct node *next; };

int *make(int n) {
    int *a = malloc(sizeof(int) * 4);
    a[0] = n; // expect: C004
    return a;
}

struct node *push(struct node *head, int v) {
    struct node *nd;
    nd = malloc(sizeof *nd);
    nd->v = v; // expect: C004
    nd->next = head;
    return nd;
}

int *make_safe(int n) {
    int *a = malloc(sizeof(int) * 4);
    if (a == NULL) return NULL;
    a[0] = n;
    return a;
}

char *dup_safe(const char *s) {
    char *p = malloc(strlen(s) + 1);
    if (!p) return NULL;
    memcpy(p, s, strlen(s) + 1);
    return p;
}

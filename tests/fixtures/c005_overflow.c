#include <stdlib.h>
#include <stdio.h>

struct rec { char name[32]; int id; };

struct rec *load(FILE *f) {
    unsigned int count;
    fscanf(f, "%u", &count);
    struct rec *r = malloc(count * sizeof(struct rec)); // expect: C005
    return r;
}

struct rec *load_safe(FILE *f) {
    unsigned int count;
    fscanf(f, "%u", &count);
    if (count > 1000) return NULL;
    struct rec *r = malloc(count * sizeof(struct rec));
    return r;
}

struct rec *load_calloc(FILE *f) {
    unsigned int count;
    fscanf(f, "%u", &count);
    return calloc(count, sizeof(struct rec));
}

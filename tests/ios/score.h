#ifndef SWEAT_SCORE_H
#define SWEAT_SCORE_H

#include <stdint.h>
#include <stddef.h>

int64_t sweat_score(int64_t points, int64_t streak);
int64_t sweat_round(int64_t points);
int64_t host_bonus(const char *name, size_t length);

#endif

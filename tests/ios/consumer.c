#include "score.h"

int64_t host_bonus(const char *name, size_t length) {
    return length == 6 && name[0] == 's' && name[5] == 'k' ? 5 : 0;
}

int main(void) {
    if (sweat_score(-12, 1) != 0) return 1;
    if (sweat_score(12, 2) != 24) return 2;
    if (sweat_score(12, 4) != 36) return 3;
    if (sweat_round(12) != 41) return 4;
    return 0;
}

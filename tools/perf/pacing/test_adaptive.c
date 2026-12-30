#include "adaptive.h"

#ifdef _WIN32
__declspec(dllexport)
#endif
int check_rate(void)
{
    struct rate_state one = {UNLIMITED, 0}, fast = {UNLIMITED, 0};
    /* Образцы ниже порога, короткие окна, заданный предел ровно 8%. */
    if (next_rate(&one, 127, 40, 1000000, 400000) != UNLIMITED ||
        next_rate(&one, 200, 30, 1000000, 240000) != UNLIMITED ||
        next_rate(&one, 200, 16, 1000000, 400000) != UNLIMITED)
        return 1;
    one.cap = next_rate(&one, 200, 17, 1000000, 400000);
    if (one.cap != 2250000U || next_rate(&fast, 90000, 5, 80000000, 400000) != UNLIMITED)
        return 2;
    if (next_rate(&one, 200, 18, 1000000, 400000) >= one.cap ||
        next_rate(&one, 200, 10, 1000000, 400000) != one.cap)
        return 3;
    for (int i = 1; i <= 8; ++i) {
        unsigned int next = next_rate(&one, 200, 2, 1000000, 400000);
        if ((i < 3 && next != one.cap) || (i >= 3 && next <= one.cap))
            return 4;
        one.cap = next;
    }
    if (one.cap != UNLIMITED)
        return 5;
    one.cap = 500000;
    if (next_rate(&one, 200, 80, 50000, 400000) != MIN_RATE ||
        next_rate(&one, 200, 80, 0, 400000) != one.cap ||
        next_rate(&one, 0, 0, 0, 2100000) != UNLIMITED)
        return 6;
    return 0;
}

#ifndef _WIN32
int main(void)
{
    return check_rate();
}
#endif

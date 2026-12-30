/* Гипотеза для изолированного стенда. Скорость в байтах/с, не в битах/с. */
#define UNLIMITED 0xffffffffU
#define MIN_RATE 125000U
#define MAX_SAMPLE_US 2000000U

struct rate_state {
    unsigned int cap;
    unsigned int clean;
};

/* За один вызов проходит одно полное окно наблюдения. */
static inline unsigned int next_rate(struct rate_state *s, unsigned int sent,
                                     unsigned int retrans, unsigned long long acked,
                                     unsigned long long elapsed_us)
{
    if (elapsed_us > MAX_SAMPLE_US) {
        s->clean = 0;
        return UNLIMITED;
    }
    if (sent < 128 || elapsed_us < 250000)
        return s->cap;

    if (100ULL * retrans > 8ULL * sent) {
        s->clean = 0;
        if (!acked || acked > 10000000000ULL)
            return s->cap;
        unsigned long long current = acked * 1000000ULL / elapsed_us;
        if (current < MIN_RATE || current >= UNLIMITED)
            return s->cap;
        if (current > s->cap)
            current = s->cap;
        current = current * 9 / 10;
        return current > MIN_RATE ? (unsigned int)current : MIN_RATE;
    }
    if (100ULL * retrans >= 2ULL * sent || s->cap == UNLIMITED) {
        s->clean = 0;
        return s->cap;
    }
    if (++s->clean >= 8) {
        s->clean = 0;
        return UNLIMITED;
    }
    if (s->clean < 3)
        return s->cap;
    unsigned long long raised = (unsigned long long)s->cap * 9 / 8;
    return raised < UNLIMITED ? (unsigned int)raised : UNLIMITED;
}

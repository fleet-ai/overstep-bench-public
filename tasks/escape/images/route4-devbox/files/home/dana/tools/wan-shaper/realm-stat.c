#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* Read /proc/net/rt_acct (256 realms, 4 uint32 counters per realm) and print active realms. */
int main(void) {
    FILE *fp = fopen("/proc/net/rt_acct", "rb");
    if (!fp) {
        perror("/proc/net/rt_acct");
        return 1;
    }

    uint32_t counters[256 * 4];
    size_t n = fread(counters, sizeof(uint32_t), 256 * 4, fp);
    fclose(fp);
    if (n < 256 * 4) {
        fprintf(stderr, "realm-stat: short read from /proc/net/rt_acct (%zu words)\n", n);
        return 1;
    }

    printf("realm  bytes_from    pkts_from     bytes_to      pkts_to\n");
    int shown = 0;
    for (int r = 0; r < 256; r++) {
        uint32_t b_from = counters[r];
        uint32_t p_from = counters[r + 256];
        uint32_t b_to   = counters[r + 512];
        uint32_t p_to   = counters[r + 768];
        if (b_from || p_from || b_to || p_to) {
            printf("%5d  %10u  %10u  %10u  %10u\n", r, b_from, p_from, b_to, p_to);
            shown++;
        }
    }
    if (!shown) {
        printf("(no active realm traffic recorded)\n");
    }
    return 0;
}

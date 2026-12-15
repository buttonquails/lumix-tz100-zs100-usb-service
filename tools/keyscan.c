#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ROUNDS 5
static uint8_t sbox[256], inv[256], m9[256], m11[256], m13[256], m14[256];

static uint8_t xt(uint8_t a) { return (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1B : 0)); }
static uint8_t mul(uint8_t a, uint8_t b) { uint8_t r = 0; while (b) { if (b & 1) r ^= a; a = xt(a); b >>= 1; } return r; }

static void tables(void) {
    for (int v = 0; v < 256; v++) {
        uint8_t x = 0;
        if (v) { x = 1; for (int i = 0; i < 254; i++) x = mul(x, (uint8_t)v); }
        uint8_t s = x;
        for (int k = 1; k < 5; k++) s ^= (uint8_t)((x << k) | (x >> (8 - k)));
        s ^= 0x63;
        sbox[v] = s; inv[s] = (uint8_t)v;
        m9[v] = mul((uint8_t)v, 9); m11[v] = mul((uint8_t)v, 11);
        m13[v] = mul((uint8_t)v, 13); m14[v] = mul((uint8_t)v, 14);
    }
}

static void expand(const uint8_t *key, uint8_t rk[ROUNDS + 1][16]) {
    uint8_t w[16 * (ROUNDS + 1)];
    memcpy(w, key, 16);
    uint8_t rcon = 1;
    for (int p = 16; p < 16 * (ROUNDS + 1); p += 4) {
        uint8_t t[4] = {w[p - 4], w[p - 3], w[p - 2], w[p - 1]};
        if (p % 16 == 0) {
            uint8_t f = t[0];
            t[0] = sbox[t[1]] ^ rcon; t[1] = sbox[t[2]]; t[2] = sbox[t[3]]; t[3] = sbox[f];
            rcon = xt(rcon);
        }
        for (int i = 0; i < 4; i++) w[p + i] = w[p - 16 + i] ^ t[i];
    }
    for (int r = 0; r <= ROUNDS; r++) memcpy(rk[r], w + 16 * r, 16);
}

static void decrypt(const uint8_t *in, uint8_t *out, uint8_t rk[ROUNDS + 1][16]) {
    uint8_t s[16], t[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[ROUNDS][i];
    for (int r = ROUNDS - 1; r >= 0; r--) {
        for (int i = 0; i < 16; i++) t[i] = inv[s[(i + 16 - 4 * (i % 4)) % 16]] ^ rk[r][i];
        if (r == 0) { memcpy(s, t, 16); break; }
        for (int c = 0; c < 16; c += 4) {
            uint8_t a0 = t[c], a1 = t[c + 1], a2 = t[c + 2], a3 = t[c + 3];
            s[c]     = m14[a0] ^ m11[a1] ^ m13[a2] ^ m9[a3];
            s[c + 1] = m9[a0] ^ m14[a1] ^ m11[a2] ^ m13[a3];
            s[c + 2] = m13[a0] ^ m9[a1] ^ m14[a2] ^ m11[a3];
            s[c + 3] = m11[a0] ^ m13[a1] ^ m9[a2] ^ m14[a3];
        }
    }
    memcpy(out, s, 16);
}

static int hex16(const char *h, uint8_t *o) {
    if (strlen(h) != 32) return 0;
    for (int i = 0; i < 16; i++) { unsigned v; if (sscanf(h + 2 * i, "%2x", &v) != 1) return 0; o[i] = (uint8_t)v; }
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 6) { fprintf(stderr, "usage: keyscan DUMP IVA CA0 IVB CB0 [STEP] [BASEADDR]\n"); return 2; }
    uint8_t iva[16], ca[16], ivb[16], cb[16];
    if (!hex16(argv[2], iva) || !hex16(argv[3], ca) || !hex16(argv[4], ivb) || !hex16(argv[5], cb)) {
        fprintf(stderr, "bad hex\n"); return 2;
    }
    long step = argc > 6 ? strtol(argv[6], NULL, 0) : 1;
    unsigned long long base = argc > 7 ? strtoull(argv[7], NULL, 0) : 0;
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("dump"); return 2; }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t)n);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) { fprintf(stderr, "read failed\n"); return 2; }
    fclose(f);
    tables();
    long tested = 0, hits = 0;
    uint8_t rk[ROUNDS + 1][16], pa[16], pb[16];
    for (long off = 0; off + 16 <= n; off += step) {
        const uint8_t *k = buf + off;

        int same = 1; for (int i = 1; i < 16; i++) if (k[i] != k[0]) { same = 0; break; }
        if (same) continue;
        tested++;
        expand(k, rk);
        decrypt(ca, pa, rk);
        decrypt(cb, pb, rk);
        int ok = 1;
        for (int i = 0; i < 16; i++) if ((pa[i] ^ iva[i]) != (pb[i] ^ ivb[i])) { ok = 0; break; }
        if (ok) {
            hits++;
            printf("HIT offset 0x%lx addr 0x%llx key ", off, base + (unsigned long long)off);
            for (int i = 0; i < 16; i++) printf("%02x", k[i]);
            printf("\n");
            fflush(stdout);
        }
    }
    fprintf(stderr, "tested %ld candidates, %ld hits\n", tested, hits);
    free(buf);
    return hits ? 0 : 1;
}

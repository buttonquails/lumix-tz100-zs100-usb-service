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

static int hex16(const char *h, uint8_t *o){ if(strlen(h)!=32)return 0; for(int i=0;i<16;i++){unsigned v; if(sscanf(h+2*i,"%2x",&v)!=1)return 0; o[i]=(uint8_t)v;} return 1; }

int main(int argc,char**argv){
  uint8_t key[16],iv[16],rk[ROUNDS+1][16],p[16];
  if(argc!=5||!hex16(argv[1],key)||!hex16(argv[2],iv)){fprintf(stderr,"usage\n");return 2;}
  FILE*f=fopen(argv[3],"rb"); fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET);
  uint8_t*b=malloc(n), *o=malloc(n); if(fread(b,1,n,f)!=(size_t)n)return 2; fclose(f);
  tables(); expand(key,rk);
  const uint8_t*prev=iv;
  for(long i=0;i+16<=n;i+=16){ decrypt(b+i,p,rk); for(int j=0;j<16;j++) o[i+j]=p[j]^prev[j]; prev=b+i; }
  FILE*g=fopen(argv[4],"wb"); fwrite(o,1,n,g); fclose(g); return 0; }

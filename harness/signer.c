// 計測用の BIP-340 署名器（libsecp256k1）。node の純 JS の署名は遅く、洪水の分の署名を作れないため。
// stdin に 1 行ずつ:
//   K <秘密鍵 hex>            → x-only 公開鍵 hex
//   S <秘密鍵 hex> <msg hex>   → 署名 hex（msg は 32 バイト。イベントの id）
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <stdio.h>
#include <string.h>

static int unhex(const char *s, unsigned char *out, size_t n) {
  for (size_t i = 0; i < n; i++) {
    unsigned int v;
    if (sscanf(s + 2 * i, "%2x", &v) != 1) return 0;
    out[i] = (unsigned char)v;
  }
  return 1;
}

static void puthex(const unsigned char *b, size_t n) {
  static const char *d = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    putchar(d[b[i] >> 4]);
    putchar(d[b[i] & 15]);
  }
  putchar('\n');
}

int main(void) {
  secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
  char line[512];
  unsigned char sk[32], msg[32], sig[64], pub[32];
  secp256k1_keypair kp;
  secp256k1_xonly_pubkey xp;
  while (fgets(line, sizeof line, stdin)) {
    if (!unhex(line + 2, sk, 32) || !secp256k1_keypair_create(ctx, &kp, sk)) {
      puts("error");
    } else if (line[0] == 'K') {
      secp256k1_keypair_xonly_pub(ctx, &xp, NULL, &kp);
      secp256k1_xonly_pubkey_serialize(ctx, pub, &xp);
      puthex(pub, 32);
    } else if (line[0] == 'S' && unhex(line + 67, msg, 32) &&
               secp256k1_schnorrsig_sign32(ctx, sig, msg, &kp, NULL)) {
      puthex(sig, 64);
    } else {
      puts("error");
    }
  }
  fflush(stdout);
  return 0;
}

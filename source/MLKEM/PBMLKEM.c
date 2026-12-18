#include "PBMLKEM.h"
#include "vendor/mlkem/mlkem_native.h"
#include <Security/SecRandom.h>
#include <string.h>

#if PB_MLKEM_PARAMETER == 768
#undef PB_MLKEM_PK
#undef PB_MLKEM_SK
#undef PB_MLKEM_CT
#define PB_MLKEM_PK PB_MLKEM768_PK
#define PB_MLKEM_SK PB_MLKEM768_SK
#define PB_MLKEM_CT PB_MLKEM768_CT
#define PBMLKEMKeypair PBMLKEM768Keypair
#define PBMLKEMEncapsulate PBMLKEM768Encapsulate
#define PBMLKEMDecapsulate PBMLKEM768Decapsulate
#define PBMLKEMSelfTest PBMLKEM768SelfTest
#define pb_mlkem_keypair_derand pb_mlkem768_keypair_derand
#define pb_mlkem_enc_derand pb_mlkem768_enc_derand
#define pb_mlkem_dec pb_mlkem768_dec
#else

void PBMLKEMClear(void *buffer, size_t length) {
    volatile uint8_t *bytes = buffer;
    while (length--) *bytes++ = 0;
}
#endif

int PBMLKEMKeypair(uint8_t *pk, uint8_t *sk) {
    uint8_t coins[64];
    int result = SecRandomCopyBytes(kSecRandomDefault, sizeof(coins), coins);
    if (!result) result = pb_mlkem_keypair_derand(pk, sk, coins);
    PBMLKEMClear(coins, sizeof(coins));
    if (result) { PBMLKEMClear(pk, PB_MLKEM_PK); PBMLKEMClear(sk, PB_MLKEM_SK); }
    return result;
}
int PBMLKEMEncapsulate(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    uint8_t coins[32];
    int result = SecRandomCopyBytes(kSecRandomDefault, sizeof(coins), coins);
    if (!result) result = pb_mlkem_enc_derand(ct, ss, pk, coins);
    PBMLKEMClear(coins, sizeof(coins));
    if (result) { PBMLKEMClear(ct, PB_MLKEM_CT); PBMLKEMClear(ss, PB_MLKEM_SS); }
    return result;
}
int PBMLKEMDecapsulate(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    return pb_mlkem_dec(ss, ct, sk);
}
int PBMLKEMSelfTest(void) {
    uint8_t pk[PB_MLKEM_PK], sk[PB_MLKEM_SK], ct[PB_MLKEM_CT], a[32], b[32];
    int result = PBMLKEMKeypair(pk, sk);
    if (!result) result = PBMLKEMEncapsulate(ct, a, pk);
    if (!result) result = PBMLKEMDecapsulate(b, ct, sk);
    if (!result && memcmp(a, b, 32)) result = -1;
    PBMLKEMClear(pk, sizeof(pk)); PBMLKEMClear(sk, sizeof(sk));
    PBMLKEMClear(ct, sizeof(ct)); PBMLKEMClear(a, sizeof(a)); PBMLKEMClear(b, sizeof(b));
    return result;
}

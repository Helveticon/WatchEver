#include "PBMLKEM.h"
#include "vendor/mlkem/mlkem_native.h"
#include "vendor/expected_test_vectors.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>

#if PB_MLKEM_PARAMETER == 768
#undef PB_MLKEM_PK
#undef PB_MLKEM_SK
#undef PB_MLKEM_CT
#define PB_MLKEM_PK PB_MLKEM768_PK
#define PB_MLKEM_SK PB_MLKEM768_SK
#define PB_MLKEM_CT PB_MLKEM768_CT
#define PBMLKEMDecapsulate PBMLKEM768Decapsulate
#define PBMLKEMEncapsulate PBMLKEM768Encapsulate
#define PBMLKEMSelfTest PBMLKEM768SelfTest
#define pb_mlkem_keypair_derand pb_mlkem768_keypair_derand
#define pb_mlkem_enc_derand pb_mlkem768_enc_derand
#endif

int main(void) {
    uint8_t pk[PB_MLKEM_PK], sk[PB_MLKEM_SK], ct[PB_MLKEM_CT], ss[32], ss2[32], coins[64];
    memcpy(coins, test_vector_d, 32); memcpy(coins+32, test_vector_z, 32);
    assert(pb_mlkem_keypair_derand(pk, sk, coins) == 0);
    assert(memcmp(pk, test_vector_pk, sizeof(pk)) == 0);
    assert(memcmp(sk, test_vector_sk, sizeof(sk)) == 0);
    assert(pb_mlkem_enc_derand(ct, ss, pk, test_vector_m) == 0);
    assert(memcmp(ct, test_vector_ct, sizeof(ct)) == 0);
    assert(memcmp(ss, test_vector_ss, sizeof(ss)) == 0);
    assert(PBMLKEMDecapsulate(ss2, ct, sk) == 0 && memcmp(ss, ss2, 32) == 0);
    ct[100] ^= 1;
    assert(PBMLKEMDecapsulate(ss2, ct, sk) == 0 && memcmp(ss, ss2, 32) != 0);
    pk[0] = 255; pk[1] |= 15;
    assert(PBMLKEMEncapsulate(ct, ss, pk) != 0);
    for (unsigned i=0; i<32; i++) assert(PBMLKEMSelfTest() == 0);
    printf("PASS: ML-KEM-%d upstream known-answer vectors, invalid ciphertext/key, 32 secure-RNG exchanges\n",MLK_CONFIG_PARAMETER_SET);
    return 0;
}

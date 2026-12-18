#include <stdint.h>
#include <stddef.h>
#define PB_MLKEM_PK 1568
#define PB_MLKEM_SK 3168
#define PB_MLKEM_CT 1568
#define PB_MLKEM_SS 32
#define PB_MLKEM768_PK 1184
#define PB_MLKEM768_SK 2400
#define PB_MLKEM768_CT 1088
int PBMLKEM768Keypair(uint8_t *pk, uint8_t *sk);
int PBMLKEM768Encapsulate(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int PBMLKEM768Decapsulate(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int PBMLKEM768SelfTest(void);
int PBMLKEMKeypair(uint8_t *pk, uint8_t *sk);
int PBMLKEMEncapsulate(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int PBMLKEMDecapsulate(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int PBMLKEMSelfTest(void);
void PBMLKEMClear(void *buffer, size_t length);

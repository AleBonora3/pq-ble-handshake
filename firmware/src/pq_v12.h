#ifndef PQ_V12_H
#define PQ_V12_H

#include "pq_v1_cp3.h"

enum { V12_FULL = 0x40, V12_OFFER, V12_GET, V12_PUBLIC, V12_CT };
#if defined(CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH)
#include "pq_v13.h"
#define PQ_FULL_HELLO_SIZE (59U + PQ_V13_BINDING_SIZE)
#else
#define PQ_FULL_HELLO_SIZE 59U
#endif
enum { V12_FRAG_HEADER = 28, V12_MIN_BUDGET = 104,
       V12_PK_SIZE = 1184, V12_CT_SIZE = 1088, V12_SK_SIZE = 2400 };

struct v12_exchange {
	uint8_t full[PQ_FULL_HELLO_SIZE], offer[PQ_FULL_HELLO_SIZE];
	uint8_t sec[PQ_V1_SEC_INFO_FRAME_SIZE], pk[V12_PK_SIZE], ct[V12_CT_SIZE];
	uint8_t sk[V12_SK_SIZE];
};

int v12_keygen(struct v12_exchange *x, unsigned budget);
int v12_decap(struct v12_exchange *x, struct pq_v1_cp3_handshake *h,
	uint8_t ready[PQ_V1_READY_CP3_FRAME_SIZE]);
int v12_transcript(const struct v12_exchange *x, uint8_t th[32]);
int v12_fragment(const struct v12_exchange *x, uint8_t kind, unsigned index,
	const uint8_t *wire, size_t len, size_t *offset, size_t *size);
bool v12_header(const uint8_t *wire, size_t len, uint8_t kind);
bool pq_full_hello_valid(const uint8_t *wire, uint8_t kind);
void v12_put_header(uint8_t *wire, uint8_t kind, size_t payload);
#endif

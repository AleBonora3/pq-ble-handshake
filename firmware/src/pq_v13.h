#ifndef PQ_V13_H
#define PQ_V13_H

#include "pq_v1_cp3.h"

#define PQ_V13_CREDENTIAL_SIZE 80U
#define PQ_V13_BINDING_SIZE 32U

struct pq_v13_credential {
	uint8_t binding[PQ_V13_BINDING_SIZE];
	uint8_t early[32];
	bool valid;
};

int pq_v13_credential_init(struct pq_v13_credential *credential,
	const uint8_t record[PQ_V13_CREDENTIAL_SIZE]);
/* Immutable after startup. Reset clears this credential and all RAM tickets. */
const struct pq_v13_credential *pq_v13_active_credential(void);
int pq_v13_provision(void);
int pq_v13_full_derive(const struct pq_v13_credential *credential, uint8_t ss[32],
	const uint8_t ready[PQ_V1_READY_CP3_FRAME_SIZE], struct pq_v1_cp3_handshake *keys);
int pq_v13_resume_key(const struct pq_v13_credential *credential,
	const uint8_t root[32], uint8_t key[32]);

#endif

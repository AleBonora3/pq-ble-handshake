#include <errno.h>
#include <string.h>
#include "pq_v13.h"

int pq_v13_credential_init(struct pq_v13_credential *credential,
	const uint8_t record[PQ_V13_CREDENTIAL_SIZE])
{
	static const uint8_t zero[32];
	static const uint8_t label[] = PQ_APP_DOMAIN "/CREDENTIAL/CENTRAL/PERIPHERAL";
	const uint8_t *parts[] = {label, record};
	const size_t sizes[] = {sizeof(label) - 1U, 48U};
	int ret = -EINVAL;

	pq_v1_cp3_clear(credential, sizeof(*credential));
	if (!memcmp(record, zero, 16U) || !memcmp(record + 16U, zero, 16U) ||
	    !memcmp(record, record + 16U, 16U) || !memcmp(record + 32U, zero, 16U) ||
	    pq_v1_cp3_equal(record + 48U, zero)) { return ret; }
	ret = pq_crypto_hash_parts(parts, sizes, 2U, credential->binding);
	if (!ret) { ret = pq_crypto_mac(zero, record + 48U, 32U, credential->early); }
	if (!ret) { credential->valid = true; }
	else { pq_v1_cp3_clear(credential, sizeof(*credential)); }
	return ret;
}

int pq_v13_full_derive(const struct pq_v13_credential *credential, uint8_t ss[32],
	const uint8_t ready[PQ_V1_READY_CP3_FRAME_SIZE], struct pq_v1_cp3_handshake *keys)
{
	const uint8_t *parts[] = {ready + 8U, ready};
	const size_t sizes[] = {32U, PQ_V1_READY_CP3_FRAME_SIZE};
	uint8_t th[32], salt[32];
	int ret = -EACCES;

	if (credential->valid) { ret = pq_crypto_hash_parts(parts, sizes, 2U, th); }
	if (!ret) { ret = pq_v1_cp3_expand(credential->early, PQ_APP_DOMAIN "/FULL-DERIVED", th, salt); }
	if (!ret) { ret = pq_v1_cp3_derive_with_salt(ss, salt, th, keys); }
	if (ret) { pq_v1_cp3_clear(keys, sizeof(*keys)); }
	pq_v1_cp3_clear(ss, 32U);
	pq_v1_cp3_clear(th, sizeof(th));
	pq_v1_cp3_clear(salt, sizeof(salt));
	return ret;
}

int pq_v13_resume_key(const struct pq_v13_credential *credential,
	const uint8_t root[32], uint8_t key[32])
{
	uint8_t salt[32];
	int ret = -EACCES;

	if (credential->valid) {
		ret = pq_v1_cp3_expand(credential->early, PQ_APP_DOMAIN "/RESUME-PSK",
			credential->binding, salt);
	}
	if (!ret) { ret = pq_crypto_mac(salt, root, 32U, key); }
	if (ret) { pq_v1_cp3_clear(key, 32U); }
	pq_v1_cp3_clear(salt, sizeof(salt));
	return ret;
}

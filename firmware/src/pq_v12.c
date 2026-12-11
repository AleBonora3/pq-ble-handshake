#include <errno.h>
#include <string.h>
#include <mlkem_native.h>
#include <psa/crypto.h>
#include "pq_v12.h"

static unsigned be16(const uint8_t *p)
{
	return ((unsigned)p[0] << 8) | p[1];
}

bool v12_header(const uint8_t *wire, size_t len, uint8_t kind)
{
	return wire && len >= 8 && len <= 512 && !memcmp(wire, "PQV1", 4) &&
		wire[4] == 0x12 && wire[5] == kind && be16(wire + 6) == len - 8;
}

void v12_put_header(uint8_t *wire, uint8_t kind, size_t payload)
{
	memcpy(wire, "PQV1", 4);
	wire[4] = 0x12;
	wire[5] = kind;
	wire[6] = payload >> 8;
	wire[7] = payload;
}

static bool hello(const uint8_t *wire, uint8_t kind)
{
	return v12_header(wire, V12_HELLO_SIZE, kind) && wire[8] == 1 &&
		be16(wire + 57) >= V12_MIN_BUDGET && be16(wire + 57) <= 512;
}

int v12_keygen(struct v12_exchange *x, unsigned budget)
{
	uint8_t coins[64];
	int ret = -EINVAL;
	if (!hello(x->full, V12_FULL) || budget < V12_MIN_BUDGET || budget > 512) {
		goto out;
	}
	if (budget > be16(x->full + 57)) { budget = be16(x->full + 57); }
	memcpy(x->offer, x->full, V12_HELLO_SIZE);
	x->offer[5] = V12_OFFER;
	x->offer[57] = budget >> 8;
	x->offer[58] = budget;
	ret = -EIO;
	if (psa_generate_random(x->offer + 25, 32) == PSA_SUCCESS &&
	    psa_generate_random(coins, sizeof(coins)) == PSA_SUCCESS) {
		ret = pqble_mlkem_keypair_derand(x->pk, x->sk, coins);
	}
out:
	pq_v1_cp3_clear(coins, sizeof(coins));
	if (ret) { pq_v1_cp3_clear(x, sizeof(*x)); }
	return ret;
}

int v12_fragment(const struct v12_exchange *x, uint8_t kind, unsigned index,
	const uint8_t *wire, size_t len, size_t *offset, size_t *size)
{
	unsigned budget = be16(x->offer + 57);
	size_t total = kind == V12_GET ? V12_PK_SIZE : V12_CT_SIZE;
	if ((kind != V12_GET && kind != V12_CT) || budget < V12_MIN_BUDGET ||
	    budget > 512 || len < V12_FRAG_HEADER || len > budget ||
	    !v12_header(wire, len, kind) || memcmp(x->offer + 25, wire + 8, 16)) {
		return -EINVAL;
	}
	size_t cap = budget - V12_FRAG_HEADER;
	size_t count = (total + cap - 1) / cap;
	if (index >= count || index != be16(wire + 24) || count != be16(wire + 26)) {
		return -EINVAL;
	}
	*offset = index * cap;
	*size = total - *offset < cap ? total - *offset : cap;
	return len == V12_FRAG_HEADER + (kind == V12_GET ? 0 : *size) ? 0 : -EINVAL;
}

int v12_transcript(const struct v12_exchange *x, uint8_t th[32])
{
	static const uint8_t label[] = PQ_APP_DOMAIN "/FULL/CENTRAL/PERIPHERAL";
	static const uint8_t sec[] = {'P','Q','V','1',0x12,2,0,4,4,7,16,0x12};
	static const uint8_t pk_len[] = {4,160}, ct_len[] = {4,64};
	const uint8_t *parts[] = {label,x->sec,x->full,x->offer,pk_len,x->pk,ct_len,x->ct};
	const size_t sizes[] = {sizeof(label)-1,sizeof(x->sec),sizeof(x->full),
		sizeof(x->offer),2,sizeof(x->pk),2,sizeof(x->ct)};
	if (!hello(x->full, V12_FULL) || !hello(x->offer, V12_OFFER) ||
	    memcmp(x->full + 9, x->offer + 9, 16) ||
	    be16(x->offer + 57) > be16(x->full + 57) || memcmp(x->sec, sec, sizeof(sec))) {
		pq_v1_cp3_clear(th, 32);
		return -EINVAL;
	}
	return pq_crypto_hash_parts(parts, sizes, sizeof(parts)/sizeof(parts[0]), th);
}

int v12_decap(struct v12_exchange *x, struct pq_v1_cp3_handshake *h)
{
	uint8_t ss[32], th[32];
	int ret = pqble_mlkem_dec(ss, x->ct, x->sk);
	pq_v1_cp3_clear(x->sk, sizeof(x->sk));
	if (!ret) { ret = v12_transcript(x, th); }
	if (!ret) { ret = pq_v1_cp3_derive(ss, th, h); }
	if (ret) { pq_v1_cp3_clear(h, sizeof(*h)); }
	pq_v1_cp3_clear(ss, sizeof(ss));
	pq_v1_cp3_clear(th, sizeof(th));
	return ret;
}

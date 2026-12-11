#include <errno.h>
#include <string.h>
#include <psa/crypto.h>
#include <zephyr/device.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/kernel.h>
#include "pq_v13.h"

static struct pq_v13_credential active;
static const uint8_t request[] = "PQ13";
enum { CHALLENGE_SIZE = 16, BOOT_WINDOW_MS = 60000, FRAME_IDLE_MS = 1000 };

const struct pq_v13_credential *pq_v13_active_credential(void)
{
	return &active;
}

static void announce(const struct device *uart, const char *marker,
	const uint8_t challenge[CHALLENGE_SIZE])
{
	static const char hex[] = "0123456789abcdef";

	for (const char *p = marker; *p; ++p) { uart_poll_out(uart, *p); }
	uart_poll_out(uart, ' ');
	for (size_t i = 0; i < CHALLENGE_SIZE; ++i) {
		uart_poll_out(uart, hex[challenge[i] >> 4]);
		uart_poll_out(uart, hex[challenge[i] & 15U]);
	}
	uart_poll_out(uart, '\r');
	uart_poll_out(uart, '\n');
}

int pq_v13_provision(void)
{
	const struct device *uart = DEVICE_DT_GET(DT_CHOSEN(zephyr_console));
	uint8_t challenge[CHALLENGE_SIZE], digest[32];
	uint8_t wire[sizeof(request) - 1U + sizeof(challenge) + PQ_V13_CREDENTIAL_SIZE + sizeof(digest)];
	const uint8_t *record = wire + sizeof(request) - 1U + sizeof(challenge);
	const uint8_t *parts[] = {wire};
	const size_t sizes[] = {sizeof(wire) - sizeof(digest)};
	int64_t deadline = k_uptime_get() + BOOT_WINDOW_MS, next_prompt = 0, last_byte = 0;
	size_t received = 0;
	int ret = -EIO;

	if (!device_is_ready(uart) || psa_generate_random(challenge, sizeof(challenge)) != PSA_SUCCESS) {
		goto out;
	}
	int64_t now;
	while ((now = k_uptime_get()) < deadline) {
		uint8_t byte;
		if (received && now - last_byte >= FRAME_IDLE_MS) {
			pq_v1_cp3_clear(wire, sizeof(wire));
			received = 0;
		}
		if (!received && now >= next_prompt) {
			announce(uart, "PQ13-BOOT", challenge);
			next_prompt = now + 1000;
		}
		if (uart_poll_in(uart, &byte)) { k_msleep(1); continue; }
		last_byte = now;
		if (received < sizeof(request) - 1U && byte != request[received]) {
			received = byte == request[0] ? 1U : 0U;
			wire[0] = byte;
			continue;
		}
		wire[received++] = byte;
		if (received != sizeof(wire)) { continue; }
		if (!memcmp(wire + sizeof(request) - 1U, challenge, sizeof(challenge)) &&
		    !pq_crypto_hash_parts(parts, sizes, 1U, digest) &&
		    pq_v1_cp3_equal(digest, record + PQ_V13_CREDENTIAL_SIZE) &&
		    !pq_v13_credential_init(&active, record)) {
			pq_v1_cp3_clear(wire, sizeof(wire));
			announce(uart, "PQ13-OK", challenge);
			ret = 0;
			goto out;
		}
		pq_v1_cp3_clear(wire, sizeof(wire));
		received = 0;
	}
	ret = -ETIMEDOUT;
out:
	pq_v1_cp3_clear(wire, sizeof(wire));
	pq_v1_cp3_clear(digest, sizeof(digest));
	pq_v1_cp3_clear(challenge, sizeof(challenge));
	return ret;
}

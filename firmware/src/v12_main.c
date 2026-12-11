#include <errno.h>
#include <string.h>
#include <psa/crypto.h>
#include <zephyr/kernel.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/logging/log.h>
#include "pq_v12.h"
#include "pq_v1_security.h"
#include "pq_resume_service.h"
#include "pq_resume.h"

LOG_MODULE_REGISTER(pq_v12, LOG_LEVEL_INF);
#define UUID(n) BT_UUID_DECLARE_128(BT_UUID_128_ENCODE(0x12345678,0x1234,0x1234,0x1234,n))
#define READ_L4 (BT_GATT_PERM_READ_AUTHEN | BT_GATT_PERM_READ_LESC)
#define WRITE_L4 (BT_GATT_PERM_WRITE_AUTHEN | BT_GATT_PERM_WRITE_LESC)

enum stage { OFFLINE, SELECT_PATH, KEYGEN, SEND_PK, RECEIVE_CT, DECAP,
             WAIT_FINISHED, VERIFY_FINISHED, RESUMING, SECURE, FAILED };
static enum stage stage;
static struct bt_conn *owner;
static uint64_t generation;
static int64_t deadline;
static unsigned budget, index_next;
static struct v12_exchange exchange;
static struct pq_v1_cp3_handshake handshake;
static uint8_t sid[16];
static uint8_t finished_c[PQ_V1_FINISHED_FRAME_SIZE];
static K_MUTEX_DEFINE(lock);
static K_SEM_DEFINE(job, 0, 1);
static K_SEM_DEFINE(advertise, 1, 1);

static void timeout_handler(struct k_work *work);
static K_WORK_DELAYABLE_DEFINE(timer, timeout_handler);

static void retire(enum stage next)
{
	++generation;
	deadline = 0;
	k_work_cancel_delayable(&timer);
	pq_v1_cp3_clear(&exchange, sizeof(exchange));
	pq_v1_cp3_clear(&handshake, sizeof(handshake));
	pq_v1_cp3_clear(sid, sizeof(sid));
	pq_v1_cp3_clear(finished_c, sizeof(finished_c));
	index_next = 0;
	stage = next;
	if (owner) { pq_resume_service_abort(owner); }
}

static void timeout_handler(struct k_work *work)
{
	ARG_UNUSED(work);
	k_mutex_lock(&lock, K_FOREVER);
	if (deadline && k_uptime_get() >= deadline) { retire(FAILED); }
	k_mutex_unlock(&lock);
}

static bool live(struct bt_conn *conn)
{
#if defined(CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH)
	if (!pq_v13_active_credential()->valid) { return false; }
#endif
	return owner && conn == owner && pq_v1_security_conn_is_l4(conn) &&
		(!deadline || k_uptime_get() < deadline);
}

static ssize_t control(struct bt_conn *, const struct bt_gatt_attr *, const void *,
	uint16_t, uint16_t, uint8_t);

/* Preserve handles across bonded Windows GATT caches. V1.2 only accepts
 * protocol writes on Control. Public slices are requested via GET. */
static ssize_t disabled_read(struct bt_conn *conn, const struct bt_gatt_attr *a,
	void *buf, uint16_t len, uint16_t off)
{
	ARG_UNUSED(a); ARG_UNUSED(buf); ARG_UNUSED(len); ARG_UNUSED(off);
	return BT_GATT_ERR(pq_v1_security_conn_is_l4(conn) ?
		BT_ATT_ERR_READ_NOT_PERMITTED : BT_ATT_ERR_AUTHENTICATION);
}
static ssize_t disabled_write(struct bt_conn *conn, const struct bt_gatt_attr *a,
	const void *buf, uint16_t len, uint16_t off, uint8_t flags)
{
	ARG_UNUSED(a); ARG_UNUSED(buf); ARG_UNUSED(len); ARG_UNUSED(off); ARG_UNUSED(flags);
	return BT_GATT_ERR(pq_v1_security_conn_is_l4(conn) ?
		BT_ATT_ERR_WRITE_NOT_PERMITTED : BT_ATT_ERR_AUTHENTICATION);
}
static void subscription(const struct bt_gatt_attr *a, uint16_t value)
{
	ARG_UNUSED(a);
	k_mutex_lock(&lock, K_FOREVER);
	if (!value && owner && stage != SELECT_PATH) { retire(FAILED); }
	k_mutex_unlock(&lock);
}
static ssize_t ccc_write(struct bt_conn *conn, const struct bt_gatt_attr *a, uint16_t value)
{
	ARG_UNUSED(a);
	return pq_v1_security_conn_is_l4(conn) && (value == 0 || value == BT_GATT_CCC_NOTIFY)
		? sizeof(value) : BT_GATT_ERR(BT_ATT_ERR_AUTHENTICATION);
}
static struct _bt_gatt_ccc ccc = BT_GATT_CCC_INITIALIZER(subscription, ccc_write, NULL);
BT_GATT_SERVICE_DEFINE(service,
	BT_GATT_PRIMARY_SERVICE(UUID(0x123456789abc)),
	BT_GATT_CHARACTERISTIC(UUID(0x123456789abd), BT_GATT_CHRC_READ, READ_L4, disabled_read, NULL, NULL),
	BT_GATT_CHARACTERISTIC(UUID(0x123456789abe), BT_GATT_CHRC_WRITE, WRITE_L4, NULL, disabled_write, NULL),
	BT_GATT_CHARACTERISTIC(UUID(0x123456789abf), BT_GATT_CHRC_NOTIFY | BT_GATT_CHRC_WRITE,
		WRITE_L4, NULL, disabled_write, NULL),
	BT_GATT_ATTRIBUTE(BT_UUID_GATT_CCC, READ_L4 | WRITE_L4, bt_gatt_attr_read_ccc,
		bt_gatt_attr_write_ccc, &ccc),
	BT_GATT_CHARACTERISTIC(UUID(0x123456789ac0), BT_GATT_CHRC_WRITE, WRITE_L4, NULL, control, NULL)
);
#define DATA_ATTR (&service.attrs[6])

static int publish(const uint8_t *wire, size_t len)
{
	if (!live(owner) || !bt_gatt_is_subscribed(owner, DATA_ATTR, BT_GATT_CCC_NOTIFY) ||
	    len + 3 > bt_gatt_get_mtu(owner) || len > 512) { return -EACCES; }
	return bt_gatt_notify(owner, DATA_ATTR, wire, len);
}

static int sec_info(uint8_t wire[12])
{
	struct pq_v1_security_info info;
	size_t len;
	if (pq_v1_security_query(owner, &info) || !info.gate_open) { return -EACCES; }
	return pq_v1_encode_sec_info(info.level, info.secure_connections, info.authenticated,
		info.gate_open, info.enc_key_size, wire, &len);
}

static void arm_deadline(void)
{
	deadline = k_uptime_get() + CONFIG_PQ_V1_CP3_TIMEOUT_MS;
	k_work_reschedule(&timer, K_MSEC(CONFIG_PQ_V1_CP3_TIMEOUT_MS));
}

static int full_frame(const uint8_t *wire, size_t len)
{
	size_t offset, size, reply_len;
	uint8_t reply[512];
	switch (wire[5]) {
	case V12_FULL:
		if (stage != SELECT_PATH || len != PQ_FULL_HELLO_SIZE || wire[8] != 1 ||
		    sec_info(exchange.sec)) { return -EINVAL; }
#if defined(CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH)
		if (!pq_full_hello_valid(wire, V12_FULL)) { return -EINVAL; }
#endif
		memcpy(exchange.full, wire, len);
		memcpy(sid, wire + 9, sizeof(sid));
		arm_deadline();
		stage = KEYGEN;
		k_sem_give(&job);
		return 0;
	case V12_GET:
		if (stage != SEND_PK || v12_fragment(&exchange, V12_GET, index_next,
		    wire, len, &offset, &size)) { return -EINVAL; }
		memcpy(reply, wire, V12_FRAG_HEADER);
		v12_put_header(reply, V12_PUBLIC, 20 + size);
		memcpy(reply + V12_FRAG_HEADER, exchange.pk + offset, size);
		++index_next;
		if (offset + size == sizeof(exchange.pk)) {
			index_next = 0;
			stage = RECEIVE_CT;
		}
		return publish(reply, V12_FRAG_HEADER + size);
	case V12_CT:
		if (stage != RECEIVE_CT || v12_fragment(&exchange, V12_CT, index_next,
		    wire, len, &offset, &size)) { return -EINVAL; }
		memcpy(exchange.ct + offset, wire + V12_FRAG_HEADER, size);
		++index_next;
		if (offset + size == sizeof(exchange.ct)) {
			stage = DECAP;
			k_sem_give(&job);
		}
		return 0;
	case PQ_V1_FINISHED_C:
		if (stage != WAIT_FINISHED || len != sizeof(finished_c)) { return -EINVAL; }
		memcpy(finished_c, wire, len);
		stage = VERIFY_FINISHED;
		k_sem_give(&job);
		return 0;
	case PQ_V1_SEC_QUERY:
		reply_len = PQ_V1_SEC_INFO_FRAME_SIZE;
		if (stage != SELECT_PATH || len != 8 || sec_info(reply)) { return -EINVAL; }
		return publish(reply, reply_len);
	default:
		return -EINVAL;
	}
}

static ssize_t control(struct bt_conn *conn, const struct bt_gatt_attr *attr,
	const void *buf, uint16_t len, uint16_t offset, uint8_t flags)
{
	ARG_UNUSED(attr);
	const uint8_t *wire = buf;
	int ret = -EINVAL;
	k_mutex_lock(&lock, K_FOREVER);
	if (!live(conn)) {
		if (conn == owner && stage != SELECT_PATH) { retire(FAILED); }
		k_mutex_unlock(&lock);
		return BT_GATT_ERR(BT_ATT_ERR_AUTHENTICATION);
	}
	budget = MIN(512U, bt_gatt_get_mtu(conn) - 3U);
	if (flags || offset || len < 8 || len > budget || budget < V12_MIN_BUDGET ||
	    wire[4] != PQ_APP_VERSION || !bt_gatt_is_subscribed(conn, DATA_ATTR, BT_GATT_CCC_NOTIFY)) {
		goto end;
	}
	if (!memcmp(wire, "PQRS", 4)) {
		bool init = wire[5] == PQ_RESUME_INIT && stage == SELECT_PATH;
		bool finish = wire[5] == PQ_RESUME_FINISH_C && stage == RESUMING;
		if (!init && !finish) { goto end; }
		ret = pq_resume_service_control(conn, DATA_ATTR, wire, len);
		if (!ret && pq_resume_service_busy()) {
			stage = init ? RESUMING : SECURE;
			if (init) { arm_deadline(); }
			else { deadline = 0; k_work_cancel_delayable(&timer); }
		} else if (!ret) {
#if defined(CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH)
			retire(init ? SELECT_PATH : FAILED);
#else
			retire(SELECT_PATH);
#endif
		}
	} else if (v12_header(wire, len, wire[5])) {
		if (wire[5] == PQ_V1_APP_C2P && stage == SECURE) {
			ret = pq_resume_service_control(conn, DATA_ATTR, wire, len);
		} else { ret = full_frame(wire, len); }
	}
end:
	if (ret) { retire(FAILED); }
	k_mutex_unlock(&lock);
	return ret ? BT_GATT_ERR(BT_ATT_ERR_VALUE_NOT_ALLOWED) : len;
}

/* Only the single crypto worker accesses scratch. Keep the 4.8 KiB snapshot
 * off its stack to leave room for the vendored ML-KEM arithmetic. */
static void run_job(void)
{
	static struct v12_exchange scratch;
	struct pq_v1_cp3_handshake keys = {0};
	struct pq_v1_cp3_application app = {0};
	uint8_t reply[PQ_V1_FINISHED_FRAME_SIZE], proof[PQ_V1_FINISHED_FRAME_SIZE];
	const size_t reply_len = sizeof(reply);
	int ret;

	k_mutex_lock(&lock, K_FOREVER);
	enum stage operation = stage;
	uint64_t epoch = generation;
	unsigned att_budget = budget;
	if (operation == VERIFY_FINISHED) {
		keys = handshake;
		memcpy(proof, finished_c, sizeof(proof));
		pq_v1_cp3_clear(&handshake, sizeof(handshake));
		pq_v1_cp3_clear(finished_c, sizeof(finished_c));
	} else if (operation == KEYGEN || operation == DECAP) {
		scratch = exchange;
		pq_v1_cp3_clear(&exchange, sizeof(exchange));
	} else {
		k_mutex_unlock(&lock);
		return;
	}
	k_mutex_unlock(&lock);

	if (operation == KEYGEN) {
		ret = v12_keygen(&scratch, att_budget);
	} else if (operation == DECAP) {
		ret = v12_decap(&scratch, &keys, reply);
	} else {
		ret = pq_v1_cp3_finish(&keys, proof, sizeof(proof), reply, &app);
	}

	k_mutex_lock(&lock, K_FOREVER);
	if (epoch == generation && stage == operation) {
		if (!live(owner)) { ret = -EACCES; }
		if (!ret && operation == KEYGEN) {
			exchange = scratch;
			stage = SEND_PK;
			ret = publish(exchange.offer, sizeof(exchange.offer));
		} else if (!ret && operation == DECAP) {
			handshake = keys;
			stage = WAIT_FINISHED;
			ret = publish(reply, reply_len);
		} else if (!ret) {
			ret = publish(reply, reply_len);
			if (!ret && live(owner)) {
				ret = pq_resume_service_full(app.resume_root, app.full_th,
					app.c2p, app.p2c, sid
#if defined(CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH)
					, app.iv_c2p, app.iv_p2c
#endif
				);
			} else { ret = -EACCES; }
			if (!ret) {
				stage = SECURE;
				deadline = 0;
				k_work_cancel_delayable(&timer);
				LOG_INF("Profile 0x%02x full APP_SECURE", PQ_APP_VERSION);
#if defined(CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH) && defined(CONFIG_THREAD_STACK_INFO)
				size_t unused;
				if (!k_thread_stack_space_get(k_current_get(), &unused)) {
					LOG_INF("ML-KEM worker stack unused: %zu B", unused);
				}
#endif
			}
		}
		if (ret) { retire(FAILED); }
	}
	pq_v1_cp3_clear(&scratch, sizeof(scratch));
	pq_v1_cp3_clear(&keys, sizeof(keys));
	pq_v1_cp3_clear(&app, sizeof(app));
	pq_v1_cp3_clear(proof, sizeof(proof));
	k_mutex_unlock(&lock);
}

static void crypto_worker(void *a, void *b, void *c)
{
	ARG_UNUSED(a); ARG_UNUSED(b); ARG_UNUSED(c);
	for (;;) {
		k_sem_take(&job, K_FOREVER);
		run_job();
	}
}
K_THREAD_DEFINE(worker, CONFIG_PQ_MLKEM_THREAD_STACK_SIZE, crypto_worker, NULL, NULL, NULL,
	CONFIG_PQ_MLKEM_THREAD_PRIORITY, 0, 0);

static void connected(struct bt_conn *conn, uint8_t err)
{
	if (err) { return; }
	k_mutex_lock(&lock, K_FOREVER);
	if (!owner) {
		owner = bt_conn_ref(conn);
		retire(SELECT_PATH);
		pq_resume_service_connected(conn);
	}
	k_mutex_unlock(&lock);
	pq_v1_security_on_connected(conn);
}
static void disconnected(struct bt_conn *conn, uint8_t reason)
{
	ARG_UNUSED(reason);
	k_mutex_lock(&lock, K_FOREVER);
	if (conn == owner) {
		retire(OFFLINE);
		pq_resume_service_disconnected(conn);
		bt_conn_unref(owner);
		owner = NULL;
	}
	k_mutex_unlock(&lock);
	pq_v1_security_on_disconnected(conn);
}
void v12_security_lost(struct bt_conn *conn)
{
	k_mutex_lock(&lock, K_FOREVER);
	if (conn == owner) { retire(FAILED); }
	k_mutex_unlock(&lock);
}

static void recycled(void)
{
	k_sem_give(&advertise);
}

BT_CONN_CB_DEFINE(v12_connections) = {
	.connected = connected, .disconnected = disconnected, .recycled = recycled
};

static const struct bt_data ad[] = {
		BT_DATA_BYTES(BT_DATA_FLAGS, BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR),
		BT_DATA(BT_DATA_NAME_COMPLETE, CONFIG_BT_DEVICE_NAME, sizeof(CONFIG_BT_DEVICE_NAME)-1),
};

int main(void)
{
	if (psa_crypto_init() != PSA_SUCCESS) {
		LOG_ERR("PSA crypto initialization failed");
		return -EIO;
	}
#if defined(CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH)
	LOG_INF("v1.3 waiting for wired provisioning (60 s)");
	int provision_status = pq_v13_provision();
	if (provision_status) {
		LOG_ERR("v1.3 provisioning failed (%d), reset to retry", provision_status);
		return -EACCES;
	}
#endif
	if (bt_enable(NULL) ||
	    pq_v1_security_init() || pq_v1_security_settings_load()) {
		LOG_ERR("Profile 0x%02x startup failed", PQ_APP_VERSION);
		return -EIO;
	}
	LOG_INF("Profile 0x%02x ready for bonded L4 or manual Numeric Comparison", PQ_APP_VERSION);
	for (;;) {
		k_sem_take(&advertise, K_FOREVER);
		int ret = bt_le_adv_start(BT_LE_ADV_CONN_FAST_2, ad, ARRAY_SIZE(ad), NULL, 0);
		if (ret && ret != -EALREADY) {
			LOG_ERR("Advertising failed (%d)", ret);
			k_sleep(K_SECONDS(1));
			k_sem_give(&advertise);
		}
	}
}

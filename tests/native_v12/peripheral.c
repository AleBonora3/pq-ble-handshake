/* Host transport and scheduler for the production v1.2 GATT dispatcher and
 * worker. The test explicitly steps jobs and can retire a link during RNG. */
#include "hybrid_psa.h"
#include <sys/types.h>
#define K_SEM_DEFINE(name, initial, limit) int name = initial
static void k_sem_give(int *value) { *value = 1; }
static void k_sem_take(int *value, int timeout) { (void)timeout; *value = 0; }
#define K_SECONDS(x) (x)
#define k_sleep(x) ((void)(x))
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof(a[0]))
#define BT_ATT_ERR_AUTHENTICATION 5
#define BT_ATT_ERR_READ_NOT_PERMITTED 2
#define BT_ATT_ERR_WRITE_NOT_PERMITTED 3
#define BT_ATT_ERR_VALUE_NOT_ALLOWED 19
#define BT_GATT_ERR(e) (-(e))
#define BT_GATT_SERVICE_DEFINE(n, ...) static struct { struct bt_gatt_attr attrs[10]; } n
struct _bt_gatt_ccc { int unused; };
#define BT_GATT_CCC_INITIALIZER(...) {0}
#define K_THREAD_DEFINE(...)
struct test_callbacks {
    void (*connected)(struct bt_conn *, uint8_t);
    void (*disconnected)(struct bt_conn *, uint8_t);
    void (*recycled)(void);
};
#define BT_CONN_CB_DEFINE(n) struct test_callbacks n
struct bt_data { int unused; };
#define BT_DATA_BYTES(...) {0}
#define BT_DATA(...) {0}
#define bt_enable(cb) 0
#define bt_le_adv_start(...) 0

#define main firmware_main
#include "v12_main.c"
#undef main

int64_t test_now;
uint16_t test_mtu;
bool test_l4, test_bond, test_subscribed;
int test_notify_error, test_notify_drop_l4, cp2_psa_failure, cp4_psa_failure;
uint8_t test_notification[TEST_NOTIFICATION_CAPACITY], cp2_psa_key[32];
size_t test_notification_len;
static struct bt_conn peer;
static unsigned random_calls;
static int rng_action;

#if defined(CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH)
#include "pq_v13_provision.c"

const struct device test_uart;
static const uint8_t *serial_input;
static uint8_t *serial_output;
static size_t serial_length, serial_read, serial_pause_at, serial_written, serial_capacity;
static int64_t serial_resume_at;

void uart_poll_out(const struct device *dev, unsigned char byte)
{
    assert(dev == &test_uart && serial_written < serial_capacity);
    serial_output[serial_written++] = byte;
}

int uart_poll_in(const struct device *dev, unsigned char *byte)
{
    assert(dev == &test_uart);
    if (serial_read == serial_length ||
        (serial_read == serial_pause_at && test_now < serial_resume_at)) {
        return -1;
    }
    *byte = serial_input[serial_read++];
    return 0;
}

void k_msleep(int32_t duration) { test_now += duration; }

int test_provision(const uint8_t *input, size_t length, size_t pause_at,
                   uint32_t idle_ms, uint8_t *output, size_t capacity)
{
    serial_input = input;
    serial_length = length;
    serial_read = 0;
    serial_pause_at = pause_at;
    serial_resume_at = test_now + idle_ms;
    serial_output = output;
    serial_capacity = capacity;
    serial_written = 0;
    const int ret = pq_v13_provision();
    serial_input = NULL;
    serial_output = NULL;
    return ret ? ret : (int)serial_written;
}

int test_credential(const uint8_t *record) { return pq_v13_credential_init(&active, record); }
void test_advance(uint32_t elapsed_ms) { test_now += elapsed_ms; }
int test_v13_schedule(const uint8_t *ready, const uint8_t *secret, const uint8_t *root,
                      uint8_t *out)
{
    struct pq_v1_cp3_handshake keys;
    uint8_t ss[32];
    memcpy(ss, secret, sizeof(ss));
    int ret = pq_v13_full_derive(&active, ss, ready, &keys);
    if (!ret) {
        memcpy(out, active.binding, 32);
        memcpy(out + 32, keys.prk, 32);
        memcpy(out + 64, keys.finished_c, 32);
        memcpy(out + 96, keys.finished_p, 32);
        ret = pq_v13_resume_key(&active, root, out + 128);
    }
    pq_v1_cp3_clear(&keys, sizeof(keys));
    return ret;
}
#endif

bool pq_v1_security_conn_is_l4(struct bt_conn *conn) { return conn == &peer && test_l4; }
int pq_v1_security_query(struct bt_conn *conn, struct pq_v1_security_info *info)
{
    if (!pq_v1_security_conn_is_l4(conn)) return -EACCES;
    *info = (struct pq_v1_security_info){.level = 4, .enc_key_size = 16,
        .secure_connections = true, .authenticated = true, .gate_open = true};
    return 0;
}
void pq_v1_security_on_connected(struct bt_conn *conn) { (void)conn; }
void pq_v1_security_on_disconnected(struct bt_conn *conn) { (void)conn; }
int pq_v1_security_init(void) { return 0; }
int pq_v1_security_settings_load(void) { return 0; }
void cp4_crypto_event(bool encrypt) { (void)encrypt; }

void test_connect(int mtu)
{
    test_l4 = test_bond = test_subscribed = true;
    test_mtu = mtu;
    test_notification_len = 0;
    connected(&peer, 0);
}
void test_disconnect(void) { disconnected(&peer, 0); assert(peer.refs == 0); }
void test_timeout(void) { test_now += CONFIG_PQ_V1_CP3_TIMEOUT_MS; timeout_handler(NULL); }
void test_lose_l4(void) { test_l4 = false; v12_security_lost(&peer); }
void test_rng_action(int action) { rng_action = action; }
int psa_generate_random(uint8_t *out, size_t len)
{
    memset(out, ++random_calls, len); /* deterministic, synthetic PSA boundary */
    int action = rng_action;
    rng_action = 0;
    if (action == 1) return -EIO;
    if (action == 2) { test_disconnect(); test_connect(test_mtu); }
    return PSA_SUCCESS;
}
void test_boot(void)
{
    if (owner) test_disconnect();
    pq_resume_service_bond_changed();
#if defined(CONFIG_PQ_PROFILE_V13_APPLICATION_AUTH)
    pq_v1_cp3_clear(&active, sizeof(active));
#endif
    test_now = 100000;
    random_calls = rng_action = test_notify_error = cp2_psa_failure = 0;
}
int test_control(const uint8_t *wire, size_t len)
{
    test_notification_len = 0;
    return control(&peer, NULL, wire, len, 0, 0);
}
void test_step(void)
{
    if (job) { k_sem_take(&job, K_FOREVER); run_job(); }
}
int test_reply(uint8_t *out)
{
    memcpy(out, test_notification, test_notification_len);
    return (int)test_notification_len;
}
static bool zero(const void *p, size_t size)
{
    const uint8_t *bytes = p;
    for (size_t i = 0; i < size; ++i) if (bytes[i]) return false;
    return true;
}
int test_sk_zero(void) { return zero(exchange.sk, sizeof(exchange.sk)); }
int test_clean(void)
{
    return zero(&exchange, sizeof(exchange)) && zero(&handshake, sizeof(handshake)) &&
        zero(finished_c, sizeof(finished_c)) && zero(sid, sizeof(sid)) &&
        !pq_resume_service_busy();
}
int test_failed(void) { return stage == FAILED; }

int test_transcript(const uint8_t *sec, const uint8_t *full, const uint8_t *offer,
                    const uint8_t *pk, const uint8_t *ct, uint8_t *th)
{
    struct v12_exchange input = {0};
    memcpy(input.sec, sec, sizeof(input.sec));
    memcpy(input.full, full, sizeof(input.full));
    memcpy(input.offer, offer, sizeof(input.offer));
    memcpy(input.pk, pk, sizeof(input.pk));
    memcpy(input.ct, ct, sizeof(input.ct));
    return v12_transcript(&input, th);
}

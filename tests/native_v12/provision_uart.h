#ifndef PROVISION_UART_H_
#define PROVISION_UART_H_
#include <stdbool.h>
#include <stdint.h>

struct device { int unused; };
extern const struct device test_uart;
#define DEVICE_DT_GET(node) (&test_uart)
static inline bool device_is_ready(const struct device *dev) { return dev == &test_uart; }
void uart_poll_out(const struct device *dev, unsigned char byte);
int uart_poll_in(const struct device *dev, unsigned char *byte);
void k_msleep(int32_t duration);

#endif

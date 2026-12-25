#pragma once

#include <stdint.h>

struct blob_buf;
struct device;

int bridger_mat_set(const char *sta, const char *port, const char *bridge);
void bridger_mat_delete(const char *sta);
void bridger_mat_device_update(struct device *dev);
void bridger_mat_reconcile(void);
void bridger_mat_device_free(struct device *dev);
uint32_t mat_station_for(const struct device *proxy);
void bridger_mat_status(struct blob_buf *out);
void bridger_mat_stop(void);

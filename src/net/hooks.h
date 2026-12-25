#pragma once

int bridger_nl_bpf_attach(int ifindex, int fd, unsigned int prio, bool ingress);
void bridger_nl_bpf_detach(int ifindex, unsigned int prio, bool ingress);
int hooks_prepare(uint32_t ifindex);
void hooks_device(struct device *dev, bool removed);
void hooks_stop(void);
void hooks_free(void);
bool hooks_busy(void);

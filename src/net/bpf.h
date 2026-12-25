#pragma once
/* The caller pairs init with stop even on partial startup. */
int bridger_bpf_init(void);
void bridger_bpf_stop(void);
int bpf_install(const struct bridger_flow_key *key,
                const struct bridger_offload_flow *action);
int bpf_remove(const struct bridger_flow_key *key);
int bpf_device(struct device *dev);

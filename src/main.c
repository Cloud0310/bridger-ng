#include "bridger.h"
#include <sys/socket.h>
#include <sys/un.h>

bool stopping;

/* Abstract Unix socket lifetime matches the daemon and its network namespace.
 * A second writer must not treat an active daemon's TC filters as orphans. */
static int take_ownership(void) {
  static const char name[] = "\0bridger.control";
  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);

  if (fd < 0)
    return -errno;
  memcpy(addr.sun_path, name, sizeof(name) - 1);
  if (bind(fd, (struct sockaddr *)&addr,
           offsetof(struct sockaddr_un, sun_path) + sizeof(name) - 1)) {
    int error = -errno;
    close(fd);
    return error;
  }
  return fd;
}

static void shutdown_paths(void) {
  stopping = true;
  flow_flush();
  bridger_mat_stop();
  hooks_stop();

  /* Keep sockets, object fds and dependency identities valid until outstanding
   * ACKs arrive. Unconfirmed installs are rediscovered on the next start. */
  uint64_t until = now_ms() + 4000;
  while (hooks_busy() || flow_busy() || offload_pending()) {
    if (now_ms() >= until) {
      fprintf(stderr,
              "bridger-ng: TC cleanup incomplete; reconcile on restart\n");
      break;
    }
    uloop_run_timeout(50);
  }

  netlink_stop();
  topology_stop();
  offload_stop();
  flow_stop();
  hooks_free();
}

int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "-d"))
    bridger_debug = true;
  else if (argc != 1) {
    fprintf(stderr, "Usage: %s [-d]\n", argv[0]);
    return EXIT_FAILURE;
  }

  int err = config_load();
  if (err) {
    fprintf(stderr, "bridger-ng: cannot load configuration: %s\n",
            strerror(-err));
    return EXIT_FAILURE;
  }

  int owner = take_ownership();
  if (owner < 0) {
    fprintf(stderr, "bridger-ng: single-writer socket: %s\n", strerror(-owner));
    config_free();
    return EXIT_FAILURE;
  }
  if (uloop_init()) {
    perror("bridger-ng: uloop");
    close(owner);
    config_free();
    return EXIT_FAILURE;
  }

  err = bridger_bpf_init();
  if (!err)
    err = netlink_init();
  if (!err) {
    bridger_ubus_init();
    uloop_run();
    bridger_ubus_stop();
    shutdown_paths();
  }
  bridger_bpf_stop();
  if (err)
    fprintf(stderr, "bridger-ng: startup failed: %s\n", strerror(-err));
  uloop_done();
  config_free();
  close(owner);
  return err ? EXIT_FAILURE : EXIT_SUCCESS;
}

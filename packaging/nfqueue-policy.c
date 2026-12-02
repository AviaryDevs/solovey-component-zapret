// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/capability.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <libnetfilter_queue/libnetfilter_queue.h>

int __real_nfq_set_queue_flags(struct nfq_q_handle *, uint32_t, uint32_t);

// The pinned engine requests FAIL_OPEN. In the Solovey build a full queue
// must drop packets, even if nftables did not request the bypass flag.
int __wrap_nfq_set_queue_flags(struct nfq_q_handle *queue, uint32_t mask, uint32_t flags)
{
	return __real_nfq_set_queue_flags(queue, mask | NFQA_CFG_F_FAIL_OPEN,
					flags & ~NFQA_CFG_F_FAIL_OPEN);
}

// The broker checks this ELF note before starting the engine. An older
// executable must not get a window in which it can outlive its broker.
static const struct {
	uint32_t namesz, descsz, type;
	char name[8];
	uint32_t version;
} broker_guard_abi __attribute__((used, retain, aligned(4), section(".note.solovey.lifetime"))) = {
	8, 4, 1, "Solovey", 1,
};

static int broker_guard_fd;

static void *watch_broker(void *unused)
{
	struct __user_cap_header_struct header = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct caps[2] = { { 0 } };
	char byte = 'R';
	ssize_t n;
	(void)unused;

	// This thread only owns the lifetime channel and requires no capabilities.
	if (syscall(SYS_capset, &header, caps) != 0 ||
	    send(broker_guard_fd, &byte, 1, MSG_NOSIGNAL) != 1)
		_exit(EXIT_FAILURE);
	do {
		n = recv(broker_guard_fd, &byte, 1, 0);
	} while (n < 0 && errno == EINTR);
	// Broker exit closes its end even after SIGKILL. Any unexpected byte or
	// I/O error also ends admission; only the initial ACK crosses the channel.
	_exit(EXIT_FAILURE);
}

__attribute__((constructor)) static void install_broker_guard(void)
{
	const char *value = getenv("SOLOVEY_NFQ_BROKER_GUARD_FD");
	char *end;
	long fd;
	pthread_attr_t attributes;
	pthread_t thread;
	int type = 0;
	socklen_t type_size = sizeof(type);

	if (!value)
		return;
	errno = 0;
	fd = strtol(value, &end, 10);
	if (errno || end == value || *end || fd < 3 || fd > INT_MAX ||
	    getsockopt((int)fd, SOL_SOCKET, SO_TYPE, &type, &type_size) != 0 ||
	    type != SOCK_STREAM || fcntl((int)fd, F_SETFD, FD_CLOEXEC) != 0)
		_exit(EXIT_FAILURE);
	broker_guard_fd = (int)fd;
	if (pthread_attr_init(&attributes) != 0 ||
	    pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED) != 0 ||
	    pthread_attr_setstacksize(&attributes, 64 * 1024) != 0 ||
	    pthread_create(&thread, &attributes, watch_broker, NULL) != 0)
		_exit(EXIT_FAILURE);
	(void)pthread_attr_destroy(&attributes);
}

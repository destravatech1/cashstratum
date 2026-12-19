/*
 * Noise front end for a fake SV2 pool, see testing/proxy_rental_sv2_e2e.py.
 *
 *   sv2_noise_bridge BACKEND_PORT
 *
 * Serves the responder side of the handshake on a loopback port of its own
 * and, for every connection, relays the decrypted frames to and from a
 * connection of its own to BACKEND_PORT. Prints its stratum2+tcp URL as the
 * only line on stdout.
 */
#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "libckpool.h"
#include "sv2_conn.h"

#define HDR	6

static bool write_all(int fd, const uint8_t *buf, size_t len)
{
	while (len) {
		ssize_t n = write(fd, buf, len);

		if (n <= 0)
			return false;
		buf += n;
		len -= (size_t)n;
	}
	return true;
}

static bool from_proxy(struct sv2_conn *c, int fd, int back)
{
	uint8_t buf[8192], *reply = NULL, **frames = NULL;
	size_t reply_len = 0, *lens = NULL, n = 0, i;
	ssize_t got = read(fd, buf, sizeof(buf));
	bool ok;

	if (got <= 0)
		return false;
	ok = sv2_conn_feed(c, buf, (size_t)got, &reply, &reply_len, &frames, &lens, &n);
	if (reply && reply_len)
		ok = ok && write_all(fd, reply, reply_len);
	for (i = 0; i < n; i++) {
		ok = ok && write_all(back, frames[i], lens[i]);
		dealloc(frames[i]);
	}
	dealloc(reply);
	dealloc(frames);
	dealloc(lens);
	return ok;
}

static void serve(int fd, int back, const struct sv2_noise_server_keys *keys)
{
	struct sv2_conn *c = sv2_conn_new(keys);
	static uint8_t buf[65536];
	size_t have = 0;

	if (!c)
		return;
	while (42) {
		struct pollfd p[2] = {{.fd = fd, .events = POLLIN}, {.fd = back, .events = POLLIN}};
		ssize_t got;

		if (poll(p, 2, -1) < 1)
			break;
		if (p[0].revents && !from_proxy(c, fd, back))
			break;
		if (!p[1].revents)
			continue;
		got = read(back, buf + have, sizeof(buf) - have);
		if (got <= 0)
			break;
		have += (size_t)got;
		while (have >= HDR) {
			size_t len = HDR + (buf[3] | buf[4] << 8 | buf[5] << 16), outlen = 0;
			uint8_t *out = NULL;
			bool ok;

			if (have < len)
				break;
			ok = sv2_conn_encrypt(c, buf, len, &out, &outlen) && write_all(fd, out, outlen);
			dealloc(out);
			if (!ok)
				goto out;
			have -= len;
			memmove(buf, buf + len, have);
		}
	}
out:
	sv2_conn_free(c);
}

int main(int argc, char **argv)
{
	struct sockaddr_in addr = {.sin_family = AF_INET};
	struct sv2_noise_server_keys keys;
	socklen_t alen = sizeof(addr);
	FILE *urlout;
	char *b58;
	int lfd;

	if (argc != 2)
		return 2;
	/* The library logs to stdout */
	urlout = fdopen(dup(STDOUT_FILENO), "w");
	if (!urlout || dup2(STDERR_FILENO, STDOUT_FILENO) < 0)
		return 2;
	if (!sv2_init_server_keys(NULL, NULL))
		return 2;
	keys = *sv2_get_server_keys();
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	lfd = socket(AF_INET, SOCK_STREAM, 0);
	if (lfd < 0 || bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    listen(lfd, 16) < 0 || getsockname(lfd, (struct sockaddr *)&addr, &alen) < 0) {
		perror("bind/listen");
		return 2;
	}
	b58 = sv2_noise_authority_pubkey_b58(&keys);
	if (!b58)
		return 2;
	fprintf(urlout, "stratum2+tcp://127.0.0.1:%u/%s\n", ntohs(addr.sin_port), b58);
	fclose(urlout);
	signal(SIGCHLD, SIG_IGN);
	signal(SIGPIPE, SIG_IGN);
	while (42) {
		int fd = accept(lfd, NULL, NULL), back;

		if (fd < 0)
			continue;
		if (!fork()) {
			close(lfd);
			addr.sin_port = htons((uint16_t)atoi(argv[1]));
			back = socket(AF_INET, SOCK_STREAM, 0);
			if (back >= 0 && !connect(back, (struct sockaddr *)&addr, sizeof(addr)))
				serve(fd, back, &keys);
			_exit(0);
		}
		close(fd);
	}
}

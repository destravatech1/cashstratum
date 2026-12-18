/*
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 3 of the License, or (at your option)
 * any later version.  See COPYING for more details.
 *
 * PPS Mais Brasil, stratifier side of contracts C5 and C6: the upstream
 * verdict line written to the sharelog (fields and their order), and the
 * ushares/urejected counters of the user and the worker as users/ shows them.
 * Also the version rolling mask offered in proxy mode (fail closed), the
 * userlist revocation helpers, the per-client receive queue bound and the
 * per-address connection count (I-25).
 */
#include "config.h"
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/stat.h>

#include "../src/stratifier.c"

/* The daemon defines these in ckpool.c, which this test does not link. */
ckpool_t ckpool;

void logmsg(int loglevel, const char *fmt, ...)
{
	(void)loglevel; (void)fmt;
}

static char last_queued[256];

void _queue_proc(proc_instance_t *pi, const char *msg, const char *file,
		 const char *func, const int line)
{
	(void)pi; (void)file; (void)func; (void)line;
	snprintf(last_queued, sizeof(last_queued), "%s", msg);
}

static sdata_t sdata;

#define HASH1 "00000000000012345678901234567890abcdefabcdefabcdefabcdefabcdef01"

static char *read_file(const char *path)
{
	FILE *fp = fopen(path, "r");
	char *buf;
	long len;

	assert(fp);
	fseek(fp, 0, SEEK_END);
	len = ftell(fp);
	fseek(fp, 0, SEEK_SET);
	buf = calloc(1, len + 1);
	assert(fread(buf, 1, len, fp) == (size_t)len);
	fclose(fp);
	return buf;
}

static void test_verdict_line(void)
{
	static const char *keys[] = { "type", "hash", "username", "workername", "proxyid",
		"subproxyid", "diff", "createdate", "uresult", "uerror", "udate", "forwarded" };
	char path[] = "/tmp/upstream_verdict_XXXXXX";
	worker_instance_t *worker;
	user_instance_t *user;
	upstream_share_t us = {};
	char *buf, *line, *save;
	bool new_user = false, new_worker = false;
	int fd, n = 0;

	user = get_create_user(&sdata, "joao", &new_user);
	worker = get_create_worker(&sdata, user, "joao.rig1", &new_worker);
	assert(new_user && new_worker);
	/* What the user already had locally: kept as is */
	user->shares = worker->shares = 3 * 4096 + 1024;

	fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	ckpool.logshares = true;

	snprintf(us.hash, sizeof(us.hash), "%s", HASH1);
	snprintf(us.createdate, sizeof(us.createdate), "%s", "1766000000,123456789");
	us.username = "joao";
	us.workername = "joao.rig1";
	us.logfile = path;
	us.proxyid = 0;
	us.subproxyid = 3;
	us.diff = 4096;
	us.forwarded = true;
	stratifier_upstream_verdict(&us, true, NULL);
	stratifier_upstream_verdict(&us, false, "Low difficulty share");
	stratifier_upstream_verdict(&us, false, "timeout");
	us.diff = 1024;
	us.forwarded = false; /* accepted below the upstream diff, never sent */
	stratifier_upstream_verdict(&us, true, NULL);

	buf = read_file(path);
	for (line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save), n++) {
		yyjson_doc *doc = yyjson_read(line, strlen(line), 0);
		yyjson_val *root, *key, *val;
		yyjson_obj_iter iter;
		size_t k = 0;

		assert(doc);
		root = yyjson_doc_get_root(doc);
		/* Exactly the contract's fields, in its order */
		yyjson_obj_iter_init(root, &iter);
		while ((key = yyjson_obj_iter_next(&iter))) {
			assert(k < sizeof(keys) / sizeof(keys[0]));
			assert(!strcmp(yyjson_get_str(key), keys[k]));
			k++;
		}
		assert(k == sizeof(keys) / sizeof(keys[0]));
		assert(!strcmp(yyjson_get_str(yyjson_obj_get(root, "type")), "upstream"));
		assert(!strcmp(yyjson_get_str(yyjson_obj_get(root, "hash")), HASH1));
		assert(!strcmp(yyjson_get_str(yyjson_obj_get(root, "username")), "joao"));
		assert(!strcmp(yyjson_get_str(yyjson_obj_get(root, "workername")), "joao.rig1"));
		assert(yyjson_get_int(yyjson_obj_get(root, "proxyid")) == 0);
		assert(yyjson_get_int(yyjson_obj_get(root, "subproxyid")) == 3);
		assert(!strcmp(yyjson_get_str(yyjson_obj_get(root, "createdate")), "1766000000,123456789"));
		assert(strchr(yyjson_get_str(yyjson_obj_get(root, "udate")), ','));
		val = yyjson_obj_get(root, "uerror");
		switch (n) {
		case 0:
			assert(yyjson_get_bool(yyjson_obj_get(root, "uresult")) && yyjson_is_null(val));
			assert(yyjson_get_num(yyjson_obj_get(root, "diff")) == 4096);
			break;
		case 1:
			assert(!yyjson_get_bool(yyjson_obj_get(root, "uresult")));
			assert(!strcmp(yyjson_get_str(val), "Low difficulty share"));
			break;
		case 2:
			assert(!strcmp(yyjson_get_str(val), "timeout"));
			break;
		case 3:
			assert(yyjson_get_bool(yyjson_obj_get(root, "uresult")) && yyjson_is_null(val));
			assert(!yyjson_get_bool(yyjson_obj_get(root, "forwarded")));
			assert(yyjson_get_num(yyjson_obj_get(root, "diff")) == 1024);
			break;
		}
		printf("verdict line: %s\n", line);
		yyjson_doc_free(doc);
	}
	assert(n == 4);
	free(buf);
	unlink(path);

	/* C6: diff of the forwarded true verdicts and of the forwarded false
	 * ones, in shares units. The share never forwarded counts nowhere. */
	assert(user->ushares == 4096 && user->urejected == 2 * 4096);
	assert(worker->ushares == 4096 && worker->urejected == 2 * 4096);
	assert(user->shares == 3 * 4096 + 1024);

	/* Without a sharelog the counters still move */
	ckpool.logshares = false;
	us.logfile = NULL;
	us.forwarded = true;
	us.diff = 4096;
	stratifier_upstream_verdict(&us, false, "dropped: upstream dead");
	assert(user->urejected == 3 * 4096 && worker->urejected == 3 * 4096);
	/* Not forwarded: never counted */
	us.forwarded = false;
	us.diff = 1024;
	stratifier_upstream_verdict(&us, true, NULL);
	assert(user->ushares == 4096 && worker->ushares == 4096);

	/* An unknown user (never authorised here) is ignored, not created */
	us.username = "ninguem";
	stratifier_upstream_verdict(&us, true, NULL);
	assert(!find_user(&sdata, "ninguem"));

	/* users/: the two counters appended to the user and worker objects,
	 * after every existing field, as statsupdate does */
	{
		yyjson_mut_doc *doc = yyjson_mut_doc_new(&ckyyalc);
		yyjson_mut_val *root, *wval, *arr;
		char *s;

		root = yyjson_mut_pack_val(doc, "{sIsI}", "shares", user->shares,
					   "roundshares", user->round_shares);
		yyjson_mut_doc_set_root(doc, root);
		add_upstream_counts(doc, root, &user->ushares, &user->urejected);
		arr = yyjson_mut_arr(doc);
		yyjson_mut_obj_add(root, yyjson_mut_strcpy(doc, "worker"), arr);
		wval = yyjson_mut_pack_val(doc, "{sssI}", "workername", worker->workername,
					   "shares", worker->shares);
		add_upstream_counts(doc, wval, &worker->ushares, &worker->urejected);
		yyjson_mut_arr_append(arr, wval);
		s = yyjson_mut_write(doc, 0, NULL);
		printf("users/ fields: %s\n", s);
		assert(strstr(s, "\"ushares\":4096,\"urejected\":12288,\"worker\""));
		assert(strstr(s, "\"shares\":13312,\"ushares\":4096,\"urejected\":12288}"));
		free(s);
		yyjson_mut_doc_free(doc);
	}
}

/* A miner at diff c = 1024 below the upstream diff w = 4096 forwards about
 * c/w of its shares; ushares counts only those, each at w: 64 local shares
 * with every 4th forwarded give 16 * 4096, the same as 64 * 1024. */
static void test_forwarded_only_credit(void)
{
	upstream_share_t us = {};
	worker_instance_t *worker;
	user_instance_t *user;
	bool n1 = false, n2 = false;
	int i;

	user = get_create_user(&sdata, "ana", &n1);
	worker = get_create_worker(&sdata, user, "ana.s9", &n2);
	ckpool.logshares = false;
	snprintf(us.hash, sizeof(us.hash), "%s", HASH1);
	us.username = "ana";
	us.workername = "ana.s9";
	for (i = 0; i < 64; i++) {
		us.forwarded = (i % 4 == 0);
		us.diff = us.forwarded ? 4096 : 1024;
		stratifier_upstream_verdict(&us, true, NULL);
	}
	assert(user->ushares == 16 * 4096 && user->ushares == 64 * 1024);
	assert(worker->ushares == 16 * 4096 && !user->urejected);
	/* A forwarded refusal is debited at w, not at c */
	us.forwarded = true;
	us.diff = 4096;
	stratifier_upstream_verdict(&us, false, "Low difficulty share");
	assert(user->urejected == 4096 && worker->urejected == 4096);
}

static void test_client_vr_mask(void)
{
	stratum_instance_t client = {0};
	proxy_t proxy = {0};

	ckpool.version_mask = 0x1fffe000;
	ckpool.proxy = false;
	assert(client_vr_mask(&client) == 0x1fffe000);

	/* Proxy mode: nothing before an upstream grants anything */
	ckpool.proxy = true;
	assert(client_vr_mask(&client) == 0);
	client.proxy = &proxy;
	assert(client_vr_mask(&client) == 0);
	proxy.vr_mask = 0x00ffe000;
	assert(client_vr_mask(&client) == 0x00ffe000);
	proxy.vr_mask = 0xffffffff;
	assert(client_vr_mask(&client) == 0x1fffe000);
	ckpool.proxy = false;
}

static void write_list(const char *path, const char *content)
{
	FILE *fp = fopen(path, "w");

	assert(fp);
	fputs(content, fp);
	fclose(fp);
}

static void age_file(const char *path, const int secs)
{
	struct timespec ts[2];

	clock_gettime(CLOCK_REALTIME, &ts[0]);
	ts[0].tv_sec -= secs;
	ts[1] = ts[0];
	assert(!utimensat(AT_FDCWD, path, ts, 0));
}

static void test_userlist_revocation(void)
{
	char path[] = "/tmp/userlist_XXXXXX";
	int fd = mkstemp(path);

	assert(fd >= 0);
	close(fd);
	ckpool.userlist = path;

	write_list(path, "joao\nana1\n");
	age_file(path, 60);
	assert(userlist_allows("ANA1.rig"));
	assert(userlist_revocation_ready());
	assert(userlist_still_allows("joao.rig1") && userlist_still_allows("ana1.x"));
	assert(!userlist_still_allows("bia2.x"));

	/* Same size, changed within the same second: noticed (nanoseconds),
	 * but not acted on until the file has settled */
	write_list(path, "joao\nbia2\n");
	assert(!userlist_revocation_ready());
	assert(!userlist_still_allows("ana1.x") && userlist_still_allows("bia2.x"));
	write_list(path, "joao\ncid3\n");
	assert(!userlist_revocation_ready());
	assert(!userlist_still_allows("bia2.x") && userlist_still_allows("cid3.x"));
	age_file(path, 60);
	assert(userlist_revocation_ready());

	/* An empty list never revokes anyone */
	write_list(path, "");
	age_file(path, 60);
	assert(!userlist_revocation_ready());
	assert(userlist_still_allows("joao.x"));

	/* A missing list never revokes anyone either */
	unlink(path);
	assert(!userlist_revocation_ready());
	assert(userlist_still_allows("joao.x"));
	assert(!userlist_allows("joao.x")); /* but refuses new logins */
	ckpool.userlist = NULL;
}

static void test_recv_queue_bound(void)
{
	bool first;
	int i;

	sdata.srecv_shards = 2;
	srecv_pending_init(2);
	ckpool.maxrecvqueue = 3;
	for (i = 0; i < 3; i++)
		assert(srecv_pending_add(1, 7, &first) && !first);
	assert(!srecv_pending_add(1, 7, &first) && first);
	assert(!srecv_pending_add(1, 7, &first) && !first);
	/* Another client on the same shard is unaffected */
	assert(srecv_pending_add(1, 9, &first));
	for (i = 0; i < 3; i++)
		srecv_pending_done(&sdata, 7);
	srecv_pending_done(&sdata, 9);
	assert(!srecv_pending[1]);
	assert(srecv_pending_add(1, 7, &first));
	srecv_pending_done(&sdata, 7);
	ckpool.maxrecvqueue = 0;
}

static void test_ip_counts(void)
{
	assert(__ip_count_add("10.0.0.1") == 1);
	assert(__ip_count_add("10.0.0.1") == 2);
	assert(__ip_count_add("10.0.0.2") == 1);
	__ip_count_del("10.0.0.1");
	assert(__ip_count_add("10.0.0.1") == 2);
	__ip_count_del("10.0.0.1");
	__ip_count_del("10.0.0.1");
	__ip_count_del("10.0.0.2");
	assert(!ip_counts);
}

int main(void)
{
	cklock_init(&sdata.instance_lock);
	ckpool.sdata = &sdata;
	test_verdict_line();
	test_forwarded_only_credit();
	test_client_vr_mask();
	test_userlist_revocation();
	test_recv_queue_bound();
	test_ip_counts();
	puts("upstream_verdict_line: all OK");
	return 0;
}

/*
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 3 of the License, or (at your option)
 * any later version.  See COPYING for more details.
 *
 * PPS Mais Brasil (contract C5), generator side: every locally accepted share
 * the stratifier forwards gets exactly one upstream verdict, from the
 * upstream's answer, a drop before sending, a lost or re-subscribed upstream
 * connection, or a timeout; an answer from another upstream settles nothing;
 * a share not accepted locally gets none. Also mining.set_version_mask from
 * the upstream and the masking of upstream passwords in logged messages.
 */
#include "config.h"
#include <assert.h>
#include <stdio.h>

#include "../src/generator.c"

/* The daemon defines these in ckpool.c, which this test does not link. */
ckpool_t ckpool;

void logmsg(int __maybe_unused loglevel, const char __maybe_unused *fmt, ...)
{
}

static char last_queued[512];

void _queue_proc(proc_instance_t __maybe_unused *pi, const char *msg,
		 const char __maybe_unused *file, const char __maybe_unused *func,
		 const int __maybe_unused line)
{
	snprintf(last_queued, sizeof(last_queued), "%s", msg);
}

#ifdef HAVE_SV2
void sv2_jdc_template_put(struct sv2_jdc_template __maybe_unused *t) {}
void sv2_jdc_pool_tip_clear(int __maybe_unused proxy_id) {}
void sv2_noise_session_free(sv2_noise_session_t __maybe_unused *s) {}
/* Nothing is sent to an SV2 upstream here */
void sv2_jdc_solved(const struct sv2_jdc_solution __maybe_unused *sol) { abort(); }
struct sv2_jdc_template *sv2_jdc_template_ref(struct sv2_jdc_template *t) { return t; }
bool sv2_noise_encrypt_frame(sv2_noise_session_t __maybe_unused *s, const uint8_t __maybe_unused *plain,
			     size_t __maybe_unused plainlen, uint8_t __maybe_unused **out,
			     size_t __maybe_unused *outlen)
{
	abort();
}
#endif

/* parse_method() can answer the upstream (ping, get_version); not here */
bool _send_yyjson_msg(connsock_t __maybe_unused *cs, yyjson_mut_doc __maybe_unused *doc,
		      const char __maybe_unused *file, const char __maybe_unused *func,
		      const int __maybe_unused line)
{
	abort();
}

/* The JSON getters live in ckpool.c; the same behaviour, minus logging */
bool yyjson_mut_obj_get_int(int *store, yyjson_mut_val *val, const char *res)
{
	yyjson_mut_val *entry = yyjson_mut_obj_get(val, res);

	if (!entry || !yyjson_mut_is_int(entry))
		return false;
	*store = yyjson_mut_get_sint(entry);
	return true;
}

bool yyjson_mut_obj_get_int64(int64_t *store, yyjson_mut_val *val, const char *res)
{
	yyjson_mut_val *entry = yyjson_mut_obj_get(val, res);

	if (!entry || !yyjson_mut_is_int(entry))
		return false;
	*store = yyjson_mut_get_sint(entry);
	return true;
}

bool yyjson_mut_obj_get_double(double *store, yyjson_mut_val *val, const char *res)
{
	yyjson_mut_val *entry = yyjson_mut_obj_get(val, res);

	if (!entry || !yyjson_mut_is_num(entry))
		return false;
	*store = yyjson_mut_get_num(entry);
	return true;
}

bool yyjson_mut_obj_get_uint32(uint32_t *store, yyjson_mut_val *val, const char *res)
{
	yyjson_mut_val *entry = yyjson_mut_obj_get(val, res);

	if (!entry || !yyjson_mut_is_int(entry))
		return false;
	*store = (uint32_t)yyjson_mut_get_uint(entry);
	return true;
}

/* What the stratifier was told */
struct verdict {
	char hash[68];
	char username[64];
	char workername[64];
	char logfile[64];
	char createdate[64];
	char uerror[160];
	bool has_uerror;
	bool result;
	bool forwarded;
	double diff;
	int proxyid;
	int subproxyid;
};

#define MAX_VERDICTS 32
static struct verdict verdicts[MAX_VERDICTS];
static int nverdicts;

void stratifier_upstream_verdict(const upstream_share_t *us, const bool result, const char *uerror)
{
	struct verdict *v;

	assert(nverdicts < MAX_VERDICTS);
	v = &verdicts[nverdicts++];
	memset(v, 0, sizeof(*v));
	snprintf(v->hash, sizeof(v->hash), "%s", us->hash);
	snprintf(v->username, sizeof(v->username), "%s", us->username);
	snprintf(v->workername, sizeof(v->workername), "%s", us->workername);
	snprintf(v->logfile, sizeof(v->logfile), "%s", us->logfile ? us->logfile : "");
	snprintf(v->createdate, sizeof(v->createdate), "%s", us->createdate);
	if (uerror) {
		v->has_uerror = true;
		snprintf(v->uerror, sizeof(v->uerror), "%s", uerror);
	}
	v->result = result;
	v->forwarded = us->forwarded;
	v->diff = us->diff;
	v->proxyid = us->proxyid;
	v->subproxyid = us->subproxyid;
}

#define HASH1 "00000000000012345678901234567890abcdefabcdefabcdefabcdefabcdef01"

/* A share as the stratifier's submit_share() hands it to the generator */
static yyjson_mut_doc *share_doc(const proxy_instance_t *proxi, const bool tracked, const char *hash)
{
	yyjson_mut_doc *doc;
	yyjson_mut_val *root;

	doc = yyjson_mut_pack("{sIsssssssIsisisi}", "jobid", (int64_t)5, "nonce2", "0000000000000001",
			      "ntime", "5f5e1000", "nonce", "deadbeef", "client_id", (int64_t)7,
			      "proxy", proxi->id, "subproxy", proxi->subid, "version_mask", 0);
	root = yyjson_mut_doc_get_root(doc);
	if (tracked) {
		yyjson_mut_obj_add_strcpy(doc, root, "vhash", hash);
		yyjson_mut_obj_add_strcpy(doc, root, "vuser", "joao");
		yyjson_mut_obj_add_strcpy(doc, root, "vworker", "joao.rig1");
		yyjson_mut_obj_add_real(doc, root, "vdiff", 4096);
		yyjson_mut_obj_add_strcpy(doc, root, "vcdate", "1766000000,123456789");
		yyjson_mut_obj_add_strcpy(doc, root, "vlog", "logs/0000/x.sharelog");
	}
	return doc;
}

/* Queue a share for proxi as submit_share() does, returning its id */
static int64_t queue_share(gdata_t *gdata, proxy_instance_t *proxi, const bool tracked)
{
	yyjson_mut_doc *doc = share_doc(proxi, tracked, HASH1);
	int64_t id = add_share(gdata, 7, proxi, yyjson_mut_doc_get_root(doc));

	yyjson_mut_doc_free(doc);
	return id;
}

static int answer(gdata_t *gdata, proxy_instance_t *proxi, const int64_t id, const char *rest)
{
	char buf[256];

	snprintf(buf, sizeof(buf), "{\"id\":%"PRId64",%s}", id, rest);
	return parse_share(gdata, proxi, buf);
}

static void test_share_ids(gdata_t *gdata, proxy_instance_t *a)
{
	int64_t id = queue_share(gdata, a, false);

	/* Never the id of one of our own requests (subscribe 0, suggest 41,
	 * auth 42; configure is -1), whose answers come back on the same
	 * connection */
	assert(id >= 0x10000);
	drop_share(gdata, id, "dropped: test");
	assert(nverdicts == 0);	/* untracked: nothing owed */
}

static void test_upstream_answers(gdata_t *gdata, proxy_instance_t *a)
{
	int64_t id;

	nverdicts = 0;
	id = queue_share(gdata, a, true);
	assert(answer(gdata, a, id, "\"result\":true,\"error\":null") == 1);
	assert(nverdicts == 1 && verdicts[0].result && !verdicts[0].has_uerror);
	assert(!strcmp(verdicts[0].hash, HASH1) && verdicts[0].diff == 4096);
	assert(!strcmp(verdicts[0].username, "joao") && !strcmp(verdicts[0].workername, "joao.rig1"));
	assert(!strcmp(verdicts[0].createdate, "1766000000,123456789"));
	assert(!strcmp(verdicts[0].logfile, "logs/0000/x.sharelog"));
	assert(verdicts[0].proxyid == a->id && verdicts[0].subproxyid == a->subid);
	assert(verdicts[0].forwarded);
	/* Answered once: a repeat of the answer settles nothing more */
	assert(answer(gdata, a, id, "\"result\":true,\"error\":null") == -1);
	assert(nverdicts == 1);

	/* Rejections carry the upstream's text */
	id = queue_share(gdata, a, true);
	assert(answer(gdata, a, id, "\"result\":null,\"error\":[23,\"Low difficulty share\",null]") == 1);
	assert(nverdicts == 2 && !verdicts[1].result && !strcmp(verdicts[1].uerror, "Low difficulty share"));
	id = queue_share(gdata, a, true);
	assert(answer(gdata, a, id, "\"result\":false,\"error\":null") == 1);
	assert(nverdicts == 3 && !verdicts[2].result && !strcmp(verdicts[2].uerror, "rejected"));
	id = queue_share(gdata, a, true);
	assert(answer(gdata, a, id, "\"result\":false,\"error\":\"Stale\\u0007 job\"") == 1);
	assert(nverdicts == 4 && !strcmp(verdicts[3].uerror, "Stale? job"));
	id = queue_share(gdata, a, true);
	assert(answer(gdata, a, id, "\"result\":null,\"error\":{\"code\":21,\"message\":\"Job not found\"}") == 1);
	assert(nverdicts == 5 && !strcmp(verdicts[4].uerror, "Job not found"));

	/* A share not accepted locally (stale, forwarded anyway) is owed
	 * no verdict line */
	id = queue_share(gdata, a, false);
	assert(answer(gdata, a, id, "\"result\":true,\"error\":null") == 1);
	assert(nverdicts == 5);
}

static void test_other_upstream(gdata_t *gdata, proxy_instance_t *a, proxy_instance_t *b)
{
	int64_t id;

	nverdicts = 0;
	id = queue_share(gdata, a, true);
	/* b answering a's share id is not its verdict */
	assert(answer(gdata, b, id, "\"result\":false,\"error\":[21,\"Job not found\",null]") == -1);
	assert(nverdicts == 0 && share_pending(gdata, id));
	assert(answer(gdata, a, id, "\"result\":true,\"error\":null") == 1);
	assert(nverdicts == 1 && verdicts[0].result);
}

static void test_timeout(gdata_t *gdata, proxy_instance_t *a)
{
	int64_t old, young;
	share_msg_t *share;
	time_t now = time(NULL);

	nverdicts = 0;
	old = queue_share(gdata, a, true);
	young = queue_share(gdata, a, true);
	mutex_lock(&gdata->share_lock);
	HASH_FIND_I64(gdata->shares, &old, share);
	assert(share);
	share->submit_time = now - UPSTREAM_VERDICT_TIMEOUT - 1;
	HASH_FIND_I64(gdata->shares, &young, share);
	share->submit_time = now - UPSTREAM_VERDICT_TIMEOUT + 5;
	mutex_unlock(&gdata->share_lock);

	age_shares(gdata, now);
	assert(nverdicts == 1 && !verdicts[0].result && !strcmp(verdicts[0].uerror, "timeout"));
	assert(!share_pending(gdata, old) && share_pending(gdata, young));
	/* The late answer to the timed out share settles nothing */
	assert(answer(gdata, a, old, "\"result\":true,\"error\":null") == -1);
	assert(nverdicts == 1);
	drop_share(gdata, young, "dropped: test");
	assert(nverdicts == 2 && !strcmp(verdicts[1].uerror, "dropped: test"));
}

static void test_resubscribe(gdata_t *gdata, proxy_instance_t *a, proxy_instance_t *b)
{
	int64_t a1, a2, b1;

	nverdicts = 0;
	a1 = queue_share(gdata, a, true);
	a2 = queue_share(gdata, a, true);
	b1 = queue_share(gdata, b, true);
	drop_proxy_shares(gdata, a->id, a->subid, "dropped: upstream re-subscribe");
	assert(nverdicts == 2);
	assert(!verdicts[0].result && !strcmp(verdicts[0].uerror, "dropped: upstream re-subscribe"));
	assert(!verdicts[1].result && !strcmp(verdicts[1].uerror, "dropped: upstream re-subscribe"));
	assert(!share_pending(gdata, a1) && !share_pending(gdata, a2) && share_pending(gdata, b1));
	/* A lost connection drops what was waiting on it */
	disable_subproxy(gdata, b, b);
	assert(nverdicts == 3 && !strcmp(verdicts[2].uerror, "dropped: upstream connection lost"));
	assert(!share_pending(gdata, b1));
	b->alive = true;
}

static void test_submit_drops(gdata_t *gdata, proxy_instance_t *a)
{
	proxy_instance_t ghost = {0};
	stratum_msg_t *msg;

	/* An upstream id that no longer exists */
	nverdicts = 0;
	ghost.id = 99;
	submit_share(gdata, share_doc(&ghost, true, HASH1));
	assert(nverdicts == 1 && !strcmp(verdicts[0].uerror, "dropped: upstream gone"));
	assert(!strncmp(last_queued, "reconnclient=7", 14));

	/* A dead one */
	a->alive = false;
	submit_share(gdata, share_doc(a, true, HASH1));
	assert(nverdicts == 2 && !strcmp(verdicts[1].uerror, "dropped: upstream dead"));
	a->alive = true;

	/* Untracked: dropped without a verdict */
	submit_share(gdata, share_doc(a, false, HASH1));
	assert(nverdicts == 2);

	/* Alive: queued for proxy_send, verdict still owed */
	while ((msg = gdata->psends)) {
		DL_DELETE(gdata->psends, msg);
		yyjson_mut_doc_free(msg->doc);
		free(msg);
	}
	submit_share(gdata, share_doc(a, true, HASH1));
	assert(nverdicts == 2 && gdata->psends);
	{
		int64_t id = 0;

		msg = gdata->psends;
		DL_DELETE(gdata->psends, msg);
		assert(yyjson_mut_obj_get_int64(&id, yyjson_mut_doc_get_root(msg->doc), "id"));
		assert(share_pending(gdata, id));
		/* The job aged out before proxy_send got to it */
		drop_share(gdata, id, "dropped: job aged out");
		assert(nverdicts == 3 && !strcmp(verdicts[2].uerror, "dropped: job aged out"));
		yyjson_mut_doc_free(msg->doc);
		free(msg);
	}
	/* Every share left in the table has had no verdict yet */
	assert(gdata->psends == NULL);
}

/* Upstream v1.11 owns version rolling (mining.configure before subscribe,
 * mining.set_version_mask relayed as vmask=). Its messages must never be
 * taken for a share's answer, and never settle one. */
static void test_set_version_mask(gdata_t *gdata, proxy_instance_t *a)
{
	yyjson_doc *doc;
	int64_t id;

	ckpool.version_mask = 0x1fffe000;
	set_version_grant(a, 0x1fffe000);
	nverdicts = 0;
	id = queue_share(gdata, a, true);

	assert(parse_method(a, "{\"id\":null,\"method\":\"mining.set_version_mask\",\"params\":[\"00ffe000\"]}"));
	assert(version_grant(a) == 0x00ffe000);
	assert(!strncmp(last_queued, "vmask=", 6) && strstr(last_queued, "\"version_mask\":16769024"));
	assert(nverdicts == 0 && share_pending(gdata, id));

	/* Never more than we asked the upstream for */
	doc = yyjson_read("[\"ffffffff\"]", 12, 0);
	parse_version_grant(a, yyjson_doc_get_root(doc));
	yyjson_doc_free(doc);
	assert(version_grant(a) == 0x1fffe000);

	/* A late mining.configure reply (id -1) is consumed, not a verdict */
	assert(parse_method(a, "{\"id\":-1,\"result\":{\"version-rolling\":true,\"version-rolling.mask\":\"1fffe000\"},\"error\":null}"));
	assert(parse_share(gdata, a, "{\"id\":-1,\"result\":true,\"error\":null}") <= 0);
	assert(nverdicts == 0 && share_pending(gdata, id));

	drop_share(gdata, id, "dropped: test");
	assert(nverdicts == 1 && !verdicts[0].result);
}

/* A share settled while it waited in proxy_send's queue (timeout,
 * re-subscribe) is not written to the upstream; one still pending is. */
static void test_settled_not_sent(gdata_t *gdata, proxy_instance_t *a)
{
	cs_msg_t *csmsgq = NULL;
	yyjson_mut_doc *doc;
	int64_t live, settled;
	char buf[4096];
	int sv[2], fd;
	ssize_t n;

	assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
	fd = a->cs.fd;
	a->cs.fd = sv[0];
	nverdicts = 0;
	settled = queue_share(gdata, a, true);
	live = queue_share(gdata, a, true);
	drop_share(gdata, settled, "timeout");
	assert(nverdicts == 1);

	doc = yyjson_mut_pack("{sIss}", "id", settled, "method", "mining.submit");
	add_yyjson_msgq(gdata, &csmsgq, a, doc, settled);	/* frees doc */
	doc = yyjson_mut_pack("{sIss}", "id", live, "method", "mining.submit");
	add_yyjson_msgq(gdata, &csmsgq, a, doc, live);
	send_json_msgq(gdata, &csmsgq);
	assert(!csmsgq && !a->sending);

	n = recv(sv[1], buf, sizeof(buf) - 1, MSG_DONTWAIT);
	assert(n > 0);
	buf[n] = '\0';
	{
		char want[64];

		snprintf(want, sizeof(want), "\"id\":%"PRId64, live);
		assert(strstr(buf, want));
		snprintf(want, sizeof(want), "\"id\":%"PRId64, settled);
		assert(!strstr(buf, want));
	}
	/* Nothing more owed for the settled one, the live one still pending */
	assert(nverdicts == 1 && share_pending(gdata, live));
	drop_share(gdata, live, "dropped: test");
	close(sv[0]);
	close(sv[1]);
	a->cs.fd = fd;
}

static void test_mask_secrets(void)
{
	char *m;

	m = mask_json_secrets("subscribe={\"url\":\"x:3333\",\"auth\":\"user.w\",\"pass\":\"s3cr3t\",\"proxy\":0}");
	assert(m && strstr(m, "\"pass\":\"***\"") && !strstr(m, "s3cr3t") && strstr(m, "\"proxy\":0}"));
	free(m);
	m = mask_json_secrets("{\"pass\" : \"a\\\"b\",\"x\":1,\"pass\":\"\"}");
	assert(m && !strcmp(m, "{\"pass\" : \"***\",\"x\":1,\"pass\":\"***\"}"));
	free(m);
	m = mask_json_secrets("no secrets \"pass\" here");
	assert(m && !strcmp(m, "no secrets \"pass\" here"));
	free(m);
	assert(!strcmp(mask_secret("x"), "***") && !strcmp(mask_secret(""), ""));
}

int main(void)
{
	proxy_instance_t a = {0}, b = {0};
	gdata_t gdata = {0};

	mutex_init(&gdata.lock);
	mutex_init(&gdata.share_lock);
	mutex_init(&gdata.notify_lock);
	mutex_init(&gdata.psend_lock);
	cond_init(&gdata.psend_cond);
	ckpool.gdata = &gdata;
	ckpool.proxy = true;
	a.parent = &a;
	a.id = 1;
	a.alive = true;
	a.url = "a.example:3333";
	mutex_init(&a.proxy_lock);
	b.parent = &b;
	b.id = 2;
	b.alive = true;
	b.url = "b.example:3333";
	mutex_init(&b.proxy_lock);
	b.cs.fd = -1;
	cksem_init(&b.cs.sem);
	HASH_ADD_INT(gdata.proxies, id, &a);
	HASH_ADD(sh, a.subproxies, subid, sizeof(int), &a);

	test_share_ids(&gdata, &a);
	test_upstream_answers(&gdata, &a);
	test_other_upstream(&gdata, &a, &b);
	test_timeout(&gdata, &a);
	test_resubscribe(&gdata, &a, &b);
	test_submit_drops(&gdata, &a);
	test_set_version_mask(&gdata, &a);
	test_settled_not_sent(&gdata, &a);
	test_mask_secrets();
	puts("upstream_verdict: all OK");
	return 0;
}

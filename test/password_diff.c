/*
 * Copyright 2026 Con Kolivas
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 3 of the License, or (at your option)
 * any later version.  See COPYING for more details.
 *
 * Password difficulty and vardiff. A valid d=/diff= password token pins the
 * client's difficulty: vardiff never re-targets it and suggest_difficulty is
 * ignored. Clients without one keep the vardiff target computed by
 * vardiff_target(), whose behaviour is recorded here, including how a floor
 * client is raised and lowered. Useragent rental floors are covered too.
 */
#include "config.h"
#include <assert.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>

#include "../src/stratifier.c"

/* The daemon defines these in ckpool.c, which this test does not link. */
ckpool_t ckpool;

static int log_count;
static char last_log[DEFLOGBUFSIZ];

void logmsg(int loglevel, const char *fmt, ...)
{
	va_list ap;

	(void)loglevel;
	va_start(ap, fmt);
	vsnprintf(last_log, sizeof(last_log), fmt, ap);
	va_end(ap);
	log_count++;
}

/* PPS Mais Brasil: a rental dropped by add_submit() reaches the connector via
 * send_proc(); record the request instead of queueing it. */
static int queued_msgs;
static char last_queued[256];

void _queue_proc(proc_instance_t *pi, const char *msg, const char *file,
		 const char *func, const int line)
{
	(void)pi; (void)file; (void)func; (void)line;
	snprintf(last_queued, sizeof(last_queued), "%s", msg);
	queued_msgs++;
}

/* add_submit() can announce a new difficulty, which reaches the message queue
 * and the JSON encoder. A pinned client must never get that far, so these
 * stand-ins abort rather than pretend to send. */
bool _ckmsgq_add(ckmsgq_t *ckmsgq, void *data, bool head, const char *file,
		 const char *func, const int line)
{
	(void)ckmsgq; (void)data; (void)head; (void)file; (void)func; (void)line;
	abort();
}

yyjson_mut_doc *_yyjson_mut_pack(const char *file, const char *func, const int line,
				 const char *types, const char *fmt, ...)
{
	(void)file; (void)func; (void)line; (void)types; (void)fmt;
	abort();
}

void yyjson_mut_doc_free(yyjson_mut_doc *doc)
{
	(void)doc;
	abort();
}

bool unsafe_yyjson_val_pool_grow(yyjson_val_pool *pool, const yyjson_alc *alc,
				 size_t count)
{
	(void)pool; (void)alc; (void)count;
	abort();
}

#ifdef HAVE_SV2
double sv2_strat_set_instance_diff(int64_t instance_id, double diff)
{
	(void)instance_id; (void)diff;
	abort();
}
#endif

#define POOL_MINDIFF 2
#define NETDIFF 1e12

static int64_t target(double dsps, int64_t cur, int64_t floor_diff)
{
	double drr = -1;
	int64_t ret = vardiff_target(dsps, cur, floor_diff, POOL_MINDIFF, 0, NETDIFF, &drr);

	assert(drr == dsps / (double)cur);
	return ret;
}

/* (a) A floor client (suggest_diff or worker mindiff set, not pinned) is
 * raised once its rate reaches drr 0.5, and may come back down toward its
 * floor while above it, but never below the floor. */
static void test_floor_client_ratchets(void)
{
	assert(target(80, 100, 100) == 192);	/* drr 0.8: 2.4x */
	assert(target(50, 100, 100) == 120);	/* drr 0.5 exactly */
	assert(target(45, 100, 100) == 0);	/* at the floor, drr 0.45: held */
	assert(target(30, 100, 100) == 0);	/* hysteresis band */
	/* At the floor, a falling rate cannot lower it further. */
	assert(target(10, 100, 100) == 0);
	/* Raised well above the floor, then the rate drops: lowered toward it. */
	assert(target(10, 400, 100) == 100);	/* lround(24) clamped up to floor */
	assert(target(50, 4000, 100) == 120);	/* drr 0.0125: 2.4x */
	assert(target(1, 400, 100) == 100);	/* never below the floor */
	assert(target(0.5, 4000000, 1000000) == 1000000);
	/* Above the floor, the 0.4-0.5 dead band holds: no jitter. */
	assert(target(45, 100, 50) == 0);	/* drr 0.45 */
	assert(target(180, 400, 100) == 0);	/* drr 0.45 */
	assert(target(10, 100, 50) == 50);	/* drr 0.1: lowered to floor */
	assert(target(80, 100, 50) == 192);	/* drr 0.8: raised as before */
	/* Hysteresis band still holds above the floor. */
	assert(target(100, 400, 100) == 0);	/* drr 0.25 */
	/* The floor still bounds a raise from below. */
	assert(target(1000, 2000, 5000) == 5000);
}

/* (c) A client with no floor (password "x") takes the 3.33x path, both up and
 * down, clamped to the pool mindiff. */
static void test_no_floor_client(void)
{
	assert(target(80, 100, 0) == 266);	/* lround(266.4) */
	assert(target(1, 100, 0) == 3);		/* drr 0.01: lowered */
	assert(target(0.1, 100, 0) == POOL_MINDIFF);
	assert(target(30, 100, 0) == 0);	/* hysteresis band */
}

/* Pool maxdiff and network difficulty cap every target, and anything below
 * 1 means no change. */
static void test_target_clamps(void)
{
	double drr;

	assert(vardiff_target(1e6, 100, 0, 2, 4096, NETDIFF, &drr) == 4096);
	assert(vardiff_target(1e6, 100, 64, 2, 4096, NETDIFF, &drr) == 4096);
	/* Regtest: network difficulty is 1, so vardiff cannot rise above it. */
	assert(vardiff_target(1e6, 1, 0, 1, 0, 1, &drr) == 1);
	assert(vardiff_target(1e6, 1, 0, 0, 0, 0.5, &drr) == 0);
}

static void setup_client(stratum_instance_t *client, sdata_t *sdata, workbase_t *wb,
			 worker_instance_t *worker, user_instance_t *user)
{
	memset(sdata, 0, sizeof(*sdata));
	memset(wb, 0, sizeof(*wb));
	memset(worker, 0, sizeof(*worker));
	memset(user, 0, sizeof(*user));
	memset(client, 0, sizeof(*client));
	mutex_init(&sdata->uastats_lock);
	cklock_init(&sdata->workbase_lock);
	wb->network_diff = NETDIFF;
	sdata->current_workbase = wb;
	ckpool.sdata = sdata;
	client->sdata = sdata;
	client->worker_instance = worker;
	client->user_instance = user;
	strcpy(client->identity, "7");
	client->start_diff = 8;
}

/* (b) A pinned client is never moved by vardiff, whether its rate would raise
 * or lower it, and its vardiff window is left as it was. */
static void test_pinned_client_holds(void)
{
	stratum_instance_t client;
	worker_instance_t worker;
	user_instance_t user;
	sdata_t sdata;
	workbase_t wb;
	const double rates[] = { 1e6, 1e-3 };
	unsigned int i;
	int s;

	for (i = 0; i < sizeof(rates) / sizeof(rates[0]); i++) {
		setup_client(&client, &sdata, &wb, &worker, &user);
		client.diff = client.old_diff = client.suggest_diff = 64;
		client.pinned_diff = true;
		client.first_share.tv_sec = 1;
		client.ldc.tv_sec = 1;
		client.ssdc = 71;
		client.dsps1 = client.dsps5 = rates[i];

		/* Without the pin, these rates would re-target the client. */
		assert(target(rates[i] * 10, 64, 0) != 0);

		for (s = 0; s < 200; s++)
			add_submit(&client, 64, true, true);
		assert(client.diff == 64 && client.old_diff == 64);
		assert(client.suggest_diff == 64);
		assert(client.ssdc == 71 && client.ldc.tv_sec == 1);
		assert(worker.shares == 200 * 64 && user.shares == 200 * 64);
	}
}

/* A pinned client's suggest_difficulty leaves the floor and the difficulty
 * alone and is logged once per client. */
static void test_pinned_suggest_ignored(void)
{
	stratum_instance_t client = {0};

	strcpy(client.identity, "7");
	client.diff = client.suggest_diff = 64;
	client.pinned_diff = true;
	log_count = 0;
	ignore_pinned_suggest(&client);
	assert(log_count == 1);
	assert(!strcmp(last_log,
		       "Client 7 ignored suggest_difficulty: difficulty pinned to 64 via password parameter"));
	ignore_pinned_suggest(&client);
	ignore_pinned_suggest(&client);
	assert(log_count == 1);
	assert(client.diff == 64 && client.suggest_diff == 64);
}

/* Authorise once more on the same connection, as parse_authorise() does. */
static bool reauth(stratum_instance_t *client, const char *pass)
{
	const bool was_pinned = reset_auth_pin(client);

	apply_password_diff(client, pass);
	return was_pinned;
}

/* A re-authorisation without a valid d= leaves the pin and every trace of it:
 * the floor and difficulty go back to what the connection had before any
 * password, so the client is on plain vardiff again. */
static void test_reauth_unpins_plain(void)
{
	stratum_instance_t client = {0};

	strcpy(client.identity, "7");
	client.diff = client.old_diff = ckpool.startdiff;

	assert(!reauth(&client, "d=64"));
	assert(client.pinned_diff && client.diff == 64 && client.suggest_diff == 64);

	assert(reauth(&client, "x"));
	assert(!client.pinned_diff);
	assert(client.suggest_diff == 0);
	assert(client.diff == ckpool.startdiff && client.old_diff == ckpool.startdiff);

	/* Pinning again works, and dropping it again restores the same state. */
	assert(!reauth(&client, "d=512"));
	assert(client.pinned_diff && client.diff == 512 && client.suggest_diff == 512);
	assert(reauth(&client, "d=1e8"));
	assert(!client.pinned_diff && client.suggest_diff == 0 && client.diff == ckpool.startdiff);
}

/* A rental connection keeps its useragent floor after leaving a pin, and a
 * new d= is clamped against that floor, not against the previous pin. */
static void test_reauth_unpins_rental(void)
{
	stratum_instance_t client = {0};

	strcpy(client.identity, "7");
	client.rental_diff = true;
	client.suggest_diff = client.base_suggest_diff = 500000;
	client.diff = client.old_diff = 500000;

	reauth(&client, "d=1000000");
	assert(client.pinned_diff && client.diff == 1000000 && client.suggest_diff == 1000000);

	reauth(&client, "x");
	assert(!client.pinned_diff);
	assert(client.suggest_diff == 500000 && client.diff == 500000 && client.old_diff == 500000);

	reauth(&client, "d=1000000");
	reauth(&client, "d=600000");
	assert(client.pinned_diff && client.diff == 600000 && client.suggest_diff == 600000);

	reauth(&client, "d=64");
	assert(client.pinned_diff && client.diff == 500000 && client.suggest_diff == 500000);
	reauth(&client, "");
	assert(!client.pinned_diff && client.suggest_diff == 500000 && client.diff == 500000);
}

/* Run the subscribe-time useragent match for ua, returning the client. */
static void ua_client(stratum_instance_t *client, const char *ua)
{
	memset(client, 0, sizeof(*client));
	strcpy(client->identity, "9");
	client->useragent = (char *)ua;
	client->diff = client->old_diff = ckpool.startdiff;
	apply_useragent_diff(client);
}

static void reset_ua_conf(void)
{
	ckpool.useragent_diff = NULL;
	ckpool.useragent_diff_count = 0;
	ckpool.useragent_diff_set = false;
	ckpool.mindiff_overrides = NULL;
	ckpool.mindiff_overrides_count = 0;
	ckpool.maxdiff = 0;
}

static void assert_floor(const char *ua, int64_t diff)
{
	stratum_instance_t client;

	ua_client(&client, ua);
	if (client.diff != diff) {
		fprintf(stderr, "ua '%s': diff %"PRId64" want %"PRId64"\n", ua, client.diff, diff);
		assert(0);
	}
	assert(client.rental_diff == (diff != ckpool.startdiff));
	if (client.rental_diff)
		assert(client.suggest_diff == diff && client.base_suggest_diff == diff &&
		       client.old_diff == diff);
	else
		assert(client.suggest_diff == 0);
}

static void test_useragent_defaults(void)
{
	stratum_instance_t client;

	reset_ua_conf();
	assert_floor("NiceHashMiner/1.0.0", 500000);
	assert_floor("MiningRigRentals", 1000000);
	assert_floor("MRR-Hash/1.2 seller rig", 1000000);
	assert_floor("Braiins/Hashpower", 1000000);
	assert_floor("braiins/hashpower 2.0", 1000000);
	/* Bare Braiins firmware, plain miners and an empty useragent: no floor. */
	assert_floor("Braiins OS 22.08", ckpool.startdiff);
	assert_floor("cgminer/4.11", ckpool.startdiff);
	assert_floor("", ckpool.startdiff);

	/* The match is logged with pattern, useragent, client and diff. */
	log_count = 0;
	ua_client(&client, "Braiins/Hashpower");
	assert(log_count == 1);
	assert(strstr(last_log, "'braiins/hashpower'") && strstr(last_log, "client 9") &&
	       strstr(last_log, "1000000"));

	/* Braiins d=500000 is raised to the floor; d=2000000 is pinned above. */
	ua_client(&client, "Braiins/Hashpower");
	apply_password_diff(&client, "d=500000");
	assert(client.pinned_diff && client.diff == 1000000 && client.suggest_diff == 1000000);
	ua_client(&client, "Braiins/Hashpower");
	apply_password_diff(&client, "d=2000000");
	assert(client.pinned_diff && client.diff == 2000000 && client.suggest_diff == 2000000);
}

static void test_useragent_legacy_override(void)
{
	mindiff_override_t ov[] = {
		{"NiceHash", 0}, {"nicehash", 750000}, {"MiningRigRentals", 2000000},
		{"braiins", 1500000},
	};

	reset_ua_conf();
	ckpool.mindiff_overrides = ov;
	ckpool.mindiff_overrides_count = 4;
	/* Case-insensitive, first positive wins, non-positive skipped. */
	assert_floor("NiceHashMiner/1", 750000);
	assert_floor("MiningRigRentals", 2000000);
	assert_floor("MRR-Hash/1", 2000000);
	assert_floor("Braiins/Hashpower", 1500000);
	assert_floor("Braiins OS", ckpool.startdiff);
	reset_ua_conf();
}

static void test_useragent_conf_replaces(void)
{
	mindiff_override_t table[] = {{"foo", 300000}};
	mindiff_override_t ov[] = {{"nicehash", 750000}};

	reset_ua_conf();
	ckpool.useragent_diff = table;
	ckpool.useragent_diff_count = 1;
	ckpool.useragent_diff_set = true;
	ckpool.mindiff_overrides = ov;
	ckpool.mindiff_overrides_count = 1;
	assert_floor("Foo/1", 300000);
	assert_floor("xFOOx", 300000);
	/* The built-ins and legacy keys no longer apply. */
	assert_floor("NiceHashMiner/1", ckpool.startdiff);
	assert_floor("Braiins/Hashpower", ckpool.startdiff);

	/* An empty present key disables every floor. */
	ckpool.useragent_diff_count = 0;
	assert_floor("NiceHashMiner/1", ckpool.startdiff);
	reset_ua_conf();
}

static void test_useragent_order_and_clamp(void)
{
	mindiff_override_t table[] = {
		{"braiins", 2000000}, {"braiins/hashpower", 1000000}, {"x", 1},
	};

	reset_ua_conf();
	ckpool.useragent_diff = table;
	ckpool.useragent_diff_count = 3;
	ckpool.useragent_diff_set = true;
	assert_floor("Braiins/Hashpower", 2000000);

	/* Values are clamped to [mindiff, maxdiff]. */
	assert_floor("x", POOL_MINDIFF);
	ckpool.maxdiff = 1500000;
	assert_floor("Braiins/Hashpower", 1500000);
	reset_ua_conf();
}

/* A server highdiff floor comes back too, above startdiff as at connect. */
static void test_reauth_unpins_highdiff(void)
{
	stratum_instance_t client = {0};

	strcpy(client.identity, "7");
	client.suggest_diff = client.base_suggest_diff = 1024;
	client.diff = client.old_diff = 1024;

	reauth(&client, "d=64");
	assert(client.pinned_diff && client.diff == 64);
	reauth(&client, "x");
	assert(!client.pinned_diff && client.suggest_diff == 1024 && client.diff == 1024);
}

/* A connection that was never pinned is left exactly as it is, including a
 * floor it set itself with suggest_difficulty. */
static void test_reauth_unpinned_untouched(void)
{
	stratum_instance_t client = {0};

	strcpy(client.identity, "7");
	client.suggest_diff = 100;
	client.diff = 300;
	client.old_diff = 200;

	assert(!reauth(&client, "x"));
	assert(!client.pinned_diff);
	assert(client.suggest_diff == 100 && client.diff == 300 && client.old_diff == 200);
}

/* The ignored suggest_difficulty notice is once per pin, so a connection
 * pinned again logs it again. */
static void test_repin_logs_suggest_again(void)
{
	stratum_instance_t client = {0};

	strcpy(client.identity, "7");
	client.diff = client.old_diff = ckpool.startdiff;

	reauth(&client, "d=64");
	log_count = 0;
	ignore_pinned_suggest(&client);
	ignore_pinned_suggest(&client);
	assert(log_count == 1);

	reauth(&client, "x");
	reauth(&client, "d=128");
	log_count = 0;
	ignore_pinned_suggest(&client);
	ignore_pinned_suggest(&client);
	assert(log_count == 1);
	assert(!strcmp(last_log,
		       "Client 7 ignored suggest_difficulty: difficulty pinned to 128 via password parameter"));

	/* Re-pinning straight from a pin resets it as well. */
	reauth(&client, "d=256");
	log_count = 0;
	ignore_pinned_suggest(&client);
	assert(log_count == 1);
}

/* (d) Tokens that look like a difficulty request but carry no valid value are
 * reported; valid tokens and unrelated parameters are not. */
static void test_ignored_token_detector(void)
{
	static const char *const ignored[] = {
		"D=100000000", "d=1e8", "diff=", "d=0", "d=-5",
		"DIFF=64", "x;D=5", "x d=abc", "x\td=", "d= 1",
		"diff=512.5", "d=999999999999999999999999", "d=1.5M", "d=10MB", "d=k",
	};
	static const char *const accepted[] = {
		"x", "", "d=64", "diff=64", "worker_id=64", "pwd=64", "notdiff=64",
		"x,worker_id=64", "d=64,D=10M", "D=10M;diff=64", "id=5", "dd=5",
		"d=10M", "x,d=10M", "d=1k", "d=64K",
	};
	unsigned int i;

	for (i = 0; i < sizeof(ignored) / sizeof(ignored[0]); i++) {
		if (!password_diff_token_ignored(ignored[i])) {
			fprintf(stderr, "expected ignored: '%s'\n", ignored[i]);
			assert(0);
		}
	}
	for (i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
		if (password_diff_token_ignored(accepted[i])) {
			fprintf(stderr, "expected not ignored: '%s'\n", accepted[i]);
			assert(0);
		}
	}
	/* The grammar for valid values is unchanged. */
	assert(password_requested_diff("d=64") == 64);
	assert(password_requested_diff("D=64") == 0);
	assert(password_requested_diff("d=128 diff=256") == 256);
	/* PPS Mais Brasil: k/M/G suffixes */
	assert(password_requested_diff("d=1k") == 1000);
	assert(password_requested_diff("d=64K") == 64000);
	assert(password_requested_diff("d=1M") == 1000000);
	assert(password_requested_diff("d=10m") == 10000000);
	assert(password_requested_diff("diff=2G") == 2000000000LL);
	assert(password_requested_diff("d=1.5M") == 0);
	assert(password_requested_diff("d=10MB") == 0);
}

/* PPS Mais Brasil: in proxy mode a rental is billed at its useragent floor.
 * When the upstream difficulty is below that floor, add_submit() must drop
 * the client instead of lowering it; at or above the floor nothing happens. */
static void test_rental_below_upstream_dropped(void)
{
	stratum_instance_t client;
	worker_instance_t worker;
	user_instance_t user;
	proxy_t proxy = {0};
	sdata_t sdata;
	workbase_t wb;

	ckpool.proxy = true;
	proxy.diff_known = true;
	/* Ramp disabled (rental_ramp_max 0): the immediate drop of before
	 * the ramp; the ramp itself is covered by the test_ramp_* cases. */
	ckpool.rental_ramp_stall = 180;
	ckpool.rental_ramp_max = 0;

	/* Right after a (re)subscribe the proxy diff is only the startdiff
	 * placeholder: the floor must not act on it (P-08). */
	setup_client(&client, &sdata, &wb, &worker, &user);
	client.proxy = &proxy;
	proxy.diff_known = false;
	client.id = 41;
	client.rental_diff = true;
	client.diff = client.old_diff = client.suggest_diff = 500000;
	client.base_suggest_diff = 500000;
	client.pinned_diff = true; /* keep vardiff out of this case */
	wb.diff = 8; /* startdiff placeholder */
	queued_msgs = 0;
	add_submit(&client, 500000, true, true);
	assert(queued_msgs == 0);
	proxy.diff_known = true;

	setup_client(&client, &sdata, &wb, &worker, &user);
	client.proxy = &proxy;
	client.id = 42;
	client.rental_diff = true;
	client.diff = client.old_diff = client.suggest_diff = 500000;
	client.base_suggest_diff = 500000;
	wb.diff = 100000; /* upstream credits shares at 100k */
	queued_msgs = 0;
	last_queued[0] = '\0';
	add_submit(&client, 500000, true, true);
	assert(queued_msgs == 1);
	assert(!strncmp(last_queued, "dropclient=42,", 14));
	assert(client.diff == 500000);

	setup_client(&client, &sdata, &wb, &worker, &user);
	client.proxy = &proxy;
	client.id = 43;
	client.rental_diff = true;
	client.diff = client.old_diff = client.suggest_diff = 500000;
	client.base_suggest_diff = 500000;
	client.pinned_diff = true; /* keep vardiff out of this case */
	wb.diff = 1000000; /* upstream at or above the floor: keep mining */
	queued_msgs = 0;
	add_submit(&client, 500000, true, true);
	assert(queued_msgs == 0);

	ckpool.proxy = false;
}

/* PPS Mais Brasil (I-13): at authorisation a client is never left above the
 * upstream diff (a d= pin, the highdiff floor), except a rental, which keeps
 * its floor; and nothing happens before the upstream sent its diff. */
static void test_authorise_clamped_to_upstream(void)
{
	stratum_instance_t client = {0};
	proxy_t proxy = {0};

	ckpool.proxy = true;
	strcpy(client.identity, "7");
	client.proxy = &proxy;
	proxy.diff = 4096;
	proxy.diff_known = true;

	client.diff = client.old_diff = ckpool.startdiff;
	assert(!reauth(&client, "d=1M"));
	assert(client.pinned_diff && client.diff == 1000000);
	assert(clamp_to_upstream_diff(&client));
	assert(client.diff == 4096 && client.pinned_diff);

	/* Below the upstream diff: untouched */
	client.diff = client.old_diff = 512;
	assert(!clamp_to_upstream_diff(&client));
	assert(client.diff == 512);

	/* Upstream diff not known yet (startdiff placeholder): untouched */
	proxy.diff_known = false;
	client.diff = client.old_diff = 65536;
	clamp_to_upstream_diff(&client);
	assert(client.diff == 65536);
	proxy.diff_known = true;

	/* A rental keeps its floor */
	client.rental_diff = true;
	client.diff = client.old_diff = 500000;
	clamp_to_upstream_diff(&client);
	assert(client.diff == 500000);
	client.rental_diff = false;

	/* Not in proxy mode: untouched */
	ckpool.proxy = false;
	client.diff = client.old_diff = 65536;
	clamp_to_upstream_diff(&client);
	assert(client.diff == 65536);
}


/* PPS Mais Brasil: rental ramp. Times are synthetic wall-clock seconds. */
#define RT 1000000

static void ramp_conf(int stall, int max, int cooldown)
{
	ckpool.rental_ramp_stall = stall;
	ckpool.rental_ramp_max = max;
	ckpool.rental_ramp_cooldown = cooldown;
}

/* 0 in either key disables the ramp: drop at once, as before the ramp. */
static void test_ramp_disabled(void)
{
	proxy_t proxy = {0};

	ramp_conf(180, 0, 1800);
	assert(rental_ramp_share(&proxy, "7", 2048, 500000, RT) == RAMP_OFF);
	ramp_conf(0, 900, 1800);
	assert(rental_ramp_share(&proxy, "7", 2048, 500000, RT) == RAMP_OFF);
	assert(!proxy.ramp.active);
}

/* The upstream climbs to the rental diff within the window: no drop, and the
 * ramp ends with success. */
static void test_ramp_success(void)
{
	proxy_t proxy = {0};

	ramp_conf(180, 900, 1800);
	assert(rental_ramp_share(&proxy, "7", 2048, 500000, RT) == RAMP_KEEP);
	assert(proxy.ramp.active && proxy.ramp.start == RT && proxy.ramp.floor == 500000);
	rental_ramp_diff(&proxy, 16384, true, 500000, RT + 60);
	assert(proxy.ramp.last_rise == RT + 60 && proxy.ramp.last_diff == 16384);
	assert(rental_ramp_share(&proxy, "8", 16384, 500000, RT + 200) == RAMP_KEEP);
	rental_ramp_diff(&proxy, 131072, true, 500000, RT + 230);
	/* A fall is logged but does not restart the stall timer */
	rental_ramp_diff(&proxy, 65536, true, 500000, RT + 260);
	assert(proxy.ramp.last_rise == RT + 230 && proxy.ramp.last_diff == 65536);
	assert(rental_ramp_share(&proxy, "7", 65536, 500000, RT + 400) == RAMP_KEEP);
	rental_ramp_diff(&proxy, 524288, true, 500000, RT + 405);
	assert(!proxy.ramp.active && proxy.ramp.cooldown_until == 0);
	/* No ramp running: a diff from the upstream changes nothing */
	rental_ramp_diff(&proxy, 1024, true, 500000, RT + 500);
	assert(!proxy.ramp.active);
}

/* No upstream rise for rental_ramp_stall s: give up, drop, cooldown; after the
 * cooldown a new ramp may start. */
static void test_ramp_stall_and_cooldown(void)
{
	proxy_t proxy = {0};

	ramp_conf(180, 900, 1800);
	assert(rental_ramp_share(&proxy, "7", 2048, 500000, RT) == RAMP_KEEP);
	assert(rental_ramp_share(&proxy, "7", 2048, 500000, RT + 179) == RAMP_KEEP);
	assert(rental_ramp_share(&proxy, "7", 2048, 500000, RT + 180) == RAMP_GAVE_UP);
	assert(!proxy.ramp.active && proxy.ramp.cooldown_until == RT + 180 + 1800);
	/* Cooldown: no new ramp, every rental is dropped */
	assert(rental_ramp_share(&proxy, "8", 2048, 500000, RT + 181) == RAMP_COOLDOWN);
	assert(rental_ramp_share(&proxy, "8", 2048, 500000, RT + 1979) == RAMP_COOLDOWN);
	assert(rental_ramp_cooldown_left(&proxy, RT + 1979) == 1);
	assert(rental_ramp_cooldown_left(&proxy, RT + 1980) == 0);
	assert(rental_ramp_share(&proxy, "8", 2048, 500000, RT + 1980) == RAMP_KEEP);
	assert(proxy.ramp.active && proxy.ramp.start == RT + 1980);

	/* Cooldown 0: a new ramp may start right after a give-up */
	memset(&proxy, 0, sizeof(proxy));
	ramp_conf(180, 900, 0);
	assert(rental_ramp_share(&proxy, "7", 2048, 500000, RT) == RAMP_KEEP);
	assert(rental_ramp_share(&proxy, "7", 2048, 500000, RT + 100) == RAMP_KEEP);
	assert(rental_ramp_share(&proxy, "7", 2048, 500000, RT + 180) == RAMP_GAVE_UP);
	assert(rental_ramp_share(&proxy, "7", 2048, 500000, RT + 181) == RAMP_KEEP);
}

/* Rising, but still below the rental diff after rental_ramp_max s: give up. */
static void test_ramp_max(void)
{
	proxy_t proxy = {0};
	double d = 2048;
	int t;

	ramp_conf(180, 900, 1800);
	assert(rental_ramp_share(&proxy, "7", d, 500000, RT) == RAMP_KEEP);
	for (t = 100; t < 900; t += 100) {
		d *= 1.5;
		rental_ramp_diff(&proxy, d, true, 500000, RT + t);
		assert(rental_ramp_share(&proxy, "7", d, 500000, RT + t + 50) == RAMP_KEEP);
	}
	assert(d < 500000);
	assert(rental_ramp_share(&proxy, "7", d, 500000, RT + 899) == RAMP_KEEP);
	assert(rental_ramp_share(&proxy, "7", d, 500000, RT + 900) == RAMP_GAVE_UP);
	assert(proxy.ramp.cooldown_until == RT + 900 + 1800);
}

/* Every rental left: the stale ramp neither gives up on the next rental nor
 * starts a cooldown; a fresh ramp starts. */
static void test_ramp_stale_restarts(void)
{
	proxy_t proxy = {0};

	ramp_conf(180, 900, 1800);
	assert(rental_ramp_share(&proxy, "7", 2048, 500000, RT) == RAMP_KEEP);
	assert(rental_ramp_share(&proxy, "9", 2048, 500000, RT + 5000) == RAMP_KEEP);
	assert(proxy.ramp.active && proxy.ramp.start == RT + 5000 && !proxy.ramp.cooldown_until);
}

/* A new upstream session restarts the stall timer (its vardiff starts over)
 * but rental_ramp_max still counts from the ramp start. */
static void test_ramp_resubscribe(void)
{
	proxy_t proxy = {0};

	ramp_conf(180, 900, 1800);
	assert(rental_ramp_share(&proxy, "7", 4096, 500000, RT) == RAMP_KEEP);
	rental_ramp_resubscribed(&proxy);
	assert(proxy.ramp.active);
	assert(rental_ramp_share(&proxy, "7", 4096, 500000, RT + 100) == RAMP_KEEP);
	rental_ramp_diff(&proxy, 1024, false, 500000, RT + 170);
	assert(proxy.ramp.last_rise == RT + 170 && proxy.ramp.last_diff == 1024);
	assert(rental_ramp_share(&proxy, "7", 1024, 500000, RT + 250) == RAMP_KEEP);
	/* 300 s without a rise since the start, but only 130 s since the new
	 * session's first diff: kept */
	assert(rental_ramp_share(&proxy, "7", 1024, 500000, RT + 300) == RAMP_KEEP);
	rental_ramp_diff(&proxy, 8192, true, 500000, RT + 400);
	assert(rental_ramp_share(&proxy, "7", 8192, 500000, RT + 450) == RAMP_KEEP);
	assert(rental_ramp_share(&proxy, "7", 8192, 500000, RT + 500) == RAMP_KEEP);
	rental_ramp_diff(&proxy, 65536, true, 500000, RT + 550);
	assert(rental_ramp_share(&proxy, "7", 65536, 500000, RT + 600) == RAMP_KEEP);
	assert(rental_ramp_share(&proxy, "7", 65536, 500000, RT + 700) == RAMP_KEEP);
	rental_ramp_diff(&proxy, 131072, true, 500000, RT + 800);
	assert(rental_ramp_share(&proxy, "7", 131072, 500000, RT + 850) == RAMP_KEEP);
	log_count = 0;
	assert(proxy.ramp.start == RT);
	assert(rental_ramp_share(&proxy, "7", 131072, 500000, RT + 900) == RAMP_GAVE_UP);
	assert(strstr(last_log, "still below"));
}

/* The need is the rental's own diff when above its floor (a d= pin at 10M
 * on a 500k floor): the ramp only succeeds once the upstream reaches it. */
static void test_ramp_need_is_client_diff(void)
{
	stratum_instance_t client;
	worker_instance_t worker;
	user_instance_t user;
	proxy_t proxy = {0};
	sdata_t sdata;
	workbase_t wb;

	ramp_conf(180, 900, 1800);
	memset(&client, 0, sizeof(client));
	client.base_suggest_diff = 500000;
	client.diff = 10000000;
	assert(rental_need(&client) == 10000000);
	client.diff = 500000;
	assert(rental_need(&client) == 500000);

	assert(rental_ramp_share(&proxy, "7", 2048, 10000000, RT) == RAMP_KEEP);
	rental_ramp_diff(&proxy, 1048576, true, 10000000, RT + 100);
	assert(proxy.ramp.active);		/* past the floor, not the 10M */
	rental_ramp_diff(&proxy, 16777216, true, 10000000, RT + 150);
	assert(!proxy.ramp.active);

	/* add_submit: a 10M rental on an upstream at 1M (above its 500k floor)
	 * is ramped, not left mining at a 90% loss */
	ckpool.proxy = true;
	memset(&proxy, 0, sizeof(proxy));
	proxy.diff_known = true;
	setup_client(&client, &sdata, &wb, &worker, &user);
	client.proxy = &proxy;
	client.id = 44;
	client.rental_diff = true;
	client.base_suggest_diff = 500000;
	client.diff = client.old_diff = client.suggest_diff = 10000000;
	client.pinned_diff = true;
	wb.diff = 1048576;
	queued_msgs = 0;
	add_submit(&client, 1048576, true, true);
	assert(queued_msgs == 0 && proxy.ramp.active && proxy.ramp.floor == 10000000);
	/* after a give-up the same rental is dropped */
	proxy.ramp.active = false;
	proxy.ramp.cooldown_until = time(NULL) + 1800;
	add_submit(&client, 1048576, true, true);
	assert(queued_msgs == 1 && !strncmp(last_queued, "dropclient=44,", 14));
	ckpool.proxy = false;
}

/* During the cooldown a rental below its need is refused at authorisation,
 * before it mines a share the marketplace would bill. */
static void test_ramp_cooldown_refuses_authorise(void)
{
	stratum_instance_t client = {0};
	proxy_t proxy = {0};

	ramp_conf(180, 900, 1800);
	ckpool.proxy = true;
	strcpy(client.identity, "7");
	client.address[0] = '\0';
	client.workername = "clienteteste.rig";
	client.proxy = &proxy;
	client.rental_diff = true;
	client.base_suggest_diff = 500000;
	client.diff = 500000;
	proxy.diff = 2048;
	proxy.diff_known = true;

	assert(!rental_refused_in_cooldown(&client));	/* no give-up yet */
	proxy.ramp.cooldown_until = time(NULL) + 600;
	log_count = 0;
	assert(rental_refused_in_cooldown(&client));
	assert(log_count == 1 && strstr(last_log, "Refusing rental client 7"));
	/* the need is the client's own diff */
	proxy.diff = 1048576;
	assert(!rental_refused_in_cooldown(&client));
	client.diff = 10000000;
	assert(rental_refused_in_cooldown(&client));
	client.diff = 500000;
	proxy.diff = 2048;
	/* not on the startdiff placeholder (P-08) */
	proxy.diff_known = false;
	assert(!rental_refused_in_cooldown(&client));
	proxy.diff_known = true;
	/* not a rental */
	client.rental_diff = false;
	assert(!rental_refused_in_cooldown(&client));
	client.rental_diff = true;
	/* ramp disabled: dropped on the first share as before, not refused */
	ramp_conf(180, 0, 1800);
	assert(!rental_refused_in_cooldown(&client));
	ramp_conf(180, 900, 1800);
	/* cooldown over */
	proxy.ramp.cooldown_until = time(NULL) - 1;
	assert(!rental_refused_in_cooldown(&client));
	client.workername = NULL;
	ckpool.proxy = false;
}

/* Once the upstream is at or above a rental's floor an unpinned rental takes
 * the upstream diff, up or down (maxdiff or not), so each of its shares is
 * forwarded and worth what was billed; below the floor it keeps
 * the floor. A pinned rental is left to the d= pin. */
static void test_rental_follows_upstream(void)
{
	stratum_instance_t client = {0};
	proxy_t proxy = {0};

	client.base_suggest_diff = 500000;
	assert(rental_upstream_target(&client, 100000) == 500000);
	assert(rental_upstream_target(&client, 500000) == 500000);
	assert(rental_upstream_target(&client, 5242880) == 5242880);
	/* maxdiff does not cap it: shares between the two would be billed and
	 * not forwarded */
	ckpool.maxdiff = 10000000;
	assert(rental_upstream_target(&client, 33554432) == 33554432);

	ckpool.proxy = true;
	strcpy(client.identity, "7");
	client.proxy = &proxy;
	client.rental_diff = true;
	client.diff = client.old_diff = 500000;
	proxy.diff = 5242880;
	proxy.diff_known = true;
	assert(clamp_to_upstream_diff(&client));
	assert(client.diff == 5242880);
	proxy.diff = 33554432;
	assert(clamp_to_upstream_diff(&client));
	assert(client.diff == 33554432);
	ckpool.maxdiff = 0;
	proxy.diff = 1048576;
	assert(clamp_to_upstream_diff(&client));
	assert(client.diff == 1048576);
	/* below the floor: untouched (ramp or drop) */
	proxy.diff = 4096;
	assert(!clamp_to_upstream_diff(&client));
	assert(client.diff == 1048576);
	/* pinned: untouched */
	proxy.diff = 5242880;
	client.pinned_diff = true;
	assert(!clamp_to_upstream_diff(&client));
	assert(client.diff == 1048576);
	ckpool.proxy = false;
}

/* PPS Mais Brasil: proxies for select_sdata(), built by hand: id 0 with its
 * own connection (subid 0) and n recruited ones, each with work and room. */
static proxy_t subs[4];
static sdata_t subs_sdata[4], ckp_sd;
static workbase_t subs_wb[4];

static void setup_proxies(int n)
{
	int i;

	memset(subs, 0, sizeof(subs));
	memset(subs_sdata, 0, sizeof(subs_sdata));
	memset(subs_wb, 0, sizeof(subs_wb));
	memset(&ckp_sd, 0, sizeof(ckp_sd));
	mutex_init(&ckp_sd.proxy_lock);
	cklock_init(&ckp_sd.instance_lock);
	ckpool.sdata = &ckp_sd;
	ckpool.proxy = true;
	for (i = 0; i <= n; i++) {
		proxy_t *sub = &subs[i], *parent = &subs[0];

		sub->subid = i;
		sub->parent = parent;
		sub->global = true;
		sub->max_clients = 65536;
		sub->sdata = &subs_sdata[i];
		subs_sdata[i].subproxy = sub;
		subs_sdata[i].current_workbase = &subs_wb[i];
		HASH_ADD(sh, parent->subproxies, subid, sizeof(int), sub);
	}
	HASH_ADD_INT(ckp_sd.proxies, id, (&subs[0]));
	ckp_sd.proxy = &subs[0];
	queued_msgs = 0;
	last_queued[0] = '\0';
}

/* A user without a proxy of its own (every user in -p mode) must not make the
 * stratifier recruit a global subproxy: it did at every reconnect from a known
 * address, leaking one idle upstream connection each time. */
static void test_reconnect_recruits_nothing(void)
{
	int i;

	setup_proxies(0);
	for (i = 0; i < 50; i++) {
		assert(select_sdata(&ckp_sd, 0) == &subs_sdata[0]);
		assert(!select_sdata(&ckp_sd, 7));
	}
	assert(!queued_msgs);
	/* Running out of room still recruits */
	subs[0].clients = 65535;
	assert(select_sdata(&ckp_sd, 0) == &subs_sdata[0]);
	assert(queued_msgs == 1 && !strcmp(last_queued, "recruit=0:1"));
	ckpool.proxy = false;
}

/* Rentals have an upstream connection of their own, shared by all of them and
 * never by anyone else; subid 0 is never it. */
static void test_rental_subproxy(void)
{
	int i;

	/* Only the general connection: ask for one, once, and refuse meanwhile
	 * rather than mix */
	setup_proxies(0);
	assert(select_sdata(&ckp_sd, 0) == &subs_sdata[0] && subs[0].general);
	for (i = 0; i < 50; i++)
		assert(!rental_subproxy(&ckp_sd));
	assert(queued_msgs == 1 && !strcmp(last_queued, "recruit=0:1"));

	/* Subscribed, no work yet: still on its way */
	setup_proxies(1);
	subs_sdata[1].current_workbase = NULL;
	subs[0].rental_recruit = time(NULL) - RENTAL_RECRUIT_SECS - 1;
	assert(!rental_subproxy(&ckp_sd) && !queued_msgs);
	subs[0].rental_recruit = time(NULL) - RENTAL_COMING_SECS - 1;
	assert(!rental_subproxy(&ckp_sd) && queued_msgs == 1);

	/* An idle one is reserved, then reused by every rental */
	setup_proxies(3);
	assert(rental_subproxy(&ckp_sd) == &subs[1] && subs[1].rental);
	for (i = 0; i < 50; i++) {
		subs[1].clients++;
		assert(rental_subproxy(&ckp_sd) == &subs[1]);
		assert(select_sdata(&ckp_sd, 0) == &subs_sdata[0]);
	}
	assert(!queued_msgs && !subs[2].rental && !subs[1].general);

	/* The general one full: others go to a third, never the rentals' */
	subs[0].clients = subs[0].max_clients;
	assert(select_sdata(&ckp_sd, 0) == &subs_sdata[2] && subs[2].general);
	/* and one that served others is never reserved for rentals */
	subs[1].dead = true;
	assert(rental_subproxy(&ckp_sd) == &subs[3]);

	/* Only the rentals' alive: no room for others, so they fail over */
	subs[0].dead = subs[2].dead = true;
	assert(__subproxies_alive(&subs[0]) == false);
	assert(!select_sdata(&ckp_sd, 0));
	ckpool.proxy = false;
}

/* The ramp belongs to the rentals' connection; when that dies the next one
 * carries on the cooldown and the rental_ramp_max clock. */
static void test_rental_subproxy_replaced(void)
{
	const time_t now = time(NULL);

	ramp_conf(180, 900, 1800);
	setup_proxies(2);
	subs[2].diff = 1024;
	assert(rental_subproxy(&ckp_sd) == &subs[1]);
	assert(!subs[1].ramp.active && !subs[1].ramp.cooldown_until);
	subs[1].ramp.cooldown_until = now + 1000;
	rental_subproxy_died(&subs[1]);
	subs[1].dead = true;
	assert(queued_msgs == 1 && !strcmp(last_queued, "recruit=0:1"));
	assert(rental_subproxy(&ckp_sd) == &subs[2]);
	assert(subs[2].ramp.cooldown_until == now + 1000);
	assert(!subs[0].ramp_saved.cooldown_until && !subs[0].ramp.cooldown_until);

	setup_proxies(2);
	subs[2].diff = 1024;
	assert(rental_subproxy(&ckp_sd) == &subs[1]);
	assert(rental_ramp_share(&subs[1], "7", 65536, 500000, now - 800) == RAMP_KEEP);
	subs[1].ramp.last_rise = subs[1].ramp.last_share = now - 10;
	rental_subproxy_died(&subs[1]);
	subs[1].dead = true;
	assert(rental_subproxy(&ckp_sd) == &subs[2]);
	assert(subs[2].ramp.active && subs[2].ramp.start == now - 800);
	assert(subs[2].ramp.last_rise >= now && subs[2].ramp.last_diff == 1024);
	assert(rental_ramp_share(&subs[2], "7", 1024, 500000, now + 99) == RAMP_KEEP);
	assert(rental_ramp_share(&subs[2], "7", 1024, 500000, now + 100) == RAMP_GAVE_UP);
	ckpool.proxy = false;
}

/* Our vardiff never moves a rental in proxy mode, however fast its shares
 * come: below its need that would slow the rate the upstream must see and
 * raise the goal; at the upstream diff it could only pull it away. The rate
 * here would raise an ordinary client (sending aborts in this test). */
static void test_rental_vardiff_frozen(void)
{
	const double updiffs[] = { 2048, 500000, 33554432 };
	stratum_instance_t client;
	worker_instance_t worker;
	user_instance_t user;
	sdata_t sdata;
	workbase_t wb;
	int i, j;

	ramp_conf(180, 900, 1800);
	ckpool.maxdiff = 10000000;
	for (i = 0; i < 3; i++) {
		proxy_t proxy = {0};

		setup_client(&client, &sdata, &wb, &worker, &user);
		ckpool.proxy = true;
		proxy.diff_known = true;
		proxy.diff = wb.diff = updiffs[i];
		client.proxy = &proxy;
		client.rental_diff = true;
		client.diff = client.old_diff = client.suggest_diff = client.base_suggest_diff = 500000;
		client.dsps1 = client.dsps5 = 1e9;
		tv_time(&client.first_share);
		client.first_share.tv_sec -= 300;
		client.ldc = client.first_share;
		queued_msgs = 0;
		/* 500000 rather than updiff: a share on a job from before the
		 * upstream diff fell reaches vardiff at the client's own diff */
		for (j = 0; j < 100; j++)
			add_submit(&client, 500000, true, true);
		assert(client.diff == 500000 && !client.ssdc && !queued_msgs);
	}
	ckpool.maxdiff = 0;
	ckpool.proxy = false;
}

int main(void)
{
	ckpool.mindiff = POOL_MINDIFF;
	ckpool.startdiff = 8;
	test_floor_client_ratchets();
	test_no_floor_client();
	test_target_clamps();
	test_pinned_client_holds();
	test_pinned_suggest_ignored();
	test_ignored_token_detector();
	test_reauth_unpins_plain();
	test_reauth_unpins_rental();
	test_reauth_unpins_highdiff();
	test_useragent_defaults();
	test_useragent_legacy_override();
	test_useragent_conf_replaces();
	test_useragent_order_and_clamp();
	test_reauth_unpinned_untouched();
	test_repin_logs_suggest_again();
	test_rental_below_upstream_dropped();
	test_authorise_clamped_to_upstream();
	test_ramp_disabled();
	test_ramp_success();
	test_ramp_stall_and_cooldown();
	test_ramp_max();
	test_ramp_stale_restarts();
	test_ramp_resubscribe();
	test_ramp_need_is_client_diff();
	test_ramp_cooldown_refuses_authorise();
	test_rental_follows_upstream();
	test_reconnect_recruits_nothing();
	test_rental_subproxy();
	test_rental_subproxy_replaced();
	test_rental_vardiff_frozen();
	puts("password_diff: all OK");
	return 0;
}

/*
 * Copyright 2026 Con Kolivas
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 3 of the License, or (at your option)
 * any later version.  See COPYING for more details.
 *
 * Proxy-mode username folding: the username part of a workername is lowercased
 * before the user hash, users/ file and sharelog, so "JOAO.rig1" and "joao.rig1"
 * are one account. The rig suffix is untouched and nothing is refused.
 */
#include "config.h"
#include <assert.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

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


/* Not a proxy-mode path; satisfies the link only. */
bool generator_checkaddr(const char *addr, bool *script, bool *segwit)
{
	(void)addr; *script = false; *segwit = false;
	return false;
}

static void fold(const char *in, const char *want)
{
	char buf[128];

	snprintf(buf, sizeof(buf), "%s", in);
	proxy_fold_username(buf);
	if (strcmp(buf, want)) {
		fprintf(stderr, "fold(%s) = %s, want %s\n", in, buf, want);
		abort();
	}
}

static void canon(const char *in, const char *want)
{
	char buf[CANON_USERNAME_SIZE];

	canonicalise_username(in, buf, sizeof(buf));
	if (strcmp(buf, want)) {
		fprintf(stderr, "canon(%s) = %s, want %s\n", in, buf, want);
		abort();
	}
}

/* A miner that authorised with capitals submits with the same capitals; the
 * folded client->workername must still match it. */
static void submit_match(const char *authorised, const char *submitted, bool want)
{
	stratum_instance_t client = {0};
	char buf[128];

	snprintf(buf, sizeof(buf), "%s", authorised);
	proxy_fold_username(buf);
	client.workername = buf;
	if (submit_worker_matches(&client, submitted) != want) {
		fprintf(stderr, "submit_match(%s, %s) != %d\n", authorised, submitted, want);
		abort();
	}
}

static void allow(const char *workername, bool want)
{
	if (userlist_allows(workername) != want) {
		fprintf(stderr, "userlist_allows(%s) != %d\n", workername, want);
		abort();
	}
}

/* The allowlist checks the username cut the same way generate_user() does,
 * at the first '.' or '_', case-insensitively. A listed "ana_paula" is never
 * the username of any worker: it would be credited to "ana". */
static void test_userlist(void)
{
	char path[] = "/tmp/proxy_username_XXXXXX";
	int fd = mkstemp(path);
	FILE *fp;

	assert(fd >= 0);
	fp = fdopen(fd, "w");
	assert(fp);
	fputs("# allowlist\njoao\n  Maria  \n\nana_paula\n", fp);
	fclose(fp);

	ckpool.userlist = NULL;
	allow("qualquer.rig1", true);

	ckpool.userlist = path;
	/* Registered base, with and without a rig */
	allow("joao.rig1", true);
	allow("joao", true);
	allow("maria.s19", true);
	/* Case: the username is matched case-insensitively */
	allow("JOAO.Rig1", true);
	allow("MaRiA", true);
	/* '_' separates like '.': checked (and credited) as "joao" */
	allow("joao_s19", true);
	allow("joao_silva.rig1", true);
	/* Unregistered */
	allow("pedro.rig1", false);
	allow("joaozinho.rig1", false);
	allow("pedro_joao.rig1", false);
	/* A listed name containing '_' never matches: its worker is "ana" */
	allow("ana_paula.rig1", false);
	allow("ana_paula", false);
	allow("ana.rig1", false);
	/* No username at all */
	allow("", false);
	allow(".rig1", false);
	allow("_rig1", false);

	ckpool.userlist = NULL;
	unlink(path);
}

int main(void)
{
	/* Proxy mode: username lowercased, rig name kept as sent. */
	ckpool.proxy = true;
	fold("JOAO.Rig1", "joao.Rig1");
	fold("Joao_Rig1", "joao_Rig1");
	fold("JOAO", "joao");
	fold("joao.rig1", "joao.rig1");
	fold("", "");
	canon("JOAO", "joao");
	canon("Joao", "joao");
	submit_match("JOAO.Rig1", "JOAO.Rig1", true);
	submit_match("JOAO.Rig1", "joao.Rig1", true);
	submit_match("joao.Rig1", "Joao.Rig1", true);
	submit_match("JOAO.Rig1", "joao.rig1", false);
	submit_match("JOAO.Rig1", "maria.Rig1", false);

	test_userlist();

	/* Not proxy mode: untouched (Base58 stays case-significant). */
	ckpool.proxy = false;
	fold("JOAO.Rig1", "JOAO.Rig1");
	submit_match("JOAO.Rig1", "JOAO.Rig1", true);
	submit_match("JOAO.Rig1", "joao.Rig1", false);
	puts("proxy_username: all OK");
	return 0;
}

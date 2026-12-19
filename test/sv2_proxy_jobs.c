/* Copyright 2026 Con Kolivas. Upstream job target/lifetime regressions. */
#include "config.h"
#include <assert.h>
#include "../src/generator.c"

ckpool_t ckpool;

void logmsg(int __maybe_unused level, const char __maybe_unused *fmt, ...) {}
void sv2_jdc_template_put(struct sv2_jdc_template __maybe_unused *t) {}
void sv2_jdc_pool_tip_clear(int __maybe_unused proxy_id) {}
void sv2_noise_session_free(sv2_noise_session_t __maybe_unused *s) {}
/* Notifies made here have no job id */
void yyjson_mut_doc_free(yyjson_mut_doc *doc) { assert(!doc); }

/* Verdicts written, in order */
static struct { double diff; bool result; char reason[64]; } verdicts[16];
static int nverdicts;

void stratifier_upstream_verdict(const upstream_share_t *us, const bool result, const char *uerror)
{
	assert(nverdicts < 16);
	verdicts[nverdicts].diff = us->diff;
	verdicts[nverdicts].result = result;
	snprintf(verdicts[nverdicts++].reason, 64, "%s", uerror ? uerror : "");
}

static upstream_share_t *owed(const char *worker, const double diff)
{
	upstream_share_t *us = ckzalloc(sizeof(*us));

	us->username = strdup("clienteteste");
	us->workername = strdup(worker);
	us->diff = diff;
	return us;
}

static bool answered(struct sv2_proxy *sp, const uint32_t last, const uint32_t count, const time_t now)
{
	struct sv2_submit_shares_success ok = {.last_sequence_number = last,
					       .new_submits_accepted_count = count};
	struct sv2_pending_share *settled = NULL;
	const bool ret = sv2_proxy_accept_batch(sp, &ok, now, &settled);

	sv2_settle_shares(settled);
	return ret;
}

static bool refused(struct sv2_proxy *sp, const uint32_t seq, const time_t now)
{
	struct sv2_pending_share *settled = NULL;
	double diff;
	const bool ret = sv2_proxy_reject_share(sp, seq, "stale-share", &diff, now, &settled);

	sv2_settle_shares(settled);
	return ret;
}

static bool age(struct sv2_proxy *sp, const time_t now)
{
	struct sv2_pending_share *settled = NULL;
	const bool ret = sv2_proxy_age(sp, now, &settled);

	sv2_settle_shares(settled);
	return ret;
}

/* Shares seq 1 to n of one worker, or of two in turn, sent at time t */
static void sent(struct sv2_proxy *sp, const int n, const bool two, const time_t t)
{
	int i;

	nverdicts = 0;
	for (i = 1; i <= n; i++) {
		assert(sv2_proxy_track_share(sp, i, i, 1, t,
					     owed(two && i % 2 ? "clienteteste.b" : "clienteteste.a", two ? i : 100)));
	}
}

static void empty(const struct sv2_proxy *sp, const int n)
{
	assert(!sp->pending && !sp->unanswered && !sp->acked && !sp->cands && !sp->last_cand);
	assert(nverdicts == n);
}

static void test_verdicts(void)
{
	struct sv2_proxy sp = {0};
	proxy_instance_t proxi = {0};
	int i, t;

	/* All of a batch, and only up to its last sequence number */
	sent(&sp, 4, true, 1);
	assert(answered(&sp, 3, 3, 2));
	assert(nverdicts == 3);
	for (i = 0; i < 3; i++)
		assert(verdicts[i].result && verdicts[i].diff == i + 1);
	assert(answered(&sp, 4, 1, 2));
	empty(&sp, 4);

	/* Two of three: held until the error tells which */
	sent(&sp, 3, true, 1);
	assert(answered(&sp, 3, 2, 2));
	assert(!nverdicts);
	assert(refused(&sp, 2, 3));
	empty(&sp, 3);
	for (i = 0; i < 3; i++)
		assert(verdicts[i].result == (verdicts[i].diff != 2));
	assert(!strcmp(verdicts[0].reason, "stale-share"));

	/* The error first, as the spec has it */
	sent(&sp, 3, true, 1);
	assert(refused(&sp, 2, 2));
	assert(nverdicts == 1 && !verdicts[0].result);
	assert(answered(&sp, 3, 2, 2));
	empty(&sp, 3);
	assert(verdicts[1].result && verdicts[2].result);

	/* A later batch makes the held ones certain */
	sent(&sp, 3, true, 1);
	assert(answered(&sp, 2, 1, 2));
	assert(!nverdicts);
	assert(answered(&sp, 3, 2, 2));
	empty(&sp, 3);

	/* More than were sent is no answer to ours */
	sent(&sp, 2, true, 1);
	assert(!answered(&sp, 2, 3, 2));
	assert(!nverdicts);
	/* and nothing at all is a timeout, after which the connection goes */
	assert(!age(&sp, SV2_PROXY_ACK_TIMEOUT));
	assert(!nverdicts);
	assert(age(&sp, 1 + SV2_PROXY_ACK_TIMEOUT));
	empty(&sp, 2);
	assert(!verdicts[0].result && !strcmp(verdicts[0].reason, "timeout"));

	/* Never known which: nobody's, when it matters */
	sent(&sp, 3, true, 1);
	assert(answered(&sp, 3, 2, 2));
	assert(age(&sp, 1 + SV2_PROXY_ACK_TIMEOUT));
	empty(&sp, 3);
	for (i = 0; i < 3; i++)
		assert(!verdicts[i].result && !strcmp(verdicts[i].reason, "timeout: ambiguous batch answer"));
	/* and as many as confirmed when it does not */
	sent(&sp, 3, false, 1);
	assert(answered(&sp, 3, 2, 2));
	assert(age(&sp, 1 + SV2_PROXY_ACK_TIMEOUT));
	empty(&sp, 3);
	for (i = t = 0; i < 3; i++)
		t += verdicts[i].result;
	assert(t == 2);

	/* Connection lost, with some confirmed but not which */
	proxi.sv2p = ckzalloc(sizeof(sp));
	mutex_init(&proxi.sv2p->send_lock);
	sent(proxi.sv2p, 3, true, 1);
	assert(answered(proxi.sv2p, 3, 2, 2));
	proxi.sv2p->chan_gen = 7;
	sv2_proxy_reset(&proxi);
	empty(proxi.sv2p, 3);
	assert(proxi.sv2p->chan_gen == 8);
	for (i = 0; i < 3; i++)
		assert(!verdicts[i].result && !strcmp(verdicts[i].reason, "dropped: upstream connection lost"));
	free(proxi.sv2p);
}

/* When a rental's channel is worth renewing, and how often */
static void test_renew_due(void)
{
	struct sv2_proxy sp = {.open_diff = 1048576, .target_diff = 1048576};
	proxy_instance_t p = {.sv2 = true, .sv2p = &sp, .sv2_nominal = 25e15, .alive = true, .diff = 1048576};

	assert(!__sv2_renew_due(&p, 1000));
	p.diff = sp.target_diff = 262144;
	assert(__sv2_renew_due(&p, 1000));
	assert(!__sv2_renew_due(&p, 1100));	/* one at a time */
	p.renewing = false;
	p.last_renew = 1000;
	assert(!__sv2_renew_due(&p, 1000 + RENEW_MIN - 1));
	assert(__sv2_renew_due(&p, 1000 + RENEW_MIN));
	p.renewing = false;
	assert(p.renew_gap == 2 * RENEW_MIN);
	assert(!__sv2_renew_due(&p, 1000 + 3 * RENEW_MIN - 1));
	assert(__sv2_renew_due(&p, 2000));
	assert(p.renew_gap == RENEW_MIN);
	p.renewing = false;
	p.sv2_nominal = 0;
	assert(!__sv2_renew_due(&p, 9000));
	p.sv2_nominal = 25e15;
	p.disabled = true;
	assert(!__sv2_renew_due(&p, 9000));
	p.disabled = p.sv2 = false;
	assert(!__sv2_renew_due(&p, 9000));
}

int main(void)
{
	struct sv2_proxy sp = {0};
	struct sv2_proxy_job job = {0};

	job.future = true;
	job.diff = 100;
	sp.target_diff = 400;
	sp.snph_min_ntime = 1000;
	sv2_proxy_activate_job(&sp, &job);
	assert(!job.future && job.diff == 400 && job.min_ntime == 1000);
	sp.target_diff = 50;
	sp.snph_min_ntime = 1001;
	sv2_proxy_activate_job(&sp, &job);
	assert(job.diff == 400 && job.min_ntime == 1000);
	{
		struct sv2_submit_shares_success ok = {0};
		struct sv2_pending_share *settled = NULL;
		double diff;
		unsigned int i;

		assert(sv2_proxy_track_share(&sp, 10, 100, 1, 1, NULL));
		assert(sv2_proxy_track_share(&sp, 11, 400, 1, 1, NULL));
		ok.last_sequence_number = 11;
		ok.new_submits_accepted_count = 1;
		ok.new_shares_sum = 400;
		assert(sv2_proxy_accept_batch(&sp, &ok, 2, &settled));
		assert(sp.unanswered == 1 && HASH_COUNT(sp.pending) == 2);
		assert(sv2_proxy_reject_share(&sp, 10, NULL, &diff, 3, &settled) && diff == 100);
		assert(!sp.pending && !sp.unanswered);
		assert(!sv2_proxy_accept_batch(&sp, &ok, 4, &settled));
		for (i = 0; i < SV2_PROXY_MAX_UNANSWERED; i++)
			assert(sv2_proxy_track_share(&sp, i, 1, 1, 5, NULL));
		assert(!sv2_proxy_track_share(&sp, i, 1, 1, 5, NULL));
		ok.new_submits_accepted_count = SV2_PROXY_MAX_UNANSWERED;
		assert(sv2_proxy_accept_batch(&sp, &ok, 6, &settled));
		assert(!sp.pending);
		assert(sv2_proxy_track_share(&sp, UINT32_MAX, 1, 1, 7, NULL));
		assert(!sv2_proxy_track_share(&sp, 0, 1, 1, 7 + SV2_PROXY_ACK_TIMEOUT, NULL));
		assert(sv2_proxy_reject_share(&sp, UINT32_MAX, NULL, &diff, 8, &settled));
		assert(sv2_proxy_track_share(&sp, UINT32_MAX, 1, 1, 9, NULL));
		ok.new_submits_accepted_count = 1;
		for (i = 0; i <= SV2_PROXY_SHARE_HISTORY; i++) {
			assert(sv2_proxy_track_share(&sp, i, 1, 1, 9, NULL));
			assert(sv2_proxy_accept_batch(&sp, &ok, 9, &settled));
			assert(HASH_COUNT(sp.pending) <= SV2_PROXY_SHARE_HISTORY);
		}
		assert(!sv2_proxy_reject_share(&sp, UINT32_MAX, NULL, &diff, 9, &settled));
		assert(sv2_proxy_accept_batch(&sp, &ok, 9, &settled));
		assert(!sp.pending && !sp.unanswered);
		sv2_settle_shares(settled);
		assert(!nverdicts);	/* none was owed */
	}
	test_verdicts();
	test_renew_due();
	{
		struct sv2_proxy_job *old, *current;

		old = sv2_proxy_job_slot(&sp, 7);
		old->version = 1;
		old->coinb1 = ckalloc(1);
		sv2_proxy_job_slot(&sp, 8)->version = 2;
		current = sv2_proxy_job_slot(&sp, 7);
		current->version = 3;
		assert(sv2_proxy_find_job(&sp, 7) == current);
		assert(current->version == 3 && !current->coinb1);
		sv2_proxy_invalidate_jobs(&sp, current);
		assert(!sv2_proxy_find_job(&sp, 8));
		assert(sv2_proxy_find_job(&sp, 7) == current);
		sv2_proxy_invalidate_jobs(&sp, NULL);
	}
	{
		/* Spec 5.3.10: SetExtranoncePrefix applies to jobs sent after it. */
		struct sv2_new_extended_mining_job nj = {0};
		struct sv2_set_extranonce_prefix e = {0};
		struct sv2_proxy_job *job;
		uint8_t cb[4] = {1, 2, 3, 4};

		mutex_init(&sp.send_lock);
		sp.extranonce_prefix[0] = 0xaa;
		sp.extranonce_prefix_len = 1;
		nj.job_id = 20;
		nj.coinbase_tx_prefix = cb;
		nj.coinbase_tx_prefix_len = sizeof(cb);
		nj.coinbase_tx_suffix = cb;
		nj.coinbase_tx_suffix_len = sizeof(cb);
		sv2_proxy_store_job(&sp, &nj);
		e.extranonce_prefix[0] = 0xbb;
		e.extranonce_prefix[1] = 0xcc;
		e.extranonce_prefix_len = 2;
		sp.custom_pending = true;
		assert(sv2_proxy_new_prefix(&sp, &e) && !sp.custom_pending);
		assert(sp.extranonce_prefix_len == 2);
		job = sv2_proxy_find_job(&sp, 20);
		assert(job && job->en_prefix_len == 1 && job->en_prefix[0] == 0xaa);
		assert(job->coinb1len == 5 && job->coinb1[4] == 0xaa);
		nj.job_id = 21;
		job = sv2_proxy_store_job(&sp, &nj);
		assert(job->en_prefix_len == 2 && job->coinb1len == 6);
		assert(job->coinb1[4] == 0xbb && job->coinb1[5] == 0xcc);
		assert(sv2_proxy_find_job(&sp, 20)->coinb1[4] == 0xaa);
		assert(!sv2_proxy_new_prefix(&sp, &e));
		sv2_proxy_invalidate_jobs(&sp, NULL);
	}
	puts("sv2_proxy_jobs: all OK");
	/* A reconnect must never bring back a layout generation a custom job
	 * built on the old connection could match */
	{
		proxy_instance_t proxi = {0};
		struct sv2_proxy *rp = ckzalloc(sizeof(*rp));

		mutex_init(&rp->send_lock);
		proxi.sv2p = rp;
		proxi.subid = 1;
		rp->layout_gen = 5;
		rp->channel_open = true;
		sv2_proxy_reset(&proxi);
		assert(rp->layout_gen == 6 && !rp->channel_open);
		dealloc(rp);
	}
	/* Each upstream's notifies are capped on their own, so one sending
	 * notify after notify can't push out another's current work */
	{
		proxy_instance_t a = {0}, b = {0};
		notify_instance_t *ni, *kept;
		gdata_t g = {0};
		int64_t id;
		int i;

		mutex_init(&g.notify_lock);
		a.id = b.id = 1;
		b.subid = 1;
		kept = ckzalloc(sizeof(*kept));
		kept->notify_time = time(NULL);
		add_notify(&g, &b, kept);
		id = kept->id64;
		for (i = 0; i < MAX_WORKBASES + 5; i++) {
			ni = ckzalloc(sizeof(*ni));
			ni->notify_time = time(NULL);
			add_notify(&g, &a, ni);
		}
		HASH_FIND_I64(g.notify_instances, &id, ni);
		assert(ni == kept && kept->source->count == 1);
		assert(HASH_COUNT(g.notify_instances) == MAX_WORKBASES + 1);
		assert(HASH_COUNT(g.notify_sources) == 2);
		/* Its oldest went, not its newest */
		id = g.proxy_notify_id - MAX_WORKBASES;
		HASH_FIND_I64(g.notify_instances, &id, ni);
		assert(ni);
		id--;
		HASH_FIND_I64(g.notify_instances, &id, ni);
		assert(!ni);
		/* Aging takes all but the last two, and their sources with them */
		age_notifies(&g, time(NULL) + 601);
		assert(HASH_COUNT(g.notify_instances) == 2);
		assert(HASH_COUNT(g.notify_sources) == 1);
	}
	return 0;
}

/*
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 3 of the License, or (at your option)
 * any later version.  See COPYING for more details.
 *
 * PPS Mais Brasil: keep upstream and node secrets out of the log. Messages
 * between the generator and the stratifier (subscribe=, addproxy and the
 * proxy API) carry the upstream password as a JSON "pass" member; logging
 * them verbatim, even at DEBUG, writes the password to disk.
 */
#ifndef LOGMASK_H
#define LOGMASK_H

#include <stdlib.h>
#include <string.h>

#define LOGMASK_SECRET "***"

/* A secret as it may be logged: "***" unless it is empty */
static inline const char *mask_secret(const char *secret)
{
	return (secret && *secret) ? LOGMASK_SECRET : "";
}

/* A heap copy of msg with the value of every JSON "pass" string member
 * replaced by "***". Never NULL unless out of memory; free() the result. */
static inline char *mask_json_secrets(const char *msg)
{
	static const char key[] = "\"pass\"";
	const char *p, *s;
	size_t len, used = 0;
	char *out;

	if (!msg)
		return strdup("");
	len = strlen(msg);
	/* The output can only shrink, or grow by at most 3 bytes per masked
	 * empty value; a generous bound keeps this simple. */
	out = malloc(len + 4 * (len / sizeof(key) + 1) + 1);
	if (!out)
		return NULL;
	s = msg;
	while ((p = strstr(s, key))) {
		const char *v = p + sizeof(key) - 1, *e;

		while (*v == ' ' || *v == '\t')
			v++;
		if (*v != ':') {
			memcpy(out + used, s, v - s);
			used += v - s;
			s = v;
			continue;
		}
		v++;
		while (*v == ' ' || *v == '\t')
			v++;
		if (*v != '"') {
			memcpy(out + used, s, v - s);
			used += v - s;
			s = v;
			continue;
		}
		/* Copy up to and including the opening quote */
		memcpy(out + used, s, v + 1 - s);
		used += v + 1 - s;
		for (e = v + 1; *e && *e != '"'; e++) {
			if (*e == '\\' && e[1])
				e++;
		}
		memcpy(out + used, LOGMASK_SECRET, sizeof(LOGMASK_SECRET) - 1);
		used += sizeof(LOGMASK_SECRET) - 1;
		s = e;	/* The closing quote, if any, is copied next */
	}
	memcpy(out + used, s, strlen(s) + 1);
	return out;
}

#endif /* LOGMASK_H */

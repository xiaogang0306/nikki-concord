// SPDX-License-Identifier: MIT
/*
 * nikkic-npu: ZTE ZX279133 / ZX279132 NPU TUN control helper for
 * luci-app-nikki-concord (OpenWrt / ZWRT optical modem router).
 *
 * Talks to the ZTE NPU control device exposed by kmod-nnp:
 *   /dev/nnp (primary) or /dev/zx279133-ctl (legacy name).
 * Uses the binary TUN v2 ioctl (0x0e, 216-byte request; the legacy 'N' magic
 * is normalized to 'V' by kmod-nnp) to pass the TUN device, LAN device,
 * Fake-IP ranges, optional bypass/ACL ranges and the TCP/UDP destination-port
 * bitmap to the driver.
 *
 * Driver caveat (ZWRT kmod-nnp, e.g. ae810f2): APPLY_FULL only consumes the
 * port bitmap and ENABLED/active flags. The bypass, ACL, fwmark and dl-direct
 * fields in this request are currently ignored, and S_DL_DIRECT_READY is never
 * set, so the helper is a Fake-IP/port-bitmap metadata assist rather than a
 * full dataplane offload. The extra fields are kept for UAPI forward
 * compatibility.
 *
 * UAPI layout mirrors ZWRT package/kernel/nnp/src/nnp_uapi.h and the user-space
 * reference luci-app-prism/src/prism-mem.c (MIT).
 *
 * Commands:
 *   nikkic-npu tun-sync [options]
 *   nikkic-npu tun-disable
 *   nikkic-npu tun-stat [--json]
 *   nikkic-npu tun-get
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

/* ------------------------------------------------------------------ UAPI */

#define NPU_DEV_PRIMARY "/dev/nnp"
#define NPU_DEV_LEGACY  "/dev/zx279133-ctl"

#define NPU_UAPI_VERSION        2U
#define NPU_IOC_MAGIC           'N' /* normalized to 'V' by kmod-nnp */
#define NPU_TUN_OP_GET          0U
#define NPU_TUN_OP_SET_CMD      1U
#define NPU_TUN_CMD_MAX         512U

struct npu_tun_op_req {
	uint32_t version;
	uint32_t op;
	uint32_t flags;
	uint32_t reserved0;
	uint8_t  enabled;
	uint8_t  active;
	uint8_t  auto_discover;
	uint8_t  route_fib;
	uint8_t  ppu_armed;
	uint8_t  rss_isolated;
	uint8_t  esp_rss_active;
	uint8_t  dev_count;
	uint64_t rx_xmit_packets;
	uint64_t rx_xmit_bytes;
	uint64_t rx_csum_valid;
	uint64_t rx_route_hits;
	uint64_t rx_bypass_hits;
	uint64_t rx_ring_drops;
	uint64_t rx_fallbacks;
	uint64_t rx_esp_hash_packets;
	uint32_t cmd_len;
	uint32_t reserved;
	char     cmd[NPU_TUN_CMD_MAX];
};

#define NPU_TUN_V2_OP_APPLY_FULL   1U
#define NPU_TUN_V2_OP_GET_STATS    5U
#define NPU_TUN_V2_OP_DISABLE      6U

#define NPU_TUN_V2_F_ENABLED       (1U << 0)
#define NPU_TUN_V2_F_ROUTE_FIB     (1U << 1)
#define NPU_TUN_V2_F_PPU_DPORT     (1U << 2)
#define NPU_TUN_V2_F_DL_DIRECT     (1U << 3)
#define NPU_TUN_V2_F_ACL_ALLOWLIST (1U << 4)
#define NPU_TUN_V2_F_LAN_MAC_ACL   (1U << 5)

#define NPU_TUN_V2_S_ACTIVE        (1U << 0)
#define NPU_TUN_V2_S_PPU_TUN_ARMED (1U << 1)
#define NPU_TUN_V2_S_PPU_DPORT_ARMED (1U << 2)
#define NPU_TUN_V2_S_DL_DIRECT_READY (1U << 3)
#define NPU_TUN_V2_S_IS_ZX279132   (1U << 4)

#define NPU_MAX_V4_RANGES   16384U
#define NPU_MAX_V6_RANGES   16384U
#define NPU_MAX_MACS        256U
#define NPU_PORT_WORDS      4096U
#define NPU_PORT_BYTES      (NPU_PORT_WORDS * 4U)

struct npu_ip4_range {
	uint32_t start_host;
	uint32_t end_host;
};

struct npu_ip6_range {
	uint64_t start_hi; /* big-endian */
	uint64_t start_lo;
	uint64_t end_hi;
	uint64_t end_lo;
};

struct npu_tun_v2_req {
	uint32_t version;
	uint32_t op;
	uint32_t flags;
	uint32_t route_fwmark;
	char     tun_name[16];
	char     lan_name[16];
	uint32_t fakeip4_net;
	uint8_t  fakeip4_plen;
	uint8_t  fakeip6_plen;
	uint16_t lan_mac_count;
	uint64_t fakeip6_hi;
	uint64_t fakeip6_lo;
	uint32_t bypass_v4_count;
	uint32_t bypass_v6_count;
	uint32_t lan_acl_v4_count;
	uint32_t lan_acl_v6_count;
	uint32_t direct_batch_count;
	uint32_t port_bitmap_bytes;
	uint64_t bypass_v4_ptr;
	uint64_t bypass_v6_ptr;
	uint64_t lan_acl_v4_ptr;
	uint64_t lan_acl_v6_ptr;
	uint64_t lan_macs_ptr;
	uint64_t port_bitmap_ptr;
	uint64_t direct_batch_ptr;
	uint32_t status_flags;
	uint32_t direct_ht_entries;
	uint64_t rx_fakeip_hits;
	uint64_t rx_route_hits;
	uint64_t rx_dport_bypasses;
	uint64_t rx_cn_acl_bypasses;
	uint64_t rx_direct_ht_hits;
	uint64_t tx_dl_direct_pkts;
	uint64_t tx_dl_sqm_punts;
};

#define NPU_IOC_TUN_OP     _IOWR(NPU_IOC_MAGIC, 0x0a, struct npu_tun_op_req)
#define NPU_IOC_TUN_CFG_V2 _IOWR(NPU_IOC_MAGIC, 0x0e, struct npu_tun_v2_req)

_Static_assert(sizeof(struct npu_tun_op_req) == 608U, "tun_op ABI size");
_Static_assert(sizeof(struct npu_ip4_range) == 8U, "ip4 range size");
_Static_assert(sizeof(struct npu_ip6_range) == 32U, "ip6 range size");
_Static_assert(sizeof(struct npu_tun_v2_req) == 216U, "tun_v2 ABI size");
_Static_assert(__builtin_offsetof(struct npu_tun_v2_req, fakeip4_net) == 48U, "fakeip4 offset");
_Static_assert(__builtin_offsetof(struct npu_tun_v2_req, bypass_v4_ptr) == 96U, "bypass ptr offset");
_Static_assert(__builtin_offsetof(struct npu_tun_v2_req, port_bitmap_ptr) == 136U, "port bitmap offset");
_Static_assert(__builtin_offsetof(struct npu_tun_v2_req, status_flags) == 152U, "status offset");
_Static_assert((uint32_t)NPU_IOC_TUN_CFG_V2 == 0xc0d84e0eU, "ioctl number");

/* --------------------------------------------------------------- helpers */

static int npu_open(void)
{
	int fd = open(NPU_DEV_PRIMARY, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		fd = open(NPU_DEV_LEGACY, O_RDWR | O_CLOEXEC);
	return fd;
}

static uint64_t bswap64(uint64_t v)
{
	return ((v & 0x00000000000000ffULL) << 56) |
	       ((v & 0x000000000000ff00ULL) << 40) |
	       ((v & 0x0000000000ff0000ULL) << 24) |
	       ((v & 0x00000000ff000000ULL) << 8) |
	       ((v & 0x000000ff00000000ULL) >> 8) |
	       ((v & 0x0000ff0000000000ULL) >> 24) |
	       ((v & 0x00ff000000000000ULL) >> 40) |
	       ((v & 0xff00000000000000ULL) >> 56);
}

struct u128 { uint64_t hi, lo; };

static int u128_cmp(struct u128 a, struct u128 b)
{
	if (a.hi != b.hi)
		return a.hi < b.hi ? -1 : 1;
	if (a.lo != b.lo)
		return a.lo < b.lo ? -1 : 1;
	return 0;
}

struct v4vec { struct npu_ip4_range *it; size_t n, cap; };
struct v6vec { struct u128 *s, *e; size_t n, cap; };

static int v4_push(struct v4vec *v, uint32_t s, uint32_t e)
{
	if (v->n == v->cap) {
		size_t nc = v->cap ? v->cap * 2 : 1024;
		struct npu_ip4_range *p = realloc(v->it, nc * sizeof(*p));
		if (!p)
			return -1;
		v->it = p;
		v->cap = nc;
	}
	v->it[v->n].start_host = s;
	v->it[v->n].end_host = e;
	v->n++;
	return 0;
}

static int v6_reserve(struct v6vec *v, size_t nc)
{
	if (nc <= v->cap)
		return 0;
	struct u128 *ps = realloc(v->s, nc * sizeof(*ps));
	if (!ps)
		return -1;
	v->s = ps;
	struct u128 *pe = realloc(v->e, nc * sizeof(*pe));
	if (!pe)
		return -1;
	v->e = pe;
	v->cap = nc;
	return 0;
}

static int v6_push(struct v6vec *v, struct u128 s, struct u128 e)
{
	if (v->n == v->cap) {
		size_t nc = v->cap ? v->cap * 2 : 256;
		if (v6_reserve(v, nc) < 0)
			return -1;
	}
	v->s[v->n] = s;
	v->e[v->n] = e;
	v->n++;
	return 0;
}

/* ----------------------------------------------------------- CIDR parsing */

static int parse_cidr4(const char *tok, struct npu_ip4_range *out)
{
	char buf[64];
	char *slash;
	struct in_addr ina;
	unsigned long plen = 32;
	uint32_t ip, mask;

	if (!tok || strlen(tok) >= sizeof(buf))
		return -1;
	strcpy(buf, tok);
	slash = strchr(buf, '/');
	if (slash) {
		char *endp = NULL;
		*slash++ = '\0';
		if (!*slash)
			return -1;
		plen = strtoul(slash, &endp, 10);
		if (*endp || plen > 32UL)
			return -1;
	}
	if (inet_pton(AF_INET, buf, &ina) != 1)
		return -1;
	ip = ntohl(ina.s_addr);
	mask = plen ? (~0U << (32 - plen)) : 0U;
	out->start_host = ip & mask;
	out->end_host = out->start_host | ~mask;
	return 0;
}

static int parse_cidr6(const char *tok, struct u128 *s, struct u128 *e)
{
	char buf[128];
	char *slash;
	unsigned char raw[16];
	unsigned long plen = 128;
	uint64_t hi = 0, lo = 0, mhi, mlo;

	if (!tok || strlen(tok) >= sizeof(buf))
		return -1;
	strcpy(buf, tok);
	slash = strchr(buf, '/');
	if (slash) {
		char *endp = NULL;
		*slash++ = '\0';
		if (!*slash)
			return -1;
		plen = strtoul(slash, &endp, 10);
		if (*endp || plen > 128UL)
			return -1;
	}
	if (inet_pton(AF_INET6, buf, raw) != 1)
		return -1;
	for (int i = 0; i < 8; i++)
		hi = (hi << 8) | raw[i];
	for (int i = 8; i < 16; i++)
		lo = (lo << 8) | raw[i];
	if (plen == 0) {
		mhi = mlo = 0;
	} else if (plen < 64) {
		mhi = ~0ULL << (64 - plen);
		mlo = 0;
	} else if (plen == 64) {
		mhi = ~0ULL;
		mlo = 0;
	} else if (plen < 128) {
		mhi = ~0ULL;
		mlo = ~0ULL << (128 - plen);
	} else {
		mhi = mlo = ~0ULL;
	}
	s->hi = hi & mhi;
	s->lo = lo & mlo;
	e->hi = s->hi | ~mhi;
	e->lo = s->lo | ~mlo;
	return 0;
}

static int v4_add_csv(struct v4vec *v, const char *csv)
{
	char *dup, *cur, *tok;

	if (!csv || !*csv)
		return 0;
	dup = strdup(csv);
	if (!dup)
		return -1;
	cur = dup;
	while ((tok = strsep(&cur, " \t\r\n,;{}")) != NULL) {
		struct npu_ip4_range r;
		if (!*tok)
			continue;
		if (parse_cidr4(tok, &r) == 0 && v4_push(v, r.start_host, r.end_host) < 0) {
			free(dup);
			return -1;
		}
	}
	free(dup);
	return 0;
}

static int v6_add_csv(struct v6vec *v, const char *csv)
{
	char *dup, *cur, *tok;

	if (!csv || !*csv)
		return 0;
	dup = strdup(csv);
	if (!dup)
		return -1;
	cur = dup;
	while ((tok = strsep(&cur, " \t\r\n,;{}")) != NULL) {
		struct u128 s, e;
		if (!*tok)
			continue;
		if (parse_cidr6(tok, &s, &e) == 0 && v6_push(v, s, e) < 0) {
			free(dup);
			return -1;
		}
	}
	free(dup);
	return 0;
}

/* Reads plain CIDR lists and nft interval-set dumps (geoip_cn.nft). */
static int v4_add_file(struct v4vec *v, const char *path)
{
	FILE *fp;
	char line[512];

	if (!path || !*path)
		return 0;
	fp = fopen(path, "r");
	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		char *hash = strchr(line, '#');
		if (hash)
			*hash = '\0';
		if (v4_add_csv(v, line) < 0) {
			fclose(fp);
			return -1;
		}
	}
	fclose(fp);
	return 0;
}

static int v6_add_file(struct v6vec *v, const char *path)
{
	FILE *fp;
	char line[512];

	if (!path || !*path)
		return 0;
	fp = fopen(path, "r");
	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		char *hash = strchr(line, '#');
		if (hash)
			*hash = '\0';
		if (v6_add_csv(v, line) < 0) {
			fclose(fp);
			return -1;
		}
	}
	fclose(fp);
	return 0;
}

/* --------------------------------------------------------- sort and merge */

static int cmp_v4(const void *a, const void *b)
{
	const struct npu_ip4_range *x = a, *y = b;
	if (x->start_host != y->start_host)
		return x->start_host < y->start_host ? -1 : 1;
	if (x->end_host != y->end_host)
		return x->end_host < y->end_host ? -1 : 1;
	return 0;
}

static void v4_sort_merge(struct v4vec *v)
{
	if (!v->n)
		return;
	qsort(v->it, v->n, sizeof(*v->it), cmp_v4);
	size_t w = 0;
	for (size_t i = 1; i < v->n; i++) {
		if ((uint64_t)v->it[i].start_host <= (uint64_t)v->it[w].end_host + 1) {
			if (v->it[i].end_host > v->it[w].end_host)
				v->it[w].end_host = v->it[i].end_host;
		} else {
			v->it[++w] = v->it[i];
		}
	}
	v->n = w + 1;
}

static struct u128 *g_sort_s;
static struct u128 *g_sort_e;

static int cmp_v6_idx(const void *a, const void *b)
{
	const size_t *ia = a, *ib = b;
	int c = u128_cmp(g_sort_s[*ia], g_sort_s[*ib]);
	if (c)
		return c;
	return u128_cmp(g_sort_e[*ia], g_sort_e[*ib]);
}

static int v6_inc(struct u128 *a)
{
	a->lo++;
	if (!a->lo) {
		a->hi++;
		if (!a->hi)
			return -1;
	}
	return 0;
}

static void v6_sort_merge(struct v6vec *v)
{
	if (v->n < 2)
		return;
	struct u128 *out_s = malloc(v->n * sizeof(*out_s));
	struct u128 *out_e = malloc(v->n * sizeof(*out_e));
	size_t *idx = malloc(v->n * sizeof(*idx));
	if (!out_s || !out_e || !idx) {
		free(out_s);
		free(out_e);
		free(idx);
		return;
	}
	for (size_t i = 0; i < v->n; i++)
		idx[i] = i;
	g_sort_s = v->s;
	g_sort_e = v->e;
	qsort(idx, v->n, sizeof(*idx), cmp_v6_idx);
	size_t w = 0;
	for (size_t i = 0; i < v->n; i++) {
		struct u128 cs = v->s[idx[i]], ce = v->e[idx[i]];
		if (w == 0) {
			out_s[0] = cs;
			out_e[0] = ce;
			w = 1;
			continue;
		}
		struct u128 next = out_e[w - 1];
		if (u128_cmp(cs, out_e[w - 1]) <= 0 || (v6_inc(&next) == 0 && u128_cmp(cs, next) <= 0)) {
			if (u128_cmp(ce, out_e[w - 1]) > 0)
				out_e[w - 1] = ce;
		} else {
			out_s[w] = cs;
			out_e[w] = ce;
			w++;
		}
	}
	memcpy(v->s, out_s, w * sizeof(*out_s));
	memcpy(v->e, out_e, w * sizeof(*out_e));
	v->n = w;
	free(out_s);
	free(out_e);
	free(idx);
}

/* --------------------------------------------------- reserved/ACL helpers */

static int add_reserved4(struct v4vec *v)
{
	static const char *const r[] = {
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
		"224.0.0.0/4", "240.0.0.0/4",
	};
	for (size_t i = 0; i < sizeof(r) / sizeof(r[0]); i++)
		if (v4_add_csv(v, r[i]) < 0)
			return -1;
	return 0;
}

static int add_reserved6(struct v6vec *v)
{
	static const char *const r[] = {
		"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
	};
	for (size_t i = 0; i < sizeof(r) / sizeof(r[0]); i++)
		if (v6_add_csv(v, r[i]) < 0)
			return -1;
	return 0;
}

static int v4_complement(const struct v4vec *allow, struct v4vec *out)
{
	uint64_t cur = 0;
	for (size_t i = 0; i < allow->n; i++) {
		uint64_t s = allow->it[i].start_host, e = allow->it[i].end_host;
		if (s > cur && v4_push(out, (uint32_t)cur, (uint32_t)(s - 1)) < 0)
			return -1;
		if (e == UINT32_MAX)
			return 0;
		if (e + 1 > cur)
			cur = e + 1;
	}
	if (cur <= UINT32_MAX && v4_push(out, (uint32_t)cur, UINT32_MAX) < 0)
		return -1;
	return 0;
}

static int v6_complement(const struct v6vec *allow, struct v6vec *out)
{
	struct u128 cur = { 0, 0 };
	for (size_t i = 0; i < allow->n; i++) {
		struct u128 s = allow->s[i], e = allow->e[i];
		if (u128_cmp(s, cur) > 0) {
			struct u128 hi = s;
			if (hi.lo == 0) {
				if (hi.hi == 0)
					return 0;
				hi.hi--;
				hi.lo = UINT64_MAX;
			} else {
				hi.lo--;
			}
			if (v6_push(out, cur, hi) < 0)
				return -1;
		}
		if (e.hi == UINT64_MAX && e.lo == UINT64_MAX)
			return 0;
		cur = e;
		if (v6_inc(&cur) < 0)
			return 0;
	}
	struct u128 mx = { UINT64_MAX, UINT64_MAX };
	return v6_push(out, cur, mx);
}

/* ----------------------------------------------------------- port bitmap */

static void bm_set(uint32_t *bm, bool udp, uint32_t port, bool on)
{
	uint32_t idx = (udp ? 2048U : 0U) + (port >> 5);
	uint32_t bit = 1U << (port & 31U);
	if (on)
		bm[idx] |= bit;
	else
		bm[idx] &= ~bit;
}

static void bm_apply_spec(uint32_t *bm, const char *spec, bool def_tcp, bool def_udp, bool on)
{
	char *dup, *cur, *tok;

	if (!spec || !*spec)
		return;
	dup = strdup(spec);
	if (!dup)
		return;
	cur = dup;
	while ((tok = strsep(&cur, " ,\t\r\n")) != NULL) {
		bool tcp = def_tcp, udp = def_udp;
		char *colon, *dash, *endp = NULL;
		unsigned long p1, p2;

		if (!*tok)
			continue;
		colon = strchr(tok, ':');
		if (colon) {
			*colon++ = '\0';
			if (!strcasecmp(tok, "tcp")) { tcp = true; udp = false; }
			else if (!strcasecmp(tok, "udp")) { tcp = false; udp = true; }
			else if (!strcasecmp(tok, "both") || !strcasecmp(tok, "all")) { tcp = udp = true; }
			else continue;
			tok = colon;
		}
		if (!strcasecmp(tok, "all")) {
			p1 = 1;
			p2 = 65535;
		} else if ((dash = strchr(tok, '-')) != NULL) {
			*dash++ = '\0';
			p1 = strtoul(tok, &endp, 10);
			if (!*tok || *endp)
				continue;
			p2 = strtoul(dash, &endp, 10);
			if (!*dash || *endp)
				continue;
		} else {
			p1 = strtoul(tok, &endp, 10);
			if (!*tok || *endp)
				continue;
			p2 = p1;
		}
		if (p1 > 65535 || p2 > 65535)
			continue;
		if (p1 > p2) { unsigned long t = p1; p1 = p2; p2 = t; }
		for (unsigned long p = p1; p <= p2; p++) {
			if (tcp) bm_set(bm, false, (uint32_t)p, on);
			if (udp) bm_set(bm, true, (uint32_t)p, on);
		}
	}
	free(dup);
}

static void build_port_bitmap(uint32_t *bm, const char *dataplane, const char *dport_mode,
			      const char *proxy_tcp, const char *proxy_udp,
			      const char *bypass_ports)
{
	bool is_tproxy = dataplane && (!strcasecmp(dataplane, "tproxy") || !strcasecmp(dataplane, "hybrid"));
	bool is_custom = dport_mode && !strcasecmp(dport_mode, "custom");

	memset(bm, 0, NPU_PORT_BYTES);
	if (is_custom) {
		if (!is_tproxy)
			bm_apply_spec(bm, proxy_tcp, true, false, true);
		bm_apply_spec(bm, proxy_udp, false, true, true);
	} else {
		for (uint32_t p = 1; p <= 65535U; p++) {
			if (!is_tproxy)
				bm_set(bm, false, p, true);
			bm_set(bm, true, p, true);
		}
	}
	/* Port 0 and DNS port 53 are never steered into the TUN raw ring. */
	bm_set(bm, false, 0, false);
	bm_set(bm, true, 0, false);
	bm_set(bm, false, 53, false);
	bm_set(bm, true, 53, false);
	if (bypass_ports && *bypass_ports && strcasecmp(bypass_ports, "none"))
		bm_apply_spec(bm, bypass_ports, true, true, false);
}

static int parse_macs(const char *csv, uint8_t out[][6], uint16_t *cnt)
{
	char *dup, *cur, *tok;
	uint16_t n = 0;

	*cnt = 0;
	if (!csv || !*csv)
		return 0;
	dup = strdup(csv);
	if (!dup)
		return -1;
	cur = dup;
	while ((tok = strsep(&cur, " ,\t\r\n")) != NULL) {
		unsigned b[6];
		if (!*tok)
			continue;
		if (n >= NPU_MAX_MACS)
			break;
		if (sscanf(tok, "%2x:%2x:%2x:%2x:%2x:%2x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
			for (int i = 0; i < 6; i++)
				out[n][i] = (uint8_t)b[i];
			n++;
		}
	}
	free(dup);
	*cnt = n;
	return 0;
}

/* -------------------------------------------------------------- commands */

static int cmd_tun_disable(void)
{
	struct npu_tun_v2_req req;
	int fd, rc;

	memset(&req, 0, sizeof(req));
	req.version = NPU_UAPI_VERSION;
	req.op = NPU_TUN_V2_OP_DISABLE;
	fd = npu_open();
	if (fd < 0)
		return 1;
	rc = ioctl(fd, NPU_IOC_TUN_CFG_V2, &req);
	if (rc < 0) {
		struct npu_tun_op_req v1;
		memset(&v1, 0, sizeof(v1));
		v1.version = NPU_UAPI_VERSION;
		v1.op = NPU_TUN_OP_SET_CMD;
		v1.cmd_len = 2;
		memcpy(v1.cmd, "off", 2);
		rc = ioctl(fd, NPU_IOC_TUN_OP, &v1);
	}
	close(fd);
	return rc < 0 ? 1 : 0;
}

static int cmd_tun_get(void)
{
	struct npu_tun_op_req req;
	int fd, rc;

	memset(&req, 0, sizeof(req));
	req.version = NPU_UAPI_VERSION;
	req.op = NPU_TUN_OP_GET;
	fd = npu_open();
	if (fd < 0)
		return 1;
	rc = ioctl(fd, NPU_IOC_TUN_OP, &req);
	close(fd);
	if (rc < 0)
		return 1;
	printf("enabled=%u active=%u ppu_armed=%u devs=%u rx_xmit_packets=%llu\n",
	       req.enabled, req.active, req.ppu_armed, req.dev_count,
	       (unsigned long long)req.rx_xmit_packets);
	return 0;
}

static int cmd_tun_stat(bool json)
{
	struct npu_tun_v2_req st;
	int fd, rc;

	memset(&st, 0, sizeof(st));
	st.version = NPU_UAPI_VERSION;
	st.op = NPU_TUN_V2_OP_GET_STATS;
	fd = npu_open();
	if (fd < 0)
		return 1;
	rc = ioctl(fd, NPU_IOC_TUN_CFG_V2, &st);
	close(fd);
	if (rc < 0)
		return 1;
	if (json) {
		printf("{\"active\":%s,\"ppu_tun_armed\":%s,\"ppu_dport_armed\":%s,"
		       "\"dl_direct_ready\":%s,\"soc\":\"%s\",\"tun\":\"%s\",\"lan\":\"%s\","
		       "\"flags\":%u,\"route_fwmark\":%u,\"direct_ht_entries\":%u,"
		       "\"bypass_v4_count\":%u,\"bypass_v6_count\":%u,"
		       "\"lan_acl_v4_count\":%u,\"lan_acl_v6_count\":%u,\"lan_mac_count\":%u,"
		       "\"rx_fakeip_hits\":%llu,\"rx_route_hits\":%llu,"
		       "\"rx_dport_bypasses\":%llu,\"rx_cn_acl_bypasses\":%llu,"
		       "\"rx_direct_ht_hits\":%llu,\"tx_dl_direct_pkts\":%llu,"
		       "\"tx_dl_sqm_punts\":%llu}\n",
		       (st.status_flags & NPU_TUN_V2_S_ACTIVE) ? "true" : "false",
		       (st.status_flags & NPU_TUN_V2_S_PPU_TUN_ARMED) ? "true" : "false",
		       (st.status_flags & NPU_TUN_V2_S_PPU_DPORT_ARMED) ? "true" : "false",
		       (st.status_flags & NPU_TUN_V2_S_DL_DIRECT_READY) ? "true" : "false",
		       (st.status_flags & NPU_TUN_V2_S_IS_ZX279132) ? "ZX279132" : "ZX279133",
		       st.tun_name, st.lan_name, st.flags, st.route_fwmark,
		       st.direct_ht_entries, st.bypass_v4_count, st.bypass_v6_count,
		       st.lan_acl_v4_count, st.lan_acl_v6_count, (unsigned)st.lan_mac_count,
		       (unsigned long long)st.rx_fakeip_hits,
		       (unsigned long long)st.rx_route_hits,
		       (unsigned long long)st.rx_dport_bypasses,
		       (unsigned long long)st.rx_cn_acl_bypasses,
		       (unsigned long long)st.rx_direct_ht_hits,
		       (unsigned long long)st.tx_dl_direct_pkts,
		       (unsigned long long)st.tx_dl_sqm_punts);
	} else {
		printf("soc=%s active=%u ppu_tun=%u ppu_dport=%u dl_direct=%u "
		       "tun=%s lan=%s fwmark=0x%x bypass_v4=%u bypass_v6=%u "
		       "lan_acl_v4=%u lan_acl_v6=%u lan_macs=%u direct_ht=%u "
		       "rx_fakeip=%llu rx_route=%llu rx_dport_bypass=%llu "
		       "rx_cn_acl_bypass=%llu rx_direct_ht=%llu "
		       "tx_dl_direct=%llu tx_dl_sqm_punt=%llu\n",
		       (st.status_flags & NPU_TUN_V2_S_IS_ZX279132) ? "ZX279132" : "ZX279133",
		       (st.status_flags & NPU_TUN_V2_S_ACTIVE) ? 1U : 0U,
		       (st.status_flags & NPU_TUN_V2_S_PPU_TUN_ARMED) ? 1U : 0U,
		       (st.status_flags & NPU_TUN_V2_S_PPU_DPORT_ARMED) ? 1U : 0U,
		       (st.status_flags & NPU_TUN_V2_S_DL_DIRECT_READY) ? 1U : 0U,
		       st.tun_name[0] ? st.tun_name : "-", st.lan_name[0] ? st.lan_name : "-",
		       st.route_fwmark, st.bypass_v4_count, st.bypass_v6_count,
		       st.lan_acl_v4_count, st.lan_acl_v6_count, (unsigned)st.lan_mac_count,
		       st.direct_ht_entries, (unsigned long long)st.rx_fakeip_hits,
		       (unsigned long long)st.rx_route_hits,
		       (unsigned long long)st.rx_dport_bypasses,
		       (unsigned long long)st.rx_cn_acl_bypasses,
		       (unsigned long long)st.rx_direct_ht_hits,
		       (unsigned long long)st.tx_dl_direct_pkts,
		       (unsigned long long)st.tx_dl_sqm_punts);
	}
	return 0;
}

static int cmd_tun_sync(int argc, char **argv)
{
	const char *tun_dev = "nikkic";
	const char *lan_dev = "br-lan";
	const char *fake4 = "198.18.0.1/16";
	const char *fake6 = "";
	const char *dataplane = "tun";
	const char *dport_mode = "all";
	const char *proxy_tcp = "";
	const char *proxy_udp = "";
	const char *bypass_ports = "";
	const char *cn4_file = "/usr/share/nikkic/cn-bypass/geoip_cn.nft";
	const char *cn6_file = "/usr/share/nikkic/cn-bypass/geoip6_cn.nft";
	const char *wan_acl_mode = "disabled";
	const char *wan_v4 = "";
	const char *wan_v6 = "";
	const char *lan_acl_mode = "disabled";
	const char *lan_v4 = "";
	const char *lan_v6 = "";
	const char *lan_macs_str = "";
	const char *extra4 = "";
	const char *extra6 = "";
	uint32_t fwmark = 1U;
	bool bypass_cn = true, ipv6 = false, ppu_dport = true, dl_direct = true, route_fib = true;
	bool dry_run = false;
	struct v4vec byp4 = {0}, lan4 = {0}, allow4 = {0};
	struct v6vec byp6 = {0}, lan6 = {0}, allow6 = {0};
	struct npu_tun_v2_req req;
	uint32_t *bm = NULL;
	uint8_t macs[NPU_MAX_MACS][6];
	uint16_t mac_cnt = 0;
	int fd = -1, rc = 1;

	for (int i = 2; i < argc; i++) {
		const char *a = argv[i];
		const char *v = i + 1 < argc ? argv[i + 1] : NULL;
#define OPT(name) (!strcmp(a, name) && v)
		if (OPT("--dev")) tun_dev = argv[++i];
		else if (OPT("--lan")) lan_dev = argv[++i];
		else if (OPT("--fwmark")) fwmark = (uint32_t)strtoul(argv[++i], NULL, 0);
		else if (OPT("--fake4")) fake4 = argv[++i];
		else if (OPT("--fake6")) fake6 = argv[++i];
		else if (OPT("--dataplane")) dataplane = argv[++i];
		else if (OPT("--dport-mode")) dport_mode = argv[++i];
		else if (OPT("--proxy-tcp")) proxy_tcp = argv[++i];
		else if (OPT("--proxy-udp")) proxy_udp = argv[++i];
		else if (OPT("--bypass-ports")) bypass_ports = argv[++i];
		else if (OPT("--bypass-cn")) bypass_cn = atoi(argv[++i]) != 0;
		else if (OPT("--ipv6")) ipv6 = atoi(argv[++i]) != 0;
		else if (OPT("--cn4-file")) cn4_file = argv[++i];
		else if (OPT("--cn6-file")) cn6_file = argv[++i];
		else if (OPT("--wan-acl-mode")) wan_acl_mode = argv[++i];
		else if (OPT("--wan-v4")) wan_v4 = argv[++i];
		else if (OPT("--wan-v6")) wan_v6 = argv[++i];
		else if (OPT("--lan-acl-mode")) lan_acl_mode = argv[++i];
		else if (OPT("--lan-v4")) lan_v4 = argv[++i];
		else if (OPT("--lan-v6")) lan_v6 = argv[++i];
		else if (OPT("--lan-macs")) lan_macs_str = argv[++i];
		else if (OPT("--extra-bypass4")) extra4 = argv[++i];
		else if (OPT("--extra-bypass6")) extra6 = argv[++i];
		else if (OPT("--ppu-dport")) ppu_dport = atoi(argv[++i]) != 0;
		else if (OPT("--dl-direct")) dl_direct = atoi(argv[++i]) != 0;
		else if (OPT("--route-fib")) route_fib = atoi(argv[++i]) != 0;
		else if (!strcmp(a, "--dry-run")) dry_run = true;
		else {
			fprintf(stderr, "nikkic-npu: unknown tun-sync arg '%s'\n", a);
			return 2;
		}
#undef OPT
	}

	memset(&req, 0, sizeof(req));
	req.version = NPU_UAPI_VERSION;
	req.op = NPU_TUN_V2_OP_APPLY_FULL;
	req.flags = NPU_TUN_V2_F_ENABLED;
	if (route_fib)
		req.flags |= NPU_TUN_V2_F_ROUTE_FIB;
	if (ppu_dport || (dataplane && (!strcasecmp(dataplane, "tproxy") || !strcasecmp(dataplane, "hybrid"))))
		req.flags |= NPU_TUN_V2_F_PPU_DPORT;
	if (dl_direct)
		req.flags |= NPU_TUN_V2_F_DL_DIRECT;
	req.route_fwmark = fwmark;
	snprintf(req.tun_name, sizeof(req.tun_name), "%s", tun_dev);
	snprintf(req.lan_name, sizeof(req.lan_name), "%s", lan_dev);

	if (fake4 && *fake4) {
		struct npu_ip4_range r;
		char *slash = strchr(fake4, '/');
		if (parse_cidr4(fake4, &r) < 0 || !slash) {
			fprintf(stderr, "nikkic-npu: bad --fake4 '%s'\n", fake4);
			goto out;
		}
		req.fakeip4_net = htonl(r.start_host);
		req.fakeip4_plen = (uint8_t)strtoul(slash + 1, NULL, 10);
	}
	if (fake6 && *fake6) {
		struct u128 s, e;
		char *slash = strchr(fake6, '/');
		if (parse_cidr6(fake6, &s, &e) == 0) {
			req.fakeip6_plen = slash ? (uint8_t)strtoul(slash + 1, NULL, 10) : 128;
			req.fakeip6_hi = bswap64(s.hi);
			req.fakeip6_lo = bswap64(s.lo);
		}
	}
	if (req.fakeip6_plen < 1 || req.fakeip6_plen > 128) {
		struct u128 s, e;
		if (parse_cidr6("fc00::/18", &s, &e) == 0) {
			req.fakeip6_plen = 18;
			req.fakeip6_hi = bswap64(s.hi);
			req.fakeip6_lo = bswap64(s.lo);
		}
	}

	if (!strcasecmp(wan_acl_mode, "whitelist")) {
		if (v4_add_csv(&allow4, wan_v4) < 0)
			goto out;
		v4_sort_merge(&allow4);
		if (v4_complement(&allow4, &byp4) < 0 || add_reserved4(&byp4) < 0 ||
		    v4_add_csv(&byp4, extra4) < 0)
			goto out;
		if (ipv6) {
			if (v6_add_csv(&allow6, wan_v6) < 0)
				goto out;
			v6_sort_merge(&allow6);
			if (v6_complement(&allow6, &byp6) < 0 || add_reserved6(&byp6) < 0 ||
			    v6_add_csv(&byp6, extra6) < 0)
				goto out;
		} else {
			struct u128 z = {0, 0}, m = {UINT64_MAX, UINT64_MAX};
			if (v6_push(&byp6, z, m) < 0)
				goto out;
		}
	} else {
		if (add_reserved4(&byp4) < 0 || v4_add_csv(&byp4, extra4) < 0)
			goto out;
		if (!strcasecmp(wan_acl_mode, "blacklist") && v4_add_csv(&byp4, wan_v4) < 0)
			goto out;
		if (bypass_cn && v4_add_file(&byp4, cn4_file) < 0)
			goto out;
		if (ipv6) {
			if (add_reserved6(&byp6) < 0 || v6_add_csv(&byp6, extra6) < 0)
				goto out;
			if (!strcasecmp(wan_acl_mode, "blacklist") && v6_add_csv(&byp6, wan_v6) < 0)
				goto out;
			if (bypass_cn && v6_add_file(&byp6, cn6_file) < 0)
				goto out;
		} else {
			struct u128 z = {0, 0}, m = {UINT64_MAX, UINT64_MAX};
			if (v6_push(&byp6, z, m) < 0)
				goto out;
		}
	}
	v4_sort_merge(&byp4);
	v6_sort_merge(&byp6);
	if (byp4.n > NPU_MAX_V4_RANGES || byp6.n > NPU_MAX_V6_RANGES) {
		fprintf(stderr, "nikkic-npu: bypass range overflow (v4=%zu v6=%zu)\n", byp4.n, byp6.n);
		goto out;
	}

	if (!strcasecmp(lan_acl_mode, "whitelist") || !strcasecmp(lan_acl_mode, "blacklist")) {
		if (!strcasecmp(lan_acl_mode, "whitelist"))
			req.flags |= NPU_TUN_V2_F_ACL_ALLOWLIST;
		if (v4_add_csv(&lan4, lan_v4) < 0 || v6_add_csv(&lan6, lan_v6) < 0)
			goto out;
		v4_sort_merge(&lan4);
		v6_sort_merge(&lan6);
		if (parse_macs(lan_macs_str, macs, &mac_cnt) < 0)
			goto out;
		if (mac_cnt > 0)
			req.flags |= NPU_TUN_V2_F_LAN_MAC_ACL;
	}

	if (dry_run) {
		printf("bypass_v4=%zu bypass_v6=%zu lan_acl_v4=%zu lan_acl_v6=%zu macs=%u\n",
		       byp4.n, byp6.n, lan4.n, lan6.n, (unsigned)mac_cnt);
		rc = 0;
		goto out_nofree;
	}

	struct npu_ip6_range *be6 = NULL;
	if (byp6.n) {
		be6 = calloc(byp6.n, sizeof(*be6));
		if (!be6)
			goto out;
		for (size_t i = 0; i < byp6.n; i++) {
			be6[i].start_hi = bswap64(byp6.s[i].hi);
			be6[i].start_lo = bswap64(byp6.s[i].lo);
			be6[i].end_hi = bswap64(byp6.e[i].hi);
			be6[i].end_lo = bswap64(byp6.e[i].lo);
		}
	}
	struct npu_ip6_range *lan6_be = NULL;
	if (lan6.n) {
		lan6_be = calloc(lan6.n, sizeof(*lan6_be));
		if (!lan6_be) {
			free(be6);
			goto out;
		}
		for (size_t i = 0; i < lan6.n; i++) {
			lan6_be[i].start_hi = bswap64(lan6.s[i].hi);
			lan6_be[i].start_lo = bswap64(lan6.s[i].lo);
			lan6_be[i].end_hi = bswap64(lan6.e[i].hi);
			lan6_be[i].end_lo = bswap64(lan6.e[i].lo);
		}
	}
	bm = calloc(NPU_PORT_WORDS, sizeof(uint32_t));
	if (!bm) {
		free(be6);
		free(lan6_be);
		goto out;
	}
	build_port_bitmap(bm, dataplane, dport_mode, proxy_tcp, proxy_udp, bypass_ports);

	req.bypass_v4_count = (uint32_t)byp4.n;
	req.bypass_v4_ptr = (uint64_t)(uintptr_t)byp4.it;
	req.bypass_v6_count = (uint32_t)byp6.n;
	req.bypass_v6_ptr = (uint64_t)(uintptr_t)be6;
	req.lan_acl_v4_count = (uint32_t)lan4.n;
	req.lan_acl_v4_ptr = (uint64_t)(uintptr_t)lan4.it;
	req.lan_acl_v6_count = (uint32_t)lan6.n;
	req.lan_acl_v6_ptr = (uint64_t)(uintptr_t)lan6_be;
	req.lan_mac_count = mac_cnt;
	req.lan_macs_ptr = (uint64_t)(uintptr_t)macs;
	req.port_bitmap_bytes = NPU_PORT_BYTES;
	req.port_bitmap_ptr = (uint64_t)(uintptr_t)bm;

	fd = npu_open();
	if (fd < 0) {
		fprintf(stderr, "nikkic-npu: no NPU control device (%s / %s)\n", NPU_DEV_PRIMARY, NPU_DEV_LEGACY);
	} else if (ioctl(fd, NPU_IOC_TUN_CFG_V2, &req) < 0) {
		fprintf(stderr, "nikkic-npu: tun-sync ioctl failed: %s\n", strerror(errno));
	} else {
		rc = 0;
	}
	if (fd >= 0)
		close(fd);
	free(be6);
	free(lan6_be);
	free(bm);
out:
out_nofree:
	free(byp4.it);
	free(byp6.s);
	free(byp6.e);
	free(lan4.it);
	free(lan6.s);
	free(lan6.e);
	free(allow4.it);
	free(allow6.s);
	free(allow6.e);
	return rc;
}

int main(int argc, char **argv)
{
	if (argc < 2)
		goto usage;
	if (!strcmp(argv[1], "tun-sync"))
		return cmd_tun_sync(argc, argv);
	if (!strcmp(argv[1], "tun-disable") && argc == 2)
		return cmd_tun_disable();
	if (!strcmp(argv[1], "tun-stat") && (argc == 2 || (argc == 3 && !strcmp(argv[2], "--json"))))
		return cmd_tun_stat(argc == 3);
	if (!strcmp(argv[1], "tun-get") && argc == 2)
		return cmd_tun_get();
usage:
	fprintf(stderr, "Usage: %s {tun-sync [opts...] | tun-disable | tun-stat [--json] | tun-get}\n", argv[0]);
	return 2;
}

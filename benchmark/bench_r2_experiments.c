/*
 * Round-2 Supplementary Gateway Benchmarks (C / OpenSSL 3.6, single-threaded Apple M4).
 *
 * Addresses Reviewer 1 Major Concerns 1, 3, and 5:
 *   1. Fair PPT-CLAMA baseline with joint EC_POINTs_mul + Montgomery batched
 *      inversion vs. Plain PPT-CLAMA vs. Ours (MSM) vs. Ours (Separate),
 *      n in {1,2,4,8,16,32,64,128} -> r2_fair_verif_raw.csv & r2_fair_resp_raw.csv
 *   2. Same-n (n=64 and n=128) per-phase breakdown for Ours -> r2_phases_raw.csv
 *   3. Invalid-request goodput at n=128 under Uniform, Clustered, and
 *      Bursty/Oscillating (online EWMA) attack patterns, with paired trials
 *      for 95% CI of (Adapt. - Ind.) -> r2_invalid_patterns_raw.csv
 */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#include <pthread.h>
#endif
#define _POSIX_C_SOURCE 200809L
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/obj_mac.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include <time.h>
#include <assert.h>

#define MAXN 128
#define PIDLEN 16
#define TSLEN 8
#define MAXPT 133

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

typedef struct {
    int nid; const char *name; int sec;
    EC_GROUP *g; BIGNUM *q; BN_CTX *ctx; size_t ptlen;
} Curve;

static Curve C;
static int use_msm = 1;

static size_t pt2buf(const EC_POINT *P, unsigned char *buf) {
    return EC_POINT_point2oct(C.g, P, POINT_CONVERSION_UNCOMPRESSED, buf, MAXPT, C.ctx);
}

static void H(const char *tag, const unsigned char *d, size_t len, unsigned char out[32]) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_DigestInit_ex(m, EVP_sha256(), NULL);
    EVP_DigestUpdate(m, tag, strlen(tag));
    EVP_DigestUpdate(m, d, len);
    unsigned int ol; EVP_DigestFinal_ex(m, out, &ol); EVP_MD_CTX_free(m);
}

static void H6_split(const unsigned char *d, size_t len, unsigned char key[32], unsigned char kmac[32]) {
    unsigned char out[64];
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_DigestInit_ex(m, EVP_sha512(), NULL);
    EVP_DigestUpdate(m, "H6", 2);
    EVP_DigestUpdate(m, d, len);
    unsigned int ol; EVP_DigestFinal_ex(m, out, &ol); EVP_MD_CTX_free(m);
    memcpy(key, out, 32); memcpy(kmac, out + 32, 32);
}

static void Hq(const char *tag, const unsigned char *d, size_t len, BIGNUM *r) {
    unsigned char h[32]; H(tag, d, len, h);
    BN_bin2bn(h, 32, r); BN_nnmod(r, r, C.q, C.ctx);
    if (BN_is_zero(r)) BN_one(r);
}

static void H_mask(const char *tag, const EC_POINT *X, const unsigned char *ctx, size_t clen,
                   unsigned char *out, size_t outlen) {
    unsigned char buf[MAXPT + 64 + 4]; size_t pl = pt2buf(X, buf);
    if (clen) memcpy(buf + pl, ctx, clen);
    for (uint32_t c = 0; outlen > 0; c++) {
        memcpy(buf + pl + clen, &c, 4);
        unsigned char h[32]; H(tag, buf, pl + clen + 4, h);
        size_t k = outlen < 32 ? outlen : 32; memcpy(out, h, k); out += k; outlen -= k;
    }
}

static void rand_scalar(BIGNUM *r) { do BN_rand_range(r, C.q); while (BN_is_zero(r)); }

/* Montgomery's trick: batch modular inversion of n non-zero scalars mod C.q */
static void batch_mod_inverse(BIGNUM **in, BIGNUM **out, int n) {
    if (n <= 0) return;
    if (n == 1) { BN_mod_inverse(out[0], in[0], C.q, C.ctx); return; }
    BIGNUM *prod[MAXN];
    for (int i = 0; i < n; i++) prod[i] = BN_new();
    BN_copy(prod[0], in[0]);
    for (int i = 1; i < n; i++) BN_mod_mul(prod[i], prod[i - 1], in[i], C.q, C.ctx);
    BIGNUM *inv_all = BN_new();
    BN_mod_inverse(inv_all, prod[n - 1], C.q, C.ctx);
    for (int i = n - 1; i > 0; i--) {
        BN_mod_mul(out[i], inv_all, prod[i - 1], C.q, C.ctx);
        BN_mod_mul(inv_all, inv_all, in[i], C.q, C.ctx);
    }
    BN_copy(out[0], inv_all);
    BN_free(inv_all);
    for (int i = 0; i < n; i++) BN_free(prod[i]);
}

/* L_cred 10^6 open-addressing hash table */
typedef struct { unsigned char dig[32]; uint8_t used, status; } Slot;
static Slot *Lcred = NULL;
static size_t Lsize = 0;

static void lcred_init(size_t entries) {
    Lsize = 1; while (Lsize < 2 * entries) Lsize <<= 1;
    Lcred = calloc(Lsize, sizeof(Slot));
    unsigned char dg[32];
    for (size_t i = 0; i < entries; i++) {
        RAND_bytes(dg, 32);
        uint64_t h; memcpy(&h, dg, 8); size_t idx = h & (Lsize - 1);
        while (Lcred[idx].used) idx = (idx + 1) & (Lsize - 1);
        memcpy(Lcred[idx].dig, dg, 32); Lcred[idx].used = 1; Lcred[idx].status = 1;
    }
}
static void lcred_insert(const unsigned char d[32]) {
    uint64_t h; memcpy(&h, d, 8); size_t idx = h & (Lsize - 1);
    while (Lcred[idx].used) idx = (idx + 1) & (Lsize - 1);
    memcpy(Lcred[idx].dig, d, 32); Lcred[idx].used = 1; Lcred[idx].status = 1;
}
static int lcred_lookup(const unsigned char d[32]) {
    uint64_t h; memcpy(&h, d, 8); size_t idx = h & (Lsize - 1);
    while (Lcred[idx].used) { if (!memcmp(Lcred[idx].dig, d, 32)) return Lcred[idx].status; idx = (idx + 1) & (Lsize - 1); }
    return 0;
}

/* =========================================================================
 * OURS
 * ========================================================================= */
typedef struct {
    unsigned char PID[PIDLEN], tissue[TSLEN], dtau[TSLEN];
    BIGNUM *x, *d; EC_POINT *P, *R, *E_cache;
} OursDev;

typedef struct {
    unsigned char C_ct[PIDLEN + 2*MAXPT + 2*TSLEN]; size_t clen;
    EC_POINT *T, *E_pub, *W; BIGNUM *S, *nu, *mu; unsigned char tau[TSLEN];
    int dev, valid_truth;
} OursReq;

static BIGNUM *o_s, *o_t, *o_skeg;
static EC_POINT *o_Pkgc, *o_Pra, *o_Peg, *o_Reg, *o_Yeg;
static unsigned char o_PIDeg[PIDLEN];

static void o_mu(const unsigned char *PID, const EC_POINT *P, const EC_POINT *R, BIGNUM *mu) {
    unsigned char buf[PIDLEN + 3*MAXPT]; unsigned char *p = buf;
    memcpy(p, PID, PIDLEN); p += PIDLEN; p += pt2buf(P, p); p += pt2buf(R, p); p += pt2buf(o_Pkgc, p);
    Hq("H4", buf, p - buf, mu);
}
static void o_nu(const unsigned char *PID, const EC_POINT *P, const EC_POINT *R,
                 const EC_POINT *T, const EC_POINT *E_pub, const unsigned char *Cc, size_t clen,
                 const unsigned char *tau, BIGNUM *nu) {
    unsigned char buf[2*PIDLEN + 6*MAXPT + 512 + TSLEN]; unsigned char *p = buf;
    memcpy(p, PID, PIDLEN); p += PIDLEN; memcpy(p, o_PIDeg, PIDLEN); p += PIDLEN;
    p += pt2buf(P, p); p += pt2buf(R, p); p += pt2buf(o_Peg, p); p += pt2buf(o_Reg, p);
    p += pt2buf(T, p); p += pt2buf(E_pub, p); memcpy(p, Cc, clen); p += clen; memcpy(p, tau, TSLEN); p += TSLEN;
    Hq("H5", buf, p - buf, nu);
}

static int o_recover(OursReq *q, const OursDev *devs) {
    unsigned char mask[512], cb[512], dg[32];
    EC_POINT_mul(C.g, q->W, NULL, q->E_pub, o_skeg, C.ctx);
    H_mask("H1", q->W, q->tau, TSLEN, mask, q->clen);
    for (size_t i = 0; i < q->clen; i++) cb[i] = q->C_ct[i] ^ mask[i];
    H("Lc", cb, q->clen, dg);
    if (lcred_lookup(dg) != 1) return 0;
    const OursDev *D = &devs[q->dev];
    o_mu(D->PID, D->P, D->R, q->mu);
    o_nu(D->PID, D->P, D->R, q->T, q->E_pub, q->C_ct, q->clen, q->tau, q->nu);
    return 1;
}

static int o_verify_one(const OursReq *q, const OursDev *devs) {
    const OursDev *D = &devs[q->dev];
    EC_POINT *L = EC_POINT_new(C.g), *Y = EC_POINT_new(C.g), *Rr = EC_POINT_new(C.g);
    EC_POINT_mul(C.g, L, q->S, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, Y, NULL, o_Pkgc, q->mu, C.ctx);
    EC_POINT_add(C.g, Y, Y, D->P, C.ctx); EC_POINT_add(C.g, Y, Y, D->R, C.ctx);
    EC_POINT_mul(C.g, Rr, NULL, Y, q->nu, C.ctx); EC_POINT_add(C.g, Rr, Rr, q->T, C.ctx);
    int ok = (EC_POINT_cmp(C.g, L, Rr, C.ctx) == 0);
    EC_POINT_free(L); EC_POINT_free(Y); EC_POINT_free(Rr);
    return ok;
}

static int o_batch_check(OursReq **qs, const int *idx, int m, const OursDev *devs) {
    BIGNUM *w = BN_new(), *sumS = BN_new(), *sumMu = BN_new(), *t = BN_new(), *wn = BN_new();
    EC_POINT *L = EC_POINT_new(C.g), *Rr = EC_POINT_new(C.g), *tmp = EC_POINT_new(C.g);
    BN_zero(sumS); BN_zero(sumMu); EC_POINT_set_to_infinity(C.g, Rr);
    const EC_POINT *pts[2*MAXN + 2]; BIGNUM *sc[2*MAXN + 2]; EC_POINT *PR[MAXN];
    for (int j = 0; j < m; j++) {
        OursReq *q = qs[idx[j]]; const OursDev *D = &devs[q->dev];
        BN_rand(w, C.sec, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY); BN_add_word(w, 1);
        BN_mod_mul(t, w, q->S, C.q, C.ctx); BN_mod_add(sumS, sumS, t, C.q, C.ctx);
        BN_mod_mul(wn, w, q->nu, C.q, C.ctx);
        BN_mod_mul(t, wn, q->mu, C.q, C.ctx); BN_mod_add(sumMu, sumMu, t, C.q, C.ctx);
        PR[j] = EC_POINT_new(C.g); EC_POINT_add(C.g, PR[j], D->P, D->R, C.ctx);
        pts[2*j] = q->T; sc[2*j] = BN_dup(w); pts[2*j+1] = PR[j]; sc[2*j+1] = BN_dup(wn);
    }
    pts[2*m] = o_Pkgc; sc[2*m] = BN_dup(sumMu);
    if (use_msm) {
        BIGNUM *negS = BN_new(); BN_sub(negS, C.q, sumS);
        EC_POINTs_mul(C.g, Rr, negS, 2*m + 1, pts, (const BIGNUM **)sc, C.ctx);
        BN_free(negS);
    } else {
        for (int k = 0; k < 2*m + 1; k++) { EC_POINT_mul(C.g, tmp, NULL, pts[k], sc[k], C.ctx); EC_POINT_add(C.g, Rr, Rr, tmp, C.ctx); }
        EC_POINT_mul(C.g, L, sumS, NULL, NULL, C.ctx); EC_POINT_invert(C.g, L, C.ctx); EC_POINT_add(C.g, Rr, Rr, L, C.ctx);
    }
    int ok = EC_POINT_is_at_infinity(C.g, Rr);
    for (int k = 0; k < 2*m + 1; k++) BN_free(sc[k]);
    for (int j = 0; j < m; j++) EC_POINT_free(PR[j]);
    BN_free(w); BN_free(sumS); BN_free(sumMu); BN_free(t); BN_free(wn);
    EC_POINT_free(L); EC_POINT_free(Rr); EC_POINT_free(tmp);
    return ok;
}

static void o_split(OursReq **qs, const int *idx, int m, const OursDev *devs, int *acc, int known_bad) {
    if (m == 1) { acc[idx[0]] = o_verify_one(qs[idx[0]], devs); return; }
    int ok = 0;
    if (!known_bad) ok = o_batch_check(qs, idx, m, devs);
    if (ok) { for (int j = 0; j < m; j++) acc[idx[j]] = 1; return; }
    int h = m / 2;
    int okL = (h == 1) ? (acc[idx[0]] = o_verify_one(qs[idx[0]], devs)) : o_batch_check(qs, idx, h, devs);
    if (h > 1) {
        if (okL) for (int j = 0; j < h; j++) acc[idx[j]] = 1;
        else o_split(qs, idx, h, devs, acc, 1);
    }
    o_split(qs, idx + h, m - h, devs, acc, okL);
}

static void o_response(OursReq *q, const OursDev *devs, int use_cache) {
    const OursDev *D = &devs[q->dev];
    BIGNUM *b = BN_new(); rand_scalar(b);
    EC_POINT *B = EC_POINT_new(C.g), *Z1 = EC_POINT_new(C.g), *Z2 = EC_POINT_new(C.g), *EP = EC_POINT_new(C.g);
    EC_POINT_mul(C.g, B, b, NULL, NULL, C.ctx);
    EC_POINT_add(C.g, EP, q->E_pub, D->P, C.ctx);
    if (use_cache) EC_POINT_add(C.g, Z1, q->W, D->E_cache, C.ctx);
    else EC_POINT_mul(C.g, Z1, NULL, EP, o_skeg, C.ctx);
    EC_POINT_mul(C.g, Z2, NULL, EP, b, C.ctx);
    unsigned char taur[TSLEN], tr[1024], buf[1200], key[32], kmac[32], eta[32];
    RAND_bytes(taur, TSLEN);
    unsigned char *u = tr, *p = buf;
    u += pt2buf(q->T, u); u += pt2buf(q->E_pub, u); memcpy(u, q->C_ct, q->clen); u += q->clen; u += BN_bn2binpad(q->S, u, BN_num_bytes(C.q));
    u += pt2buf(B, u); memcpy(u, q->tau, TSLEN); u += TSLEN; memcpy(u, taur, TSLEN); u += TSLEN;
    p += pt2buf(Z1, p); p += pt2buf(Z2, p); memcpy(p, tr, u - tr); p += u - tr;
    H6_split(buf, p - buf, key, kmac);
    unsigned int el; HMAC(EVP_sha256(), kmac, 32, tr, u - tr, eta, &el);
    BN_free(b); EC_POINT_free(B); EC_POINT_free(Z1); EC_POINT_free(Z2); EC_POINT_free(EP);
}

static int pick_best_g(double rho, double c_ind, const double *c_b) {
    int best_g = 1; double bc = c_ind;
    for (int g = 2; g <= MAXN; g *= 2) {
        double pf = 1.0 - pow(1.0 - rho, g);
        double cost = c_b[g] / g + pf * c_ind;
        if (cost < bc) { bc = cost; best_g = g; }
    }
    return best_g;
}

static void run_ours_r2(FILE *f_lat, FILE *f_resp, FILE *f_ph, FILE *f_inv,
                        const int *ns, int n_ns, const double *rhos, int n_rhos) {
    o_s = BN_new(); o_t = BN_new(); o_skeg = BN_new();
    o_Pkgc = EC_POINT_new(C.g); o_Pra = EC_POINT_new(C.g); o_Peg = EC_POINT_new(C.g); o_Reg = EC_POINT_new(C.g); o_Yeg = EC_POINT_new(C.g);
    rand_scalar(o_s); rand_scalar(o_t); rand_scalar(o_skeg); RAND_bytes(o_PIDeg, PIDLEN);
    EC_POINT_mul(C.g, o_Pkgc, o_s, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, o_Pra, o_t, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, o_Peg, o_skeg, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, o_Reg, o_t, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, o_Yeg, o_skeg, NULL, NULL, C.ctx);

    OursDev devs[MAXN]; OursReq store[MAXN]; OursReq *qs[MAXN]; int idx[MAXN];
    size_t clen = PIDLEN + 2*C.ptlen + 2*TSLEN;
    BIGNUM *rk = BN_new(), *mu = BN_new(), *a = BN_new(), *e = BN_new(), *t = BN_new();
    EC_POINT *eYeg = EC_POINT_new(C.g);
    unsigned char cb[512], mask[512], dg[32];

    for (int i = 0; i < MAXN; i++) {
        devs[i].x = BN_new(); devs[i].d = BN_new(); devs[i].P = EC_POINT_new(C.g); devs[i].R = EC_POINT_new(C.g); devs[i].E_cache = EC_POINT_new(C.g);
        RAND_bytes(devs[i].PID, PIDLEN); RAND_bytes(devs[i].tissue, TSLEN); RAND_bytes(devs[i].dtau, TSLEN);
        rand_scalar(devs[i].x); rand_scalar(rk);
        EC_POINT_mul(C.g, devs[i].P, devs[i].x, NULL, NULL, C.ctx);
        EC_POINT_mul(C.g, devs[i].R, rk, NULL, NULL, C.ctx);
        o_mu(devs[i].PID, devs[i].P, devs[i].R, mu);
        BN_mod_mul(devs[i].d, o_s, mu, C.q, C.ctx); BN_mod_add(devs[i].d, devs[i].d, rk, C.q, C.ctx);
        EC_POINT_mul(C.g, devs[i].E_cache, NULL, devs[i].P, o_skeg, C.ctx);
        unsigned char *p = cb; memcpy(p, devs[i].PID, PIDLEN); p += PIDLEN; p += pt2buf(devs[i].P, p); p += pt2buf(devs[i].R, p);
        memcpy(p, devs[i].tissue, TSLEN); p += TSLEN; memcpy(p, devs[i].dtau, TSLEN); p += TSLEN;
        H("Lc", cb, clen, dg); lcred_insert(dg);
        store[i].T = EC_POINT_new(C.g); store[i].E_pub = EC_POINT_new(C.g); store[i].W = EC_POINT_new(C.g);
        store[i].S = BN_new(); store[i].nu = BN_new(); store[i].mu = BN_new();
        qs[i] = &store[i]; idx[i] = i;
    }

    #define GEN_OURS_REQS(NCOUNT) do { \
        for (int ii = 0; ii < (NCOUNT); ii++) { \
            rand_scalar(a); rand_scalar(e); RAND_bytes(store[ii].tau, TSLEN); \
            EC_POINT_mul(C.g, store[ii].T, a, NULL, NULL, C.ctx); \
            EC_POINT_mul(C.g, store[ii].E_pub, e, NULL, NULL, C.ctx); \
            EC_POINT_mul(C.g, eYeg, NULL, o_Yeg, e, C.ctx); \
            unsigned char *pp = cb; memcpy(pp, devs[ii].PID, PIDLEN); pp += PIDLEN; \
            pp += pt2buf(devs[ii].P, pp); pp += pt2buf(devs[ii].R, pp); \
            memcpy(pp, devs[ii].tissue, TSLEN); pp += TSLEN; memcpy(pp, devs[ii].dtau, TSLEN); pp += TSLEN; \
            H_mask("H1", eYeg, store[ii].tau, TSLEN, mask, clen); \
            for (size_t kk = 0; kk < clen; kk++) store[ii].C_ct[kk] = cb[kk] ^ mask[kk]; \
            store[ii].clen = clen; store[ii].dev = ii; store[ii].valid_truth = 1; \
            o_nu(devs[ii].PID, devs[ii].P, devs[ii].R, store[ii].T, store[ii].E_pub, store[ii].C_ct, clen, store[ii].tau, store[ii].nu); \
            BN_mod_add(t, devs[ii].x, devs[ii].d, C.q, C.ctx); BN_mod_mul(t, t, store[ii].nu, C.q, C.ctx); \
            BN_mod_add(store[ii].S, a, t, C.q, C.ctx); \
        } \
    } while (0)

    /* 1. Verification latency vs n: Ours (MSM) and Ours (Sep.) */
    for (int mode = 0; mode < 2; mode++) {
        use_msm = (mode == 0) ? 1 : 0;
        const char *sname = use_msm ? "Ours (MSM)" : "Ours (Sep.)";
        for (int ni = 0; ni < n_ns; ni++) {
            int n = ns[ni];
            for (int r = 0; r < 20; r++) {
                GEN_OURS_REQS(n);
                double t0 = now_s();
                for (int i = 0; i < n; i++) assert(o_recover(qs[i], devs));
                if (n == 1) assert(o_verify_one(qs[0], devs));
                else assert(o_batch_check(qs, idx, n, devs));
                fprintf(f_lat, "%s,%s,%d,%d,%.6f\n", C.name, sname, n, r, (now_s() - t0) * 1e3);
            }
        }
    }

    /* 2. Response generation at n=128 */
    for (int r = 0; r < 20; r++) {
        GEN_OURS_REQS(MAXN);
        for (int i = 0; i < MAXN; i++) assert(o_recover(qs[i], devs));
        double t0 = now_s();
        for (int i = 0; i < MAXN; i++) o_response(qs[i], devs, 1);
        fprintf(f_resp, "%s,Ours,%d,%.6f\n", C.name, r, (now_s() - t0) * 1e3);
    }

    /* 3. Per-phase breakdown at n=64 and n=128 (20 runs each, us/req) */
    int pns[2] = {64, 128};
    for (int pi = 0; pi < 2; pi++) {
        int n = pns[pi];
        for (int r = 0; r < 20; r++) {
            GEN_OURS_REQS(n);
            double t0, dt;
            t0 = now_s();
            for (int i = 0; i < n; i++) {
                EC_POINT_mul(C.g, qs[i]->W, NULL, qs[i]->E_pub, o_skeg, C.ctx);
                H_mask("H1", qs[i]->W, qs[i]->tau, TSLEN, mask, qs[i]->clen);
                for (size_t k = 0; k < qs[i]->clen; k++) cb[k] = qs[i]->C_ct[k] ^ mask[k];
            }
            dt = (now_s() - t0) * 1e6 / n;
            fprintf(f_ph, "%s,%d,cred_recovery,%d,%.4f\n", C.name, n, r, dt);

            t0 = now_s();
            for (int i = 0; i < n; i++) {
                H("Lc", cb, qs[i]->clen, dg);
                (void)lcred_lookup(dg);
                const OursDev *D = &devs[qs[i]->dev];
                o_mu(D->PID, D->P, D->R, qs[i]->mu);
                o_nu(D->PID, D->P, D->R, qs[i]->T, qs[i]->E_pub, qs[i]->C_ct, qs[i]->clen, qs[i]->tau, qs[i]->nu);
            }
            dt = (now_s() - t0) * 1e6 / n;
            fprintf(f_ph, "%s,%d,lookup_hashes,%d,%.4f\n", C.name, n, r, dt);

            t0 = now_s();
            for (int i = 0; i < n; i++) assert(o_verify_one(qs[i], devs));
            dt = (now_s() - t0) * 1e6 / n;
            fprintf(f_ph, "%s,%d,verify_ind,%d,%.4f\n", C.name, n, r, dt);

            use_msm = 0;
            t0 = now_s();
            assert(o_batch_check(qs, idx, n, devs));
            dt = (now_s() - t0) * 1e6 / n;
            fprintf(f_ph, "%s,%d,verify_batch_sep,%d,%.4f\n", C.name, n, r, dt);

            use_msm = 1;
            t0 = now_s();
            assert(o_batch_check(qs, idx, n, devs));
            dt = (now_s() - t0) * 1e6 / n;
            fprintf(f_ph, "%s,%d,verify_batch_msm,%d,%.4f\n", C.name, n, r, dt);

            t0 = now_s();
            for (int i = 0; i < n; i++) o_response(qs[i], devs, 1);
            dt = (now_s() - t0) * 1e6 / n;
            fprintf(f_ph, "%s,%d,resp_cached,%d,%.4f\n", C.name, n, r, dt);

            t0 = now_s();
            for (int i = 0; i < n; i++) o_response(qs[i], devs, 0);
            dt = (now_s() - t0) * 1e6 / n;
            fprintf(f_ph, "%s,%d,resp_uncached,%d,%.4f\n", C.name, n, r, dt);
        }
    }

    /* 4. Invalid-request goodput under Uniform, Clustered, and Bursty/Oscillating */
    use_msm = 1;
    GEN_OURS_REQS(MAXN);
    for (int i = 0; i < MAXN; i++) assert(o_recover(qs[i], devs));
    double c_ind, c_b[MAXN + 1];
    double tcal = now_s(); for (int r = 0; r < 3; r++) for (int i = 0; i < 32; i++) o_verify_one(qs[i], devs); c_ind = (now_s() - tcal) / 96.0;
    for (int g = 1; g <= MAXN; g *= 2) { tcal = now_s(); for (int r = 0; r < 3; r++) o_batch_check(qs, idx, g, devs); c_b[g] = (now_s() - tcal) / 3.0; }

    const char *snames[3] = {"Ours (Ind.)", "Ours (MSM-Split)", "Ours (MSM-Adapt.)"};
    for (int pat = 0; pat < 2; pat++) {
        const char *pname = (pat == 0) ? "uniform" : "clustered";
        for (int ri = 0; ri < n_rhos; ri++) {
            double rho = rhos[ri];
            if (pat == 1 && rho == 0.0) continue;
            int best_g = pick_best_g(rho, c_ind, c_b);
            for (int tr = 0; tr < 30; tr++) {
                GEN_OURS_REQS(MAXN);
                int nbad = (int)lround(rho * MAXN);
                if (pat == 0) {
                    for (int k = 0; k < nbad; ) {
                        int j = rand() % MAXN;
                        if (store[j].valid_truth) { store[j].valid_truth = 0; BN_add_word(store[j].S, 1); k++; }
                    }
                } else {
                    int start = (nbad < MAXN) ? (rand() % (MAXN - nbad + 1)) : 0;
                    for (int k = 0; k < nbad; k++) { store[start + k].valid_truth = 0; BN_add_word(store[start + k].S, 1); }
                }
                double t0 = now_s(); for (int i = 0; i < MAXN; i++) assert(o_recover(qs[i], devs)); double trec = now_s() - t0;
                for (int st = 0; st < 3; st++) {
                    int acc[MAXN] = {0};
                    t0 = now_s();
                    if (st == 0) for (int i = 0; i < MAXN; i++) acc[i] = o_verify_one(qs[i], devs);
                    else if (st == 1) o_split(qs, idx, MAXN, devs, acc, 0);
                    else {
                        for (int s0 = 0; s0 < MAXN; s0 += best_g) {
                            int m = (MAXN - s0 < best_g) ? MAXN - s0 : best_g;
                            if (m == 1) { acc[s0] = o_verify_one(qs[s0], devs); continue; }
                            if (o_batch_check(qs, idx + s0, m, devs)) for (int j = 0; j < m; j++) acc[s0 + j] = 1;
                            else for (int j = 0; j < m; j++) acc[s0 + j] = o_verify_one(qs[s0 + j], devs);
                        }
                    }
                    double tver = now_s() - t0;
                    int good = 0;
                    for (int i = 0; i < MAXN; i++) { assert(acc[i] == store[i].valid_truth); if (acc[i]) good++; }
                    t0 = now_s(); for (int i = 0; i < MAXN; i++) if (acc[i]) o_response(qs[i], devs, 1); double tresp = now_s() - t0;
                    fprintf(f_inv, "%s,%s,%s,%.2f,%d,%d,%.3f\n", C.name, pname, snames[st], rho, tr,
                            st == 2 ? best_g : (st == 0 ? 1 : MAXN), good / (trec + tver + tresp));
                }
            }
        }
    }

    /* Pattern 3: Bursty / Oscillating stream (40 batches alternating 5 clean / 5 20%-burst) with live EWMA alpha=0.5 */
    double rho_hat = 0.0;
    for (int tr = 0; tr < 40; tr++) {
        double rho = ((tr / 5) % 2 == 0) ? 0.00 : 0.20;
        int best_g = pick_best_g(rho_hat, c_ind, c_b);
        GEN_OURS_REQS(MAXN);
        int nbad = (int)lround(rho * MAXN);
        for (int k = 0; k < nbad; ) {
            int j = rand() % MAXN;
            if (store[j].valid_truth) { store[j].valid_truth = 0; BN_add_word(store[j].S, 1); k++; }
        }
        double t0 = now_s(); for (int i = 0; i < MAXN; i++) assert(o_recover(qs[i], devs)); double trec = now_s() - t0;
        for (int st = 0; st < 3; st++) {
            int acc[MAXN] = {0};
            t0 = now_s();
            if (st == 0) for (int i = 0; i < MAXN; i++) acc[i] = o_verify_one(qs[i], devs);
            else if (st == 1) o_split(qs, idx, MAXN, devs, acc, 0);
            else {
                for (int s0 = 0; s0 < MAXN; s0 += best_g) {
                    int m = (MAXN - s0 < best_g) ? MAXN - s0 : best_g;
                    if (m == 1) { acc[s0] = o_verify_one(qs[s0], devs); continue; }
                    if (o_batch_check(qs, idx + s0, m, devs)) for (int j = 0; j < m; j++) acc[s0 + j] = 1;
                    else for (int j = 0; j < m; j++) acc[s0 + j] = o_verify_one(qs[s0 + j], devs);
                }
            }
            double tver = now_s() - t0;
            int good = 0;
            for (int i = 0; i < MAXN; i++) { assert(acc[i] == store[i].valid_truth); if (acc[i]) good++; }
            t0 = now_s(); for (int i = 0; i < MAXN; i++) if (acc[i]) o_response(qs[i], devs, 1); double tresp = now_s() - t0;
            fprintf(f_inv, "%s,oscillating,%s,%.2f,%d,%d,%.3f\n", C.name, snames[st], rho, tr,
                    st == 2 ? best_g : (st == 0 ? 1 : MAXN), good / (trec + tver + tresp));
        }
        double obs_rho = (double)nbad / MAXN;
        rho_hat = 0.5 * rho_hat + 0.5 * obs_rho;
    }
    #undef GEN_OURS_REQS

    for (int i = 0; i < MAXN; i++) {
        BN_free(devs[i].x); BN_free(devs[i].d); EC_POINT_free(devs[i].P); EC_POINT_free(devs[i].R); EC_POINT_free(devs[i].E_cache);
        EC_POINT_free(store[i].T); EC_POINT_free(store[i].E_pub); EC_POINT_free(store[i].W);
        BN_free(store[i].S); BN_free(store[i].nu); BN_free(store[i].mu);
    }
    BN_free(rk); BN_free(mu); BN_free(a); BN_free(e); BN_free(t); EC_POINT_free(eYeg);
    BN_free(o_s); BN_free(o_t); BN_free(o_skeg);
    EC_POINT_free(o_Pkgc); EC_POINT_free(o_Pra); EC_POINT_free(o_Peg); EC_POINT_free(o_Reg); EC_POINT_free(o_Yeg);
}

/* =========================================================================
 * PPT-CLAMA (Plain vs. Optimized: Montgomery batch inv + joint EC_POINTs_mul)
 * ========================================================================= */
typedef struct { unsigned char PID[PIDLEN + TSLEN]; BIGNUM *x, *d; EC_POINT *P, *R; } PptDev;
typedef struct { EC_POINT *T2; unsigned char M4[512]; size_t m4len; int dev, valid_truth; BIGNUM *S; } PptReq;

static void run_ppt_r2(FILE *f_lat, FILE *f_resp, FILE *f_inv,
                       const int *ns, int n_ns, const double *rhos, int n_rhos) {
    BIGNUM *s = BN_new(), *t_ra = BN_new(), *x_b = BN_new(), *r_b = BN_new(), *d_b = BN_new(), *sk_b = BN_new(), *inv_b = BN_new(), *h_b = BN_new();
    EC_POINT *P_pub = EC_POINT_new(C.g), *T_pub = EC_POINT_new(C.g), *P_b = EC_POINT_new(C.g), *R_b = EC_POINT_new(C.g), *Y_b = EC_POINT_new(C.g);
    unsigned char PID_b[PIDLEN + TSLEN], buf[1024]; unsigned char *p;
    RAND_bytes(PID_b, sizeof PID_b); rand_scalar(s); rand_scalar(t_ra); rand_scalar(x_b); rand_scalar(r_b);
    EC_POINT_mul(C.g, P_pub, s, NULL, NULL, C.ctx); EC_POINT_mul(C.g, T_pub, t_ra, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, P_b, x_b, NULL, NULL, C.ctx); EC_POINT_mul(C.g, R_b, r_b, NULL, NULL, C.ctx);
    p = buf; memcpy(p, PID_b, sizeof PID_b); p += sizeof PID_b; p += pt2buf(P_b, p); p += pt2buf(R_b, p); Hq("PPT_H4", buf, p - buf, h_b);
    BN_mod_mul(d_b, s, h_b, C.q, C.ctx); BN_mod_add(d_b, d_b, r_b, C.q, C.ctx);
    BN_mod_add(sk_b, x_b, d_b, C.q, C.ctx); BN_mod_inverse(inv_b, sk_b, C.q, C.ctx);
    EC_POINT_mul(C.g, Y_b, sk_b, NULL, NULL, C.ctx);
    size_t qlen = BN_num_bytes(C.q);

    PptDev devs[MAXN]; PptReq reqs[MAXN];
    for (int i = 0; i < MAXN; i++) {
        devs[i].x = BN_new(); devs[i].d = BN_new(); devs[i].P = EC_POINT_new(C.g); devs[i].R = EC_POINT_new(C.g);
        RAND_bytes(devs[i].PID, sizeof devs[i].PID); rand_scalar(devs[i].x); rand_scalar(r_b);
        EC_POINT_mul(C.g, devs[i].P, devs[i].x, NULL, NULL, C.ctx); EC_POINT_mul(C.g, devs[i].R, r_b, NULL, NULL, C.ctx);
        p = buf; memcpy(p, devs[i].PID, sizeof devs[i].PID); p += sizeof devs[i].PID; p += pt2buf(devs[i].P, p); p += pt2buf(devs[i].R, p);
        Hq("PPT_H4", buf, p - buf, h_b); BN_mod_mul(devs[i].d, s, h_b, C.q, C.ctx); BN_mod_add(devs[i].d, devs[i].d, r_b, C.q, C.ctx);
        reqs[i].T2 = EC_POINT_new(C.g); reqs[i].S = BN_new();
    }

    size_t paylen = qlen + (PIDLEN + TSLEN) + 2*C.ptlen + TSLEN;
    BIGNUM *a = BN_new(), *alpha = BN_new(), *inv_a = BN_new(), *h5 = BN_new(), *h6 = BN_new(), *ha = BN_new();
    BIGNUM *inv_h5 = BN_new(), *sdiv = BN_new(), *b = BN_new(), *beta = BN_new(), *t = BN_new(), *neg_sdiv = BN_new();
    EC_POINT *T1 = EC_POINT_new(C.g), *L = EC_POINT_new(C.g), *R = EC_POINT_new(C.g), *tmp = EC_POINT_new(C.g), *T3 = EC_POINT_new(C.g), *T4 = EC_POINT_new(C.g);

    EC_POINT *T1_arr[MAXN];
    BIGNUM *sr_arr[MAXN], *h5_arr[MAXN], *h6_arr[MAXN], *ha_arr[MAXN], *invh5_arr[MAXN];
    for (int i = 0; i < MAXN; i++) {
        T1_arr[i] = EC_POINT_new(C.g);
        sr_arr[i] = BN_new(); h5_arr[i] = BN_new(); h6_arr[i] = BN_new(); ha_arr[i] = BN_new(); invh5_arr[i] = BN_new();
    }

    #define GEN_PPT_REQS(NCOUNT) do { \
        for (int ii = 0; ii < (NCOUNT); ii++) { \
            do { rand_scalar(a); BN_mod_add(alpha, a, devs[ii].x, C.q, C.ctx); } while (BN_is_zero(alpha)); \
            EC_POINT_mul(C.g, T1, alpha, NULL, NULL, C.ctx); EC_POINT_mul(C.g, reqs[ii].T2, NULL, Y_b, alpha, C.ctx); \
            unsigned char tau[TSLEN], pay[512], mask[512]; RAND_bytes(tau, TSLEN); \
            p = buf; memcpy(p, devs[ii].PID, sizeof devs[ii].PID); p += sizeof devs[ii].PID; memcpy(p, PID_b, sizeof PID_b); p += sizeof PID_b; \
            p += pt2buf(T1, p); p += pt2buf(reqs[ii].T2, p); p += pt2buf(devs[ii].P, p); p += pt2buf(devs[ii].R, p); \
            p += pt2buf(P_b, p); p += pt2buf(R_b, p); p += pt2buf(P_pub, p); memcpy(p, tau, TSLEN); p += TSLEN; \
            Hq("PPT_H5", buf, p - buf, h5); \
            p = buf; p += pt2buf(T1, p); p += pt2buf(reqs[ii].T2, p); p += BN_bn2binpad(h5, p, qlen); Hq("PPT_H6", buf, p - buf, h6); \
            BN_mod_mul(t, devs[ii].x, h6, C.q, C.ctx); BN_mod_add(t, t, devs[ii].d, C.q, C.ctx); \
            BN_mod_mul(t, t, h5, C.q, C.ctx); BN_mod_inverse(inv_a, alpha, C.q, C.ctx); BN_mod_mul(reqs[ii].S, t, inv_a, C.q, C.ctx); \
            reqs[ii].dev = ii; reqs[ii].valid_truth = 1; \
            p = pay; p += BN_bn2binpad(reqs[ii].S, p, qlen); memcpy(p, devs[ii].PID, sizeof devs[ii].PID); p += sizeof devs[ii].PID; \
            p += pt2buf(devs[ii].P, p); p += pt2buf(devs[ii].R, p); memcpy(p, tau, TSLEN); p += TSLEN; \
            H_mask("PPT_H2", T1, NULL, 0, mask, paylen); \
            for (size_t kk = 0; kk < paylen; kk++) reqs[ii].M4[kk] = pay[kk] ^ mask[kk]; \
            reqs[ii].m4len = paylen; \
        } \
    } while (0)

    /* 1a. PPT-CLAMA (Plain) verification latency vs n */
    for (int ni = 0; ni < n_ns; ni++) {
        int n = ns[ni];
        for (int tr = 0; tr < 20; tr++) {
            GEN_PPT_REQS(n);
            double t0 = now_s();
            for (int i = 0; i < n; i++) {
                EC_POINT_mul(C.g, T1, NULL, reqs[i].T2, inv_b, C.ctx);
                unsigned char pay[512], mask[512]; H_mask("PPT_H2", T1, NULL, 0, mask, reqs[i].m4len);
                for (size_t k = 0; k < reqs[i].m4len; k++) pay[k] = reqs[i].M4[k] ^ mask[k];
                BN_bin2bn(pay, qlen, sr_arr[0]);
                const unsigned char *pida = pay + qlen, *taua = pay + qlen + (PIDLEN + TSLEN) + 2*C.ptlen;
                const PptDev *D = &devs[reqs[i].dev];
                p = buf; memcpy(p, pida, sizeof D->PID); p += sizeof D->PID; memcpy(p, PID_b, sizeof PID_b); p += sizeof PID_b;
                p += pt2buf(T1, p); p += pt2buf(reqs[i].T2, p); p += pt2buf(D->P, p); p += pt2buf(D->R, p);
                p += pt2buf(P_b, p); p += pt2buf(R_b, p); p += pt2buf(P_pub, p); memcpy(p, taua, TSLEN); p += TSLEN;
                Hq("PPT_H5", buf, p - buf, h5);
                p = buf; p += pt2buf(T1, p); p += pt2buf(reqs[i].T2, p); p += BN_bn2binpad(h5, p, qlen); Hq("PPT_H6", buf, p - buf, h6);
                p = buf; memcpy(p, pida, sizeof D->PID); p += sizeof D->PID; p += pt2buf(D->P, p); p += pt2buf(D->R, p); Hq("PPT_H4", buf, p - buf, ha);
                BN_mod_inverse(inv_h5, h5, C.q, C.ctx); BN_mod_mul(sdiv, sr_arr[0], inv_h5, C.q, C.ctx);
                EC_POINT_mul(C.g, L, NULL, T1, sdiv, C.ctx);
                EC_POINT_mul(C.g, R, NULL, D->P, h6, C.ctx); EC_POINT_add(C.g, R, R, D->R, C.ctx);
                EC_POINT_mul(C.g, tmp, NULL, P_pub, ha, C.ctx); EC_POINT_add(C.g, R, R, tmp, C.ctx);
                assert(EC_POINT_cmp(C.g, L, R, C.ctx) == 0);
            }
            fprintf(f_lat, "%s,PPT-CLAMA (Plain),%d,%d,%.6f\n", C.name, n, tr, (now_s() - t0) * 1e3);
        }
    }

    /* 1b. PPT-CLAMA (Opt.): Montgomery batched inversion + joint EC_POINTs_mul per request */
    for (int ni = 0; ni < n_ns; ni++) {
        int n = ns[ni];
        for (int tr = 0; tr < 20; tr++) {
            GEN_PPT_REQS(n);
            double t0 = now_s();
            for (int i = 0; i < n; i++) {
                EC_POINT_mul(C.g, T1_arr[i], NULL, reqs[i].T2, inv_b, C.ctx);
                unsigned char pay[512], mask[512]; H_mask("PPT_H2", T1_arr[i], NULL, 0, mask, reqs[i].m4len);
                for (size_t k = 0; k < reqs[i].m4len; k++) pay[k] = reqs[i].M4[k] ^ mask[k];
                BN_bin2bn(pay, qlen, sr_arr[i]);
                const unsigned char *pida = pay + qlen, *taua = pay + qlen + (PIDLEN + TSLEN) + 2*C.ptlen;
                const PptDev *D = &devs[reqs[i].dev];
                p = buf; memcpy(p, pida, sizeof D->PID); p += sizeof D->PID; memcpy(p, PID_b, sizeof PID_b); p += sizeof PID_b;
                p += pt2buf(T1_arr[i], p); p += pt2buf(reqs[i].T2, p); p += pt2buf(D->P, p); p += pt2buf(D->R, p);
                p += pt2buf(P_b, p); p += pt2buf(R_b, p); p += pt2buf(P_pub, p); memcpy(p, taua, TSLEN); p += TSLEN;
                Hq("PPT_H5", buf, p - buf, h5_arr[i]);
                p = buf; p += pt2buf(T1_arr[i], p); p += pt2buf(reqs[i].T2, p); p += BN_bn2binpad(h5_arr[i], p, qlen); Hq("PPT_H6", buf, p - buf, h6_arr[i]);
                p = buf; memcpy(p, pida, sizeof D->PID); p += sizeof D->PID; p += pt2buf(D->P, p); p += pt2buf(D->R, p); Hq("PPT_H4", buf, p - buf, ha_arr[i]);
            }
            batch_mod_inverse(h5_arr, invh5_arr, n);
            for (int i = 0; i < n; i++) {
                const PptDev *D = &devs[reqs[i].dev];
                BN_mod_mul(sdiv, sr_arr[i], invh5_arr[i], C.q, C.ctx);
                BN_sub(neg_sdiv, C.q, sdiv);
                const EC_POINT *pts[3] = {T1_arr[i], D->P, P_pub};
                const BIGNUM *scs[3] = {neg_sdiv, h6_arr[i], ha_arr[i]};
                EC_POINTs_mul(C.g, R, NULL, 3, pts, scs, C.ctx);
                EC_POINT_add(C.g, R, R, D->R, C.ctx);
                assert(EC_POINT_is_at_infinity(C.g, R));
            }
            fprintf(f_lat, "%s,PPT-CLAMA (Opt.),%d,%d,%.6f\n", C.name, n, tr, (now_s() - t0) * 1e3);
        }
    }

    /* 2. Response at n=128 */
    GEN_PPT_REQS(MAXN);
    for (int tr = 0; tr < 20; tr++) {
        double t0 = now_s();
        for (int i = 0; i < MAXN; i++) {
            rand_scalar(b); BN_mod_add(beta, b, x_b, C.q, C.ctx);
            EC_POINT_mul(C.g, T3, NULL, T1, beta, C.ctx); EC_POINT_mul(C.g, T4, NULL, devs[i].P, beta, C.ctx);
            unsigned char key[32], m5[32];
            p = buf; p += pt2buf(T3, p); p += BN_bn2binpad(h5, p, qlen); H("PPT_H7", buf, p - buf, key);
            p = buf; memcpy(p, key, 32); p += 32; p += pt2buf(T4, p); H("PPT_H1", buf, p - buf, m5);
        }
        fprintf(f_resp, "%s,PPT-CLAMA,%d,%.6f\n", C.name, tr, (now_s() - t0) * 1e3);
    }

    /* 3. Invalid-request goodput for PPT-CLAMA (Opt.) under Uniform and Clustered */
    for (int pat = 0; pat < 2; pat++) {
        const char *pname = (pat == 0) ? "uniform" : "clustered";
        for (int ri = 0; ri < n_rhos; ri++) {
            double rho = rhos[ri];
            if (pat == 1 && rho == 0.0) continue;
            for (int tr = 0; tr < 30; tr++) {
                GEN_PPT_REQS(MAXN);
                int nbad = (int)lround(rho * MAXN);
                if (pat == 0) {
                    for (int k = 0; k < nbad; ) { int j = rand() % MAXN; if (reqs[j].valid_truth) { reqs[j].valid_truth = 0; reqs[j].M4[qlen - 1] ^= 0x01; k++; } }
                } else {
                    int start = (nbad < MAXN) ? (rand() % (MAXN - nbad + 1)) : 0;
                    for (int k = 0; k < nbad; k++) { reqs[start + k].valid_truth = 0; reqs[start + k].M4[qlen - 1] ^= 0x01; }
                }
                double t0 = now_s(); int good = 0;
                for (int i = 0; i < MAXN; i++) {
                    EC_POINT_mul(C.g, T1_arr[i], NULL, reqs[i].T2, inv_b, C.ctx);
                    unsigned char pay[512], mask[512]; H_mask("PPT_H2", T1_arr[i], NULL, 0, mask, reqs[i].m4len);
                    for (size_t k = 0; k < reqs[i].m4len; k++) pay[k] = reqs[i].M4[k] ^ mask[k];
                    BN_bin2bn(pay, qlen, sr_arr[i]);
                    const unsigned char *pida = pay + qlen, *taua = pay + qlen + (PIDLEN + TSLEN) + 2*C.ptlen;
                    const PptDev *D = &devs[reqs[i].dev];
                    p = buf; memcpy(p, pida, sizeof D->PID); p += sizeof D->PID; memcpy(p, PID_b, sizeof PID_b); p += sizeof PID_b;
                    p += pt2buf(T1_arr[i], p); p += pt2buf(reqs[i].T2, p); p += pt2buf(D->P, p); p += pt2buf(D->R, p);
                    p += pt2buf(P_b, p); p += pt2buf(R_b, p); p += pt2buf(P_pub, p); memcpy(p, taua, TSLEN); p += TSLEN;
                    Hq("PPT_H5", buf, p - buf, h5_arr[i]);
                    p = buf; p += pt2buf(T1_arr[i], p); p += pt2buf(reqs[i].T2, p); p += BN_bn2binpad(h5_arr[i], p, qlen); Hq("PPT_H6", buf, p - buf, h6_arr[i]);
                    p = buf; memcpy(p, pida, sizeof D->PID); p += sizeof D->PID; p += pt2buf(D->P, p); p += pt2buf(D->R, p); Hq("PPT_H4", buf, p - buf, ha_arr[i]);
                }
                batch_mod_inverse(h5_arr, invh5_arr, MAXN);
                for (int i = 0; i < MAXN; i++) {
                    const PptDev *D = &devs[reqs[i].dev];
                    BN_mod_mul(sdiv, sr_arr[i], invh5_arr[i], C.q, C.ctx);
                    BN_sub(neg_sdiv, C.q, sdiv);
                    const EC_POINT *pts[3] = {T1_arr[i], D->P, P_pub};
                    const BIGNUM *scs[3] = {neg_sdiv, h6_arr[i], ha_arr[i]};
                    EC_POINTs_mul(C.g, R, NULL, 3, pts, scs, C.ctx);
                    EC_POINT_add(C.g, R, R, D->R, C.ctx);
                    int ok = EC_POINT_is_at_infinity(C.g, R);
                    assert(ok == reqs[i].valid_truth);
                    if (ok) {
                        good++;
                        rand_scalar(b); BN_mod_add(beta, b, x_b, C.q, C.ctx);
                        EC_POINT_mul(C.g, T3, NULL, T1_arr[i], beta, C.ctx); EC_POINT_mul(C.g, T4, NULL, D->P, beta, C.ctx);
                        unsigned char key[32], m5[32];
                        p = buf; p += pt2buf(T3, p); p += BN_bn2binpad(h5_arr[i], p, qlen); H("PPT_H7", buf, p - buf, key);
                        p = buf; memcpy(p, key, 32); p += 32; p += pt2buf(T4, p); H("PPT_H1", buf, p - buf, m5);
                    }
                }
                fprintf(f_inv, "%s,%s,PPT-CLAMA (Opt.),%.2f,%d,1,%.3f\n", C.name, pname, rho, tr, good / (now_s() - t0));
            }
        }
    }

    /* Pattern 3: Bursty / Oscillating stream (40 batches alternating 5 clean / 5 20%-burst) */
    for (int tr = 0; tr < 40; tr++) {
        double rho = ((tr / 5) % 2 == 0) ? 0.00 : 0.20;
        GEN_PPT_REQS(MAXN);
        int nbad = (int)lround(rho * MAXN);
        for (int k = 0; k < nbad; ) {
            int j = rand() % MAXN;
            if (reqs[j].valid_truth) { reqs[j].valid_truth = 0; reqs[j].M4[qlen - 1] ^= 0x01; k++; }
        }
        double t0 = now_s(); int good = 0;
        for (int i = 0; i < MAXN; i++) {
            EC_POINT_mul(C.g, T1_arr[i], NULL, reqs[i].T2, inv_b, C.ctx);
            unsigned char pay[512], mask[512]; H_mask("PPT_H2", T1_arr[i], NULL, 0, mask, reqs[i].m4len);
            for (size_t k = 0; k < reqs[i].m4len; k++) pay[k] = reqs[i].M4[k] ^ mask[k];
            BN_bin2bn(pay, qlen, sr_arr[i]);
            const unsigned char *pida = pay + qlen, *taua = pay + qlen + (PIDLEN + TSLEN) + 2*C.ptlen;
            const PptDev *D = &devs[reqs[i].dev];
            p = buf; memcpy(p, pida, sizeof D->PID); p += sizeof D->PID; memcpy(p, PID_b, sizeof PID_b); p += sizeof PID_b;
            p += pt2buf(T1_arr[i], p); p += pt2buf(reqs[i].T2, p); p += pt2buf(D->P, p); p += pt2buf(D->R, p);
            p += pt2buf(P_b, p); p += pt2buf(R_b, p); p += pt2buf(P_pub, p); memcpy(p, taua, TSLEN); p += TSLEN;
            Hq("PPT_H5", buf, p - buf, h5_arr[i]);
            p = buf; p += pt2buf(T1_arr[i], p); p += pt2buf(reqs[i].T2, p); p += BN_bn2binpad(h5_arr[i], p, qlen); Hq("PPT_H6", buf, p - buf, h6_arr[i]);
            p = buf; memcpy(p, pida, sizeof D->PID); p += sizeof D->PID; p += pt2buf(D->P, p); p += pt2buf(D->R, p); Hq("PPT_H4", buf, p - buf, ha_arr[i]);
        }
        batch_mod_inverse(h5_arr, invh5_arr, MAXN);
        for (int i = 0; i < MAXN; i++) {
            const PptDev *D = &devs[reqs[i].dev];
            BN_mod_mul(sdiv, sr_arr[i], invh5_arr[i], C.q, C.ctx);
            BN_sub(neg_sdiv, C.q, sdiv);
            const EC_POINT *pts[3] = {T1_arr[i], D->P, P_pub};
            const BIGNUM *scs[3] = {neg_sdiv, h6_arr[i], ha_arr[i]};
            EC_POINTs_mul(C.g, R, NULL, 3, pts, scs, C.ctx);
            EC_POINT_add(C.g, R, R, D->R, C.ctx);
            int ok = EC_POINT_is_at_infinity(C.g, R);
            assert(ok == reqs[i].valid_truth);
            if (ok) {
                good++;
                rand_scalar(b); BN_mod_add(beta, b, x_b, C.q, C.ctx);
                EC_POINT_mul(C.g, T3, NULL, T1_arr[i], beta, C.ctx); EC_POINT_mul(C.g, T4, NULL, D->P, beta, C.ctx);
                unsigned char key[32], m5[32];
                p = buf; p += pt2buf(T3, p); p += BN_bn2binpad(h5_arr[i], p, qlen); H("PPT_H7", buf, p - buf, key);
                p = buf; memcpy(p, key, 32); p += 32; p += pt2buf(T4, p); H("PPT_H1", buf, p - buf, m5);
            }
        }
        fprintf(f_inv, "%s,oscillating,PPT-CLAMA (Opt.),%.2f,%d,1,%.3f\n", C.name, rho, tr, good / (now_s() - t0));
    }
    #undef GEN_PPT_REQS

    for (int i = 0; i < MAXN; i++) {
        BN_free(devs[i].x); BN_free(devs[i].d); EC_POINT_free(devs[i].P); EC_POINT_free(devs[i].R);
        EC_POINT_free(reqs[i].T2); BN_free(reqs[i].S);
        EC_POINT_free(T1_arr[i]); BN_free(sr_arr[i]); BN_free(h5_arr[i]); BN_free(h6_arr[i]); BN_free(ha_arr[i]); BN_free(invh5_arr[i]);
    }
    BN_free(s); BN_free(t_ra); BN_free(x_b); BN_free(r_b); BN_free(d_b); BN_free(sk_b); BN_free(inv_b); BN_free(h_b);
    BN_free(a); BN_free(alpha); BN_free(inv_a); BN_free(h5); BN_free(h6); BN_free(ha); BN_free(inv_h5); BN_free(sdiv); BN_free(b); BN_free(beta); BN_free(t); BN_free(neg_sdiv);
    EC_POINT_free(P_pub); EC_POINT_free(T_pub); EC_POINT_free(P_b); EC_POINT_free(R_b); EC_POINT_free(Y_b);
    EC_POINT_free(T1); EC_POINT_free(L); EC_POINT_free(R); EC_POINT_free(tmp); EC_POINT_free(T3); EC_POINT_free(T4);
}

int main(void) {
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    srand(12345);
    FILE *f_lat  = fopen("r2_fair_verif_raw.csv", "w");
    FILE *f_resp = fopen("r2_fair_resp_raw.csv", "w");
    FILE *f_ph   = fopen("r2_phases_raw.csv", "w");
    FILE *f_inv  = fopen("r2_invalid_patterns_raw.csv", "w");
    assert(f_lat && f_resp && f_ph && f_inv);
    fprintf(f_lat,  "curve,scheme,n,run,gw_verif_ms\n");
    fprintf(f_resp, "curve,scheme,run,gw_resp_n128_ms\n");
    fprintf(f_ph,   "curve,n,phase,run,us_per_req\n");
    fprintf(f_inv,  "curve,pattern,scheme_strategy,rho,trial,g,e2e_goodput_rps\n");

    int nids[3] = {NID_secp160r1, NID_secp224r1, NID_X9_62_prime256v1};
    const char *names[3] = {"secp160r1", "secp224r1", "secp256r1"};
    int secs[3] = {80, 112, 128};
    int ns[8] = {1, 2, 4, 8, 16, 32, 64, 128};
    double rhos[5] = {0.0, 0.05, 0.10, 0.15, 0.20};

    lcred_init(1000000);
    for (int c = 0; c < 3; c++) {
        printf("=== R2 Running %s (%d-bit) ===\n", names[c], secs[c]); fflush(stdout);
        C.nid = nids[c]; C.name = names[c]; C.sec = secs[c];
        C.g = EC_GROUP_new_by_curve_name(C.nid); C.ctx = BN_CTX_new(); C.q = BN_new();
        EC_GROUP_get_order(C.g, C.q, C.ctx); EC_GROUP_precompute_mult(C.g, C.ctx);
        C.ptlen = EC_POINT_point2oct(C.g, EC_GROUP_get0_generator(C.g), POINT_CONVERSION_UNCOMPRESSED, NULL, 0, C.ctx);

        run_ours_r2(f_lat, f_resp, f_ph, f_inv, ns, 8, rhos, 5);
        printf("  Ours R2 done\n"); fflush(stdout);
        run_ppt_r2(f_lat, f_resp, f_inv, ns, 8, rhos, 5);
        printf("  PPT-CLAMA R2 done\n"); fflush(stdout);

        BN_free(C.q); BN_CTX_free(C.ctx); EC_GROUP_free(C.g);
        fflush(f_lat); fflush(f_resp); fflush(f_ph); fflush(f_inv);
    }
    free(Lcred);
    fclose(f_lat); fclose(f_resp); fclose(f_ph); fclose(f_inv);
    printf("All R2 experiments complete.\n");
    return 0;
}

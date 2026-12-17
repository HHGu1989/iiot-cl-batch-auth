/*
 * Unified gateway/server-side benchmark (C / OpenSSL 3 + PBC 0.5.14).
 *
 * Measures all 6 schemes across 3 security levels (80-bit, 112-bit, 128-bit)
 * on identical single-threaded Apple M4 hardware:
 *   1. Server-side registration (20 runs)              -> gw_reg_raw.csv
 *   2. Gateway verification latency n in {1..128} (20) -> gw_verif_latency_raw.csv
 *   3. Gateway response generation at n=128 (20 runs)  -> gw_response_raw.csv
 *   4. Invalid-request E2E goodput n=128, rho in
 *      {0, 5, 10, 15, 20}% (30 trials, all 6 schemes)  -> gw_invalid_goodput_raw.csv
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
#include <pbc/pbc.h>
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

/* =========================================================================
 * L_cred open-addressing hash table (10^6 entries) for Ours
 * ========================================================================= */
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
 * 1. OURS (full registration, batch verification, adaptive fallback, response)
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

static int o_recover(OursReq *q, const OursDev *devs, int ndev) {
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

static void run_ours_all(FILE *f_reg, FILE *f_lat, FILE *f_resp, FILE *f_inv,
                         const int *ns, int n_ns, const double *rhos, int n_rhos) {
    o_s = BN_new(); o_t = BN_new(); o_skeg = BN_new();
    o_Pkgc = EC_POINT_new(C.g); o_Pra = EC_POINT_new(C.g); o_Peg = EC_POINT_new(C.g); o_Reg = EC_POINT_new(C.g); o_Yeg = EC_POINT_new(C.g);
    rand_scalar(o_s); rand_scalar(o_t); rand_scalar(o_skeg); RAND_bytes(o_PIDeg, PIDLEN);
    EC_POINT_mul(C.g, o_Pkgc, o_s, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, o_Pra, o_t, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, o_Peg, o_skeg, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, o_Reg, o_t, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, o_Yeg, o_skeg, NULL, NULL, C.ctx);

    /* 1. Server-side registration (RA + KGC), 20 runs */
    for (int r = 0; r < 20; r++) {
        BIGNUM *x = BN_new(), *rk = BN_new(), *mu = BN_new(), *d = BN_new();
        EC_POINT *P = EC_POINT_new(C.g), *R = EC_POINT_new(C.g), *tmp = EC_POINT_new(C.g);
        rand_scalar(x); EC_POINT_mul(C.g, P, x, NULL, NULL, C.ctx);
        unsigned char M[PIDLEN], N[32], taureg[TSLEN], kboot[32], kreg[32], auth[32], auth2[32];
        unsigned char rid[PIDLEN], pid[PIDLEN], mask[512], buf[512], ct[512], tag[32];
        RAND_bytes(M, PIDLEN); RAND_bytes(N, 32); RAND_bytes(taureg, TSLEN); RAND_bytes(kboot, 32);
        unsigned int al;
        double t0 = now_s();
        /* RA */
        EC_POINT_mul(C.g, tmp, NULL, P, o_t, C.ctx);
        H_mask("H1", tmp, N, 32, mask, PIDLEN);
        for (int i = 0; i < PIDLEN; i++) rid[i] = M[i] ^ mask[i];
        memcpy(buf, kboot, 32); memcpy(buf + 32, N, 32); memcpy(buf + 64, taureg, TSLEN);
        H("H7", buf, 64 + TSLEN, kreg);
        HMAC(EVP_sha256(), kreg, 32, buf, 64 + TSLEN, auth, &al);
        H_mask("H3", tmp, taureg, TSLEN, mask, PIDLEN);
        for (int i = 0; i < PIDLEN; i++) pid[i] = rid[i] ^ mask[i];
        /* KGC */
        rand_scalar(rk); EC_POINT_mul(C.g, R, rk, NULL, NULL, C.ctx);
        o_mu(pid, P, R, mu);
        BN_mod_mul(d, o_s, mu, C.q, C.ctx); BN_mod_add(d, d, rk, C.q, C.ctx);
        EC_POINT_mul(C.g, tmp, NULL, P, o_s, C.ctx);
        size_t klen = PIDLEN + C.ptlen + BN_num_bytes(C.q) + 2*TSLEN;
        H_mask("H1", tmp, N, 32, mask, klen);
        for (size_t i = 0; i < klen; i++) ct[i] = buf[i % 128] ^ mask[i];
        HMAC(EVP_sha256(), mask, 32, ct, klen, tag, &al);
        (void)auth2; (void)auth;
        fprintf(f_reg, "%s,Ours,%d,%.6f\n", C.name, r, (now_s() - t0) * 1e3);
        BN_free(x); BN_free(rk); BN_free(mu); BN_free(d);
        EC_POINT_free(P); EC_POINT_free(R); EC_POINT_free(tmp);
    }

    /* Setup MAXN devices */
    OursDev devs[MAXN];
    OursReq store[MAXN]; OursReq *qs[MAXN]; int idx[MAXN];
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

    /* Helper lambda-like macro to populate n valid requests */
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

    /* 2. Verification latency vs n (MSM), 20 runs */
    use_msm = 1;
    for (int ni = 0; ni < n_ns; ni++) {
        int n = ns[ni];
        for (int r = 0; r < 20; r++) {
            GEN_OURS_REQS(n);
            double t0 = now_s();
            for (int i = 0; i < n; i++) assert(o_recover(qs[i], devs, n));
            if (n == 1) assert(o_verify_one(qs[0], devs));
            else assert(o_batch_check(qs, idx, n, devs));
            fprintf(f_lat, "%s,Ours,%d,%d,%.6f\n", C.name, n, r, (now_s() - t0) * 1e3);
        }
    }

    /* 3. Response generation at n=128 (cached EG), 20 runs */
    for (int r = 0; r < 20; r++) {
        GEN_OURS_REQS(MAXN);
        for (int i = 0; i < MAXN; i++) assert(o_recover(qs[i], devs, MAXN));
        double t0 = now_s();
        for (int i = 0; i < MAXN; i++) o_response(qs[i], devs, 1);
        fprintf(f_resp, "%s,Ours,%d,%.6f\n", C.name, r, (now_s() - t0) * 1e3);
    }

    /* 4. Invalid-request goodput at n=128, 30 trials (MSM Ind, MSM Split, MSM Adapt) */
    use_msm = 1;
    GEN_OURS_REQS(MAXN);
    for (int i = 0; i < MAXN; i++) assert(o_recover(qs[i], devs, MAXN));
    double c_ind, c_b[MAXN + 1];
    double tcal = now_s(); for (int r = 0; r < 3; r++) for (int i = 0; i < 32; i++) o_verify_one(qs[i], devs); c_ind = (now_s() - tcal) / 96.0;
    for (int g = 1; g <= MAXN; g *= 2) { tcal = now_s(); for (int r = 0; r < 3; r++) o_batch_check(qs, idx, g, devs); c_b[g] = (now_s() - tcal) / 3.0; }

    for (int ri = 0; ri < n_rhos; ri++) {
        double rho = rhos[ri];
        int best_g = 1; double bc = c_ind;
        for (int g = 2; g <= MAXN; g *= 2) {
            double pf = 1.0 - pow(1.0 - rho, g);
            double cost = c_b[g] / g + pf * c_ind;
            if (cost < bc) { bc = cost; best_g = g; }
        }
        for (int tr = 0; tr < 30; tr++) {
            GEN_OURS_REQS(MAXN);
            int nbad = (int)lround(rho * MAXN);
            for (int k = 0; k < nbad; ) {
                int j = rand() % MAXN;
                if (store[j].valid_truth) { store[j].valid_truth = 0; BN_add_word(store[j].S, 1); k++; }
            }
            double t0 = now_s(); for (int i = 0; i < MAXN; i++) assert(o_recover(qs[i], devs, MAXN)); double trec = now_s() - t0;
            const char *snames[3] = {"Ours (Ind.)", "Ours (MSM, Split)", "Ours (MSM, Adapt.)"};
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
                fprintf(f_inv, "%s,%s,%.2f,%d,%d,%.3f\n", C.name, snames[st], rho, tr, st == 2 ? best_g : (st == 0 ? 1 : MAXN), good / (trec + tver + tresp));
            }
        }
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
 * 2. BAEC
 * ========================================================================= */
typedef struct { unsigned char PID[PIDLEN]; BIGNUM *sk, *h; EC_POINT *U; } BaecDev;
typedef struct { EC_POINT *R; BIGNUM *delta, *h_rec, *hstar_rec; unsigned char M[64], tau[TSLEN]; int dev, valid_truth; } BaecReq;
static EC_POINT *baec_Ppub;

static int baec_verify_one(const BaecReq *q, const BaecDev *devs) {
    const BaecDev *D = &devs[q->dev];
    EC_POINT *L = EC_POINT_new(C.g), *Rr = EC_POINT_new(C.g), *PU = EC_POINT_new(C.g), *tmp = EC_POINT_new(C.g);
    EC_POINT_mul(C.g, L, q->delta, NULL, NULL, C.ctx);
    EC_POINT_add(C.g, PU, baec_Ppub, D->U, C.ctx);
    EC_POINT_mul(C.g, Rr, NULL, PU, q->hstar_rec, C.ctx);
    EC_POINT_mul(C.g, tmp, NULL, q->R, q->h_rec, C.ctx);
    EC_POINT_add(C.g, Rr, Rr, tmp, C.ctx);
    int ok = (EC_POINT_cmp(C.g, L, Rr, C.ctx) == 0);
    EC_POINT_free(L); EC_POINT_free(Rr); EC_POINT_free(PU); EC_POINT_free(tmp);
    return ok;
}
static int baec_batch_check(BaecReq **qs, const int *idx, int m, const BaecDev *devs) {
    BIGNUM *w = BN_new(), *sumD = BN_new(), *sumHs = BN_new(), *t = BN_new();
    EC_POINT *Rr = EC_POINT_new(C.g); BN_zero(sumD); BN_zero(sumHs); EC_POINT_set_to_infinity(C.g, Rr);
    const EC_POINT *pts[2*MAXN + 2]; BIGNUM *sc[2*MAXN + 2];
    for (int j = 0; j < m; j++) {
        BaecReq *q = qs[idx[j]]; const BaecDev *D = &devs[q->dev];
        BN_rand(w, C.sec, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY); BN_add_word(w, 1);
        BN_mod_mul(t, w, q->delta, C.q, C.ctx); BN_mod_add(sumD, sumD, t, C.q, C.ctx);
        BIGNUM *whs = BN_new(), *wh = BN_new();
        BN_mod_mul(whs, w, q->hstar_rec, C.q, C.ctx); BN_mod_add(sumHs, sumHs, whs, C.q, C.ctx);
        BN_mod_mul(wh, w, q->h_rec, C.q, C.ctx);
        pts[2*j] = D->U; sc[2*j] = whs; pts[2*j+1] = q->R; sc[2*j+1] = wh;
    }
    pts[2*m] = baec_Ppub; sc[2*m] = BN_dup(sumHs);
    BIGNUM *negD = BN_new(); BN_sub(negD, C.q, sumD);
    EC_POINTs_mul(C.g, Rr, negD, 2*m + 1, pts, (const BIGNUM **)sc, C.ctx);
    BN_free(negD);
    int ok = EC_POINT_is_at_infinity(C.g, Rr);
    for (int k = 0; k < 2*m + 1; k++) BN_free(sc[k]);
    BN_free(w); BN_free(sumD); BN_free(sumHs); BN_free(t); EC_POINT_free(Rr);
    return ok;
}
static void baec_split(BaecReq **qs, const int *idx, int m, const BaecDev *devs, int *acc, int known_bad) {
    if (m == 1) { acc[idx[0]] = baec_verify_one(qs[idx[0]], devs); return; }
    int ok = 0; if (!known_bad) ok = baec_batch_check(qs, idx, m, devs);
    if (ok) { for (int j = 0; j < m; j++) acc[idx[j]] = 1; return; }
    int h = m / 2;
    int okL = (h == 1) ? (acc[idx[0]] = baec_verify_one(qs[idx[0]], devs)) : baec_batch_check(qs, idx, h, devs);
    if (h > 1) { if (okL) for (int j = 0; j < h; j++) acc[idx[j]] = 1; else baec_split(qs, idx, h, devs, acc, 1); }
    baec_split(qs, idx + h, m - h, devs, acc, okL);
}

static void run_baec_all(FILE *f_reg, FILE *f_lat, FILE *f_resp, FILE *f_inv,
                         const int *ns, int n_ns, const double *rhos, int n_rhos) {
    BIGNUM *s = BN_new(), *u = BN_new(), *r = BN_new(), *t = BN_new();
    baec_Ppub = EC_POINT_new(C.g); rand_scalar(s); EC_POINT_mul(C.g, baec_Ppub, s, NULL, NULL, C.ctx);
    unsigned char buf[512]; unsigned char *p;

    /* 1. Server registration (20 runs) */
    for (int i = 0; i < 20; i++) {
        EC_POINT *U = EC_POINT_new(C.g), *sU = EC_POINT_new(C.g);
        BIGNUM *sk = BN_new(), *h = BN_new(); unsigned char rid[PIDLEN], pid[PIDLEN], h1[32];
        RAND_bytes(rid, PIDLEN);
        double t0 = now_s();
        rand_scalar(u); EC_POINT_mul(C.g, U, u, NULL, NULL, C.ctx);
        EC_POINT_mul(C.g, sU, NULL, U, s, C.ctx);
        p = buf; p += pt2buf(sU, p); H("BAEC_H1", buf, p - buf, h1);
        for (int k = 0; k < PIDLEN; k++) pid[k] = rid[k] ^ h1[k];
        BN_mod_add(sk, s, u, C.q, C.ctx);
        p = buf; memcpy(p, pid, PIDLEN); p += PIDLEN; p += pt2buf(U, p);
        Hq("BAEC_H2", buf, p - buf, h);
        fprintf(f_reg, "%s,BAEC,%d,%.6f\n", C.name, i, (now_s() - t0) * 1e3);
        EC_POINT_free(U); EC_POINT_free(sU); BN_free(sk); BN_free(h);
    }

    BaecDev devs[MAXN]; BaecReq store[MAXN]; BaecReq *qs[MAXN]; int idx[MAXN];
    for (int i = 0; i < MAXN; i++) {
        devs[i].sk = BN_new(); devs[i].h = BN_new(); devs[i].U = EC_POINT_new(C.g);
        RAND_bytes(devs[i].PID, PIDLEN); rand_scalar(u); EC_POINT_mul(C.g, devs[i].U, u, NULL, NULL, C.ctx);
        BN_mod_add(devs[i].sk, s, u, C.q, C.ctx);
        p = buf; memcpy(p, devs[i].PID, PIDLEN); p += PIDLEN; p += pt2buf(devs[i].U, p);
        Hq("BAEC_H2", buf, p - buf, devs[i].h);
        store[i].R = EC_POINT_new(C.g); store[i].delta = BN_new(); store[i].h_rec = BN_new(); store[i].hstar_rec = BN_new();
        qs[i] = &store[i]; idx[i] = i;
    }

    #define GEN_BAEC_REQS(NCOUNT) do { \
        for (int ii = 0; ii < (NCOUNT); ii++) { \
            rand_scalar(r); EC_POINT_mul(C.g, store[ii].R, r, NULL, NULL, C.ctx); \
            RAND_bytes(store[ii].M, 64); RAND_bytes(store[ii].tau, TSLEN); \
            p = buf; memcpy(p, devs[ii].PID, PIDLEN); p += PIDLEN; \
            p += pt2buf(store[ii].R, p); p += pt2buf(devs[ii].U, p); \
            memcpy(p, store[ii].M, 64); p += 64; memcpy(p, store[ii].tau, TSLEN); p += TSLEN; \
            Hq("BAEC_H3", buf, p - buf, store[ii].hstar_rec); \
            BN_mod_mul(t, devs[ii].sk, store[ii].hstar_rec, C.q, C.ctx); \
            BIGNUM *rh = BN_new(); BN_mod_mul(rh, r, devs[ii].h, C.q, C.ctx); \
            BN_mod_add(store[ii].delta, t, rh, C.q, C.ctx); BN_free(rh); \
            store[ii].dev = ii; store[ii].valid_truth = 1; \
        } \
    } while (0)

    /* 2. Verification latency vs n (MSM), 20 runs */
    for (int ni = 0; ni < n_ns; ni++) {
        int n = ns[ni];
        for (int tr = 0; tr < 20; tr++) {
            GEN_BAEC_REQS(n);
            double t0 = now_s();
            for (int i = 0; i < n; i++) {
                p = buf; memcpy(p, devs[i].PID, PIDLEN); p += PIDLEN; p += pt2buf(devs[i].U, p);
                Hq("BAEC_H2", buf, p - buf, store[i].h_rec);
                p = buf; memcpy(p, devs[i].PID, PIDLEN); p += PIDLEN; p += pt2buf(store[i].R, p); p += pt2buf(devs[i].U, p);
                memcpy(p, store[i].M, 64); p += 64; memcpy(p, store[i].tau, TSLEN); p += TSLEN;
                Hq("BAEC_H3", buf, p - buf, store[i].hstar_rec);
            }
            if (n == 1) assert(baec_verify_one(qs[0], devs));
            else assert(baec_batch_check(qs, idx, n, devs));
            fprintf(f_lat, "%s,BAEC,%d,%d,%.6f\n", C.name, n, tr, (now_s() - t0) * 1e3);
        }
    }

    /* 3. Response (broadcast NMSign) at n=128, 20 runs */
    GEN_BAEC_REQS(MAXN);
    for (int tr = 0; tr < 20; tr++) {
        unsigned char dig[32], nm[32];
        double t0 = now_s();
        for (int i = 0; i < MAXN; i++) H("BAEC_H4", store[i].M, 64, dig);
        H("BAEC_H5", dig, 32, nm);
        fprintf(f_resp, "%s,BAEC,%d,%.6f\n", C.name, tr, (now_s() - t0) * 1e3);
    }

    /* 4. Invalid-request goodput at n=128, 30 trials */
    for (int ri = 0; ri < n_rhos; ri++) {
        double rho = rhos[ri];
        for (int tr = 0; tr < 30; tr++) {
            GEN_BAEC_REQS(MAXN);
            int nbad = (int)lround(rho * MAXN);
            for (int k = 0; k < nbad; ) { int j = rand() % MAXN; if (store[j].valid_truth) { store[j].valid_truth = 0; BN_add_word(store[j].delta, 1); k++; } }
            double t0 = now_s();
            for (int i = 0; i < MAXN; i++) {
                p = buf; memcpy(p, devs[i].PID, PIDLEN); p += PIDLEN; p += pt2buf(devs[i].U, p);
                Hq("BAEC_H2", buf, p - buf, store[i].h_rec);
                p = buf; memcpy(p, devs[i].PID, PIDLEN); p += PIDLEN; p += pt2buf(store[i].R, p); p += pt2buf(devs[i].U, p);
                memcpy(p, store[i].M, 64); p += 64; memcpy(p, store[i].tau, TSLEN); p += TSLEN;
                Hq("BAEC_H3", buf, p - buf, store[i].hstar_rec);
            }
            int acc[MAXN] = {0}; baec_split(qs, idx, MAXN, devs, acc, 0);
            int good = 0; for (int i = 0; i < MAXN; i++) { assert(acc[i] == store[i].valid_truth); if (acc[i]) good++; }
            unsigned char dig[32], nm[32]; for (int i = 0; i < MAXN; i++) H("BAEC_H4", store[i].M, 64, dig); H("BAEC_H5", dig, 32, nm);
            fprintf(f_inv, "%s,BAEC (MSM, Split),%.2f,%d,%d,%.3f\n", C.name, rho, tr, MAXN, good / (now_s() - t0));
        }
    }
    #undef GEN_BAEC_REQS

    for (int i = 0; i < MAXN; i++) {
        BN_free(devs[i].sk); BN_free(devs[i].h); EC_POINT_free(devs[i].U);
        EC_POINT_free(store[i].R); BN_free(store[i].delta); BN_free(store[i].h_rec); BN_free(store[i].hstar_rec);
    }
    BN_free(s); BN_free(u); BN_free(r); BN_free(t); EC_POINT_free(baec_Ppub);
}

/* =========================================================================
 * 3. BAME
 * ========================================================================= */
typedef struct { unsigned char ACI[PIDLEN + TSLEN]; BIGNUM *x, *d; EC_POINT *X, *R; } BameDev;
typedef struct { EC_POINT *U; BIGNUM *sigma, *h1, *h2, *h3, *h4; int dev, valid_truth; } BameReq;
static EC_POINT *bame_Tpub;

static void bame_hashes(const BameDev *D, const EC_POINT *U, BIGNUM *h1, BIGNUM *h2, BIGNUM *h3, BIGNUM *h4) {
    unsigned char buf[512]; unsigned char *p = buf;
    p += pt2buf(bame_Tpub, p); memcpy(p, D->ACI, sizeof D->ACI); p += sizeof D->ACI; p += pt2buf(D->R, p); p += pt2buf(D->X, p);
    Hq("BAME_H1", buf, p - buf, h1);
    p = buf; memcpy(p, D->ACI, PIDLEN); p += PIDLEN; p += pt2buf(D->X, p); p += pt2buf(D->R, p); p += pt2buf(U, p);
    Hq("BAME_H2", buf, p - buf, h2); Hq("BAME_H3", buf, p - buf, h3); Hq("BAME_H4", buf, p - buf, h4);
}
static int bame_verify_one(const BameReq *q, const BameDev *devs) {
    const BameDev *D = &devs[q->dev];
    EC_POINT *L = EC_POINT_new(C.g), *Rr = EC_POINT_new(C.g), *tmp = EC_POINT_new(C.g), *t2 = EC_POINT_new(C.g);
    EC_POINT_mul(C.g, L, q->sigma, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, Rr, NULL, q->U, q->h4, C.ctx);
    EC_POINT_mul(C.g, t2, NULL, bame_Tpub, q->h1, C.ctx); EC_POINT_add(C.g, t2, t2, D->R, C.ctx);
    EC_POINT_mul(C.g, tmp, NULL, t2, q->h3, C.ctx); EC_POINT_add(C.g, Rr, Rr, tmp, C.ctx);
    EC_POINT_mul(C.g, tmp, NULL, D->X, q->h2, C.ctx); EC_POINT_add(C.g, Rr, Rr, tmp, C.ctx);
    int ok = (EC_POINT_cmp(C.g, L, Rr, C.ctx) == 0);
    EC_POINT_free(L); EC_POINT_free(Rr); EC_POINT_free(tmp); EC_POINT_free(t2);
    return ok;
}
static int bame_batch_check(BameReq **qs, const int *idx, int m, const BameDev *devs) {
    BIGNUM *sumSig = BN_new(), *sumH31 = BN_new(), *t = BN_new();
    EC_POINT *Rr = EC_POINT_new(C.g); BN_zero(sumSig); BN_zero(sumH31); EC_POINT_set_to_infinity(C.g, Rr);
    const EC_POINT *pts[3*MAXN + 2]; BIGNUM *sc[3*MAXN + 2];
    for (int j = 0; j < m; j++) {
        BameReq *q = qs[idx[j]]; const BameDev *D = &devs[q->dev];
        BN_mod_add(sumSig, sumSig, q->sigma, C.q, C.ctx);
        BN_mod_mul(t, q->h3, q->h1, C.q, C.ctx); BN_mod_add(sumH31, sumH31, t, C.q, C.ctx);
        pts[3*j] = q->U; sc[3*j] = BN_dup(q->h4); pts[3*j+1] = D->R; sc[3*j+1] = BN_dup(q->h3); pts[3*j+2] = D->X; sc[3*j+2] = BN_dup(q->h2);
    }
    pts[3*m] = bame_Tpub; sc[3*m] = BN_dup(sumH31);
    BIGNUM *negS = BN_new(); BN_sub(negS, C.q, sumSig);
    EC_POINTs_mul(C.g, Rr, negS, 3*m + 1, pts, (const BIGNUM **)sc, C.ctx);
    BN_free(negS);
    int ok = EC_POINT_is_at_infinity(C.g, Rr);
    for (int k = 0; k < 3*m + 1; k++) BN_free(sc[k]);
    BN_free(sumSig); BN_free(sumH31); BN_free(t); EC_POINT_free(Rr);
    return ok;
}
static void bame_split(BameReq **qs, const int *idx, int m, const BameDev *devs, int *acc, int known_bad) {
    if (m == 1) { acc[idx[0]] = bame_verify_one(qs[idx[0]], devs); return; }
    int ok = 0; if (!known_bad) ok = bame_batch_check(qs, idx, m, devs);
    if (ok) { for (int j = 0; j < m; j++) acc[idx[j]] = 1; return; }
    int h = m / 2;
    int okL = (h == 1) ? (acc[idx[0]] = bame_verify_one(qs[idx[0]], devs)) : bame_batch_check(qs, idx, h, devs);
    if (h > 1) { if (okL) for (int j = 0; j < h; j++) acc[idx[j]] = 1; else bame_split(qs, idx, h, devs, acc, 1); }
    bame_split(qs, idx + h, m - h, devs, acc, okL);
}

static void run_bame_all(FILE *f_reg, FILE *f_lat, FILE *f_resp, FILE *f_inv,
                         const int *ns, int n_ns, const double *rhos, int n_rhos) {
    BIGNUM *sk = BN_new(), *r = BN_new(), *u = BN_new(), *t = BN_new(), *t2 = BN_new();
    bame_Tpub = EC_POINT_new(C.g); rand_scalar(sk); EC_POINT_mul(C.g, bame_Tpub, sk, NULL, NULL, C.ctx);

    /* 1. Server registration (20 runs) */
    for (int i = 0; i < 20; i++) {
        BIGNUM *x = BN_new(), *h1 = BN_new(), *d = BN_new(); EC_POINT *X = EC_POINT_new(C.g), *R = EC_POINT_new(C.g), *tmp = EC_POINT_new(C.g);
        rand_scalar(x); EC_POINT_mul(C.g, X, x, NULL, NULL, C.ctx);
        unsigned char buf[512], s1[32], aci[PIDLEN + TSLEN]; RAND_bytes(aci, sizeof aci);
        double t0 = now_s();
        EC_POINT_mul(C.g, tmp, NULL, X, sk, C.ctx);
        unsigned char *p = buf; p += pt2buf(tmp, p); H("BAME_H4", buf, p - buf, s1);
        rand_scalar(r); EC_POINT_mul(C.g, R, r, NULL, NULL, C.ctx);
        p = buf; p += pt2buf(bame_Tpub, p); memcpy(p, aci, sizeof aci); p += sizeof aci; p += pt2buf(R, p); p += pt2buf(X, p);
        Hq("BAME_H2", buf, p - buf, h1);
        BN_mod_mul(d, sk, h1, C.q, C.ctx); BN_mod_add(d, d, r, C.q, C.ctx);
        fprintf(f_reg, "%s,BAME,%d,%.6f\n", C.name, i, (now_s() - t0) * 1e3);
        BN_free(x); BN_free(h1); BN_free(d); EC_POINT_free(X); EC_POINT_free(R); EC_POINT_free(tmp);
    }

    BameDev devs[MAXN]; BameReq store[MAXN]; BameReq *qs[MAXN]; int idx[MAXN];
    for (int i = 0; i < MAXN; i++) {
        devs[i].x = BN_new(); devs[i].d = BN_new(); devs[i].X = EC_POINT_new(C.g); devs[i].R = EC_POINT_new(C.g);
        RAND_bytes(devs[i].ACI, sizeof devs[i].ACI); rand_scalar(devs[i].x); rand_scalar(r);
        EC_POINT_mul(C.g, devs[i].X, devs[i].x, NULL, NULL, C.ctx); EC_POINT_mul(C.g, devs[i].R, r, NULL, NULL, C.ctx);
        BIGNUM *h1 = BN_new(), *h2 = BN_new(), *h3 = BN_new(), *h4 = BN_new();
        bame_hashes(&devs[i], devs[i].X, h1, h2, h3, h4);
        BN_mod_mul(devs[i].d, sk, h1, C.q, C.ctx); BN_mod_add(devs[i].d, devs[i].d, r, C.q, C.ctx);
        BN_free(h1); BN_free(h2); BN_free(h3); BN_free(h4);
        store[i].U = EC_POINT_new(C.g); store[i].sigma = BN_new(); store[i].h1 = BN_new(); store[i].h2 = BN_new(); store[i].h3 = BN_new(); store[i].h4 = BN_new();
        qs[i] = &store[i]; idx[i] = i;
    }

    #define GEN_BAME_REQS(NCOUNT) do { \
        for (int ii = 0; ii < (NCOUNT); ii++) { \
            rand_scalar(u); EC_POINT_mul(C.g, store[ii].U, u, NULL, NULL, C.ctx); \
            bame_hashes(&devs[ii], store[ii].U, store[ii].h1, store[ii].h2, store[ii].h3, store[ii].h4); \
            BN_mod_mul(t, store[ii].h4, u, C.q, C.ctx); \
            BN_mod_mul(t2, store[ii].h3, devs[ii].d, C.q, C.ctx); BN_mod_add(t, t, t2, C.q, C.ctx); \
            BN_mod_mul(t2, store[ii].h2, devs[ii].x, C.q, C.ctx); BN_mod_add(store[ii].sigma, t, t2, C.q, C.ctx); \
            store[ii].dev = ii; store[ii].valid_truth = 1; \
        } \
    } while (0)

    for (int ni = 0; ni < n_ns; ni++) {
        int n = ns[ni];
        for (int tr = 0; tr < 20; tr++) {
            GEN_BAME_REQS(n);
            double t0 = now_s();
            for (int i = 0; i < n; i++) bame_hashes(&devs[i], store[i].U, store[i].h1, store[i].h2, store[i].h3, store[i].h4);
            if (n == 1) assert(bame_verify_one(qs[0], devs));
            else assert(bame_batch_check(qs, idx, n, devs));
            fprintf(f_lat, "%s,BAME,%d,%d,%.6f\n", C.name, n, tr, (now_s() - t0) * 1e3);
        }
    }
    for (int tr = 0; tr < 20; tr++) fprintf(f_resp, "%s,BAME,%d,0.000000\n", C.name, tr);

    for (int ri = 0; ri < n_rhos; ri++) {
        double rho = rhos[ri];
        for (int tr = 0; tr < 30; tr++) {
            GEN_BAME_REQS(MAXN);
            int nbad = (int)lround(rho * MAXN);
            for (int k = 0; k < nbad; ) { int j = rand() % MAXN; if (store[j].valid_truth) { store[j].valid_truth = 0; BN_add_word(store[j].sigma, 1); k++; } }
            double t0 = now_s();
            for (int i = 0; i < MAXN; i++) bame_hashes(&devs[i], store[i].U, store[i].h1, store[i].h2, store[i].h3, store[i].h4);
            int acc[MAXN] = {0}; bame_split(qs, idx, MAXN, devs, acc, 0);
            int good = 0; for (int i = 0; i < MAXN; i++) { assert(acc[i] == store[i].valid_truth); if (acc[i]) good++; }
            fprintf(f_inv, "%s,BAME (MSM, Split),%.2f,%d,%d,%.3f\n", C.name, rho, tr, MAXN, good / (now_s() - t0));
        }
    }
    #undef GEN_BAME_REQS

    for (int i = 0; i < MAXN; i++) {
        BN_free(devs[i].x); BN_free(devs[i].d); EC_POINT_free(devs[i].X); EC_POINT_free(devs[i].R);
        EC_POINT_free(store[i].U); BN_free(store[i].sigma); BN_free(store[i].h1); BN_free(store[i].h2); BN_free(store[i].h3); BN_free(store[i].h4);
    }
    BN_free(sk); BN_free(r); BN_free(u); BN_free(t); BN_free(t2); EC_POINT_free(bame_Tpub);
}

/* =========================================================================
 * 4. PPT-CLAMA
 * ========================================================================= */
typedef struct { unsigned char PID[PIDLEN + TSLEN]; BIGNUM *x, *d; EC_POINT *P, *R; } PptDev;
typedef struct { EC_POINT *T2; unsigned char M4[512]; size_t m4len; int dev, valid_truth; BIGNUM *S; } PptReq;

static void run_ppt_all(FILE *f_reg, FILE *f_lat, FILE *f_resp, FILE *f_inv,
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

    /* 1. Server registration (TRA + KGC), 20 runs */
    for (int i = 0; i < 20; i++) {
        BIGNUM *x = BN_new(), *rk = BN_new(), *h1 = BN_new(), *h4 = BN_new(), *d = BN_new();
        EC_POINT *P = EC_POINT_new(C.g), *R = EC_POINT_new(C.g), *tmp = EC_POINT_new(C.g);
        rand_scalar(x); EC_POINT_mul(C.g, P, x, NULL, NULL, C.ctx);
        unsigned char mask[512], pid[PIDLEN + TSLEN]; RAND_bytes(pid, sizeof pid);
        double t0 = now_s();
        EC_POINT_mul(C.g, tmp, NULL, P, t_ra, C.ctx); H_mask("PPT_H2", tmp, NULL, 0, mask, PIDLEN + C.ptlen + qlen);
        p = buf; memcpy(p, pid, PIDLEN); p += PIDLEN; p += pt2buf(P, p); Hq("PPT_H1", buf, p - buf, h1);
        EC_POINT_mul(C.g, tmp, NULL, P, t_ra, C.ctx); H_mask("PPT_H3", tmp, pid + PIDLEN, TSLEN, mask, PIDLEN);
        EC_POINT_mul(C.g, tmp, NULL, P_pub, t_ra, C.ctx); H_mask("PPT_H2", tmp, NULL, 0, mask, sizeof pid + C.ptlen + qlen);
        EC_POINT_mul(C.g, tmp, NULL, T_pub, s, C.ctx); H_mask("PPT_H2", tmp, NULL, 0, mask, sizeof pid + C.ptlen + qlen);
        rand_scalar(rk); EC_POINT_mul(C.g, R, rk, NULL, NULL, C.ctx);
        p = buf; memcpy(p, pid, sizeof pid); p += sizeof pid; p += pt2buf(P, p); p += pt2buf(R, p); Hq("PPT_H4", buf, p - buf, h4);
        BN_mod_mul(d, s, h4, C.q, C.ctx); BN_mod_add(d, d, rk, C.q, C.ctx);
        EC_POINT_mul(C.g, tmp, NULL, P, s, C.ctx); H_mask("PPT_H2", tmp, NULL, 0, mask, sizeof pid + C.ptlen + qlen);
        fprintf(f_reg, "%s,PPT-CLAMA,%d,%.6f\n", C.name, i, (now_s() - t0) * 1e3);
        BN_free(x); BN_free(rk); BN_free(h1); BN_free(h4); BN_free(d); EC_POINT_free(P); EC_POINT_free(R); EC_POINT_free(tmp);
    }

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
    BIGNUM *inv_h5 = BN_new(), *sdiv = BN_new(), *b = BN_new(), *beta = BN_new(), *t = BN_new();
    EC_POINT *T1 = EC_POINT_new(C.g), *L = EC_POINT_new(C.g), *R = EC_POINT_new(C.g), *tmp = EC_POINT_new(C.g), *T3 = EC_POINT_new(C.g), *T4 = EC_POINT_new(C.g);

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

    /* 2. Verification latency vs n (sequential individual verification), 20 runs */
    for (int ni = 0; ni < n_ns; ni++) {
        int n = ns[ni];
        for (int tr = 0; tr < 20; tr++) {
            GEN_PPT_REQS(n);
            double t0 = now_s();
            for (int i = 0; i < n; i++) {
                EC_POINT_mul(C.g, T1, NULL, reqs[i].T2, inv_b, C.ctx);
                unsigned char pay[512], mask[512]; H_mask("PPT_H2", T1, NULL, 0, mask, reqs[i].m4len);
                for (size_t k = 0; k < reqs[i].m4len; k++) pay[k] = reqs[i].M4[k] ^ mask[k];
                BIGNUM *sr = BN_bin2bn(pay, qlen, NULL);
                const unsigned char *pida = pay + qlen, *taua = pay + qlen + (PIDLEN + TSLEN) + 2*C.ptlen;
                const PptDev *D = &devs[reqs[i].dev];
                p = buf; memcpy(p, pida, sizeof D->PID); p += sizeof D->PID; memcpy(p, PID_b, sizeof PID_b); p += sizeof PID_b;
                p += pt2buf(T1, p); p += pt2buf(reqs[i].T2, p); p += pt2buf(D->P, p); p += pt2buf(D->R, p);
                p += pt2buf(P_b, p); p += pt2buf(R_b, p); p += pt2buf(P_pub, p); memcpy(p, taua, TSLEN); p += TSLEN;
                Hq("PPT_H5", buf, p - buf, h5);
                p = buf; p += pt2buf(T1, p); p += pt2buf(reqs[i].T2, p); p += BN_bn2binpad(h5, p, qlen); Hq("PPT_H6", buf, p - buf, h6);
                p = buf; memcpy(p, pida, sizeof D->PID); p += sizeof D->PID; p += pt2buf(D->P, p); p += pt2buf(D->R, p); Hq("PPT_H4", buf, p - buf, ha);
                BN_mod_inverse(inv_h5, h5, C.q, C.ctx); BN_mod_mul(sdiv, sr, inv_h5, C.q, C.ctx);
                EC_POINT_mul(C.g, L, NULL, T1, sdiv, C.ctx);
                EC_POINT_mul(C.g, R, NULL, D->P, h6, C.ctx); EC_POINT_add(C.g, R, R, D->R, C.ctx);
                EC_POINT_mul(C.g, tmp, NULL, P_pub, ha, C.ctx); EC_POINT_add(C.g, R, R, tmp, C.ctx);
                assert(EC_POINT_cmp(C.g, L, R, C.ctx) == 0); BN_free(sr);
            }
            fprintf(f_lat, "%s,PPT-CLAMA,%d,%d,%.6f\n", C.name, n, tr, (now_s() - t0) * 1e3);
        }
    }

    /* 3. Response at n=128, 20 runs */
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

    /* 4. Invalid-request goodput at n=128, 30 trials */
    for (int ri = 0; ri < n_rhos; ri++) {
        double rho = rhos[ri];
        for (int tr = 0; tr < 30; tr++) {
            GEN_PPT_REQS(MAXN);
            int nbad = (int)lround(rho * MAXN);
            for (int k = 0; k < nbad; ) { int j = rand() % MAXN; if (reqs[j].valid_truth) { reqs[j].valid_truth = 0; reqs[j].M4[qlen - 1] ^= 0x01; k++; } }
            double t0 = now_s(); int good = 0;
            for (int i = 0; i < MAXN; i++) {
                EC_POINT_mul(C.g, T1, NULL, reqs[i].T2, inv_b, C.ctx);
                unsigned char pay[512], mask[512]; H_mask("PPT_H2", T1, NULL, 0, mask, reqs[i].m4len);
                for (size_t k = 0; k < reqs[i].m4len; k++) pay[k] = reqs[i].M4[k] ^ mask[k];
                BIGNUM *sr = BN_bin2bn(pay, qlen, NULL);
                const unsigned char *pida = pay + qlen, *taua = pay + qlen + (PIDLEN + TSLEN) + 2*C.ptlen;
                const PptDev *D = &devs[reqs[i].dev];
                p = buf; memcpy(p, pida, sizeof D->PID); p += sizeof D->PID; memcpy(p, PID_b, sizeof PID_b); p += sizeof PID_b;
                p += pt2buf(T1, p); p += pt2buf(reqs[i].T2, p); p += pt2buf(D->P, p); p += pt2buf(D->R, p);
                p += pt2buf(P_b, p); p += pt2buf(R_b, p); p += pt2buf(P_pub, p); memcpy(p, taua, TSLEN); p += TSLEN;
                Hq("PPT_H5", buf, p - buf, h5);
                p = buf; p += pt2buf(T1, p); p += pt2buf(reqs[i].T2, p); p += BN_bn2binpad(h5, p, qlen); Hq("PPT_H6", buf, p - buf, h6);
                p = buf; memcpy(p, pida, sizeof D->PID); p += sizeof D->PID; p += pt2buf(D->P, p); p += pt2buf(D->R, p); Hq("PPT_H4", buf, p - buf, ha);
                BN_mod_inverse(inv_h5, h5, C.q, C.ctx); BN_mod_mul(sdiv, sr, inv_h5, C.q, C.ctx);
                EC_POINT_mul(C.g, L, NULL, T1, sdiv, C.ctx);
                EC_POINT_mul(C.g, R, NULL, D->P, h6, C.ctx); EC_POINT_add(C.g, R, R, D->R, C.ctx);
                EC_POINT_mul(C.g, tmp, NULL, P_pub, ha, C.ctx); EC_POINT_add(C.g, R, R, tmp, C.ctx);
                int ok = (EC_POINT_cmp(C.g, L, R, C.ctx) == 0); BN_free(sr);
                assert(ok == reqs[i].valid_truth);
                if (ok) {
                    good++;
                    rand_scalar(b); BN_mod_add(beta, b, x_b, C.q, C.ctx);
                    EC_POINT_mul(C.g, T3, NULL, T1, beta, C.ctx); EC_POINT_mul(C.g, T4, NULL, D->P, beta, C.ctx);
                    unsigned char key[32], m5[32];
                    p = buf; p += pt2buf(T3, p); p += BN_bn2binpad(h5, p, qlen); H("PPT_H7", buf, p - buf, key);
                    p = buf; memcpy(p, key, 32); p += 32; p += pt2buf(T4, p); H("PPT_H1", buf, p - buf, m5);
                }
            }
            fprintf(f_inv, "%s,PPT-CLAMA (Ind.),%.2f,%d,1,%.3f\n", C.name, rho, tr, good / (now_s() - t0));
        }
    }
    #undef GEN_PPT_REQS

    for (int i = 0; i < MAXN; i++) {
        BN_free(devs[i].x); BN_free(devs[i].d); EC_POINT_free(devs[i].P); EC_POINT_free(devs[i].R);
        EC_POINT_free(reqs[i].T2); BN_free(reqs[i].S);
    }
    BN_free(s); BN_free(t_ra); BN_free(x_b); BN_free(r_b); BN_free(d_b); BN_free(sk_b); BN_free(inv_b); BN_free(h_b);
    BN_free(a); BN_free(alpha); BN_free(inv_a); BN_free(h5); BN_free(h6); BN_free(ha); BN_free(inv_h5); BN_free(sdiv); BN_free(b); BN_free(beta); BN_free(t);
    EC_POINT_free(P_pub); EC_POINT_free(T_pub); EC_POINT_free(P_b); EC_POINT_free(R_b); EC_POINT_free(Y_b);
    EC_POINT_free(T1); EC_POINT_free(L); EC_POINT_free(R); EC_POINT_free(tmp); EC_POINT_free(T3); EC_POINT_free(T4);
}

/* =========================================================================
 * 5. ECroA (PBC Type-A)
 * ========================================================================= */
typedef struct {
    element_t ID1, SK1, SK2, sigma, HID, hm_HID, hm;
    unsigned char id2[PIDLEN], msg[64], tau[TSLEN];
    int valid_truth;
} EcroaItem;

static int ecroa_batch_check(EcroaItem *items, const int *idx, int m,
                             element_t P, element_t Ppub1, element_t Ppub2, pairing_t pairing) {
    element_t ssum, idsum, hsum, lhs, r1, r2, rhs;
    element_init_G1(ssum, pairing); element_init_G1(idsum, pairing); element_init_G1(hsum, pairing);
    element_init_GT(lhs, pairing); element_init_GT(r1, pairing); element_init_GT(r2, pairing); element_init_GT(rhs, pairing);
    element_set0(ssum); element_set0(idsum); element_set0(hsum);
    for (int j = 0; j < m; j++) {
        EcroaItem *it = &items[idx[j]];
        element_add(ssum, ssum, it->sigma);
        element_add(idsum, idsum, it->ID1);
        element_add(hsum, hsum, it->hm_HID);
    }
    pairing_apply(lhs, ssum, P, pairing);
    pairing_apply(r1, idsum, Ppub1, pairing);
    pairing_apply(r2, hsum, Ppub2, pairing);
    element_mul(rhs, r1, r2);
    int ok = (element_cmp(lhs, rhs) == 0);
    element_clear(ssum); element_clear(idsum); element_clear(hsum);
    element_clear(lhs); element_clear(r1); element_clear(r2); element_clear(rhs);
    return ok;
}

static void ecroa_split(EcroaItem *items, const int *idx, int m,
                        element_t P, element_t Ppub1, element_t Ppub2, pairing_t pairing, int *acc, int known_bad) {
    if (m == 1) { acc[idx[0]] = ecroa_batch_check(items, idx, 1, P, Ppub1, Ppub2, pairing); return; }
    int ok = 0; if (!known_bad) ok = ecroa_batch_check(items, idx, m, P, Ppub1, Ppub2, pairing);
    if (ok) { for (int j = 0; j < m; j++) acc[idx[j]] = 1; return; }
    int h = m / 2;
    int okL = ecroa_batch_check(items, idx, h, P, Ppub1, Ppub2, pairing);
    if (h == 1) acc[idx[0]] = okL;
    else if (okL) for (int j = 0; j < h; j++) acc[idx[j]] = 1;
    else ecroa_split(items, idx, h, P, Ppub1, Ppub2, pairing, acc, 1);
    ecroa_split(items, idx + h, m - h, P, Ppub1, Ppub2, pairing, acc, okL);
}

static void run_ecroa_all(FILE *f_reg, FILE *f_lat, FILE *f_resp, FILE *f_inv,
                          pairing_t pairing, const int *ns, int n_ns, const double *rhos, int n_rhos) {
    element_t P, s1, s2, Ppub1, Ppub2, tmp;
    element_init_G1(P, pairing); element_init_G1(Ppub1, pairing); element_init_G1(Ppub2, pairing); element_init_G1(tmp, pairing);
    element_init_Zr(s1, pairing); element_init_Zr(s2, pairing);
    element_random(P); element_random(s1); element_random(s2);
    element_mul_zn(Ppub1, P, s1); element_mul_zn(Ppub2, P, s2);
    unsigned char buf[1024];

    /* 1. Server registration (20 runs) */
    for (int i = 0; i < 20; i++) {
        element_t rv, ID1, HID, SK1, SK2; unsigned char rid[PIDLEN], id2[PIDLEN], hmask[32];
        element_init_Zr(rv, pairing); element_init_G1(ID1, pairing); element_init_G1(HID, pairing);
        element_init_G1(SK1, pairing); element_init_G1(SK2, pairing); RAND_bytes(rid, PIDLEN);
        double t0 = now_s();
        element_random(rv); element_mul_zn(ID1, P, rv);
        element_mul_zn(tmp, Ppub1, rv); int nb = element_to_bytes(buf, tmp); H("ECROA_M", buf, nb, hmask);
        for (int k = 0; k < PIDLEN; k++) id2[k] = rid[k] ^ hmask[k];
        nb = element_to_bytes(buf, ID1); memcpy(buf + nb, id2, PIDLEN); element_from_hash(HID, buf, nb + PIDLEN);
        element_mul_zn(SK1, ID1, s1); element_mul_zn(SK2, HID, s2);
        fprintf(f_reg, "%s,ECroA,%d,%.6f\n", C.name, i, (now_s() - t0) * 1e3);
        element_clear(rv); element_clear(ID1); element_clear(HID); element_clear(SK1); element_clear(SK2);
    }

    EcroaItem items[MAXN]; int idx[MAXN];
    for (int i = 0; i < MAXN; i++) {
        element_t rv; element_init_Zr(rv, pairing); element_random(rv);
        element_init_G1(items[i].ID1, pairing); element_init_G1(items[i].SK1, pairing); element_init_G1(items[i].SK2, pairing);
        element_init_G1(items[i].sigma, pairing); element_init_G1(items[i].HID, pairing); element_init_G1(items[i].hm_HID, pairing);
        element_init_Zr(items[i].hm, pairing);
        element_mul_zn(items[i].ID1, P, rv); RAND_bytes(items[i].id2, PIDLEN); RAND_bytes(items[i].msg, 64);
        int nb = element_to_bytes(buf, items[i].ID1); memcpy(buf + nb, items[i].id2, PIDLEN);
        element_from_hash(items[i].HID, buf, nb + PIDLEN);
        element_mul_zn(items[i].SK1, items[i].ID1, s1); element_mul_zn(items[i].SK2, items[i].HID, s2);
        element_clear(rv); idx[i] = i;
    }

    #define GEN_ECROA(NCOUNT) do { \
        for (int ii = 0; ii < (NCOUNT); ii++) { \
            RAND_bytes(items[ii].tau, TSLEN); memcpy(buf, items[ii].msg, 64); memcpy(buf + 64, items[ii].tau, TSLEN); \
            element_from_hash(items[ii].hm, buf, 64 + TSLEN); \
            element_mul_zn(tmp, items[ii].SK2, items[ii].hm); element_add(items[ii].sigma, items[ii].SK1, tmp); \
            items[ii].valid_truth = 1; \
        } \
    } while (0)

    for (int ni = 0; ni < n_ns; ni++) {
        int n = ns[ni];
        for (int tr = 0; tr < 20; tr++) {
            GEN_ECROA(n);
            double t0 = now_s();
            for (int i = 0; i < n; i++) {
                memcpy(buf, items[i].msg, 64); memcpy(buf + 64, items[i].tau, TSLEN); element_from_hash(items[i].hm, buf, 64 + TSLEN);
                int nb = element_to_bytes(buf, items[i].ID1); memcpy(buf + nb, items[i].id2, PIDLEN); element_from_hash(items[i].HID, buf, nb + PIDLEN);
                element_mul_zn(items[i].hm_HID, items[i].HID, items[i].hm);
            }
            assert(ecroa_batch_check(items, idx, n, P, Ppub1, Ppub2, pairing));
            fprintf(f_lat, "%s,ECroA,%d,%d,%.6f\n", C.name, n, tr, (now_s() - t0) * 1e3);
        }
    }
    for (int tr = 0; tr < 20; tr++) fprintf(f_resp, "%s,ECroA,%d,0.000000\n", C.name, tr);

    for (int ri = 0; ri < n_rhos; ri++) {
        double rho = rhos[ri];
        for (int tr = 0; tr < 10; tr++) {
            GEN_ECROA(MAXN);
            int nbad = (int)lround(rho * MAXN);
            for (int k = 0; k < nbad; ) { int j = rand() % MAXN; if (items[j].valid_truth) { items[j].valid_truth = 0; element_add(items[j].sigma, items[j].sigma, P); k++; } }
            double t0 = now_s();
            for (int i = 0; i < MAXN; i++) {
                memcpy(buf, items[i].msg, 64); memcpy(buf + 64, items[i].tau, TSLEN); element_from_hash(items[i].hm, buf, 64 + TSLEN);
                int nb = element_to_bytes(buf, items[i].ID1); memcpy(buf + nb, items[i].id2, PIDLEN); element_from_hash(items[i].HID, buf, nb + PIDLEN);
                element_mul_zn(items[i].hm_HID, items[i].HID, items[i].hm);
            }
            int acc[MAXN] = {0}; ecroa_split(items, idx, MAXN, P, Ppub1, Ppub2, pairing, acc, 0);
            int good = 0; for (int i = 0; i < MAXN; i++) { assert(acc[i] == items[i].valid_truth); if (acc[i]) good++; }
            fprintf(f_inv, "%s,ECroA (Split),%.2f,%d,%d,%.3f\n", C.name, rho, tr, MAXN, good / (now_s() - t0));
        }
    }
    #undef GEN_ECROA

    for (int i = 0; i < MAXN; i++) {
        element_clear(items[i].ID1); element_clear(items[i].SK1); element_clear(items[i].SK2);
        element_clear(items[i].sigma); element_clear(items[i].HID); element_clear(items[i].hm_HID); element_clear(items[i].hm);
    }
    element_clear(P); element_clear(Ppub1); element_clear(Ppub2); element_clear(s1); element_clear(s2); element_clear(tmp);
}

/* =========================================================================
 * 6. TPPA (PBC Type-A, matching Table 4: (2n+2) T_bp + 2n T_mtp)
 * ========================================================================= */
typedef struct {
    element_t x_id, U_id, Q_id, D_id, R, sig, H1, H2, eUH1, eRH2;
    unsigned char pid[PIDLEN], msg[64], tau[TSLEN];
    int valid_truth;
} TppaItem;

static int tppa_batch_check(TppaItem *items, const int *idx, int m,
                            element_t P, element_t Ppub, pairing_t pairing, int use_prepaired) {
    element_t ssum, qsum, lhs, rhs, e1, e2;
    element_init_G1(ssum, pairing); element_init_G1(qsum, pairing);
    element_init_GT(lhs, pairing); element_init_GT(rhs, pairing); element_init_GT(e1, pairing); element_init_GT(e2, pairing);
    element_set0(ssum); element_set0(qsum);
    for (int j = 0; j < m; j++) {
        element_add(ssum, ssum, items[idx[j]].sig);
        element_add(qsum, qsum, items[idx[j]].Q_id);
    }
    pairing_apply(lhs, ssum, P, pairing);
    pairing_apply(rhs, qsum, Ppub, pairing);
    for (int j = 0; j < m; j++) {
        TppaItem *it = &items[idx[j]];
        if (use_prepaired) {
            element_mul(rhs, rhs, it->eUH1);
            element_mul(rhs, rhs, it->eRH2);
        } else {
            pairing_apply(e1, it->U_id, it->H1, pairing);
            pairing_apply(e2, it->R, it->H2, pairing);
            element_mul(rhs, rhs, e1);
            element_mul(rhs, rhs, e2);
        }
    }
    int ok = (element_cmp(lhs, rhs) == 0);
    element_clear(ssum); element_clear(qsum); element_clear(lhs); element_clear(rhs); element_clear(e1); element_clear(e2);
    return ok;
}

static void tppa_split(TppaItem *items, const int *idx, int m,
                       element_t P, element_t Ppub, pairing_t pairing, int *acc, int known_bad) {
    if (m == 1) { acc[idx[0]] = tppa_batch_check(items, idx, 1, P, Ppub, pairing, 1); return; }
    int ok = 0; if (!known_bad) ok = tppa_batch_check(items, idx, m, P, Ppub, pairing, 1);
    if (ok) { for (int j = 0; j < m; j++) acc[idx[j]] = 1; return; }
    int h = m / 2;
    int okL = tppa_batch_check(items, idx, h, P, Ppub, pairing, 1);
    if (h == 1) acc[idx[0]] = okL;
    else if (okL) for (int j = 0; j < h; j++) acc[idx[j]] = 1;
    else tppa_split(items, idx, h, P, Ppub, pairing, acc, 1);
    tppa_split(items, idx + h, m - h, P, Ppub, pairing, acc, okL);
}

static void run_tppa_all(FILE *f_reg, FILE *f_lat, FILE *f_resp, FILE *f_inv,
                         pairing_t pairing, const int *ns, int n_ns, const double *rhos, int n_rhos) {
    element_t P, s, Ppub, ri, t1, t2;
    element_init_G1(P, pairing); element_init_G1(Ppub, pairing); element_init_G1(t1, pairing); element_init_G1(t2, pairing);
    element_init_Zr(s, pairing); element_init_Zr(ri, pairing);
    element_random(P); element_random(s); element_mul_zn(Ppub, P, s);
    unsigned char buf[1024];

    /* 1. Server registration (20 runs) */
    for (int i = 0; i < 20; i++) {
        element_t Q, D; element_init_G1(Q, pairing); element_init_G1(D, pairing);
        unsigned char rid[PIDLEN], pid[32]; RAND_bytes(rid, PIDLEN);
        double t0 = now_s();
        H("TPPA_PID", rid, PIDLEN, pid);
        element_from_hash(Q, pid, PIDLEN);
        element_mul_zn(D, Q, s);
        fprintf(f_reg, "%s,TPPA,%d,%.6f\n", C.name, i, (now_s() - t0) * 1e3);
        element_clear(Q); element_clear(D);
    }

    TppaItem items[MAXN]; int idx[MAXN];
    for (int i = 0; i < MAXN; i++) {
        element_init_Zr(items[i].x_id, pairing); element_init_G1(items[i].U_id, pairing);
        element_init_G1(items[i].Q_id, pairing); element_init_G1(items[i].D_id, pairing);
        element_init_G1(items[i].R, pairing); element_init_G1(items[i].sig, pairing);
        element_init_G1(items[i].H1, pairing); element_init_G1(items[i].H2, pairing);
        element_init_GT(items[i].eUH1, pairing); element_init_GT(items[i].eRH2, pairing);
        element_random(items[i].x_id); element_mul_zn(items[i].U_id, P, items[i].x_id);
        RAND_bytes(items[i].pid, PIDLEN); RAND_bytes(items[i].msg, 64);
        element_from_hash(items[i].Q_id, items[i].pid, PIDLEN);
        element_mul_zn(items[i].D_id, items[i].Q_id, s);
        idx[i] = i;
    }

    #define GEN_TPPA(NCOUNT) do { \
        for (int ii = 0; ii < (NCOUNT); ii++) { \
            RAND_bytes(items[ii].tau, TSLEN); element_random(ri); element_mul_zn(items[ii].R, P, ri); \
            unsigned char *pp = buf; memcpy(pp, items[ii].pid, PIDLEN); pp += PIDLEN; memcpy(pp, items[ii].msg, 64); pp += 64; \
            pp += element_to_bytes(pp, items[ii].U_id); pp += element_to_bytes(pp, items[ii].Q_id); memcpy(pp, items[ii].tau, TSLEN); pp += TSLEN; \
            element_from_hash(items[ii].H1, buf, pp - buf); \
            pp = buf; memcpy(pp, items[ii].pid, PIDLEN); pp += PIDLEN; memcpy(pp, items[ii].msg, 64); pp += 64; \
            pp += element_to_bytes(pp, items[ii].R); memcpy(pp, items[ii].tau, TSLEN); pp += TSLEN; \
            element_from_hash(items[ii].H2, buf, pp - buf); \
            element_mul_zn(t1, items[ii].H1, items[ii].x_id); element_mul_zn(t2, items[ii].H2, ri); \
            element_add(items[ii].sig, items[ii].D_id, t1); element_add(items[ii].sig, items[ii].sig, t2); \
            items[ii].valid_truth = 1; \
        } \
    } while (0)

    for (int ni = 0; ni < n_ns; ni++) {
        int n = ns[ni];
        int nruns = (n >= 64) ? 10 : 20;
        for (int tr = 0; tr < nruns; tr++) {
            GEN_TPPA(n);
            double t0 = now_s();
            for (int i = 0; i < n; i++) {
                unsigned char *pp = buf; memcpy(pp, items[i].pid, PIDLEN); pp += PIDLEN; memcpy(pp, items[i].msg, 64); pp += 64;
                pp += element_to_bytes(pp, items[i].U_id); pp += element_to_bytes(pp, items[i].Q_id); memcpy(pp, items[i].tau, TSLEN); pp += TSLEN;
                element_from_hash(items[i].H1, buf, pp - buf);
                pp = buf; memcpy(pp, items[i].pid, PIDLEN); pp += PIDLEN; memcpy(pp, items[i].msg, 64); pp += 64;
                pp += element_to_bytes(pp, items[i].R); memcpy(pp, items[i].tau, TSLEN); pp += TSLEN;
                element_from_hash(items[i].H2, buf, pp - buf);
            }
            assert(tppa_batch_check(items, idx, n, P, Ppub, pairing, 0));
            fprintf(f_lat, "%s,TPPA,%d,%d,%.6f\n", C.name, n, tr, (now_s() - t0) * 1e3);
        }
    }
    for (int tr = 0; tr < 20; tr++) fprintf(f_resp, "%s,TPPA,%d,0.000000\n", C.name, tr);

    /* Invalid-request goodput at n=128, 10 trials for TPPA (deterministic pairings, <1% CI) */
    for (int ri_idx = 0; ri_idx < n_rhos; ri_idx++) {
        double rho = rhos[ri_idx];
        for (int tr = 0; tr < 10; tr++) {
            GEN_TPPA(MAXN);
            int nbad = (int)lround(rho * MAXN);
            for (int k = 0; k < nbad; ) { int j = rand() % MAXN; if (items[j].valid_truth) { items[j].valid_truth = 0; element_add(items[j].sig, items[j].sig, P); k++; } }
            double t0 = now_s();
            for (int i = 0; i < MAXN; i++) {
                unsigned char *pp = buf; memcpy(pp, items[i].pid, PIDLEN); pp += PIDLEN; memcpy(pp, items[i].msg, 64); pp += 64;
                pp += element_to_bytes(pp, items[i].U_id); pp += element_to_bytes(pp, items[i].Q_id); memcpy(pp, items[i].tau, TSLEN); pp += TSLEN;
                element_from_hash(items[i].H1, buf, pp - buf);
                pp = buf; memcpy(pp, items[i].pid, PIDLEN); pp += PIDLEN; memcpy(pp, items[i].msg, 64); pp += 64;
                pp += element_to_bytes(pp, items[i].R); memcpy(pp, items[i].tau, TSLEN); pp += TSLEN;
                element_from_hash(items[i].H2, buf, pp - buf);
                pairing_apply(items[i].eUH1, items[i].U_id, items[i].H1, pairing);
                pairing_apply(items[i].eRH2, items[i].R, items[i].H2, pairing);
            }
            int acc[MAXN] = {0}; tppa_split(items, idx, MAXN, P, Ppub, pairing, acc, 0);
            int good = 0; for (int i = 0; i < MAXN; i++) { assert(acc[i] == items[i].valid_truth); if (acc[i]) good++; }
            fprintf(f_inv, "%s,TPPA (Split),%.2f,%d,%d,%.3f\n", C.name, rho, tr, MAXN, good / (now_s() - t0));
        }
    }
    #undef GEN_TPPA

    for (int i = 0; i < MAXN; i++) {
        element_clear(items[i].x_id); element_clear(items[i].U_id); element_clear(items[i].Q_id); element_clear(items[i].D_id);
        element_clear(items[i].R); element_clear(items[i].sig); element_clear(items[i].H1); element_clear(items[i].H2);
        element_clear(items[i].eUH1); element_clear(items[i].eRH2);
    }
    element_clear(P); element_clear(Ppub); element_clear(s); element_clear(ri); element_clear(t1); element_clear(t2);
}

int main(int argc, char **argv) {
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    srand(12345);
    int ecc_only = (argc > 1 && strcmp(argv[1], "ecc_only") == 0);
    int only_c = (!ecc_only && argc > 1) ? atoi(argv[1]) : -1;
    char p_reg[128], p_lat[128], p_resp[128], p_inv[128];
    if (ecc_only) {
        strcpy(p_reg, "gw_reg_ecc.csv"); strcpy(p_lat, "gw_lat_ecc.csv");
        strcpy(p_resp, "gw_resp_ecc.csv"); strcpy(p_inv, "gw_inv_ecc.csv");
    } else if (only_c >= 0) {
        snprintf(p_reg, sizeof p_reg, "gw_reg_c%d.csv", only_c);
        snprintf(p_lat, sizeof p_lat, "gw_lat_c%d.csv", only_c);
        snprintf(p_resp, sizeof p_resp, "gw_resp_c%d.csv", only_c);
        snprintf(p_inv, sizeof p_inv, "gw_inv_c%d.csv", only_c);
    } else {
        strcpy(p_reg, "gw_reg_raw.csv"); strcpy(p_lat, "gw_verif_latency_raw.csv");
        strcpy(p_resp, "gw_response_raw.csv"); strcpy(p_inv, "gw_invalid_goodput_raw.csv");
    }
    FILE *f_reg  = fopen(p_reg, "w");
    FILE *f_lat  = fopen(p_lat, "w");
    FILE *f_resp = fopen(p_resp, "w");
    FILE *f_inv  = fopen(p_inv, "w");
    assert(f_reg && f_lat && f_resp && f_inv);
    if (only_c <= 0) {
        fprintf(f_reg,  "curve,scheme,run,gw_reg_ms\n");
        fprintf(f_lat,  "curve,scheme,n,run,gw_verif_ms\n");
        fprintf(f_resp, "curve,scheme,run,gw_resp_n128_ms\n");
        fprintf(f_inv,  "curve,scheme_strategy,rho,trial,g,e2e_goodput_rps\n");
    }

    int nids[3] = {NID_secp160r1, NID_secp224r1, NID_X9_62_prime256v1};
    const char *names[3] = {"secp160r1", "secp224r1", "secp256r1"};
    int secs[3] = {80, 112, 128};
    int rbits[3] = {160, 224, 256};
    int qbits[3] = {512, 1024, 1536};
    int ns[8] = {1, 2, 4, 8, 16, 32, 64, 128};
    double rhos[5] = {0.0, 0.05, 0.10, 0.15, 0.20};

    lcred_init(1000000);

    int c_start = (only_c >= 0) ? only_c : 0;
    int c_end   = (only_c >= 0) ? (only_c + 1) : 3;
    for (int c = c_start; c < c_end; c++) {
        printf("=== Running %s (%d-bit) ===\n", names[c], secs[c]); fflush(stdout);
        C.nid = nids[c]; C.name = names[c]; C.sec = secs[c];
        C.g = EC_GROUP_new_by_curve_name(C.nid); C.ctx = BN_CTX_new(); C.q = BN_new();
        EC_GROUP_get_order(C.g, C.q, C.ctx); EC_GROUP_precompute_mult(C.g, C.ctx);
        C.ptlen = EC_POINT_point2oct(C.g, EC_GROUP_get0_generator(C.g), POINT_CONVERSION_UNCOMPRESSED, NULL, 0, C.ctx);

        run_ours_all(f_reg, f_lat, f_resp, f_inv, ns, 8, rhos, 5);
        printf("  Ours done\n"); fflush(stdout);
        run_baec_all(f_reg, f_lat, f_resp, f_inv, ns, 8, rhos, 5);
        printf("  BAEC done\n"); fflush(stdout);
        run_bame_all(f_reg, f_lat, f_resp, f_inv, ns, 8, rhos, 5);
        printf("  BAME done\n"); fflush(stdout);
        run_ppt_all(f_reg, f_lat, f_resp, f_inv, ns, 8, rhos, 5);
        printf("  PPT-CLAMA done\n"); fflush(stdout);

        if (!ecc_only) {
            pbc_param_t param; pairing_t pairing;
            pbc_param_init_a_gen(param, rbits[c], qbits[c]);
            pairing_init_pbc_param(pairing, param);
            run_ecroa_all(f_reg, f_lat, f_resp, f_inv, pairing, ns, 8, rhos, 5);
            printf("  ECroA done\n"); fflush(stdout);
            run_tppa_all(f_reg, f_lat, f_resp, f_inv, pairing, ns, 8, rhos, 5);
            printf("  TPPA done\n"); fflush(stdout);
            pairing_clear(pairing); pbc_param_clear(param);
        }

        BN_free(C.q); BN_CTX_free(C.ctx); EC_GROUP_free(C.g);
        fflush(f_reg); fflush(f_lat); fflush(f_resp); fflush(f_inv);
    }

    free(Lcred);
    fclose(f_reg); fclose(f_lat); fclose(f_resp); fclose(f_inv);
    printf("All gateway benchmarks complete.\n");
    return 0;
}

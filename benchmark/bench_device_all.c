/*
 * Unified device-side benchmark (C / OpenSSL 3 + PBC 0.5.14).
 *
 * Measures device-side registration, authentication request generation, and
 * response verification/key confirmation for all 6 schemes across 3 security
 * levels (80-bit, 112-bit, 128-bit), 50 runs each.
 *
 * Output: pi5_c_device_raw.csv (plus summary table on stdout).
 * Runs cleanly on Raspberry Pi 5 (Linux ARM64) and macOS (Apple Silicon).
 */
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

#define PIDLEN 16
#define TSLEN 8
#define MAXPT 133

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec * 1e-6;
}

typedef struct {
    int nid; const char *name; const char *sec_label;
    int sec; int pbc_rbits; int pbc_qbits;
    EC_GROUP *g; BIGNUM *q; BN_CTX *ctx; size_t ptlen;
} Curve;

static Curve C;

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

static void mean_sd(const double *v, int n, double *mean, double *sd) {
    double s = 0, s2 = 0;
    for (int i = 0; i < n; i++) s += v[i];
    *mean = s / n;
    for (int i = 0; i < n; i++) s2 += (v[i] - *mean) * (v[i] - *mean);
    *sd = n > 1 ? sqrt(s2 / (n - 1)) : 0.0;
}

static void write_row(FILE *fp, const char *curve, const char *scheme, int run,
                      double reg_ms, double req_ms, double confirm_ms) {
    fprintf(fp, "%s,%s,%d,%.6f,%.6f,%.6f\n", curve, scheme, run, reg_ms, req_ms, confirm_ms);
}

/* ---------------- 1. Ours ---------------- */
static void bench_ours(FILE *fp, int runs) {
    BIGNUM *s = BN_new(), *t_ra = BN_new(), *sk_eg = BN_new();
    EC_POINT *P_kgc = EC_POINT_new(C.g), *P_ra = EC_POINT_new(C.g), *Y_eg = EC_POINT_new(C.g);
    EC_POINT *P_eg = EC_POINT_new(C.g), *R_eg = EC_POINT_new(C.g);
    unsigned char PID_eg[PIDLEN], RID[PIDLEN], kboot[32];
    RAND_bytes(PID_eg, PIDLEN); RAND_bytes(RID, PIDLEN); RAND_bytes(kboot, 32);
    rand_scalar(s); rand_scalar(t_ra); rand_scalar(sk_eg);
    EC_POINT_mul(C.g, P_kgc, s, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, P_ra, t_ra, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, Y_eg, sk_eg, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, P_eg, sk_eg, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, R_eg, t_ra, NULL, NULL, C.ctx);

    double v_reg[64], v_req[64], v_conf[64];
    size_t qlen = BN_num_bytes(C.q);
    size_t clen = PIDLEN + 2*C.ptlen + 2*TSLEN;

    for (int r = 0; r < runs; r++) {
        /* Registration (device side: req + credential verify) */
        BIGNUM *x = BN_new(), *r_k = BN_new(), *mu = BN_new(), *d = BN_new();
        EC_POINT *P = EC_POINT_new(C.g), *R = EC_POINT_new(C.g), *tmp = EC_POINT_new(C.g), *tmp2 = EC_POINT_new(C.g);
        unsigned char N[32], tau_reg[TSLEN], M[PIDLEN], mask[512], kreg[32], auth[32];
        unsigned char PID[PIDLEN], tissue[TSLEN], dtau[TSLEN], buf[1024];

        double t0 = now_ms();
        rand_scalar(x); RAND_bytes(N, 32); RAND_bytes(tau_reg, TSLEN);
        EC_POINT_mul(C.g, P, x, NULL, NULL, C.ctx);
        EC_POINT_mul(C.g, tmp, NULL, P_ra, x, C.ctx);
        H_mask("H1", tmp, N, 32, mask, PIDLEN);
        for (int i = 0; i < PIDLEN; i++) M[i] = RID[i] ^ mask[i];
        memcpy(buf, kboot, 32); memcpy(buf + 32, N, 32); memcpy(buf + 64, tau_reg, TSLEN);
        H("H7", buf, 64 + TSLEN, kreg);
        unsigned int al; HMAC(EVP_sha256(), kreg, 32, buf, 64 + TSLEN, auth, &al);
        double t_reg1 = now_ms() - t0;

        /* server issues (untimed) */
        RAND_bytes(PID, PIDLEN); RAND_bytes(tissue, TSLEN); RAND_bytes(dtau, TSLEN);
        rand_scalar(r_k); EC_POINT_mul(C.g, R, r_k, NULL, NULL, C.ctx);
        unsigned char *p = buf; memcpy(p, PID, PIDLEN); p += PIDLEN; p += pt2buf(P, p); p += pt2buf(R, p); p += pt2buf(P_kgc, p);
        Hq("H4", buf, p - buf, mu);
        BN_mod_mul(d, s, mu, C.q, C.ctx); BN_mod_add(d, d, r_k, C.q, C.ctx);
        unsigned char kgc_plain[512], kgc_ct[512], kgc_tag[32], kkgc[512];
        size_t kplen = PIDLEN + C.ptlen + qlen + 2*TSLEN;
        RAND_bytes(kgc_plain, kplen);
        EC_POINT_mul(C.g, tmp, NULL, P, s, C.ctx);
        H_mask("H1", tmp, N, 32, kkgc, kplen);
        for (size_t i = 0; i < kplen; i++) kgc_ct[i] = kgc_plain[i] ^ kkgc[i];
        HMAC(EVP_sha256(), kkgc, 32, kgc_plain, kplen, kgc_tag, &al);

        /* device finishes registration */
        t0 = now_ms();
        EC_POINT_mul(C.g, tmp, NULL, P_kgc, x, C.ctx);
        H_mask("H1", tmp, N, 32, kkgc, kplen);
        for (size_t i = 0; i < kplen; i++) kgc_plain[i] = kgc_ct[i] ^ kkgc[i];
        unsigned char tag2[32]; HMAC(EVP_sha256(), kkgc, 32, kgc_plain, kplen, tag2, &al);
        assert(memcmp(tag2, kgc_tag, 32) == 0);
        p = buf; memcpy(p, PID, PIDLEN); p += PIDLEN; p += pt2buf(P, p); p += pt2buf(R, p); p += pt2buf(P_kgc, p);
        Hq("H4", buf, p - buf, mu);
        EC_POINT_mul(C.g, tmp, d, NULL, NULL, C.ctx);
        EC_POINT_mul(C.g, tmp2, NULL, P_kgc, mu, C.ctx);
        EC_POINT_add(C.g, tmp2, tmp2, R, C.ctx);
        assert(EC_POINT_cmp(C.g, tmp, tmp2, C.ctx) == 0);
        double t_reg2 = now_ms() - t0;
        v_reg[r] = t_reg1 + t_reg2;

        /* Precompute cached x*Y_EG once per EG */
        EC_POINT *xYeg = EC_POINT_new(C.g);
        EC_POINT_mul(C.g, xYeg, NULL, Y_eg, x, C.ctx);

        /* Auth Request (3 T_pm + 2 T_H) */
        BIGNUM *a = BN_new(), *e = BN_new(), *nu = BN_new(), *S = BN_new(), *tt = BN_new();
        EC_POINT *T = EC_POINT_new(C.g), *E_pub = EC_POINT_new(C.g), *eYeg = EC_POINT_new(C.g);
        unsigned char tau_a[TSLEN], cred[512], C_ct[512];
        p = cred; memcpy(p, PID, PIDLEN); p += PIDLEN; p += pt2buf(P, p); p += pt2buf(R, p);
        memcpy(p, tissue, TSLEN); p += TSLEN; memcpy(p, dtau, TSLEN); p += TSLEN;

        t0 = now_ms();
        rand_scalar(a); rand_scalar(e); RAND_bytes(tau_a, TSLEN);
        EC_POINT_mul(C.g, T, a, NULL, NULL, C.ctx);
        EC_POINT_mul(C.g, E_pub, e, NULL, NULL, C.ctx);
        EC_POINT_mul(C.g, eYeg, NULL, Y_eg, e, C.ctx);
        H_mask("H1", eYeg, tau_a, TSLEN, mask, clen);
        for (size_t i = 0; i < clen; i++) C_ct[i] = cred[i] ^ mask[i];
        p = buf; memcpy(p, PID, PIDLEN); p += PIDLEN; memcpy(p, PID_eg, PIDLEN); p += PIDLEN;
        p += pt2buf(P, p); p += pt2buf(R, p); p += pt2buf(P_eg, p); p += pt2buf(R_eg, p);
        p += pt2buf(T, p); p += pt2buf(E_pub, p); memcpy(p, C_ct, clen); p += clen; memcpy(p, tau_a, TSLEN); p += TSLEN;
        Hq("H5", buf, p - buf, nu);
        BN_mod_add(tt, x, d, C.q, C.ctx); BN_mod_mul(tt, tt, nu, C.q, C.ctx); BN_mod_add(S, a, tt, C.q, C.ctx);
        v_req[r] = now_ms() - t0;

        /* EG response (untimed) */
        BIGNUM *b = BN_new(); rand_scalar(b);
        EC_POINT *B = EC_POINT_new(C.g), *Z1 = EC_POINT_new(C.g), *Z2 = EC_POINT_new(C.g), *EP = EC_POINT_new(C.g);
        EC_POINT_mul(C.g, B, b, NULL, NULL, C.ctx);
        EC_POINT_add(C.g, EP, E_pub, P, C.ctx);
        EC_POINT_mul(C.g, Z1, NULL, EP, sk_eg, C.ctx);
        EC_POINT_mul(C.g, Z2, NULL, EP, b, C.ctx);
        unsigned char tau_r[TSLEN], tr[1024], h6in[1200], k1[32], km1[32], eta[32];
        RAND_bytes(tau_r, TSLEN);
        unsigned char *u = tr;
        u += pt2buf(T, u); u += pt2buf(E_pub, u); memcpy(u, C_ct, clen); u += clen; u += BN_bn2binpad(S, u, qlen);
        u += pt2buf(B, u); memcpy(u, tau_a, TSLEN); u += TSLEN; memcpy(u, tau_r, TSLEN); u += TSLEN;
        p = h6in; p += pt2buf(Z1, p); p += pt2buf(Z2, p); memcpy(p, tr, u - tr); p += u - tr;
        H6_split(h6in, p - h6in, k1, km1);
        HMAC(EVP_sha256(), km1, 32, tr, u - tr, eta, &al);

        /* Device response confirmation (1 T_pm + 1 T_pa + 2 T_H with cached x*Y_EG) */
        t0 = now_ms();
        BIGNUM *ex = BN_new(); BN_mod_add(ex, e, x, C.q, C.ctx);
        EC_POINT_add(C.g, Z1, eYeg, xYeg, C.ctx);
        EC_POINT_mul(C.g, Z2, NULL, B, ex, C.ctx);
        u = tr;
        u += pt2buf(T, u); u += pt2buf(E_pub, u); memcpy(u, C_ct, clen); u += clen; u += BN_bn2binpad(S, u, qlen);
        u += pt2buf(B, u); memcpy(u, tau_a, TSLEN); u += TSLEN; memcpy(u, tau_r, TSLEN); u += TSLEN;
        p = h6in; p += pt2buf(Z1, p); p += pt2buf(Z2, p); memcpy(p, tr, u - tr); p += u - tr;
        unsigned char k2[32], km2[32], eta2[32];
        H6_split(h6in, p - h6in, k2, km2);
        HMAC(EVP_sha256(), km2, 32, tr, u - tr, eta2, &al);
        assert(memcmp(eta2, eta, 32) == 0 && memcmp(k1, k2, 32) == 0);
        v_conf[r] = now_ms() - t0;

        write_row(fp, C.name, "Ours", r, v_reg[r], v_req[r], v_conf[r]);

        BN_free(ex); BN_free(b); EC_POINT_free(B); EC_POINT_free(Z1); EC_POINT_free(Z2); EC_POINT_free(EP);
        BN_free(a); BN_free(e); BN_free(nu); BN_free(S); BN_free(tt);
        EC_POINT_free(T); EC_POINT_free(E_pub); EC_POINT_free(eYeg); EC_POINT_free(xYeg);
        BN_free(x); BN_free(r_k); BN_free(mu); BN_free(d);
        EC_POINT_free(P); EC_POINT_free(R); EC_POINT_free(tmp); EC_POINT_free(tmp2);
    }
    double m1, s1, m2, s2, m3, s3;
    mean_sd(v_reg, runs, &m1, &s1); mean_sd(v_req, runs, &m2, &s2); mean_sd(v_conf, runs, &m3, &s3);
    printf("DEV %-9s %-10s reg=%.4f+-%.4f req=%.4f+-%.4f conf=%.4f+-%.4f ms\n", C.name, "Ours", m1, s1, m2, s2, m3, s3);

    BN_free(s); BN_free(t_ra); BN_free(sk_eg);
    EC_POINT_free(P_kgc); EC_POINT_free(P_ra); EC_POINT_free(Y_eg); EC_POINT_free(P_eg); EC_POINT_free(R_eg);
}

/* ---------------- 2. BAEC ---------------- */
static void bench_baec(FILE *fp, int runs) {
    BIGNUM *s = BN_new(), *gsk = BN_new(); rand_scalar(s); rand_scalar(gsk);
    double v_reg[64], v_req[64], v_conf[64];
    unsigned char buf[512], msg[64], cipher[64], tau[TSLEN], pid[PIDLEN], vk[32], vkprev[32];
    RAND_bytes(msg, 64); RAND_bytes(pid, PIDLEN); RAND_bytes(vk, 32); RAND_bytes(vkprev, 32);

    for (int r = 0; r < runs; r++) {
        /* Registration: device sends (RID, tau_req) over secure channel and stores returned credential */
        double t0 = now_ms();
        unsigned char rid[PIDLEN]; RAND_bytes(rid, PIDLEN); RAND_bytes(tau, TSLEN);
        v_reg[r] = now_ms() - t0;

        BIGNUM *u = BN_new(), *sk = BN_new(), *h = BN_new(), *ri = BN_new(), *hstar = BN_new(), *delta = BN_new(), *t = BN_new();
        EC_POINT *U = EC_POINT_new(C.g), *R = EC_POINT_new(C.g), *ekpt = EC_POINT_new(C.g);
        rand_scalar(u); EC_POINT_mul(C.g, U, u, NULL, NULL, C.ctx);
        BN_mod_add(sk, s, u, C.q, C.ctx);
        unsigned char *p = buf; memcpy(p, pid, PIDLEN); p += PIDLEN; p += pt2buf(U, p);
        Hq("BAEC_H2", buf, p - buf, h);

        /* Auth request: 2 T_pm + 2 T_H + symmetric enc */
        t0 = now_ms();
        rand_scalar(ri); RAND_bytes(tau, TSLEN);
        EC_POINT_mul(C.g, R, ri, NULL, NULL, C.ctx);
        BN_mod_mul(t, ri, gsk, C.q, C.ctx);
        EC_POINT_mul(C.g, ekpt, t, NULL, NULL, C.ctx);
        unsigned char ek[32], mh[32], stream[64];
        p = buf; p += pt2buf(ekpt, p); H("BAEC_H1", buf, p - buf, ek);
        H("BAEC_MH", msg, 64, mh);
        H("BAEC_ENC", ek, 32, stream);
        for (int i = 0; i < 32; i++) cipher[i] = msg[i] ^ stream[i];
        p = buf; memcpy(p, pid, PIDLEN); p += PIDLEN; p += pt2buf(R, p); p += pt2buf(U, p);
        memcpy(p, cipher, 32); p += 32; memcpy(p, tau, TSLEN); p += TSLEN;
        Hq("BAEC_H3", buf, p - buf, hstar);
        BN_mod_mul(t, sk, hstar, C.q, C.ctx);
        BIGNUM *rh = BN_new(); BN_mod_mul(rh, ri, h, C.q, C.ctx);
        BN_mod_add(delta, t, rh, C.q, C.ctx); BN_free(rh);
        v_req[r] = now_ms() - t0;

        /* Confirm: verify NMSign hash-chain notification (2 hashes) */
        unsigned char auth[32], auth2[32], fin[64]; RAND_bytes(fin, 64);
        H("BAEC_H5", fin, 64, auth);
        t0 = now_ms();
        for (int i = 0; i < 32; i++) buf[i] = vk[i] ^ vkprev[i];
        H("BAEC_H5", fin, 64, auth2);
        H("BAEC_H4", cipher, 32, stream);
        assert(memcmp(auth, auth2, 32) == 0);
        v_conf[r] = now_ms() - t0;

        write_row(fp, C.name, "BAEC", r, v_reg[r], v_req[r], v_conf[r]);
        BN_free(u); BN_free(sk); BN_free(h); BN_free(ri); BN_free(hstar); BN_free(delta); BN_free(t);
        EC_POINT_free(U); EC_POINT_free(R); EC_POINT_free(ekpt);
    }
    double m1, s1, m2, s2, m3, s3;
    mean_sd(v_reg, runs, &m1, &s1); mean_sd(v_req, runs, &m2, &s2); mean_sd(v_conf, runs, &m3, &s3);
    printf("DEV %-9s %-10s reg=%.4f+-%.4f req=%.4f+-%.4f conf=%.4f+-%.4f ms\n", C.name, "BAEC", m1, s1, m2, s2, m3, s3);
    BN_free(s); BN_free(gsk);
}

/* ---------------- 3. BAME ---------------- */
static void bench_bame(FILE *fp, int runs) {
    BIGNUM *sk = BN_new(), *dsec = BN_new(); rand_scalar(sk); rand_scalar(dsec);
    EC_POINT *T_pub = EC_POINT_new(C.g), *X_dst = EC_POINT_new(C.g);
    EC_POINT_mul(C.g, T_pub, sk, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, X_dst, dsec, NULL, NULL, C.ctx);
    double v_reg[64], v_req[64], v_conf[64];
    unsigned char buf[512], aci[PIDLEN + TSLEN], msg[64], cipher[64]; RAND_bytes(msg, 64);

    for (int r = 0; r < runs; r++) {
        BIGNUM *x = BN_new(), *rk = BN_new(), *h1 = BN_new(), *d = BN_new();
        EC_POINT *X = EC_POINT_new(C.g), *R = EC_POINT_new(C.g), *tmp = EC_POINT_new(C.g), *tmp2 = EC_POINT_new(C.g);
        unsigned char s1k[32], rid[PIDLEN]; RAND_bytes(rid, PIDLEN); RAND_bytes(aci, sizeof aci);

        /* Reg request */
        double t0 = now_ms();
        rand_scalar(x); EC_POINT_mul(C.g, X, x, NULL, NULL, C.ctx);
        EC_POINT_mul(C.g, tmp, NULL, T_pub, x, C.ctx);
        unsigned char *p = buf; p += pt2buf(tmp, p); H("BAME_H4", buf, p - buf, s1k);
        double t_r1 = now_ms() - t0;

        /* server issues */
        rand_scalar(rk); EC_POINT_mul(C.g, R, rk, NULL, NULL, C.ctx);
        p = buf; p += pt2buf(T_pub, p); memcpy(p, aci, sizeof aci); p += sizeof aci; p += pt2buf(R, p); p += pt2buf(X, p);
        Hq("BAME_H2", buf, p - buf, h1);
        BN_mod_mul(d, sk, h1, C.q, C.ctx); BN_mod_add(d, d, rk, C.q, C.ctx);

        /* Reg finish */
        t0 = now_ms();
        p = buf; p += pt2buf(T_pub, p); memcpy(p, aci, sizeof aci); p += sizeof aci; p += pt2buf(R, p); p += pt2buf(X, p);
        Hq("BAME_H2", buf, p - buf, h1);
        EC_POINT_mul(C.g, tmp, d, NULL, NULL, C.ctx);
        EC_POINT_mul(C.g, tmp2, NULL, T_pub, h1, C.ctx);
        EC_POINT_add(C.g, tmp2, tmp2, R, C.ctx);
        assert(EC_POINT_cmp(C.g, tmp, tmp2, C.ctx) == 0);
        v_reg[r] = t_r1 + (now_ms() - t0);

        /* Auth request: 3 T_pm + 4 T_H + 3 T_mul */
        BIGNUM *v = BN_new(), *u = BN_new(), *h2 = BN_new(), *h3 = BN_new(), *h4 = BN_new(), *sig = BN_new(), *t = BN_new(), *t2 = BN_new();
        EC_POINT *V = EC_POINT_new(C.g), *U = EC_POINT_new(C.g), *s2p = EC_POINT_new(C.g);
        unsigned char s2k[32], mh[32];

        t0 = now_ms();
        rand_scalar(v); EC_POINT_mul(C.g, V, v, NULL, NULL, C.ctx);
        EC_POINT_mul(C.g, s2p, NULL, X_dst, v, C.ctx);
        p = buf; p += pt2buf(s2p, p); H("BAME_H5", buf, p - buf, s2k);
        H("BAME_MH", msg, 64, mh);
        for (int i = 0; i < 32; i++) cipher[i] = msg[i] ^ s2k[i];
        rand_scalar(u); EC_POINT_mul(C.g, U, u, NULL, NULL, C.ctx);
        p = buf; p += pt2buf(T_pub, p); memcpy(p, aci, sizeof aci); p += sizeof aci; p += pt2buf(R, p); p += pt2buf(X, p);
        Hq("BAME_H1", buf, p - buf, h1);
        p = buf; memcpy(p, aci, PIDLEN); p += PIDLEN; p += pt2buf(X, p); p += pt2buf(R, p); p += pt2buf(U, p);
        Hq("BAME_H2", buf, p - buf, h2); Hq("BAME_H3", buf, p - buf, h3); Hq("BAME_H4", buf, p - buf, h4);
        BN_mod_mul(t, h4, u, C.q, C.ctx);
        BN_mod_mul(t2, h3, d, C.q, C.ctx); BN_mod_add(t, t, t2, C.q, C.ctx);
        BN_mod_mul(t2, h2, x, C.q, C.ctx); BN_mod_add(sig, t, t2, C.q, C.ctx);
        v_req[r] = now_ms() - t0;
        v_conf[r] = 0.0;

        write_row(fp, C.name, "BAME", r, v_reg[r], v_req[r], v_conf[r]);
        BN_free(v); BN_free(u); BN_free(h2); BN_free(h3); BN_free(h4); BN_free(sig); BN_free(t); BN_free(t2);
        EC_POINT_free(V); EC_POINT_free(U); EC_POINT_free(s2p);
        BN_free(x); BN_free(rk); BN_free(h1); BN_free(d);
        EC_POINT_free(X); EC_POINT_free(R); EC_POINT_free(tmp); EC_POINT_free(tmp2);
    }
    double m1, s1, m2, s2, m3, s3;
    mean_sd(v_reg, runs, &m1, &s1); mean_sd(v_req, runs, &m2, &s2); mean_sd(v_conf, runs, &m3, &s3);
    printf("DEV %-9s %-10s reg=%.4f+-%.4f req=%.4f+-%.4f conf=%.4f+-%.4f ms\n", C.name, "BAME", m1, s1, m2, s2, m3, s3);
    BN_free(sk); BN_free(dsec); EC_POINT_free(T_pub); EC_POINT_free(X_dst);
}

/* ---------------- 4. PPT-CLAMA ---------------- */
static void bench_ppt(FILE *fp, int runs) {
    BIGNUM *s = BN_new(), *t_ra = BN_new(), *x_b = BN_new(), *d_b = BN_new(), *sk_b = BN_new();
    EC_POINT *P_pub = EC_POINT_new(C.g), *T_pub = EC_POINT_new(C.g), *P_b = EC_POINT_new(C.g), *R_b = EC_POINT_new(C.g), *Y_b = EC_POINT_new(C.g);
    rand_scalar(s); rand_scalar(t_ra); rand_scalar(x_b); rand_scalar(d_b);
    BN_mod_add(sk_b, x_b, d_b, C.q, C.ctx);
    EC_POINT_mul(C.g, P_pub, s, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, T_pub, t_ra, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, P_b, x_b, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, R_b, d_b, NULL, NULL, C.ctx);
    EC_POINT_mul(C.g, Y_b, sk_b, NULL, NULL, C.ctx);
    unsigned char PID_b[PIDLEN + TSLEN]; RAND_bytes(PID_b, sizeof PID_b);
    size_t qlen = BN_num_bytes(C.q);
    double v_reg[64], v_req[64], v_conf[64];
    unsigned char buf[1024], mask[512];

    for (int r = 0; r < runs; r++) {
        BIGNUM *x = BN_new(), *rk = BN_new(), *h1 = BN_new(), *h4 = BN_new(), *d = BN_new();
        EC_POINT *P = EC_POINT_new(C.g), *R = EC_POINT_new(C.g), *tmp = EC_POINT_new(C.g), *tmp2 = EC_POINT_new(C.g);
        unsigned char rid[PIDLEN], pid[PIDLEN + TSLEN]; RAND_bytes(rid, PIDLEN); RAND_bytes(pid, sizeof pid);

        /* Reg request */
        double t0 = now_ms();
        rand_scalar(x); EC_POINT_mul(C.g, P, x, NULL, NULL, C.ctx);
        unsigned char *p = buf; memcpy(p, rid, PIDLEN); p += PIDLEN; p += pt2buf(P, p);
        Hq("PPT_H1", buf, p - buf, h1);
        EC_POINT_mul(C.g, tmp, NULL, T_pub, x, C.ctx);
        H_mask("PPT_H2", tmp, NULL, 0, mask, PIDLEN + C.ptlen + qlen);
        double t_r1 = now_ms() - t0;

        /* Server issues */
        rand_scalar(rk); EC_POINT_mul(C.g, R, rk, NULL, NULL, C.ctx);
        p = buf; memcpy(p, pid, sizeof pid); p += sizeof pid; p += pt2buf(P, p); p += pt2buf(R, p);
        Hq("PPT_H4", buf, p - buf, h4);
        BN_mod_mul(d, s, h4, C.q, C.ctx); BN_mod_add(d, d, rk, C.q, C.ctx);

        /* Reg finish */
        t0 = now_ms();
        EC_POINT_mul(C.g, tmp, NULL, P_pub, x, C.ctx);
        H_mask("PPT_H2", tmp, NULL, 0, mask, sizeof pid + C.ptlen + qlen);
        EC_POINT_mul(C.g, tmp, NULL, T_pub, x, C.ctx);
        H_mask("PPT_H3", tmp, pid + PIDLEN, TSLEN, mask, PIDLEN);
        p = buf; memcpy(p, pid, sizeof pid); p += sizeof pid; p += pt2buf(P, p); p += pt2buf(R, p);
        Hq("PPT_H4", buf, p - buf, h4);
        EC_POINT_mul(C.g, tmp, d, NULL, NULL, C.ctx);
        EC_POINT_mul(C.g, tmp2, NULL, P_pub, h4, C.ctx);
        EC_POINT_add(C.g, tmp2, tmp2, R, C.ctx);
        assert(EC_POINT_cmp(C.g, tmp, tmp2, C.ctx) == 0);
        v_reg[r] = t_r1 + (now_ms() - t0);

        /* Auth request: Y_b precomputed/cached on equal footing, or compute?
         * Note: in Table 4, PPT-CLAMA device is 3T_pm+2T_pa+4T_H+3T_mul+T_inv
         * (computes Y_b = P_b + R_b + h_b P_pub, T1 = alpha G, T2 = alpha Y_b) */
        BIGNUM *a = BN_new(), *alpha = BN_new(), *inva = BN_new(), *hb = BN_new(), *h5 = BN_new(), *h6 = BN_new(), *S = BN_new(), *t = BN_new();
        EC_POINT *T1 = EC_POINT_new(C.g), *T2 = EC_POINT_new(C.g), *Yb = EC_POINT_new(C.g);
        unsigned char tau[TSLEN]; RAND_bytes(tau, TSLEN);

        t0 = now_ms();
        p = buf; memcpy(p, PID_b, sizeof PID_b); p += sizeof PID_b; p += pt2buf(P_b, p); p += pt2buf(R_b, p);
        Hq("PPT_H4", buf, p - buf, hb);
        EC_POINT_mul(C.g, Yb, NULL, P_pub, hb, C.ctx);
        EC_POINT_add(C.g, Yb, Yb, P_b, C.ctx); EC_POINT_add(C.g, Yb, Yb, R_b, C.ctx);
        do { rand_scalar(a); BN_mod_add(alpha, a, x, C.q, C.ctx); } while (BN_is_zero(alpha));
        EC_POINT_mul(C.g, T1, alpha, NULL, NULL, C.ctx);
        EC_POINT_mul(C.g, T2, NULL, Yb, alpha, C.ctx);
        p = buf; memcpy(p, pid, sizeof pid); p += sizeof pid; memcpy(p, PID_b, sizeof PID_b); p += sizeof PID_b;
        p += pt2buf(T1, p); p += pt2buf(T2, p); p += pt2buf(P, p); p += pt2buf(R, p);
        p += pt2buf(P_b, p); p += pt2buf(R_b, p); p += pt2buf(P_pub, p); memcpy(p, tau, TSLEN); p += TSLEN;
        Hq("PPT_H5", buf, p - buf, h5);
        p = buf; p += pt2buf(T1, p); p += pt2buf(T2, p); p += BN_bn2binpad(h5, p, qlen);
        Hq("PPT_H6", buf, p - buf, h6);
        BN_mod_mul(t, x, h6, C.q, C.ctx); BN_mod_add(t, t, d, C.q, C.ctx);
        BN_mod_mul(t, t, h5, C.q, C.ctx); BN_mod_inverse(inva, alpha, C.q, C.ctx);
        BN_mod_mul(S, t, inva, C.q, C.ctx);
        H_mask("PPT_H2", T1, NULL, 0, mask, qlen + sizeof pid + 2*C.ptlen + TSLEN);
        v_req[r] = now_ms() - t0;

        /* EG response (untimed) */
        BIGNUM *b = BN_new(), *beta = BN_new(); rand_scalar(b); BN_mod_add(beta, b, x_b, C.q, C.ctx);
        EC_POINT *T3 = EC_POINT_new(C.g), *T4 = EC_POINT_new(C.g);
        EC_POINT_mul(C.g, T3, NULL, T1, beta, C.ctx);
        EC_POINT_mul(C.g, T4, NULL, P, beta, C.ctx);
        unsigned char key1[32], m5[32], key2[32], m5_2[32];
        p = buf; p += pt2buf(T3, p); p += BN_bn2binpad(h5, p, qlen); H("PPT_H7", buf, p - buf, key1);
        p = buf; memcpy(p, key1, 32); p += 32; p += pt2buf(T4, p); H("PPT_H1", buf, p - buf, m5);

        /* Device finish auth: 1 T_pm + 1 T_inv + 2 T_H */
        t0 = now_ms();
        BIGNUM *invx = BN_new(), *sc = BN_new();
        BN_mod_inverse(invx, x, C.q, C.ctx);
        BN_mod_mul(sc, alpha, invx, C.q, C.ctx);
        EC_POINT_mul(C.g, T3, NULL, T4, sc, C.ctx);
        p = buf; p += pt2buf(T3, p); p += BN_bn2binpad(h5, p, qlen); H("PPT_H7", buf, p - buf, key2);
        p = buf; memcpy(p, key2, 32); p += 32; p += pt2buf(T4, p); H("PPT_H1", buf, p - buf, m5_2);
        assert(memcmp(m5, m5_2, 32) == 0);
        v_conf[r] = now_ms() - t0;

        write_row(fp, C.name, "PPT-CLAMA", r, v_reg[r], v_req[r], v_conf[r]);
        BN_free(invx); BN_free(sc); BN_free(b); BN_free(beta); EC_POINT_free(T3); EC_POINT_free(T4);
        BN_free(a); BN_free(alpha); BN_free(inva); BN_free(hb); BN_free(h5); BN_free(h6); BN_free(S); BN_free(t);
        EC_POINT_free(T1); EC_POINT_free(T2); EC_POINT_free(Yb);
        BN_free(x); BN_free(rk); BN_free(h1); BN_free(h4); BN_free(d);
        EC_POINT_free(P); EC_POINT_free(R); EC_POINT_free(tmp); EC_POINT_free(tmp2);
    }
    double m1, s1, m2, s2, m3, s3;
    mean_sd(v_reg, runs, &m1, &s1); mean_sd(v_req, runs, &m2, &s2); mean_sd(v_conf, runs, &m3, &s3);
    printf("DEV %-9s %-10s reg=%.4f+-%.4f req=%.4f+-%.4f conf=%.4f+-%.4f ms\n", C.name, "PPT-CLAMA", m1, s1, m2, s2, m3, s3);
    BN_free(s); BN_free(t_ra); BN_free(x_b); BN_free(d_b); BN_free(sk_b);
    EC_POINT_free(P_pub); EC_POINT_free(T_pub); EC_POINT_free(P_b); EC_POINT_free(R_b); EC_POINT_free(Y_b);
}

/* ---------------- 5. ECroA (PBC Type-A) ---------------- */
static void bench_ecroa(FILE *fp, pairing_t pairing, int runs) {
    element_t P, s1, s2, Ppub1, Ppub2;
    element_init_G1(P, pairing); element_init_G1(Ppub1, pairing); element_init_G1(Ppub2, pairing);
    element_init_Zr(s1, pairing); element_init_Zr(s2, pairing);
    element_random(P); element_random(s1); element_random(s2);
    element_mul_zn(Ppub1, P, s1); element_mul_zn(Ppub2, P, s2);

    double v_reg[64], v_req[64], v_conf[64];
    unsigned char buf[1024], msg[64], id2[PIDLEN], tau[TSLEN];
    RAND_bytes(msg, 64);

    for (int r = 0; r < runs; r++) {
        element_t rv, ID1, HID, SK1, SK2, lhs, rhs, hm, sigma, tmp;
        element_init_Zr(rv, pairing); element_init_Zr(hm, pairing);
        element_init_G1(ID1, pairing); element_init_G1(HID, pairing);
        element_init_G1(SK1, pairing); element_init_G1(SK2, pairing);
        element_init_G1(sigma, pairing); element_init_G1(tmp, pairing);
        element_init_GT(lhs, pairing); element_init_GT(rhs, pairing);

        /* Server issues credential (untimed) */
        element_random(rv); element_mul_zn(ID1, P, rv);
        RAND_bytes(id2, PIDLEN);
        int n1 = element_to_bytes(buf, ID1); memcpy(buf + n1, id2, PIDLEN);
        element_from_hash(HID, buf, n1 + PIDLEN);
        element_mul_zn(SK1, ID1, s1); element_mul_zn(SK2, HID, s2);

        /* Device registration finish: H_ID + 4 pairings */
        double t0 = now_ms();
        n1 = element_to_bytes(buf, ID1); memcpy(buf + n1, id2, PIDLEN);
        element_from_hash(HID, buf, n1 + PIDLEN);
        pairing_apply(lhs, SK1, P, pairing); pairing_apply(rhs, ID1, Ppub1, pairing);
        assert(element_cmp(lhs, rhs) == 0);
        pairing_apply(lhs, SK2, P, pairing); pairing_apply(rhs, HID, Ppub2, pairing);
        assert(element_cmp(lhs, rhs) == 0);
        v_reg[r] = now_ms() - t0;

        /* Device auth request: 1 T_pm^(1) + 1 T_pa^(1) + 1 T_H */
        t0 = now_ms();
        RAND_bytes(tau, TSLEN);
        memcpy(buf, msg, 64); memcpy(buf + 64, tau, TSLEN);
        element_from_hash(hm, buf, 64 + TSLEN);
        element_mul_zn(tmp, SK2, hm);
        element_add(sigma, SK1, tmp);
        v_req[r] = now_ms() - t0;
        v_conf[r] = 0.0;

        write_row(fp, C.name, "ECroA", r, v_reg[r], v_req[r], v_conf[r]);
        element_clear(rv); element_clear(hm); element_clear(ID1); element_clear(HID);
        element_clear(SK1); element_clear(SK2); element_clear(sigma); element_clear(tmp);
        element_clear(lhs); element_clear(rhs);
    }
    double m1, s1d, m2, s2d, m3, s3d;
    mean_sd(v_reg, runs, &m1, &s1d); mean_sd(v_req, runs, &m2, &s2d); mean_sd(v_conf, runs, &m3, &s3d);
    printf("DEV %-9s %-10s reg=%.4f+-%.4f req=%.4f+-%.4f conf=%.4f+-%.4f ms\n", C.name, "ECroA", m1, s1d, m2, s2d, m3, s3d);
    element_clear(P); element_clear(Ppub1); element_clear(Ppub2); element_clear(s1); element_clear(s2);
}

/* ---------------- 6. TPPA (PBC Type-A) ---------------- */
static void bench_tppa(FILE *fp, pairing_t pairing, int runs) {
    element_t P, s, Ppub;
    element_init_G1(P, pairing); element_init_G1(Ppub, pairing); element_init_Zr(s, pairing);
    element_random(P); element_random(s); element_mul_zn(Ppub, P, s);

    double v_reg[64], v_req[64], v_conf[64];
    unsigned char buf[1024], msg[64], pid[PIDLEN], tau[TSLEN];
    RAND_bytes(msg, 64);

    for (int r = 0; r < runs; r++) {
        element_t x_id, U_id, Q_id, D_id, lhs, rhs, ri, R, H1, H2, sig, tmp1, tmp2;
        element_init_Zr(x_id, pairing); element_init_Zr(ri, pairing);
        element_init_G1(U_id, pairing); element_init_G1(Q_id, pairing); element_init_G1(D_id, pairing);
        element_init_G1(R, pairing); element_init_G1(H1, pairing); element_init_G1(H2, pairing);
        element_init_G1(sig, pairing); element_init_G1(tmp1, pairing); element_init_G1(tmp2, pairing);
        element_init_GT(lhs, pairing); element_init_GT(rhs, pairing);

        /* Device reg request */
        double t0 = now_ms();
        element_random(x_id); element_mul_zn(U_id, P, x_id);
        double t_r1 = now_ms() - t0;

        /* Server issues */
        RAND_bytes(pid, PIDLEN);
        element_from_hash(Q_id, pid, PIDLEN);
        element_mul_zn(D_id, Q_id, s);

        /* Device reg finish: H0(PID) + 2 pairings */
        t0 = now_ms();
        element_from_hash(tmp1, pid, PIDLEN);
        assert(element_cmp(tmp1, Q_id) == 0);
        pairing_apply(lhs, D_id, P, pairing); pairing_apply(rhs, Q_id, Ppub, pairing);
        assert(element_cmp(lhs, rhs) == 0);
        v_reg[r] = t_r1 + (now_ms() - t0);

        /* Device auth request: 2 T_mtp + 3 T_pm^(1) + 2 T_pa^(1) */
        t0 = now_ms();
        RAND_bytes(tau, TSLEN);
        element_random(ri); element_mul_zn(R, P, ri);
        unsigned char *p = buf; memcpy(p, pid, PIDLEN); p += PIDLEN; memcpy(p, msg, 64); p += 64;
        p += element_to_bytes(p, U_id); p += element_to_bytes(p, Q_id); memcpy(p, tau, TSLEN); p += TSLEN;
        element_from_hash(H1, buf, p - buf);
        p = buf; memcpy(p, pid, PIDLEN); p += PIDLEN; memcpy(p, msg, 64); p += 64;
        p += element_to_bytes(p, R); memcpy(p, tau, TSLEN); p += TSLEN;
        element_from_hash(H2, buf, p - buf);
        element_mul_zn(tmp1, H1, x_id);
        element_mul_zn(tmp2, H2, ri);
        element_add(sig, D_id, tmp1);
        element_add(sig, sig, tmp2);
        v_req[r] = now_ms() - t0;
        v_conf[r] = 0.0;

        write_row(fp, C.name, "TPPA", r, v_reg[r], v_req[r], v_conf[r]);
        element_clear(x_id); element_clear(ri); element_clear(U_id); element_clear(Q_id); element_clear(D_id);
        element_clear(R); element_clear(H1); element_clear(H2); element_clear(sig); element_clear(tmp1); element_clear(tmp2);
        element_clear(lhs); element_clear(rhs);
    }
    double m1, s1d, m2, s2d, m3, s3d;
    mean_sd(v_reg, runs, &m1, &s1d); mean_sd(v_req, runs, &m2, &s2d); mean_sd(v_conf, runs, &m3, &s3d);
    printf("DEV %-9s %-10s reg=%.4f+-%.4f req=%.4f+-%.4f conf=%.4f+-%.4f ms\n", C.name, "TPPA", m1, s1d, m2, s2d, m3, s3d);
    element_clear(P); element_clear(Ppub); element_clear(s);
}

int main(int argc, char **argv) {
    int runs = argc > 1 ? atoi(argv[1]) : 50;
    const char *out_csv = argc > 2 ? argv[2] : "pi5_c_device_raw.csv";
    FILE *fp = fopen(out_csv, "w");
    assert(fp != NULL);
    fprintf(fp, "curve,scheme,run,dev_reg_ms,dev_req_ms,dev_confirm_ms\n");

    int nids[3] = {NID_secp160r1, NID_secp224r1, NID_X9_62_prime256v1};
    const char *names[3] = {"secp160r1", "secp224r1", "secp256r1"};
    const char *labels[3] = {"80-bit", "112-bit", "128-bit"};
    int secs[3] = {80, 112, 128};
    int rbits[3] = {160, 224, 256};
    int qbits[3] = {512, 1024, 1536};

    for (int c = 0; c < 3; c++) {
        C.nid = nids[c]; C.name = names[c]; C.sec_label = labels[c];
        C.sec = secs[c]; C.pbc_rbits = rbits[c]; C.pbc_qbits = qbits[c];
        C.g = EC_GROUP_new_by_curve_name(C.nid); C.ctx = BN_CTX_new(); C.q = BN_new();
        EC_GROUP_get_order(C.g, C.q, C.ctx);
        EC_GROUP_precompute_mult(C.g, C.ctx);
        C.ptlen = EC_POINT_point2oct(C.g, EC_GROUP_get0_generator(C.g), POINT_CONVERSION_UNCOMPRESSED, NULL, 0, C.ctx);

        pbc_param_t param; pairing_t pairing;
        pbc_param_init_a_gen(param, rbits[c], qbits[c]);
        pairing_init_pbc_param(pairing, param);

        bench_ours(fp, runs);
        bench_baec(fp, runs);
        bench_bame(fp, runs);
        bench_ppt(fp, runs);
        bench_ecroa(fp, pairing, runs);
        bench_tppa(fp, pairing, runs);

        pairing_clear(pairing); pbc_param_clear(param);
        BN_free(C.q); BN_CTX_free(C.ctx); EC_GROUP_free(C.g);
        fflush(stdout); fflush(fp);
    }
    fclose(fp);
    printf("Saved raw device data to %s\n", out_csv);
    return 0;
}

/*
 * Shared cryptographic primitives and TCP framing helpers for the
 * IIoT certificateless batch authentication LAN demo (NIST P-256 / OpenSSL 3).
 */
#ifndef PROTO_COMMON_H
#define PROTO_COMMON_H

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_GW_IP   "192.168.50.1"
#define DEFAULT_PORT    9000
#define MAX_BATCH       128

#define PIDLEN          16
#define TSLEN           8
#define P256_PTLEN      65   /* Uncompressed NIST P-256 point */
#define P256_QLEN       32   /* NIST P-256 scalar */
#define CRED_LEN        (PIDLEN + 2 * P256_PTLEN + 2 * TSLEN) /* 162 bytes */
#define KGC_PLAIN_LEN   (PIDLEN + P256_PTLEN + P256_QLEN + 2 * TSLEN) /* 129 bytes */
#define MAX_SKEW_SEC    300  /* 5-minute timestamp freshness window */

/* Pre-provisioned bootstrap secret for the LAN demo (32 bytes) */
static const unsigned char DEMO_KBOOT[32] = {
    0x49, 0x49, 0x6f, 0x54, 0x2d, 0x43, 0x4c, 0x2d,
    0x42, 0x61, 0x74, 0x63, 0x68, 0x2d, 0x41, 0x75,
    0x74, 0x68, 0x2d, 0x4b, 0x62, 0x6f, 0x6f, 0x74,
    0x2d, 0x32, 0x30, 0x32, 0x36, 0x2d, 0x30, 0x31
};

/* Message types */
enum {
    MSG_SETUP_REQ  = 1,
    MSG_SETUP_RESP = 2,
    MSG_REG_REQ    = 3,
    MSG_REG_RESP   = 4,
    MSG_AUTH_REQ   = 5,
    MSG_AUTH_RESP  = 6
};

typedef struct {
    EC_GROUP *g;
    BIGNUM *q;
    BN_CTX *ctx;
} ProtoCurve;

static ProtoCurve PC;

static void curve_init(void) {
    PC.g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    PC.ctx = BN_CTX_new();
    PC.q = BN_new();
    if (!PC.g || !PC.ctx || !PC.q) {
        fprintf(stderr, "Failed to initialize P-256 curve\n");
        exit(1);
    }
    EC_GROUP_get_order(PC.g, PC.q, PC.ctx);
    EC_GROUP_precompute_mult(PC.g, PC.ctx);
}

static void curve_free(void) {
    BN_free(PC.q);
    BN_CTX_free(PC.ctx);
    EC_GROUP_free(PC.g);
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec * 1e-6;
}

static uint64_t now_epoch_s(void) {
    return (uint64_t)time(NULL);
}

static void put_u64_be(unsigned char out[8], uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        out[i] = (unsigned char)(v & 0xff);
        v >>= 8;
    }
}

static inline uint64_t get_u64_be(const unsigned char in[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | in[i];
    return v;
}

static int pt2buf(const EC_POINT *P, unsigned char out[P256_PTLEN]) {
    size_t n = EC_POINT_point2oct(PC.g, P, POINT_CONVERSION_UNCOMPRESSED, out, P256_PTLEN, PC.ctx);
    return (n == P256_PTLEN) ? 0 : -1;
}

static EC_POINT *buf2pt(const unsigned char in[P256_PTLEN]) {
    EC_POINT *P = EC_POINT_new(PC.g);
    if (!P) return NULL;
    if (EC_POINT_oct2point(PC.g, P, in, P256_PTLEN, PC.ctx) != 1 ||
        EC_POINT_is_on_curve(PC.g, P, PC.ctx) != 1 ||
        EC_POINT_is_at_infinity(PC.g, P)) {
        EC_POINT_free(P);
        return NULL;
    }
    return P;
}

static void rand_scalar(BIGNUM *r) {
    do {
        BN_rand_range(r, PC.q);
    } while (BN_is_zero(r));
}

static void H_sha256(const char *tag, const unsigned char *d, size_t len, unsigned char out[32]) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_DigestInit_ex(m, EVP_sha256(), NULL);
    EVP_DigestUpdate(m, tag, strlen(tag));
    EVP_DigestUpdate(m, d, len);
    unsigned int ol = 0;
    EVP_DigestFinal_ex(m, out, &ol);
    EVP_MD_CTX_free(m);
}

static void H6_split(const unsigned char *d, size_t len, unsigned char key[32], unsigned char kmac[32]) {
    unsigned char out[64];
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_DigestInit_ex(m, EVP_sha512(), NULL);
    EVP_DigestUpdate(m, "H6", 2);
    EVP_DigestUpdate(m, d, len);
    unsigned int ol = 0;
    EVP_DigestFinal_ex(m, out, &ol);
    EVP_MD_CTX_free(m);
    memcpy(key, out, 32);
    memcpy(kmac, out + 32, 32);
}

static void Hq(const char *tag, const unsigned char *d, size_t len, BIGNUM *r) {
    unsigned char h[32];
    H_sha256(tag, d, len, h);
    BN_bin2bn(h, 32, r);
    BN_nnmod(r, r, PC.q, PC.ctx);
    if (BN_is_zero(r)) BN_one(r);
}

static void H_mask(const char *tag, const EC_POINT *X, const unsigned char *ctx, size_t clen,
                   unsigned char *out, size_t outlen) {
    unsigned char buf[P256_PTLEN + 64 + 4];
    pt2buf(X, buf);
    if (clen > 0) memcpy(buf + P256_PTLEN, ctx, clen);
    for (uint32_t c = 0; outlen > 0; c++) {
        buf[P256_PTLEN + clen + 0] = (unsigned char)(c & 0xff);
        buf[P256_PTLEN + clen + 1] = (unsigned char)((c >> 8) & 0xff);
        buf[P256_PTLEN + clen + 2] = (unsigned char)((c >> 16) & 0xff);
        buf[P256_PTLEN + clen + 3] = (unsigned char)((c >> 24) & 0xff);
        unsigned char h[32];
        H_sha256(tag, buf, P256_PTLEN + clen + 4, h);
        size_t k = outlen < 32 ? outlen : 32;
        memcpy(out, h, k);
        out += k;
        outlen -= k;
    }
}

static void compute_mu(const unsigned char PID[PIDLEN], const EC_POINT *P, const EC_POINT *R,
                       const EC_POINT *P_kgc, BIGNUM *mu) {
    unsigned char buf[PIDLEN + 3 * P256_PTLEN];
    unsigned char *p = buf;
    memcpy(p, PID, PIDLEN); p += PIDLEN;
    pt2buf(P, p); p += P256_PTLEN;
    pt2buf(R, p); p += P256_PTLEN;
    pt2buf(P_kgc, p); p += P256_PTLEN;
    Hq("H4", buf, (size_t)(p - buf), mu);
}

static void compute_nu(const unsigned char PID[PIDLEN], const unsigned char PID_eg[PIDLEN],
                       const EC_POINT *P, const EC_POINT *R,
                       const EC_POINT *P_eg, const EC_POINT *R_eg,
                       const EC_POINT *T, const EC_POINT *E_pub,
                       const unsigned char C_ct[CRED_LEN], const unsigned char tau_a[TSLEN],
                       BIGNUM *nu) {
    unsigned char buf[2 * PIDLEN + 6 * P256_PTLEN + CRED_LEN + TSLEN];
    unsigned char *p = buf;
    memcpy(p, PID, PIDLEN); p += PIDLEN;
    memcpy(p, PID_eg, PIDLEN); p += PIDLEN;
    pt2buf(P, p); p += P256_PTLEN;
    pt2buf(R, p); p += P256_PTLEN;
    pt2buf(P_eg, p); p += P256_PTLEN;
    pt2buf(R_eg, p); p += P256_PTLEN;
    pt2buf(T, p); p += P256_PTLEN;
    pt2buf(E_pub, p); p += P256_PTLEN;
    memcpy(p, C_ct, CRED_LEN); p += CRED_LEN;
    memcpy(p, tau_a, TSLEN); p += TSLEN;
    Hq("H5", buf, (size_t)(p - buf), nu);
}

static void print_hex(const char *label, const unsigned char *buf, size_t len) {
    printf("%s", label);
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

/* ---------------- Length-prefixed TCP framing ---------------- */

static int send_all(int fd, const unsigned char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, unsigned char *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

/* Frame format: [1 byte type][4 bytes big-endian payload length][payload] */
static int send_frame(int fd, uint8_t type, const unsigned char *payload, uint32_t len) {
    unsigned char hdr[5];
    hdr[0] = type;
    uint32_t net_len = htonl(len);
    memcpy(hdr + 1, &net_len, 4);
    if (send_all(fd, hdr, 5) != 0) return -1;
    if (len > 0 && send_all(fd, payload, len) != 0) return -1;
    return 0;
}

static int recv_frame(int fd, uint8_t *type, unsigned char **payload, uint32_t *len) {
    unsigned char hdr[5];
    if (recv_all(fd, hdr, 5) != 0) return -1;
    *type = hdr[0];
    uint32_t net_len = 0;
    memcpy(&net_len, hdr + 1, 4);
    *len = ntohl(net_len);
    if (*len > 1024 * 1024) return -1; /* 1 MB sanity cap */
    if (*len == 0) {
        *payload = NULL;
        return 0;
    }
    *payload = (unsigned char *)malloc(*len);
    if (!*payload) return -1;
    if (recv_all(fd, *payload, *len) != 0) {
        free(*payload);
        *payload = NULL;
        return -1;
    }
    return 0;
}

#endif /* PROTO_COMMON_H */

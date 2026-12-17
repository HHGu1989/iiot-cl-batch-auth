/*
 * Edge Gateway + RA + KGC TCP server for the IIoT certificateless batch
 * authentication LAN demo (NIST P-256 / OpenSSL 3).
 *
 * Default listen address: 0.0.0.0:9000 (reachable from Raspberry Pi at 192.168.50.1:9000).
 * Usage: ./demo_gateway [port]
 */
#include "proto_common.h"

#define AUTH_ITEM_LEN (P256_PTLEN + P256_PTLEN + CRED_LEN + P256_QLEN + TSLEN) /* 332 B */
#define RESP_ITEM_LEN (1 + P256_PTLEN + TSLEN + 32)                            /* 106 B */
#define LCRED_CAP     4096

/* Simple in-memory credential registry L_cred */
typedef struct {
    unsigned char dig[32];
    int used;
} CredSlot;

static CredSlot Lcred[LCRED_CAP];
static size_t Lcred_count = 0;

static void lcred_add(const unsigned char dig[32]) {
    uint64_t h = 0;
    memcpy(&h, dig, 8);
    size_t idx = (size_t)(h & (LCRED_CAP - 1));
    for (size_t probe = 0; probe < LCRED_CAP; probe++) {
        size_t pos = (idx + probe) & (LCRED_CAP - 1);
        if (!Lcred[pos].used) {
            memcpy(Lcred[pos].dig, dig, 32);
            Lcred[pos].used = 1;
            Lcred_count++;
            return;
        }
        if (memcmp(Lcred[pos].dig, dig, 32) == 0) return;
    }
}

static int lcred_exists(const unsigned char dig[32]) {
    uint64_t h = 0;
    memcpy(&h, dig, 8);
    size_t idx = (size_t)(h & (LCRED_CAP - 1));
    for (size_t probe = 0; probe < LCRED_CAP; probe++) {
        size_t pos = (idx + probe) & (LCRED_CAP - 1);
        if (!Lcred[pos].used) return 0;
        if (memcmp(Lcred[pos].dig, dig, 32) == 0) return 1;
    }
    return 0;
}

/* Gateway / RA / KGC keys */
static BIGNUM *g_s, *g_t_ra, *g_sk_eg;
static EC_POINT *g_P_kgc, *g_P_ra, *g_P_eg, *g_R_eg, *g_Y_eg;
static unsigned char g_PID_eg[PIDLEN];

static void gateway_init_keys(void) {
    g_s = BN_new();
    g_t_ra = BN_new();
    g_sk_eg = BN_new();
    g_P_kgc = EC_POINT_new(PC.g);
    g_P_ra  = EC_POINT_new(PC.g);
    g_P_eg  = EC_POINT_new(PC.g);
    g_R_eg  = EC_POINT_new(PC.g);
    g_Y_eg  = EC_POINT_new(PC.g);

    rand_scalar(g_s);
    rand_scalar(g_t_ra);
    rand_scalar(g_sk_eg);
    RAND_bytes(g_PID_eg, PIDLEN);

    EC_POINT_mul(PC.g, g_P_kgc, g_s, NULL, NULL, PC.ctx);
    EC_POINT_mul(PC.g, g_P_ra,  g_t_ra, NULL, NULL, PC.ctx);
    EC_POINT_mul(PC.g, g_P_eg,  g_sk_eg, NULL, NULL, PC.ctx);
    EC_POINT_mul(PC.g, g_R_eg,  g_t_ra, NULL, NULL, PC.ctx);
    EC_POINT_mul(PC.g, g_Y_eg,  g_sk_eg, NULL, NULL, PC.ctx);
}

static void handle_setup(int cfd) {
    unsigned char resp[5 * P256_PTLEN + PIDLEN];
    unsigned char *p = resp;
    pt2buf(g_P_kgc, p); p += P256_PTLEN;
    pt2buf(g_P_ra,  p); p += P256_PTLEN;
    pt2buf(g_P_eg,  p); p += P256_PTLEN;
    pt2buf(g_R_eg,  p); p += P256_PTLEN;
    pt2buf(g_Y_eg,  p); p += P256_PTLEN;
    memcpy(p, g_PID_eg, PIDLEN); p += PIDLEN;
    send_frame(cfd, MSG_SETUP_RESP, resp, (uint32_t)(p - resp));
    printf("[Gateway] Sent public system parameters (P-256, 128-bit).\n");
}

static void handle_registration(int cfd, const unsigned char *req, uint32_t len) {
    const uint32_t expected = P256_PTLEN + PIDLEN + 32 + TSLEN + 32;
    unsigned char fail = 0;
    if (len != expected) {
        fprintf(stderr, "[RA] Invalid registration request length (%u != %u)\n", len, expected);
        send_frame(cfd, MSG_REG_RESP, &fail, 1);
        return;
    }

    double t0 = now_ms();
    const unsigned char *p = req;
    EC_POINT *P = buf2pt(p); p += P256_PTLEN;
    const unsigned char *M = p; p += PIDLEN;
    const unsigned char *N = p; p += 32;
    const unsigned char *tau_reg = p; p += TSLEN;
    const unsigned char *auth = p;

    if (!P) {
        fprintf(stderr, "[RA] Rejected: invalid device public key point P.\n");
        send_frame(cfd, MSG_REG_RESP, &fail, 1);
        return;
    }

    uint64_t ts = get_u64_be(tau_reg);
    uint64_t now = now_epoch_s();
    uint64_t diff = (now >= ts) ? (now - ts) : (ts - now);
    if (diff > MAX_SKEW_SEC) {
        fprintf(stderr, "[RA] Rejected: stale registration timestamp (skew=%llu s).\n",
                (unsigned long long)diff);
        EC_POINT_free(P);
        send_frame(cfd, MSG_REG_RESP, &fail, 1);
        return;
    }

    /* RA unmasks RID and verifies bootstrap HMAC */
    EC_POINT *K_ra = EC_POINT_new(PC.g);
    EC_POINT_mul(PC.g, K_ra, NULL, P, g_t_ra, PC.ctx);
    unsigned char mask[PIDLEN], RID[PIDLEN];
    H_mask("H1", K_ra, N, 32, mask, PIDLEN);
    for (int i = 0; i < PIDLEN; i++) RID[i] = M[i] ^ mask[i];

    unsigned char kreg_in[32 + 32 + TSLEN], kreg[32];
    memcpy(kreg_in, DEMO_KBOOT, 32);
    memcpy(kreg_in + 32, N, 32);
    memcpy(kreg_in + 64, tau_reg, TSLEN);
    H_sha256("H7", kreg_in, sizeof(kreg_in), kreg);

    unsigned char auth_in[PIDLEN + P256_PTLEN + 32 + TSLEN], auth_chk[32];
    unsigned char *q = auth_in;
    memcpy(q, RID, PIDLEN); q += PIDLEN;
    pt2buf(P, q); q += P256_PTLEN;
    memcpy(q, N, 32); q += 32;
    memcpy(q, tau_reg, TSLEN); q += TSLEN;
    unsigned int al = 0;
    HMAC(EVP_sha256(), kreg, 32, auth_in, (size_t)(q - auth_in), auth_chk, &al);

    if (CRYPTO_memcmp(auth, auth_chk, 32) != 0) {
        fprintf(stderr, "[RA] Rejected: bootstrap authentication HMAC mismatch.\n");
        EC_POINT_free(K_ra);
        EC_POINT_free(P);
        send_frame(cfd, MSG_REG_RESP, &fail, 1);
        return;
    }

    /* RA generates PID; KGC issues partial private key (R, d) */
    unsigned char pid_mask[PIDLEN], PID[PIDLEN], t_issue[TSLEN], dtau[TSLEN];
    H_mask("H3", K_ra, tau_reg, TSLEN, pid_mask, PIDLEN);
    for (int i = 0; i < PIDLEN; i++) PID[i] = RID[i] ^ pid_mask[i];
    put_u64_be(t_issue, now);
    put_u64_be(dtau, 86400); /* 24h validity */

    BIGNUM *r_k = BN_new(), *mu = BN_new(), *d = BN_new();
    EC_POINT *R = EC_POINT_new(PC.g);
    rand_scalar(r_k);
    EC_POINT_mul(PC.g, R, r_k, NULL, NULL, PC.ctx);
    compute_mu(PID, P, R, g_P_kgc, mu);
    BN_mod_mul(d, g_s, mu, PC.q, PC.ctx);
    BN_mod_add(d, d, r_k, PC.q, PC.ctx);

    /* Record credential digest in L_cred */
    unsigned char cred[CRED_LEN], cred_dig[32];
    q = cred;
    memcpy(q, PID, PIDLEN); q += PIDLEN;
    pt2buf(P, q); q += P256_PTLEN;
    pt2buf(R, q); q += P256_PTLEN;
    memcpy(q, t_issue, TSLEN); q += TSLEN;
    memcpy(q, dtau, TSLEN); q += TSLEN;
    H_sha256("Lc", cred, CRED_LEN, cred_dig);
    lcred_add(cred_dig);

    /* Encrypt credential package for device under K_kgc = s * P */
    unsigned char plain[KGC_PLAIN_LEN], kkgc[KGC_PLAIN_LEN], resp[1 + KGC_PLAIN_LEN + 32];
    q = plain;
    memcpy(q, PID, PIDLEN); q += PIDLEN;
    pt2buf(R, q); q += P256_PTLEN;
    BN_bn2binpad(d, q, P256_QLEN); q += P256_QLEN;
    memcpy(q, t_issue, TSLEN); q += TSLEN;
    memcpy(q, dtau, TSLEN); q += TSLEN;

    EC_POINT *K_kgc = EC_POINT_new(PC.g);
    EC_POINT_mul(PC.g, K_kgc, NULL, P, g_s, PC.ctx);
    H_mask("H1", K_kgc, N, 32, kkgc, KGC_PLAIN_LEN);

    resp[0] = 1;
    for (size_t i = 0; i < KGC_PLAIN_LEN; i++) resp[1 + i] = plain[i] ^ kkgc[i];
    HMAC(EVP_sha256(), kkgc, 32, plain, KGC_PLAIN_LEN, resp + 1 + KGC_PLAIN_LEN, &al);

    double elapsed = now_ms() - t0;
    send_frame(cfd, MSG_REG_RESP, resp, sizeof(resp));
    printf("[RA+KGC] Registered device (%.3f ms, L_cred entries=%zu) -> ", elapsed, Lcred_count);
    print_hex("PID=", PID, PIDLEN);

    EC_POINT_free(K_kgc);
    EC_POINT_free(K_ra);
    EC_POINT_free(P);
    EC_POINT_free(R);
    BN_free(r_k);
    BN_free(mu);
    BN_free(d);
}

typedef struct {
    EC_POINT *T, *E_pub, *W, *P, *R;
    BIGNUM *S, *mu, *nu;
    unsigned char C_ct[CRED_LEN];
    unsigned char tau_a[TSLEN];
    unsigned char PID[PIDLEN];
    int recovered;
} ParsedReq;

static int verify_one(const ParsedReq *q) {
    if (!q->recovered) return 0;
    EC_POINT *L = EC_POINT_new(PC.g), *Y = EC_POINT_new(PC.g), *Rr = EC_POINT_new(PC.g);
    EC_POINT_mul(PC.g, L, q->S, NULL, NULL, PC.ctx);
    EC_POINT_mul(PC.g, Y, NULL, g_P_kgc, q->mu, PC.ctx);
    EC_POINT_add(PC.g, Y, Y, q->P, PC.ctx);
    EC_POINT_add(PC.g, Y, Y, q->R, PC.ctx);
    EC_POINT_mul(PC.g, Rr, NULL, Y, q->nu, PC.ctx);
    EC_POINT_add(PC.g, Rr, Rr, q->T, PC.ctx);
    int ok = (EC_POINT_cmp(PC.g, L, Rr, PC.ctx) == 0);
    EC_POINT_free(L);
    EC_POINT_free(Y);
    EC_POINT_free(Rr);
    return ok;
}

static int batch_check(const ParsedReq *reqs, const int *idx, int m) {
    BIGNUM *w = BN_new(), *sumS = BN_new(), *sumMu = BN_new(), *t = BN_new(), *wn = BN_new();
    EC_POINT *Rr = EC_POINT_new(PC.g);
    BN_zero(sumS);
    BN_zero(sumMu);

    const EC_POINT *pts[2 * MAX_BATCH + 1];
    BIGNUM *sc[2 * MAX_BATCH + 1];
    EC_POINT *PR[MAX_BATCH];

    for (int j = 0; j < m; j++) {
        const ParsedReq *q = &reqs[idx[j]];
        BN_rand(w, 128, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY);
        BN_add_word(w, 1);
        BN_mod_mul(t, w, q->S, PC.q, PC.ctx);
        BN_mod_add(sumS, sumS, t, PC.q, PC.ctx);
        BN_mod_mul(wn, w, q->nu, PC.q, PC.ctx);
        BN_mod_mul(t, wn, q->mu, PC.q, PC.ctx);
        BN_mod_add(sumMu, sumMu, t, PC.q, PC.ctx);

        PR[j] = EC_POINT_new(PC.g);
        EC_POINT_add(PC.g, PR[j], q->P, q->R, PC.ctx);
        pts[2 * j]     = q->T;  sc[2 * j]     = BN_dup(w);
        pts[2 * j + 1] = PR[j]; sc[2 * j + 1] = BN_dup(wn);
    }
    pts[2 * m] = g_P_kgc;
    sc[2 * m]  = BN_dup(sumMu);

    BIGNUM *negS = BN_new();
    BN_sub(negS, PC.q, sumS);
    EC_POINTs_mul(PC.g, Rr, negS, (size_t)(2 * m + 1), pts, (const BIGNUM **)sc, PC.ctx);
    int ok = EC_POINT_is_at_infinity(PC.g, Rr);

    BN_free(negS);
    for (int k = 0; k < 2 * m + 1; k++) BN_free(sc[k]);
    for (int j = 0; j < m; j++) EC_POINT_free(PR[j]);
    BN_free(w); BN_free(sumS); BN_free(sumMu); BN_free(t); BN_free(wn);
    EC_POINT_free(Rr);
    return ok;
}

static void batch_split(const ParsedReq *reqs, const int *idx, int m, int *acc, int known_bad) {
    if (m == 1) {
        acc[idx[0]] = verify_one(&reqs[idx[0]]);
        return;
    }
    int ok = 0;
    if (!known_bad) ok = batch_check(reqs, idx, m);
    if (ok) {
        for (int j = 0; j < m; j++) acc[idx[j]] = 1;
        return;
    }
    int h = m / 2;
    int okL = (h == 1) ? (acc[idx[0]] = verify_one(&reqs[idx[0]])) : batch_check(reqs, idx, h);
    if (h > 1) {
        if (okL) for (int j = 0; j < h; j++) acc[idx[j]] = 1;
        else batch_split(reqs, idx, h, acc, 1);
    }
    batch_split(reqs, idx + h, m - h, acc, okL);
}

static void handle_auth(int cfd, const unsigned char *req, uint32_t len) {
    if (len < 2) return;
    uint16_t n = (uint16_t)((req[0] << 8) | req[1]);
    if (n == 0 || n > MAX_BATCH || len != (uint32_t)(2 + n * AUTH_ITEM_LEN)) {
        fprintf(stderr, "[Gateway] Invalid auth batch (n=%u, len=%u).\n", n, len);
        return;
    }

    ParsedReq reqs[MAX_BATCH];
    memset(reqs, 0, sizeof(reqs));
    int valid_idx[MAX_BATCH];
    int n_rec = 0;
    int acc[MAX_BATCH] = {0};

    double t0 = now_ms();
    uint64_t now = now_epoch_s();

    /* Step 1: Credential recovery & L_cred lookup */
    for (int i = 0; i < n; i++) {
        const unsigned char *p = req + 2 + i * AUTH_ITEM_LEN;
        reqs[i].T = buf2pt(p); p += P256_PTLEN;
        reqs[i].E_pub = buf2pt(p); p += P256_PTLEN;
        memcpy(reqs[i].C_ct, p, CRED_LEN); p += CRED_LEN;
        reqs[i].S = BN_bin2bn(p, P256_QLEN, NULL); p += P256_QLEN;
        memcpy(reqs[i].tau_a, p, TSLEN);

        if (!reqs[i].T || !reqs[i].E_pub || !reqs[i].S) continue;

        uint64_t ts = get_u64_be(reqs[i].tau_a);
        uint64_t diff = (now >= ts) ? (now - ts) : (ts - now);
        if (diff > MAX_SKEW_SEC) continue;

        reqs[i].W = EC_POINT_new(PC.g);
        EC_POINT_mul(PC.g, reqs[i].W, NULL, reqs[i].E_pub, g_sk_eg, PC.ctx);
        unsigned char mask[CRED_LEN], cred[CRED_LEN], dg[32];
        H_mask("H1", reqs[i].W, reqs[i].tau_a, TSLEN, mask, CRED_LEN);
        for (size_t k = 0; k < CRED_LEN; k++) cred[k] = reqs[i].C_ct[k] ^ mask[k];
        H_sha256("Lc", cred, CRED_LEN, dg);
        if (!lcred_exists(dg)) continue;

        memcpy(reqs[i].PID, cred, PIDLEN);
        reqs[i].P = buf2pt(cred + PIDLEN);
        reqs[i].R = buf2pt(cred + PIDLEN + P256_PTLEN);
        if (!reqs[i].P || !reqs[i].R) continue;

        reqs[i].mu = BN_new();
        reqs[i].nu = BN_new();
        compute_mu(reqs[i].PID, reqs[i].P, reqs[i].R, g_P_kgc, reqs[i].mu);
        compute_nu(reqs[i].PID, g_PID_eg, reqs[i].P, reqs[i].R, g_P_eg, g_R_eg,
                   reqs[i].T, reqs[i].E_pub, reqs[i].C_ct, reqs[i].tau_a, reqs[i].nu);
        reqs[i].recovered = 1;
        valid_idx[n_rec++] = i;
    }
    double t_rec = now_ms() - t0;

    /* Step 2: Single or MSM batch verification */
    double t1 = now_ms();
    if (n_rec == 1) {
        acc[valid_idx[0]] = verify_one(&reqs[valid_idx[0]]);
    } else if (n_rec > 1) {
        batch_split(reqs, valid_idx, n_rec, acc, 0);
    }
    double t_ver = now_ms() - t1;

    /* Step 3: Response & session key derivation */
    double t2 = now_ms();
    uint32_t resp_len = (uint32_t)(2 + n * RESP_ITEM_LEN);
    unsigned char *resp = (unsigned char *)calloc(1, resp_len);
    resp[0] = (unsigned char)(n >> 8);
    resp[1] = (unsigned char)(n & 0xff);

    int n_ok = 0;
    unsigned char first_ksess[32] = {0};

    for (int i = 0; i < n; i++) {
        unsigned char *out = resp + 2 + i * RESP_ITEM_LEN;
        if (!acc[i]) {
            out[0] = 0;
            continue;
        }
        n_ok++;
        BIGNUM *b = BN_new();
        rand_scalar(b);
        EC_POINT *B = EC_POINT_new(PC.g), *EP = EC_POINT_new(PC.g);
        EC_POINT *Z1 = EC_POINT_new(PC.g), *Z2 = EC_POINT_new(PC.g);
        EC_POINT_mul(PC.g, B, b, NULL, NULL, PC.ctx);
        EC_POINT_add(PC.g, EP, reqs[i].E_pub, reqs[i].P, PC.ctx);
        EC_POINT_mul(PC.g, Z1, NULL, EP, g_sk_eg, PC.ctx);
        EC_POINT_mul(PC.g, Z2, NULL, EP, b, PC.ctx);

        unsigned char tau_r[TSLEN];
        put_u64_be(tau_r, now_epoch_s());

        unsigned char tr[3 * P256_PTLEN + CRED_LEN + P256_QLEN + 2 * TSLEN];
        unsigned char *u = tr;
        pt2buf(reqs[i].T, u); u += P256_PTLEN;
        pt2buf(reqs[i].E_pub, u); u += P256_PTLEN;
        memcpy(u, reqs[i].C_ct, CRED_LEN); u += CRED_LEN;
        BN_bn2binpad(reqs[i].S, u, P256_QLEN); u += P256_QLEN;
        pt2buf(B, u); u += P256_PTLEN;
        memcpy(u, reqs[i].tau_a, TSLEN); u += TSLEN;
        memcpy(u, tau_r, TSLEN); u += TSLEN;

        unsigned char h6in[2 * P256_PTLEN + sizeof(tr)];
        unsigned char *hp = h6in;
        pt2buf(Z1, hp); hp += P256_PTLEN;
        pt2buf(Z2, hp); hp += P256_PTLEN;
        memcpy(hp, tr, (size_t)(u - tr)); hp += (size_t)(u - tr);

        unsigned char k_sess[32], k_mac[32], eta[32];
        H6_split(h6in, (size_t)(hp - h6in), k_sess, k_mac);
        unsigned int el = 0;
        HMAC(EVP_sha256(), k_mac, 32, tr, (size_t)(u - tr), eta, &el);

        if (n_ok == 1) memcpy(first_ksess, k_sess, 32);

        out[0] = 1;
        pt2buf(B, out + 1);
        memcpy(out + 1 + P256_PTLEN, tau_r, TSLEN);
        memcpy(out + 1 + P256_PTLEN + TSLEN, eta, 32);

        BN_free(b); EC_POINT_free(B); EC_POINT_free(EP); EC_POINT_free(Z1); EC_POINT_free(Z2);
    }
    double t_resp = now_ms() - t2;

    send_frame(cfd, MSG_AUTH_RESP, resp, resp_len);
    printf("[Gateway] Auth batch n=%u (%s): accepted %d/%u | recover=%.3f ms, verify=%.3f ms, resp=%.3f ms\n",
           n, (n > 1 ? "MSM batch" : "single"), n_ok, n, t_rec, t_ver, t_resp);
    if (n_ok > 0) {
        print_hex("          Session key K_sess[0] = ", first_ksess, 32);
    }

    free(resp);
    for (int i = 0; i < n; i++) {
        EC_POINT_free(reqs[i].T);
        EC_POINT_free(reqs[i].E_pub);
        EC_POINT_free(reqs[i].W);
        EC_POINT_free(reqs[i].P);
        EC_POINT_free(reqs[i].R);
        BN_free(reqs[i].S);
        BN_free(reqs[i].mu);
        BN_free(reqs[i].nu);
    }
}

static void serve_client(int cfd, const char *peer_ip) {
    printf("\n[Gateway] Device connected from %s\n", peer_ip);
    uint8_t type = 0;
    unsigned char *payload = NULL;
    uint32_t len = 0;
    while (recv_frame(cfd, &type, &payload, &len) == 0) {
        switch (type) {
            case MSG_SETUP_REQ:
                handle_setup(cfd);
                break;
            case MSG_REG_REQ:
                handle_registration(cfd, payload, len);
                break;
            case MSG_AUTH_REQ:
                handle_auth(cfd, payload, len);
                break;
            default:
                fprintf(stderr, "[Gateway] Unknown frame type %u\n", type);
                break;
        }
        free(payload);
        payload = NULL;
    }
    printf("[Gateway] Device %s disconnected.\n", peer_ip);
}

int main(int argc, char **argv) {
    int port = (argc > 1) ? atoi(argv[1]) : DEFAULT_PORT;
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Usage: %s [port]\n", argv[0]);
        return 1;
    }

    curve_init();
    gateway_init_keys();

    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons((uint16_t)port);

    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(sfd);
        return 1;
    }
    if (listen(sfd, 16) < 0) {
        perror("listen");
        close(sfd);
        return 1;
    }

    printf("============================================================\n");
    printf(" IIoT Certificateless Batch Auth - Gateway Server (RA+KGC+EG)\n");
    printf(" Listening on 0.0.0.0:%d  (NIST P-256 / OpenSSL 3)\n", port);
    printf(" Waiting for Raspberry Pi device connections...\n");
    printf("============================================================\n");
    fflush(stdout);

    for (;;) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int cfd = accept(sfd, (struct sockaddr *)&peer, &plen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            break;
        }
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
        serve_client(cfd, ip);
        close(cfd);
        fflush(stdout);
    }

    close(sfd);
    curve_free();
    return 0;
}

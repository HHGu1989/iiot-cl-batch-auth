/*
 * IIoT Device TCP client (Raspberry Pi 5 / Linux ARM64 or macOS) for the
 * end-to-end certificateless batch authentication LAN demo (NIST P-256).
 *
 * Runs the full protocol against demo_gateway over TCP:
 *   1. Fetch public system parameters (Setup)
 *   2. Secure Registration (n devices) & partial private key verification
 *   3. Authentication Request Generation (single or batch of n)
 *   4. Gateway Response Verification & Mutual Session Key Confirmation
 *
 * Usage: ./demo_device [gateway_ip] [port] [batch_size]
 * Defaults: 192.168.50.1 9000 1
 */
#include "proto_common.h"

#define AUTH_ITEM_LEN (P256_PTLEN + P256_PTLEN + CRED_LEN + P256_QLEN + TSLEN) /* 332 B */
#define RESP_ITEM_LEN (1 + P256_PTLEN + TSLEN + 32)                            /* 106 B */

typedef struct {
    unsigned char RID[PIDLEN];
    unsigned char PID[PIDLEN];
    unsigned char t_issue[TSLEN];
    unsigned char dtau[TSLEN];
    BIGNUM *x, *d;
    EC_POINT *P, *R, *xYeg;
    /* Per-session ephemeral state */
    BIGNUM *e, *S;
    EC_POINT *T, *E_pub, *eYeg;
    unsigned char C_ct[CRED_LEN];
    unsigned char tau_a[TSLEN];
} DevState;

int main(int argc, char **argv) {
    const char *gw_ip = (argc > 1) ? argv[1] : DEFAULT_GW_IP;
    int port = (argc > 2) ? atoi(argv[2]) : DEFAULT_PORT;
    int n = (argc > 3) ? atoi(argv[3]) : 1;

    if (port <= 0 || port > 65535 || n < 1 || n > MAX_BATCH) {
        fprintf(stderr, "Usage: %s [gateway_ip] [port] [batch_size (1..%d)]\n", argv[0], MAX_BATCH);
        return 1;
    }

    curve_init();

    /* Connect to Gateway */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }

    struct sockaddr_in srv;
    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, gw_ip, &srv.sin_addr) != 1) {
        fprintf(stderr, "Invalid IPv4 address: %s\n", gw_ip);
        close(fd);
        return 1;
    }

    printf("============================================================\n");
    printf(" IIoT Certificateless Batch Auth - Device Client (P-256)\n");
    printf(" Connecting to Gateway %s:%d (batch_size=%d)...\n", gw_ip, port, n);
    printf("============================================================\n");

    if (connect(fd, (struct sockaddr *)&srv, sizeof(srv)) < 0) {
        perror("connect");
        close(fd);
        return 1;
    }

    /* ---------------- Phase 0: Fetch Public Parameters ---------------- */
    uint8_t type = 0;
    unsigned char *payload = NULL;
    uint32_t plen = 0;
    if (send_frame(fd, MSG_SETUP_REQ, NULL, 0) != 0 ||
        recv_frame(fd, &type, &payload, &plen) != 0 ||
        type != MSG_SETUP_RESP || plen != 5 * P256_PTLEN + PIDLEN) {
        fprintf(stderr, "[Device] Failed to fetch system parameters.\n");
        close(fd);
        return 1;
    }

    const unsigned char *p = payload;
    EC_POINT *P_kgc = buf2pt(p); p += P256_PTLEN;
    EC_POINT *P_ra  = buf2pt(p); p += P256_PTLEN;
    EC_POINT *P_eg  = buf2pt(p); p += P256_PTLEN;
    EC_POINT *R_eg  = buf2pt(p); p += P256_PTLEN;
    EC_POINT *Y_eg  = buf2pt(p); p += P256_PTLEN;
    unsigned char PID_eg[PIDLEN];
    memcpy(PID_eg, p, PIDLEN);
    free(payload);

    if (!P_kgc || !P_ra || !P_eg || !R_eg || !Y_eg) {
        fprintf(stderr, "[Device] Invalid public parameters received.\n");
        close(fd);
        return 1;
    }
    printf("[1/4 Setup] Received gateway public parameters.\n");

    /* ---------------- Phase 1: Secure Registration ---------------- */
    DevState devs[MAX_BATCH];
    memset(devs, 0, sizeof(devs));

    double t_reg_total_start = now_ms();
    double t_reg_crypto = 0.0;

    for (int i = 0; i < n; i++) {
        DevState *D = &devs[i];
        D->x = BN_new();
        D->d = BN_new();
        D->P = EC_POINT_new(PC.g);
        D->xYeg = EC_POINT_new(PC.g);
        RAND_bytes(D->RID, PIDLEN);

        unsigned char N[32], tau_reg[TSLEN], mask[PIDLEN], M[PIDLEN];
        unsigned char kreg_in[32 + 32 + TSLEN], kreg[32];
        unsigned char auth_in[PIDLEN + P256_PTLEN + 32 + TSLEN], auth[32];
        unsigned char req_buf[P256_PTLEN + PIDLEN + 32 + TSLEN + 32];

        double tc0 = now_ms();
        rand_scalar(D->x);
        RAND_bytes(N, 32);
        put_u64_be(tau_reg, now_epoch_s());
        EC_POINT_mul(PC.g, D->P, D->x, NULL, NULL, PC.ctx);

        EC_POINT *K_ra = EC_POINT_new(PC.g);
        EC_POINT_mul(PC.g, K_ra, NULL, P_ra, D->x, PC.ctx);
        H_mask("H1", K_ra, N, 32, mask, PIDLEN);
        for (int k = 0; k < PIDLEN; k++) M[k] = D->RID[k] ^ mask[k];
        EC_POINT_free(K_ra);

        memcpy(kreg_in, DEMO_KBOOT, 32);
        memcpy(kreg_in + 32, N, 32);
        memcpy(kreg_in + 64, tau_reg, TSLEN);
        H_sha256("H7", kreg_in, sizeof(kreg_in), kreg);

        unsigned char *q = auth_in;
        memcpy(q, D->RID, PIDLEN); q += PIDLEN;
        pt2buf(D->P, q); q += P256_PTLEN;
        memcpy(q, N, 32); q += 32;
        memcpy(q, tau_reg, TSLEN); q += TSLEN;
        unsigned int al = 0;
        HMAC(EVP_sha256(), kreg, 32, auth_in, (size_t)(q - auth_in), auth, &al);

        q = req_buf;
        pt2buf(D->P, q); q += P256_PTLEN;
        memcpy(q, M, PIDLEN); q += PIDLEN;
        memcpy(q, N, 32); q += 32;
        memcpy(q, tau_reg, TSLEN); q += TSLEN;
        memcpy(q, auth, 32); q += 32;
        t_reg_crypto += (now_ms() - tc0);

        if (send_frame(fd, MSG_REG_REQ, req_buf, sizeof(req_buf)) != 0 ||
            recv_frame(fd, &type, &payload, &plen) != 0 ||
            type != MSG_REG_RESP || plen != 1 + KGC_PLAIN_LEN + 32 || payload[0] != 1) {
            fprintf(stderr, "[Device] Registration failed for device %d.\n", i);
            free(payload);
            close(fd);
            return 1;
        }

        /* Decrypt KGC credential package & verify partial private key */
        tc0 = now_ms();
        const unsigned char *ct = payload + 1;
        const unsigned char *tag = payload + 1 + KGC_PLAIN_LEN;
        unsigned char kkgc[KGC_PLAIN_LEN], plain[KGC_PLAIN_LEN], tag_chk[32];

        EC_POINT *K_kgc = EC_POINT_new(PC.g);
        EC_POINT_mul(PC.g, K_kgc, NULL, P_kgc, D->x, PC.ctx);
        H_mask("H1", K_kgc, N, 32, kkgc, KGC_PLAIN_LEN);
        EC_POINT_free(K_kgc);

        for (size_t k = 0; k < KGC_PLAIN_LEN; k++) plain[k] = ct[k] ^ kkgc[k];
        HMAC(EVP_sha256(), kkgc, 32, plain, KGC_PLAIN_LEN, tag_chk, &al);
        if (CRYPTO_memcmp(tag, tag_chk, 32) != 0) {
            fprintf(stderr, "[Device] KGC response HMAC verification failed!\n");
            free(payload);
            close(fd);
            return 1;
        }

        const unsigned char *rp = plain;
        memcpy(D->PID, rp, PIDLEN); rp += PIDLEN;
        D->R = buf2pt(rp); rp += P256_PTLEN;
        BN_bin2bn(rp, P256_QLEN, D->d); rp += P256_QLEN;
        memcpy(D->t_issue, rp, TSLEN); rp += TSLEN;
        memcpy(D->dtau, rp, TSLEN);
        free(payload);

        BIGNUM *mu = BN_new();
        EC_POINT *lhs = EC_POINT_new(PC.g), *rhs = EC_POINT_new(PC.g);
        compute_mu(D->PID, D->P, D->R, P_kgc, mu);
        EC_POINT_mul(PC.g, lhs, D->d, NULL, NULL, PC.ctx);
        EC_POINT_mul(PC.g, rhs, NULL, P_kgc, mu, PC.ctx);
        EC_POINT_add(PC.g, rhs, rhs, D->R, PC.ctx);
        int ok = (EC_POINT_cmp(PC.g, lhs, rhs, PC.ctx) == 0);
        BN_free(mu); EC_POINT_free(lhs); EC_POINT_free(rhs);

        if (!ok) {
            fprintf(stderr, "[Device] Partial private key check (d*G == R + mu*P_kgc) FAILED!\n");
            close(fd);
            return 1;
        }

        /* Cache x * Y_eg once per gateway */
        EC_POINT_mul(PC.g, D->xYeg, NULL, Y_eg, D->x, PC.ctx);
        t_reg_crypto += (now_ms() - tc0);
    }
    double t_reg_e2e = now_ms() - t_reg_total_start;
    printf("[2/4 Registration] %d device(s) registered & partial key verified (crypto=%.3f ms, E2E=%.3f ms).\n",
           n, t_reg_crypto, t_reg_e2e);
    print_hex("                   Assigned PID[0] = ", devs[0].PID, PIDLEN);

    /* ---------------- Phase 2: Authentication Request Generation ---------------- */
    double t_auth_e2e_start = now_ms();
    double t_req_start = now_ms();

    uint32_t auth_len = (uint32_t)(2 + n * AUTH_ITEM_LEN);
    unsigned char *auth_buf = (unsigned char *)malloc(auth_len);
    auth_buf[0] = (unsigned char)(n >> 8);
    auth_buf[1] = (unsigned char)(n & 0xff);

    for (int i = 0; i < n; i++) {
        DevState *D = &devs[i];
        BIGNUM *a = BN_new(), *nu = BN_new(), *tt = BN_new();
        D->e = BN_new();
        D->S = BN_new();
        D->T = EC_POINT_new(PC.g);
        D->E_pub = EC_POINT_new(PC.g);
        D->eYeg = EC_POINT_new(PC.g);

        rand_scalar(a);
        rand_scalar(D->e);
        put_u64_be(D->tau_a, now_epoch_s());

        EC_POINT_mul(PC.g, D->T, a, NULL, NULL, PC.ctx);
        EC_POINT_mul(PC.g, D->E_pub, D->e, NULL, NULL, PC.ctx);
        EC_POINT_mul(PC.g, D->eYeg, NULL, Y_eg, D->e, PC.ctx);

        unsigned char cred[CRED_LEN], mask[CRED_LEN];
        unsigned char *cp = cred;
        memcpy(cp, D->PID, PIDLEN); cp += PIDLEN;
        pt2buf(D->P, cp); cp += P256_PTLEN;
        pt2buf(D->R, cp); cp += P256_PTLEN;
        memcpy(cp, D->t_issue, TSLEN); cp += TSLEN;
        memcpy(cp, D->dtau, TSLEN); cp += TSLEN;

        H_mask("H1", D->eYeg, D->tau_a, TSLEN, mask, CRED_LEN);
        for (size_t k = 0; k < CRED_LEN; k++) D->C_ct[k] = cred[k] ^ mask[k];

        compute_nu(D->PID, PID_eg, D->P, D->R, P_eg, R_eg, D->T, D->E_pub, D->C_ct, D->tau_a, nu);
        BN_mod_add(tt, D->x, D->d, PC.q, PC.ctx);
        BN_mod_mul(tt, tt, nu, PC.q, PC.ctx);
        BN_mod_add(D->S, a, tt, PC.q, PC.ctx);

        unsigned char *out = auth_buf + 2 + i * AUTH_ITEM_LEN;
        pt2buf(D->T, out); out += P256_PTLEN;
        pt2buf(D->E_pub, out); out += P256_PTLEN;
        memcpy(out, D->C_ct, CRED_LEN); out += CRED_LEN;
        BN_bn2binpad(D->S, out, P256_QLEN); out += P256_QLEN;
        memcpy(out, D->tau_a, TSLEN);

        BN_free(a); BN_free(nu); BN_free(tt);
    }
    double t_req_crypto = now_ms() - t_req_start;
    printf("[3/4 Auth Request] Built %d request(s) (crypto=%.3f ms), sending to gateway...\n", n, t_req_crypto);

    if (send_frame(fd, MSG_AUTH_REQ, auth_buf, auth_len) != 0 ||
        recv_frame(fd, &type, &payload, &plen) != 0 ||
        type != MSG_AUTH_RESP || plen != (uint32_t)(2 + n * RESP_ITEM_LEN)) {
        fprintf(stderr, "[Device] Failed to receive valid auth response.\n");
        free(auth_buf);
        free(payload);
        close(fd);
        return 1;
    }
    free(auth_buf);

    /* ---------------- Phase 3: Response Verification & Key Agreement ---------------- */
    double t_conf_start = now_ms();
    int confirmed = 0;
    unsigned char first_ksess[32] = {0};

    for (int i = 0; i < n; i++) {
        DevState *D = &devs[i];
        const unsigned char *in = payload + 2 + i * RESP_ITEM_LEN;
        if (in[0] != 1) {
            fprintf(stderr, "[Device] Gateway rejected request %d!\n", i);
            continue;
        }
        EC_POINT *B = buf2pt(in + 1);
        const unsigned char *tau_r = in + 1 + P256_PTLEN;
        const unsigned char *eta   = in + 1 + P256_PTLEN + TSLEN;
        if (!B) continue;

        BIGNUM *ex = BN_new();
        BN_mod_add(ex, D->e, D->x, PC.q, PC.ctx);
        EC_POINT *Z1 = EC_POINT_new(PC.g), *Z2 = EC_POINT_new(PC.g);
        EC_POINT_add(PC.g, Z1, D->eYeg, D->xYeg, PC.ctx);
        EC_POINT_mul(PC.g, Z2, NULL, B, ex, PC.ctx);

        unsigned char tr[3 * P256_PTLEN + CRED_LEN + P256_QLEN + 2 * TSLEN];
        unsigned char *u = tr;
        pt2buf(D->T, u); u += P256_PTLEN;
        pt2buf(D->E_pub, u); u += P256_PTLEN;
        memcpy(u, D->C_ct, CRED_LEN); u += CRED_LEN;
        BN_bn2binpad(D->S, u, P256_QLEN); u += P256_QLEN;
        pt2buf(B, u); u += P256_PTLEN;
        memcpy(u, D->tau_a, TSLEN); u += TSLEN;
        memcpy(u, tau_r, TSLEN); u += TSLEN;

        unsigned char h6in[2 * P256_PTLEN + sizeof(tr)];
        unsigned char *hp = h6in;
        pt2buf(Z1, hp); hp += P256_PTLEN;
        pt2buf(Z2, hp); hp += P256_PTLEN;
        memcpy(hp, tr, (size_t)(u - tr)); hp += (size_t)(u - tr);

        unsigned char k_sess[32], k_mac[32], eta_chk[32];
        H6_split(h6in, (size_t)(hp - h6in), k_sess, k_mac);
        unsigned int el = 0;
        HMAC(EVP_sha256(), k_mac, 32, tr, (size_t)(u - tr), eta_chk, &el);

        if (CRYPTO_memcmp(eta, eta_chk, 32) == 0) {
            confirmed++;
            if (confirmed == 1) memcpy(first_ksess, k_sess, 32);
        } else {
            fprintf(stderr, "[Device] Key confirmation MAC mismatch for item %d!\n", i);
        }

        BN_free(ex); EC_POINT_free(B); EC_POINT_free(Z1); EC_POINT_free(Z2);
    }
    double t_conf_crypto = now_ms() - t_conf_start;
    double t_auth_e2e = now_ms() - t_auth_e2e_start;
    free(payload);

    printf("[4/4 Key Confirm] Confirmed %d/%d session key(s) (crypto=%.3f ms, Auth E2E=%.3f ms).\n",
           confirmed, n, t_conf_crypto, t_auth_e2e);
    if (confirmed > 0) {
        print_hex("                  Session key K_sess[0] = ", first_ksess, 32);
    }
    printf("============================================================\n");
    printf(" RESULT: %s\n", (confirmed == n) ? "MUTUAL AUTHENTICATION & KEY AGREEMENT SUCCEEDED" : "FAILED");
    printf("============================================================\n");

    for (int i = 0; i < n; i++) {
        BN_free(devs[i].x); BN_free(devs[i].d); BN_free(devs[i].e); BN_free(devs[i].S);
        EC_POINT_free(devs[i].P); EC_POINT_free(devs[i].R); EC_POINT_free(devs[i].xYeg);
        EC_POINT_free(devs[i].T); EC_POINT_free(devs[i].E_pub); EC_POINT_free(devs[i].eYeg);
    }
    EC_POINT_free(P_kgc); EC_POINT_free(P_ra); EC_POINT_free(P_eg); EC_POINT_free(R_eg); EC_POINT_free(Y_eg);
    close(fd);
    curve_free();
    return (confirmed == n) ? 0 : 1;
}

# Tamarin Prover Models for the Proposed IIoT Authentication and Key-Agreement Scheme

The symbolic model is divided into registration, online authentication and key agreement, perfect forward secrecy (PFS), and observational-equivalence privacy submodels to avoid the precomputation blow-up caused by loading the entire protocol in a single theory. Each file under `lemmas/` imports one shared rule set from `models/` and verifies a single lemma or equivalence obligation.

## Directory layout

- `models/registration_rules.spthyinc`: multiset-rewriting rules for device registration (including `h7/2` per-registration key derivation `KReg`).
- `models/authentication_rules.spthyinc`: multiset-rewriting rules for online mutual authentication, key agreement (`h6_key`/`h6_mac`), credential-status lookup (`!Status`), replay cache, and authorized tracing.
- `models/pfs_rules.spthyinc`: dedicated Diffie--Hellman submodel for post-session static-key compromise with decoupled signing nonce `~a` and AKE ephemeral `~ek`.
- `lemmas/`: 21 standalone `.spthy` theory files (17 security properties and 4 standalone executability checks).
- `run_lemmas.sh`: batch verification script reproducing all 21 checks sequentially.

## Security coverage

Registration (`lemmas/registration/`):

- `rid_secrecy`: confidentiality of `RID_i`.
- `bootstrap_credential_secrecy`: confidentiality of `k_i^boot`.
- `issued_credential_secrecy`: confidentiality of `PID_i` and `d_i` during credential delivery.
- `registration_request_authenticity`: authenticity of an RA-accepted registration request.
- `registration_anti_mitm`: end-to-end correspondence from device request to RA acceptance, KGC issuance, and device credential acceptance.
- `credential_uniqueness`: one issued pseudonym credential cannot correspond to two different issuance events.
- `registration_no_replay`: the RA accepts a device nonce at most once.

Online authentication and key agreement (`lemmas/authentication/`):

- `device_authentication`: every EG acceptance has a matching device request.
- `gateway_authentication`: every device confirmation has a matching EG response.
- `session_key_agreement`: matching participants establish the same session key for the same session identifier.
- `session_key_secrecy`: the established key is not derivable by the network adversary in the uncompromised-session model.
- `session_key_forward_secrecy`: a completed session key remains non-derivable after post-session disclosure of both participants' static keys, unless a target-session ephemeral value is disclosed.
- `authentication_no_replay`: an authentication request is accepted at most once by an EG.
- `response_no_replay`: an EG response is confirmed at most once by a device.
- `controlled_traceability`: every authorized trace result corresponds to an accepted request and a unique registered identity.

Privacy (`lemmas/privacy/`):

- `device_anonymity`: observational equivalence between authentication requests generated with either of two device credentials (against external observers without `L_cred`).
- `external_unlinkability`: observational equivalence between two sessions of one device and one session from each of two different devices (against external observers without `L_cred`).

The four standalone executability theories (`registration_executability`, `authentication_executability`, `protocol_executability`, and `pfs_post_compromise_executability`) and the left/right privacy executability lemmas confirm that honest protocol executions are reachable.

## Running verification

All 21 theory files were verified with **Tamarin Prover 1.12.0** and **Maude 3.5.1** in 132.3 s total wall-clock time (119.5 s for the 17 security properties).

Run all 21 files sequentially with:

```sh
./tamarin_scripts/run_lemmas.sh
```

Or verify an individual trace lemma with one Haskell worker thread:

```sh
tamarin-prover --prove --bound=20 --heuristic=s --quiet \
  --quit-on-warning \
  tamarin_scripts/lemmas/registration/rid_secrecy.spthy \
  +RTS -N1 -RTS
```

For `credential_uniqueness`, `*_no_replay`, `session_key_forward_secrecy`, and `pfs_post_compromise_executability`, use the stateful heuristic `--heuristic=i`. The two privacy theories under `lemmas/privacy/` are verified in diff mode (`--diff --prove`), where Tamarin proves the `Observational_equivalence` obligation (718 steps for `device_anonymity` and 1330 steps for `external_unlinkability`).

## Modeling boundary

`cdh/2 [private]` models values protected by the CDH assumption in the registration and online correspondence models, and `clsign/2 [private]` models the unforgeable certificateless signature proved computationally in Section 5.2 (Theorems 1 and 2). Tamarin therefore verifies the protocol logic, transcript binding, secrecy, correspondence, replay resistance, and external observational equivalence in the symbolic model; full-protocol computational proofs and batch verification soundness are established in Section 5.2 and Appendices A--I (see Tables A1 and A2 in Appendices J and K).

The PFS theory uses Tamarin's native `diffie-hellman` equations and explicitly models post-session disclosure of the device and EG static keys. With the Schnorr signing nonce `~a` decoupled from the AKE ephemeral `~ek`, it represents `E+P=(e+x)G` by the public point `U='g'^esum(~ek,~x)` and derives the key from `U^~y` and `U^~b`, matching the two protocol points `(e+x)Y_EG` and `(e+x)B`.

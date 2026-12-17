#!/usr/bin/env bash

set -euo pipefail

script_dir="$(cd "$(dirname "$0")" && pwd)"
tamarin_bin="${TAMARIN_BIN:-tamarin-prover}"

models=(
  "$script_dir/lemmas/registration/registration_executability.spthy"
  "$script_dir/lemmas/registration/rid_secrecy.spthy"
  "$script_dir/lemmas/registration/bootstrap_credential_secrecy.spthy"
  "$script_dir/lemmas/registration/issued_credential_secrecy.spthy"
  "$script_dir/lemmas/registration/registration_request_authenticity.spthy"
  "$script_dir/lemmas/registration/registration_anti_mitm.spthy"
  "$script_dir/lemmas/registration/credential_uniqueness.spthy"
  "$script_dir/lemmas/registration/registration_no_replay.spthy"
  "$script_dir/lemmas/authentication/authentication_executability.spthy"
  "$script_dir/lemmas/authentication/protocol_executability.spthy"
  "$script_dir/lemmas/authentication/device_authentication.spthy"
  "$script_dir/lemmas/authentication/gateway_authentication.spthy"
  "$script_dir/lemmas/authentication/session_key_agreement.spthy"
  "$script_dir/lemmas/authentication/session_key_secrecy.spthy"
  "$script_dir/lemmas/authentication/pfs_post_compromise_executability.spthy"
  "$script_dir/lemmas/authentication/session_key_forward_secrecy.spthy"
  "$script_dir/lemmas/authentication/authentication_no_replay.spthy"
  "$script_dir/lemmas/authentication/response_no_replay.spthy"
  "$script_dir/lemmas/authentication/controlled_traceability.spthy"
  "$script_dir/lemmas/privacy/device_anonymity.spthy"
  "$script_dir/lemmas/privacy/external_unlinkability.spthy"
)

for model in "${models[@]}"; do
  heuristic="s"
  case "$model" in
    *credential_uniqueness.spthy|*no_replay.spthy|*forward_secrecy.spthy|*pfs_post_compromise_executability.spthy)
      heuristic="i"
      ;;
  esac

  tamarin_command=("$tamarin_bin")
  case "$model" in
    */privacy/*)
      tamarin_command+=(--diff)
      ;;
  esac

  echo "Verifying ${model#"$script_dir/"}"
  "${tamarin_command[@]}" \
    --prove \
    --bound=20 \
    --heuristic="$heuristic" \
    --quiet \
    --quit-on-warning \
    "$model" \
    +RTS -N1 -RTS
done

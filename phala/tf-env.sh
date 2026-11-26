#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd "${SCRIPT_DIR}/.." && pwd)
DEFAULT_ENV_FILE="${ROOT_DIR}/.env.phala.anvil"
REPO_TERRAFORM_BIN="${SCRIPT_DIR}/bin/terraform"
DYNAMIC_WORKER_TFVARS_FILE=""

ENV_FILE="${PHALA_ENV_FILE:-${DEFAULT_ENV_FILE}}"

if [ ! -f "${ENV_FILE}" ]; then
  echo "Missing environment file: ${ENV_FILE}"
  exit 1
fi

cleanup_dynamic_worker_tfvars() {
  if [ -n "${DYNAMIC_WORKER_TFVARS_FILE}" ]; then
    rm -f "${DYNAMIC_WORKER_TFVARS_FILE}"
  fi
}
trap cleanup_dynamic_worker_tfvars EXIT

read_env_value() {
  local key="$1"
  local match
  match=$(grep -E "^${key}=" "${ENV_FILE}" | tail -n 1 || true)

  printf '%s' "${match#*=}"
}

require_env_value() {
  local key="$1"
  local value
  value=$(read_env_value "${key}")

  if [ -z "${value}" ]; then
    echo "${key} is required in ${ENV_FILE}" >&2
    exit 1
  fi

  printf '%s' "${value}"
}

PHALA_CLOUD_API_KEY=$(require_env_value "PHALA_CLOUD_API_KEY")
W0_ACCOUNT_ADDRESS=$(require_env_value "W0_ACCOUNT_ADDRESS")
W0_PRIVATE_KEY=$(require_env_value "W0_PRIVATE_KEY")
W0_RSA_PRIVATE_KEY=$(require_env_value "W0_RSA_PRIVATE_KEY")
W0_RSA_PUBLIC_KEY=$(require_env_value "W0_RSA_PUBLIC_KEY")
W0_RSA_PRIVATE_KEY=${W0_RSA_PRIVATE_KEY//\\n/$'\n'}
W0_RSA_PUBLIC_KEY=${W0_RSA_PUBLIC_KEY//\\n/$'\n'}

ETH_WALLET_PRIVATE_KEY=$(read_env_value "ETH_WALLET_PRIVATE_KEY")
ETH_WALLET_PRIVATE_KEY=${ETH_WALLET_PRIVATE_KEY:-${W0_PRIVATE_KEY}}

if [ -n "${TERRAFORM_BIN:-}" ]; then
  TERRAFORM_CMD="${TERRAFORM_BIN}"
elif command -v terraform >/dev/null 2>&1; then
  TERRAFORM_CMD="$(command -v terraform)"
elif [ -x "${REPO_TERRAFORM_BIN}" ]; then
  TERRAFORM_CMD="${REPO_TERRAFORM_BIN}"
else
  echo "Terraform binary not found. Install terraform or set TERRAFORM_BIN=/path/to/terraform."
  exit 1
fi

terraform_args=(
  -chdir="${SCRIPT_DIR}"
  "$@"
)

export TF_VAR_phala_cloud_api_key="${PHALA_CLOUD_API_KEY}"
export TF_VAR_account_address="${W0_ACCOUNT_ADDRESS}"
export TF_VAR_private_key="${W0_PRIVATE_KEY}"
export TF_VAR_eth_wallet_private_key="${ETH_WALLET_PRIVATE_KEY}"
export TF_VAR_rsa_private_key="${W0_RSA_PRIVATE_KEY}"
export TF_VAR_rsa_public_key="${W0_RSA_PUBLIC_KEY}"

append_var_if_set() {
  local tf_name="$1"
  local env_name="$2"
  local value
  local tf_env_name="TF_VAR_${tf_name}"
  # Launcher-discovered endpoints and explicit operator overrides take
  # precedence over stale values in an env file (including an explicit null).
  if [[ -v "${tf_env_name}" ]]; then
    return
  fi
  value=$(read_env_value "${env_name}")

  if [ -n "${value}" ]; then
    printf -v "TF_VAR_${tf_name}" '%s' "${value}"
    export "TF_VAR_${tf_name}"
  fi
}

build_additional_workers_var() {
  local dynamic_control
  dynamic_control=$(read_env_value "ENABLE_PHALA_CONTROL_API")
  if [ "${dynamic_control}" = "1" ] || [ "${dynamic_control}" = "true" ]; then
    export TF_VAR_additional_workers="{}"
    return
  fi

  local worker_count
  worker_count=$(read_env_value "WORKER_COUNT")
  worker_count="${worker_count:-1}"

  if ! [[ "${worker_count}" =~ ^[0-9]+$ ]] || [ "${worker_count}" -lt 1 ] || [ "${worker_count}" -gt 500 ]; then
    echo "WORKER_COUNT must be an integer between 1 and 500" >&2
    exit 1
  fi

  export TF_VAR_additional_workers
  TF_VAR_additional_workers=$(
    python3 "${SCRIPT_DIR}/build_worker_inventory.py" \
      --max-workers "${worker_count}" \
      --output-format additional-workers \
      --env-file "${ENV_FILE}"
  )
}

build_dynamic_worker_inventory() {
  local maximum
  maximum=$(read_env_value "MAX_DYNAMIC_WORKERS")
  maximum="${maximum:-6}"
  if ! [[ "${maximum}" =~ ^[0-9]+$ ]] || [ "${maximum}" -lt 1 ] || [ "${maximum}" -gt 500 ]; then
    echo "MAX_DYNAMIC_WORKERS must be an integer between 1 and 500" >&2
    exit 1
  fi

  local command=(
    python3
    "${SCRIPT_DIR}/build_worker_inventory.py"
    --max-workers "${maximum}"
    --output-format terraform-var-file
    --env-file "${ENV_FILE}"
  )

  DYNAMIC_WORKER_TFVARS_FILE=$(mktemp "${SCRIPT_DIR}/.dynamic-worker-inventory.XXXXXX.auto.tfvars.json")
  chmod 600 "${DYNAMIC_WORKER_TFVARS_FILE}"
  "${command[@]}" >"${DYNAMIC_WORKER_TFVARS_FILE}"
  export TF_VAR_max_dynamic_workers="${maximum}"
}

configure_phala_control_api() {
  local enabled
  enabled=$(read_env_value "ENABLE_PHALA_CONTROL_API")
  enabled="${enabled:-false}"
  export TF_VAR_enable_phala_control_api="${enabled}"
  export TF_VAR_evaluation_gates_enabled
  TF_VAR_evaluation_gates_enabled=$(read_env_value "EVALUATION_GATES_ENABLED")
  TF_VAR_evaluation_gates_enabled="${TF_VAR_evaluation_gates_enabled:-false}"

  if [ "${enabled}" != "1" ] && [ "${enabled}" != "true" ]; then
    return
  fi

  export TF_VAR_control_admin_token
  TF_VAR_control_admin_token=$(require_env_value "CONTROL_ADMIN_TOKEN")
  append_var_if_set "control_api_image" "CONTROL_API_IMAGE"

}

configure_phala_ui() {
  local enabled
  enabled=$(read_env_value "ENABLE_PHALA_UI")
  enabled="${enabled:-false}"
  export TF_VAR_enable_phala_ui="${enabled}"
  append_var_if_set "ui_domain" "PHALA_UI_DOMAIN"
  append_var_if_set "ui_gateway_domain" "PHALA_UI_GATEWAY_DOMAIN"

  if [ "${enabled}" != "1" ] && [ "${enabled}" != "true" ]; then
    return
  fi

  export TF_VAR_ui_basic_auth_username
  TF_VAR_ui_basic_auth_username=${UI_BASIC_AUTH_USERNAME:-$(read_env_value "UI_BASIC_AUTH_USERNAME")}
  export TF_VAR_ui_basic_auth_password
  TF_VAR_ui_basic_auth_password=${UI_BASIC_AUTH_PASSWORD:-$(read_env_value "UI_BASIC_AUTH_PASSWORD")}
  if [ -z "${TF_VAR_ui_basic_auth_username}" ] || [ -z "${TF_VAR_ui_basic_auth_password}" ]; then
    echo "UI_BASIC_AUTH_USERNAME and UI_BASIC_AUTH_PASSWORD are required when ENABLE_PHALA_UI=true" >&2
    exit 1
  fi
  append_var_if_set "ui_image" "UI_IMAGE"
}

configure_phala_agent() {
  local enabled
  enabled=$(read_env_value "ENABLE_PHALA_AGENT")
  enabled="${enabled:-false}"
  export TF_VAR_enable_phala_agent="${enabled}"

  local ollama_enabled
  ollama_enabled=$(read_env_value "ENABLE_OLLAMA")
  ollama_enabled="${ollama_enabled:-false}"
  export TF_VAR_enable_ollama="${ollama_enabled}"

  append_var_if_set "agent_image" "AGENT_IMAGE"
  append_var_if_set "transparency_log_image" "TRANSPARENCY_LOG_IMAGE"
  append_var_if_set "ollama_image" "OLLAMA_IMAGE"
  append_var_if_set "ollama_model" "OLLAMA_MODEL"
  append_var_if_set "ollama_size" "OLLAMA_SIZE"
  append_var_if_set "ollama_base_url_override" "OLLAMA_BASE_URL_OVERRIDE"
  append_var_if_set "tee_inference_url_override" "TEE_INFERENCE_URL_OVERRIDE"
  append_var_if_set "zk_inference_url_override" "ZK_INFERENCE_URL_OVERRIDE"
  # Worker 0 uses RA-TLS. PKI remains required for the legacy ZK mTLS path.
  local zk_enabled
  zk_enabled=$(read_env_value "ENABLE_ZK_INFERENCE")
  if [ "${zk_enabled}" = "1" ] || [ "${zk_enabled}" = "true" ]; then
    export TF_VAR_pki_ca_url
    TF_VAR_pki_ca_url=$(require_env_value "PKI_CA_URL")
    export TF_VAR_pki_root_fingerprint
    TF_VAR_pki_root_fingerprint=$(require_env_value "PKI_ROOT_FINGERPRINT")
  else
    append_var_if_set "pki_ca_url" "PKI_CA_URL"
    append_var_if_set "pki_root_fingerprint" "PKI_ROOT_FINGERPRINT"
  fi
  export TF_VAR_agent_pop_registry
  TF_VAR_agent_pop_registry=$(require_env_value "AGENT_POP_REGISTRY")
  append_var_if_set "pki_worker_dns_name" "PKI_WORKER_DNS_NAME"
  append_var_if_set "pki_worker_enrollment_token" "PKI_WORKER_ENROLLMENT_TOKEN"
  append_var_if_set "pki_agent_enrollment_token" "PKI_AGENT_ENROLLMENT_TOKEN"
  append_var_if_set "pki_agent_subject" "PKI_AGENT_SUBJECT"
  # Sello is a protocol requirement; no runtime/deployment off switch.
  export TF_VAR_sello_token_issuer_public_key
  TF_VAR_sello_token_issuer_public_key=$(require_env_value "SELLO_TOKEN_ISSUER_PUBLIC_KEY")
  export TF_VAR_sello_scitt_url
  TF_VAR_sello_scitt_url=${TF_VAR_sello_scitt_url-$(require_env_value "SELLO_SCITT_URL")}
  if [ "${TF_VAR_enable_phala_agent:-false}" = "true" ] || [ "${TF_VAR_enable_phala_agent:-false}" = "1" ]; then
    export TF_VAR_sello_token_issuer_signing_seed
    TF_VAR_sello_token_issuer_signing_seed=$(require_env_value "SELLO_TOKEN_ISSUER_SIGNING_SEED")
    export TF_VAR_sello_owner_hpke_private_key
    TF_VAR_sello_owner_hpke_private_key=$(require_env_value "SELLO_OWNER_HPKE_PRIVATE_KEY")
    append_var_if_set "sello_service_registry" "SELLO_SERVICE_REGISTRY"
    export TF_VAR_agent_pop_signing_seed
    TF_VAR_agent_pop_signing_seed=$(require_env_value "AGENT_POP_SIGNING_SEED")
    export TF_VAR_ratls_allowed_platform_measurements
    TF_VAR_ratls_allowed_platform_measurements=$(require_env_value "RATLS_ALLOWED_PLATFORM_MEASUREMENTS")
    # The production deployment has one explicit verifier trust endpoint.
    append_var_if_set "phala_attestation_verify_url" "PHALA_ATTESTATION_VERIFY_URL"
    if [ "${TF_VAR_phala_attestation_verify_url:-https://cloud-api.phala.com/api/v1/attestations/verify}" != "https://cloud-api.phala.com/api/v1/attestations/verify" ]; then
      echo "PHALA_ATTESTATION_VERIFY_URL must be the official Phala verification endpoint" >&2
      exit 1
    fi
  fi
  append_var_if_set "sello_zk_service_signing_seed" "SELLO_ZK_SERVICE_SIGNING_SEED"
  if [ "${ollama_enabled}" = "1" ] || [ "${ollama_enabled}" = "true" ]; then
    export TF_VAR_ollama_api_token
    TF_VAR_ollama_api_token=$(require_env_value "OLLAMA_API_TOKEN")
  fi
}

derive_runtime_service_urls() {
  local endpoint
  endpoint=$(read_env_value "PHALA_RUNTIME_ENDPOINT_OVERRIDE")
  if [ -z "${endpoint}" ]; then
    return
  fi
  endpoint="${endpoint%/}"

  derive_url() {
    local port="$1"
    if [[ "${endpoint}" =~ -[0-9]+\. ]]; then
      printf '%s' "${endpoint}" | sed -E "s/-[0-9]+\\./-${port}./"
    else
      printf '%s:%s' "${endpoint}" "${port}"
    fi
  }

  if [ -z "${TF_VAR_runtime_rpc_url_override:-}" ]; then
    export TF_VAR_runtime_rpc_url_override
    TF_VAR_runtime_rpc_url_override=$(derive_url 8545)
  fi
  if [ -z "${TF_VAR_runtime_kubo_api_url_override:-}" ]; then
    export TF_VAR_runtime_kubo_api_url_override
    TF_VAR_runtime_kubo_api_url_override=$(derive_url 5001)
  fi
  if [ -z "${TF_VAR_runtime_kubo_gateway_url_override:-}" ]; then
    export TF_VAR_runtime_kubo_gateway_url_override
    TF_VAR_runtime_kubo_gateway_url_override=$(derive_url 8080)
  fi
}

runtime_w1_account_address=$(read_env_value "W1_ACCOUNT_ADDRESS")
if [ -n "${runtime_w1_account_address}" ]; then
  export TF_VAR_runtime_w1_account_address="${runtime_w1_account_address}"
fi
append_var_if_set "initial_dynamic_worker_count" "WORKER_COUNT"
append_var_if_set "anvil_account_count" "ANVIL_ACCOUNT_COUNT"
append_var_if_set "worker_image" "WORKER_IMAGE"
append_var_if_set "smart_contracts_image" "SMART_CONTRACTS_IMAGE"
append_var_if_set "os_image" "PHALA_OS_IMAGE"
append_var_if_set "contracts_os_image" "PHALA_CONTRACTS_OS_IMAGE"
append_var_if_set "dynamic_worker_os_image" "PHALA_DYNAMIC_WORKER_OS_IMAGE"
append_var_if_set "dynamic_worker_node_id" "PHALA_DYNAMIC_WORKER_NODE_ID"
append_var_if_set "dynamic_worker_node" "PHALA_DYNAMIC_WORKER_NODE"
append_var_if_set "contracts_replicas" "PHALA_CONTRACTS_REPLICAS"
append_var_if_set "contracts_wait_for_ready" "PHALA_CONTRACTS_WAIT_FOR_READY"
append_var_if_set "blockchain_provider" "BLOCKCHAIN_PROVIDER"
append_var_if_set "initial_gm_cid" "INITIAL_GM_CID"
append_var_if_set "eth_eur_price" "ETH_EUR_PRICE"
append_var_if_set "eth_usd_price" "ETH_USD_PRICE"
append_var_if_set "exchange_rate_source" "EXCHANGE_RATE_SOURCE"
append_var_if_set "exchange_rate_timestamp_utc" "EXCHANGE_RATE_TIMESTAMP_UTC"
append_var_if_set "reference_mainnet_gas_price_gwei" "REFERENCE_MAINNET_GAS_PRICE_GWEI"
append_var_if_set "reference_gas_price_source" "REFERENCE_GAS_PRICE_SOURCE"
append_var_if_set "reference_gas_price_timestamp_utc" "REFERENCE_GAS_PRICE_TIMESTAMP_UTC"
append_var_if_set "transaction_cost_csv" "TRANSACTION_COST_CSV"
append_var_if_set "client_limit" "CLIENT_LIMIT"
append_var_if_set "epoch" "EPOCH"
append_var_if_set "round" "ROUND"
append_var_if_set "dfl_model_seed" "DFL_MODEL_SEED"
append_var_if_set "dfl_train_seed" "DFL_TRAIN_SEED"
append_var_if_set "dfl_train_optimizer" "DFL_TRAIN_OPTIMIZER"
append_var_if_set "dfl_train_learning_rate" "DFL_TRAIN_LEARNING_RATE"
append_var_if_set "dfl_train_lr_schedule" "DFL_TRAIN_LR_SCHEDULE"
append_var_if_set "dfl_train_lr_decay_start_round" "DFL_TRAIN_LR_DECAY_START_ROUND"
append_var_if_set "dfl_train_lr_final_factor" "DFL_TRAIN_LR_FINAL_FACTOR"
append_var_if_set "dfl_train_weight_decay" "DFL_TRAIN_WEIGHT_DECAY"
append_var_if_set "dfl_grad_clip_norm" "DFL_GRAD_CLIP_NORM"
append_var_if_set "dfl_pos_weight_cap" "DFL_POS_WEIGHT_CAP"
append_var_if_set "model_submission_deadline_ms" "MODEL_SUBMISSION_DEADLINE_MS"
append_var_if_set "gm_update_timeout_ms" "GM_UPDATE_TIMEOUT_MS"
append_var_if_set "gm_update_timeout_loops" "GM_UPDATE_TIMEOUT_LOOPS"
append_var_if_set "aggregation_update_estimate_ms" "AGGREGATION_UPDATE_ESTIMATE_MS"
append_var_if_set "gm_update_poll_ms" "GM_UPDATE_POLL_MS"
append_var_if_set "model_transfer_timeout_ms" "MODEL_TRANSFER_TIMEOUT_MS"
append_var_if_set "model_transfer_retry_delay_ms" "MODEL_TRANSFER_RETRY_DELAY_MS"
append_var_if_set "dataset_name" "DATASET_NAME"
append_var_if_set "expected_gm_storage_address" "EXPECTED_GM_STORAGE_ADDRESS"
append_var_if_set "expected_device_registry_address" "EXPECTED_DEVICE_REGISTRY_ADDRESS"
append_var_if_set "expected_chain_id" "EXPECTED_CHAIN_ID"
append_var_if_set "expected_aggregator_address" "EXPECTED_AGGREGATOR_ADDRESS"
append_var_if_set "expected_medical_signer_registry_address" "EXPECTED_MEDICAL_SIGNER_REGISTRY_ADDRESS"
append_var_if_set "enable_zk_inference" "ENABLE_ZK_INFERENCE"
append_var_if_set "zk_inference_image" "ZK_INFERENCE_IMAGE"
append_var_if_set "manage_power_state" "MANAGE_POWER_STATE"
append_var_if_set "desired_power_state" "DESIRED_POWER_STATE"
append_var_if_set "train_images_src" "TRAIN_IMAGES_SRC"
append_var_if_set "train_labels_src" "TRAIN_LABELS_SRC"
append_var_if_set "test_images_src" "TEST_IMAGES_SRC"
append_var_if_set "test_labels_src" "TEST_LABELS_SRC"
append_var_if_set "train_data_src" "TRAIN_DATA_SRC"
append_var_if_set "test_data_src" "TEST_DATA_SRC"
append_var_if_set "pccs_fmspc" "PCCS_FMSPC"
append_var_if_set "pccs_fetch" "PCCS_FETCH"
append_var_if_set "pccs_tee" "PCCS_TEE"
append_var_if_set "p256_mode" "P256_MODE"
append_var_if_set "p256_verifier_address" "P256_VERIFIER_ADDRESS"
append_var_if_set "deploy_tdx_v4_dcap" "DEPLOY_TDX_V4_DCAP"
append_var_if_set "verify_tdx_quote_onchain" "VERIFY_TDX_QUOTE_ONCHAIN"
append_var_if_set "aggregator_timeout_report_percent" "AGGREGATOR_TIMEOUT_REPORT_PERCENT"
append_var_if_set "pccs_quote_path" "PCCS_QUOTE_PATH"
append_var_if_set "tdx_quote_path" "TDX_QUOTE_PATH"
append_var_if_set "tdx_reference_quote_path" "TDX_REFERENCE_QUOTE_PATH"
append_var_if_set "runtime_endpoint_override" "PHALA_RUNTIME_ENDPOINT_OVERRIDE"
append_var_if_set "runtime_rpc_url_override" "PHALA_RUNTIME_RPC_URL"
append_var_if_set "runtime_kubo_api_url_override" "PHALA_RUNTIME_KUBO_API_URL"
append_var_if_set "runtime_kubo_gateway_url_override" "PHALA_RUNTIME_KUBO_GATEWAY_URL"
append_var_if_set "public_ip" "PUBLIC_IP"
append_var_if_set "msg_broker_ip" "MSG_BROKER_IP"

build_additional_workers_var
build_dynamic_worker_inventory
derive_runtime_service_urls
configure_phala_control_api
configure_phala_ui
configure_phala_agent

export PHALA_CLOUD_API_KEY

# A command-line var file has higher precedence than both TF_VAR_* and local
# terraform.tfvars. CI must never silently roll back to a copied old digest.
case "${1:-}" in
  plan|apply|destroy|import|refresh)
    if [ -n "${PHALA_IMAGE_VARS_FILE:-}" ]; then
      if [ ! -f "${PHALA_IMAGE_VARS_FILE}" ]; then
        echo "Missing resolved image variables: ${PHALA_IMAGE_VARS_FILE}" >&2
        exit 1
      fi
      # Keep flags before positional arguments (import address/id or a saved
      # plan). Also support the wrapper's usual '-var-file file' spelling.
      command_name=$1
      shift
      command_options=()
      while [ "$#" -gt 0 ] && [[ "$1" == -* ]]; do
        case "$1" in
          -var|-var-file|-out|-target|-replace|-parallelism|-lock-timeout|-backup|-state|-state-out|-generate-config-out)
            command_options+=("$1")
            shift
            if [ "$#" -eq 0 ]; then
              echo "Missing value for Terraform option" >&2
              exit 1
            fi
            command_options+=("$1")
            shift
            ;;
          *) command_options+=("$1"); shift ;;
        esac
      done
      if [ "${command_name}" != "apply" ] || [ "$#" -eq 0 ]; then
        command_options+=("-var-file=${PHALA_IMAGE_VARS_FILE}")
      fi
      terraform_args=(-chdir="${SCRIPT_DIR}" "${command_name}" "${command_options[@]}" "$@")
    fi
    ;;
esac

"${TERRAFORM_CMD}" "${terraform_args[@]}"

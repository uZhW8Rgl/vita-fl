variable "phala_cloud_api_key" {
  type      = string
  sensitive = true
}

variable "workers" {
  description = "Fixed W0-W499 identities selected for this dynamic worker set."
  type = map(object({
    app_name        = string
    account_address = string
    private_key     = string
    device_id       = number
  }))
  sensitive = true

  validation {
    condition     = length(var.workers) <= 500
    error_message = "At most 500 fixed worker identities may be selected."
  }
}

variable "worker_image" {
  type = string

  validation {
    condition     = can(regex("^ghcr\\.io/.+@sha256:[0-9a-f]{64}$", var.worker_image))
    error_message = "worker_image must be a digest-pinned ghcr.io reference."
  }
}

variable "rpc_url" { type = string }
variable "kubo_api_url" { type = string }
variable "kubo_gateway_url" { type = string }
variable "telemetry_url" { type = string }

variable "expected_device_registry_address" {
  type = string

  validation {
    condition     = can(regex("^0x[0-9a-fA-F]{40}$", var.expected_device_registry_address))
    error_message = "expected_device_registry_address must be a 20-byte EVM address."
  }
}

variable "expected_aggregator_address" {
  type = string

  validation {
    condition     = can(regex("^0x[0-9a-fA-F]{40}$", var.expected_aggregator_address))
    error_message = "expected_aggregator_address must be a 20-byte EVM address."
  }
}

variable "expected_gm_storage_address" {
  type = string

  validation {
    condition     = can(regex("^0x[0-9a-fA-F]{40}$", var.expected_gm_storage_address))
    error_message = "expected_gm_storage_address must be a 20-byte EVM address."
  }
}

variable "expected_medical_signer_registry_address" {
  type = string

  validation {
    condition     = can(regex("^0x[0-9a-fA-F]{40}$", var.expected_medical_signer_registry_address))
    error_message = "expected_medical_signer_registry_address must be a 20-byte EVM address."
  }
}

variable "expected_chain_id" {
  type = number

  validation {
    condition     = var.expected_chain_id >= 1 && floor(var.expected_chain_id) == var.expected_chain_id
    error_message = "expected_chain_id must be a positive integer."
  }
}

variable "eth_eur_price" {
  type    = string
  default = "3000"
}

variable "eth_usd_price" {
  type    = string
  default = ""
}

variable "exchange_rate_source" {
  type    = string
  default = "manual_configuration"
}

variable "exchange_rate_timestamp_utc" {
  type    = string
  default = ""
}

variable "reference_mainnet_gas_price_gwei" {
  type    = string
  default = ""
}

variable "reference_gas_price_source" {
  type    = string
  default = ""
}

variable "reference_gas_price_timestamp_utc" {
  type    = string
  default = ""
}

variable "region" {
  type    = string
  default = "US-WEST-1"
}

variable "os_image" {
  type    = string
  default = "dstack-dev-0.5.9"
}

variable "node" {
  description = "Optional physical Phala node name for the dynamic worker CVMs."
  type        = string
  default     = null

  validation {
    condition     = var.node == null ? true : can(regex("^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$", var.node))
    error_message = "node must be null or a physical Phala node name."
  }
}

variable "epoch" { type = number }
variable "round" { type = number }
variable "dfl_model_seed" { type = string }
variable "dfl_train_seed" { type = string }
variable "dfl_train_optimizer" { type = string }
variable "dfl_train_learning_rate" { type = string }
variable "dfl_train_lr_schedule" { type = string }
variable "dfl_train_lr_decay_start_round" { type = string }
variable "dfl_train_lr_final_factor" { type = string }
variable "dfl_train_weight_decay" { type = string }
variable "dfl_grad_clip_norm" { type = string }
variable "dfl_pos_weight_cap" { type = string }
variable "gm_update_timeout_ms" { type = number }
variable "gm_update_timeout_loops" { type = number }
variable "aggregation_update_estimate_ms" { type = number }
variable "gm_update_poll_ms" { type = number }

variable "dataset_name" {
  type    = string
  default = "chestmnist"
}

variable "train_images_src" { type = string }
variable "train_labels_src" { type = string }
variable "test_images_src" { type = string }
variable "test_labels_src" { type = string }
variable "train_data_src" { type = string }
variable "test_data_src" { type = string }
variable "python_service_url" { type = string }
variable "public_ip" { type = string }
variable "msg_broker_ip" { type = string }


variable "sello_scitt_url" {
  type    = string
  default = ""
}

variable "sello_token_issuer_public_key" {
  type      = string
  sensitive = true
  default   = ""
}

variable "public_logs" {
  type    = bool
  default = true
}

variable "public_sysinfo" {
  type    = bool
  default = true
}

variable "public_tcbinfo" {
  type    = bool
  default = true
}

variable "wait_timeout_seconds" {
  type    = number
  default = 900
}

# Legacy mTLS provisioning; RA-TLS-only deployments do not use the CA.
variable "pki_ca_url" {
  type    = string
  default = ""
  validation {
    condition     = var.pki_ca_url == "" || can(regex("^https://[^/]+", var.pki_ca_url))
    error_message = "pki_ca_url must be the HTTPS URL of the approved certificate authority."
  }
}
variable "pki_root_fingerprint" {
  type    = string
  default = ""
  validation {
    condition     = var.pki_root_fingerprint == "" || can(regex("^[0-9a-fA-F]{64}$", var.pki_root_fingerprint))
    error_message = "pki_root_fingerprint must pin the SHA-256 root certificate fingerprint."
  }
}
variable "pki_worker_dns_name" {
  type    = string
  default = ""
  validation {
    condition     = var.pki_worker_dns_name == "" || can(regex("^[a-zA-Z0-9][a-zA-Z0-9.-]+$", var.pki_worker_dns_name))
    error_message = "pki_worker_dns_name must be empty for runtime discovery or a Worker 0 TLS-passthrough DNS name."
  }
}
variable "pki_worker_enrollment_token" {
  type      = string
  sensitive = true
  default   = ""
}

# The registry is public but authenticated by the admitted Compose policy.
variable "agent_pop_registry" {
  description = "JSON map of authorized agent subjects to base64url Ed25519 PoP public keys."
  type        = string
  default     = "{}"
  validation {
    condition     = can(keys(jsondecode(var.agent_pop_registry)))
    error_message = "agent_pop_registry must be a JSON object; an inference receiver rejects an empty registry."
  }
}

variable "evaluation_gate_url" {
  type    = string
  default = ""
  validation {
    condition     = var.evaluation_gate_url == "" || can(regex("^https://[^/@?#]+/?$", var.evaluation_gate_url))
    error_message = "evaluation_gate_url must be an origin-only HTTPS control endpoint."
  }
}
variable "evaluation_gate_run_id" {
  type    = string
  default = ""
  validation {
    condition     = var.evaluation_gate_run_id == "" || can(regex("^[a-zA-Z0-9_-]{32,128}$", var.evaluation_gate_run_id))
    error_message = "evaluation_gate_run_id must pin the administrator-prearmed run."
  }
}
variable "key_service" {
  description = "Pinned onchain-v3 key service for training and inference Workers."
  type = object({
    origin       = string
    policy       = string
    service_id   = optional(string)
    trust_policy = string
  })
  default = null
}

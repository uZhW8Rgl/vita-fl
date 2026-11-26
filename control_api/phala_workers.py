"""Dynamic Phala worker lifecycle using the fixed W0-W499 identity pool."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Mapping, Protocol

MAX_WORKERS = 500
INVENTORY_CHUNK_PREFIX = "DYNAMIC_WORKER_INVENTORY_"
INVENTORY_CHUNK_RE = re.compile(r"^DYNAMIC_WORKER_INVENTORY_([0-9]{3})$")
ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
PRIVATE_KEY_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
PRIVATE_KEY_IN_TEXT_RE = re.compile(r"0x[0-9a-fA-F]{64}")
PEM_IN_TEXT_RE = re.compile(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----", re.DOTALL)
PHALA_API_KEY_IN_TEXT_RE = re.compile(r"phak_[A-Za-z0-9_-]+")
DEFAULT_PHALA_CLOUD_API_PREFIX = "https://cloud-api.phala.com/api/v1"
DEFAULT_PHALA_API_VERSION = "2026-01-21"
WORKER_QUOTA_REQUIREMENTS = {
    "vm_slots": 1,
    "vcpu": 1,
    "memory_mb": 2_048,
    "disk_gb": 20,
}


class WorkerConfigurationError(ValueError):
    """The fixed worker inventory or deployment configuration is invalid."""


class WorkerProvisioningError(RuntimeError):
    """Terraform could not establish the requested worker set."""


class WorkerCapacityError(WorkerProvisioningError):
    """Phala has insufficient workspace quota for the requested worker set."""


def redact_terraform_output(value: str) -> str:
    redacted = PEM_IN_TEXT_RE.sub("<redacted-pem>", value)
    redacted = PRIVATE_KEY_IN_TEXT_RE.sub("<redacted-private-key>", redacted)
    return PHALA_API_KEY_IN_TEXT_RE.sub("<redacted-phala-api-key>", redacted)


@dataclass(frozen=True)
class WorkerIdentity:
    slot: int
    account_address: str
    private_key: str
    app_name_override: str = ""

    @property
    def key(self) -> str:
        return f"worker{self.slot}"

    @property
    def app_name(self) -> str:
        return self.app_name_override or f"master-thesis-dfl-worker-{self.slot}"

    def terraform_value(self) -> dict[str, Any]:
        return {
            "app_name": self.app_name,
            "account_address": self.account_address,
            "private_key": self.private_key,
            "device_id": self.slot,
        }


@dataclass(frozen=True)
class WorkerDeploymentConfig:
    phala_cloud_api_key: str
    worker_image: str
    rpc_url: str
    kubo_api_url: str
    kubo_gateway_url: str
    telemetry_url: str
    expected_device_registry_address: str
    expected_aggregator_address: str
    expected_gm_storage_address: str
    expected_medical_signer_registry_address: str
    expected_chain_id: int
    eth_eur_price: str = "3000"
    eth_usd_price: str = ""
    exchange_rate_source: str = "manual_configuration"
    exchange_rate_timestamp_utc: str = ""
    reference_mainnet_gas_price_gwei: str = ""
    reference_gas_price_source: str = ""
    reference_gas_price_timestamp_utc: str = ""
    region: str = "US-WEST-1"
    os_image: str = "dstack-dev-0.5.9"
    node: str | None = None
    epoch: int = 1
    round: int = 5
    dfl_model_seed: str = "42"
    dfl_train_seed: str = "42"
    dfl_train_optimizer: str = "adamw"
    dfl_train_learning_rate: str = "0.003"
    dfl_train_lr_schedule: str = "constant"
    dfl_train_lr_decay_start_round: str = "20"
    dfl_train_lr_final_factor: str = "0.25"
    dfl_train_weight_decay: str = "0.0001"
    dfl_grad_clip_norm: str = "5"
    dfl_pos_weight_cap: str = "10"
    gm_update_timeout_ms: int = 30_000
    gm_update_timeout_loops: int = 2
    aggregation_update_estimate_ms: int = 30_000
    gm_update_poll_ms: int = 5_000
    dataset_name: str = "chestmnist"
    train_images_src: str = "/dfl/config/training_data/train-images-0.idx3-ubyte"
    train_labels_src: str = "/dfl/config/training_data/train-labels-0.idx1-ubyte"
    test_images_src: str = "/dfl/config/test_data/t10k-images.idx3-ubyte"
    test_labels_src: str = "/dfl/config/test_data/t10k-labels.idx1-ubyte"
    train_data_src: str = "/dfl/config/chestmnist/training_data/train-data-0.npz"
    test_data_src: str = "/dfl/config/chestmnist/test_data/test-data.npz"
    python_service_url: str = "http://127.0.0.1:8000"
    public_ip: str = "127.0.0.1"
    msg_broker_ip: str = "127.0.0.1"
    pki_ca_url: str = ""
    pki_root_fingerprint: str = ""
    pki_worker_dns_name: str = ""
    pki_worker_enrollment_token: str = ""
    sello_scitt_url: str = ""
    sello_token_issuer_public_key: str = ""
    agent_pop_registry: str = "{}"
    evaluation_gate_url: str = ""
    evaluation_gate_run_id: str = ""
    key_service: dict[str, str] | None = None

    def terraform_values(self) -> dict[str, Any]:
        values = asdict(self)
        return values


class WorkerTerraformRunner(Protocol):
    def configure(self, training_config: dict[str, int]) -> None: ...

    def current_training_config(self) -> dict[str, int]: ...

    def apply(self, workers: dict[str, dict[str, Any]]) -> dict[str, Any]: ...

    def reconcile(self) -> dict[str, Any]: ...

    def status(self) -> dict[str, Any]: ...


class WorkerCapacityGuard(Protocol):
    def ensure_capacity(self, additional_workers: int) -> None: ...


class PhalaWorkspaceQuotaGuard:
    """Fail closed before an immutable roster exceeds workspace capacity."""

    def __init__(
        self,
        api_key: str,
        *,
        api_prefix: str = DEFAULT_PHALA_CLOUD_API_PREFIX,
        api_version: str = DEFAULT_PHALA_API_VERSION,
        timeout_seconds: float = 20.0,
    ) -> None:
        if not api_key.strip():
            raise WorkerConfigurationError("Phala Cloud API key must not be empty")
        parsed_prefix = urllib.parse.urlsplit(api_prefix.rstrip("/"))
        if parsed_prefix.scheme not in {"http", "https"} or not parsed_prefix.netloc:
            raise WorkerConfigurationError("PHALA_CLOUD_API_PREFIX must be an HTTP(S) URL")
        if timeout_seconds <= 0:
            raise WorkerConfigurationError("Phala quota timeout must be positive")
        self.api_key = api_key
        self.api_prefix = urllib.parse.urlunsplit(parsed_prefix).rstrip("/")
        self.api_version = api_version
        self.timeout_seconds = timeout_seconds

    def _request_json(self, path: str) -> dict[str, Any]:
        request = urllib.request.Request(
            f"{self.api_prefix}{path}",
            headers={
                "Accept": "application/json",
                "User-Agent": "vita-fl-control-api/1",
                "X-API-Key": self.api_key,
                "X-Phala-Version": self.api_version,
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raise WorkerProvisioningError(f"Phala workspace quota request failed with HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise WorkerProvisioningError("Phala workspace quota request failed") from exc
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise WorkerProvisioningError("Phala workspace quota response is not valid JSON") from exc
        if not isinstance(payload, dict):
            raise WorkerProvisioningError("Phala workspace quota response has an invalid shape")
        return payload

    @staticmethod
    def _remaining_capacity(payload: dict[str, Any], resource: str) -> int | None:
        quotas = payload.get("quotas")
        quota = quotas.get(resource) if isinstance(quotas, dict) else None
        remaining = quota.get("remaining") if isinstance(quota, dict) else None
        if isinstance(remaining, bool) or not isinstance(remaining, int) or remaining < -1:
            raise WorkerProvisioningError(f"Phala workspace quota response has invalid {resource}.remaining")
        return None if remaining == -1 else remaining

    def ensure_capacity(self, additional_workers: int) -> None:
        if isinstance(additional_workers, bool) or not isinstance(additional_workers, int) or additional_workers < 0:
            raise WorkerConfigurationError("additional_workers must be a non-negative integer")
        if additional_workers == 0:
            return

        current_user = self._request_json("/auth/me")
        workspace = current_user.get("workspace")
        workspace_slug = workspace.get("slug") if isinstance(workspace, dict) else None
        if not isinstance(workspace_slug, str) or not workspace_slug.strip():
            raise WorkerProvisioningError("Phala current-user response does not contain a workspace slug")
        encoded_slug = urllib.parse.quote(workspace_slug.strip(), safe="")
        quota_payload = self._request_json(f"/workspaces/{encoded_slug}/quotas")

        shortages: list[str] = []
        maximum_additional = additional_workers
        for resource, per_worker in WORKER_QUOTA_REQUIREMENTS.items():
            remaining = self._remaining_capacity(quota_payload, resource)
            required = additional_workers * per_worker
            if remaining is None:
                continue
            maximum_additional = min(maximum_additional, remaining // per_worker)
            if remaining < required:
                shortages.append(f"{resource}: need {required}, remaining {remaining}")
        if shortages:
            raise WorkerCapacityError(
                "Phala workspace quota can create at most "
                f"{maximum_additional} additional workers, but {additional_workers} are required "
                f"({'; '.join(shortages)})"
            )


def dynamic_worker_inventory_json_from_environment(
    environment: Mapping[str, str] | None = None,
) -> str:
    """Reassemble the legacy inventory or its ordered, size-bounded chunks."""

    values = os.environ if environment is None else environment
    legacy = str(values.get("DYNAMIC_WORKER_INVENTORY", "")).strip()
    malformed_names = sorted(
        name
        for name in values
        if name.startswith(INVENTORY_CHUNK_PREFIX) and INVENTORY_CHUNK_RE.fullmatch(name) is None
    )
    if malformed_names:
        raise WorkerConfigurationError(f"invalid dynamic worker inventory chunk name: {malformed_names[0]}")

    indexed_chunks = sorted(
        (
            int(match.group(1)),
            name,
            str(value),
        )
        for name, value in values.items()
        if (match := INVENTORY_CHUNK_RE.fullmatch(name)) is not None
    )
    if legacy and indexed_chunks:
        raise WorkerConfigurationError(
            "configure either DYNAMIC_WORKER_INVENTORY or chunked inventory entries, not both"
        )
    if not indexed_chunks:
        return legacy

    indices = [index for index, _name, _value in indexed_chunks]
    if indices != list(range(len(indices))):
        raise WorkerConfigurationError("dynamic worker inventory chunk indices must be contiguous from 000")

    records: list[Any] = []
    for _index, name, value in indexed_chunks:
        try:
            chunk = json.loads(value)
        except json.JSONDecodeError as exc:
            raise WorkerConfigurationError(f"{name} is not valid JSON: {exc}") from exc
        if not isinstance(chunk, list):
            raise WorkerConfigurationError(f"{name} must contain a JSON array")
        records.extend(chunk)
    return json.dumps(records, separators=(",", ":"))


def load_worker_inventory(raw: str, *, maximum: int = MAX_WORKERS) -> tuple[WorkerIdentity, ...]:
    """Decode and validate an ordered, fixed worker identity pool."""

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise WorkerConfigurationError(f"DYNAMIC_WORKER_INVENTORY is not valid JSON: {exc}") from exc

    records: list[dict[str, Any]]
    if isinstance(payload, list):
        records = payload
    elif isinstance(payload, dict):
        records = []
        for key, value in payload.items():
            if not isinstance(value, dict):
                raise WorkerConfigurationError(f"inventory entry {key!r} must be an object")
            record = dict(value)
            record.setdefault("slot", int(str(key).removeprefix("worker")))
            records.append(record)
    else:
        raise WorkerConfigurationError("DYNAMIC_WORKER_INVENTORY must be a list or object")

    if not records:
        raise WorkerConfigurationError("worker inventory is empty")
    if len(records) > maximum:
        raise WorkerConfigurationError(f"worker inventory exceeds the maximum of {maximum}")

    identities: list[WorkerIdentity] = []
    for record in records:
        if not isinstance(record, dict):
            raise WorkerConfigurationError("every worker inventory entry must be an object")
        try:
            slot = int(record["slot"])
        except (KeyError, TypeError, ValueError) as exc:
            raise WorkerConfigurationError("every worker inventory entry needs an integer slot") from exc
        address = str(record.get("account_address", "")).strip()
        private_key = str(record.get("private_key", "")).strip()
        if not ADDRESS_RE.fullmatch(address):
            raise WorkerConfigurationError(f"worker{slot} has an invalid account address")
        if not PRIVATE_KEY_RE.fullmatch(private_key):
            raise WorkerConfigurationError(f"worker{slot} has an invalid Ethereum private key")
        app_name = str(record.get("app_name", ""))
        if app_name and not re.fullmatch(r"[a-z][a-z0-9-]{4,62}", app_name):
            raise WorkerConfigurationError("invalid explicit worker application name")
        identities.append(
            WorkerIdentity(
                slot=slot,
                account_address=address,
                private_key=private_key,
                app_name_override=app_name,
            )
        )

    if len({identity.app_name for identity in identities}) != len(identities):
        raise WorkerConfigurationError("worker application names must be unique")
    identities.sort(key=lambda identity: identity.slot)
    expected_slots = list(range(len(identities)))
    actual_slots = [identity.slot for identity in identities]
    if actual_slots != expected_slots:
        raise WorkerConfigurationError(
            f"worker slots must be contiguous from 0; expected {expected_slots}, got {actual_slots}"
        )
    return tuple(identities)


class SubprocessTerraformRunner:
    """Run the isolated dynamic-workers Terraform root with an ephemeral state."""

    def __init__(
        self,
        config: WorkerDeploymentConfig,
        *,
        module_dir: Path,
        state_dir: Path,
        terraform_bin: str = "terraform",
    ) -> None:
        self.config = config
        self.module_dir = module_dir.resolve()
        self.state_dir = state_dir.resolve()
        self.terraform_bin = terraform_bin
        self.state_path = self.state_dir / "terraform.tfstate"
        self.tfvars_path = self.state_dir / "workers.auto.tfvars.json"
        self.tf_data_dir = self.state_dir / ".terraform"
        self._initialized = False

    def _environment(self) -> dict[str, str]:
        environment = os.environ.copy()
        environment["TF_DATA_DIR"] = str(self.tf_data_dir)
        environment["TF_IN_AUTOMATION"] = "1"
        return environment

    def configure(self, training_config: dict[str, int]) -> None:
        run_id = str(training_config.get("evaluation_gate_run_id", ""))
        if run_id:
            endpoint = urllib.parse.urlsplit(self.config.evaluation_gate_url)
            if (
                not re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", run_id)
                or endpoint.scheme != "https"
                or not endpoint.hostname
                or endpoint.username
                or endpoint.password
                or endpoint.path not in {"", "/"}
                or endpoint.query
                or endpoint.fragment
            ):
                raise WorkerConfigurationError("evaluation gate requires a pinned run and HTTPS control origin")
        self.config = replace(
            self.config,
            round=training_config.get("rounds", self.config.round),
            epoch=training_config.get("epoch", self.config.epoch),
            evaluation_gate_run_id=str(training_config.get("evaluation_gate_run_id", "")),
        )

    def current_training_config(self) -> dict[str, int]:
        if self.tfvars_path.is_file():
            try:
                persisted = json.loads(self.tfvars_path.read_text(encoding="utf-8"))
                return {
                    "rounds": int(persisted["round"]),
                    "epoch": int(persisted["epoch"]),
                    **(
                        {"evaluation_gate_run_id": persisted["evaluation_gate_run_id"]}
                        if persisted.get("evaluation_gate_run_id")
                        else {}
                    ),
                }
            except (KeyError, TypeError, ValueError, json.JSONDecodeError):
                pass
        return {
            "rounds": self.config.round,
            "epoch": self.config.epoch,
            **(
                {"evaluation_gate_run_id": self.config.evaluation_gate_run_id}
                if self.config.evaluation_gate_run_id
                else {}
            ),
        }

    def _run(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        command = [self.terraform_bin, f"-chdir={self.module_dir}", *arguments]
        result = subprocess.run(
            command,
            env=self._environment(),
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            output = redact_terraform_output("\n".join(part for part in (result.stdout, result.stderr) if part).strip())
            if not output:
                output = "Terraform produced no diagnostic output"
            output = output[-4000:]
            print(f"Dynamic worker Terraform failed:\n{output}", file=sys.stderr, flush=True)
            raise WorkerProvisioningError(f"Terraform failed with exit code {result.returncode}: {output}")
        return result

    def _write_tfvars(self, workers: dict[str, dict[str, Any]]) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        payload = self.config.terraform_values()
        payload["workers"] = workers
        temporary = self.tfvars_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload), encoding="utf-8")
        temporary.chmod(0o600)
        temporary.replace(self.tfvars_path)

    def _initialize(self) -> None:
        if not self._initialized:
            self._run("init", "-input=false", "-no-color")
            self._initialized = True

    def apply(self, workers: dict[str, dict[str, Any]]) -> dict[str, Any]:
        self._write_tfvars(workers)
        self._initialize()
        self._run(
            "apply",
            "-input=false",
            "-auto-approve",
            "-no-color",
            f"-state={self.state_path}",
            f"-var-file={self.tfvars_path}",
        )
        return self.status()

    def reconcile(self) -> dict[str, Any]:
        """Refresh local state from Phala without changing cloud resources."""

        if not self.state_path.is_file():
            return {}
        if not self.tfvars_path.is_file():
            raise WorkerProvisioningError(
                "Terraform worker state exists without its variable file; "
                "refusing to trust potentially stale worker outputs"
            )
        self._initialize()
        self._run(
            "apply",
            "-refresh-only",
            "-input=false",
            "-auto-approve",
            "-no-color",
            f"-state={self.state_path}",
            f"-var-file={self.tfvars_path}",
        )
        return self.status()

    def status(self) -> dict[str, Any]:
        if not self.state_path.is_file():
            return {}
        self._initialize()
        result = self._run("output", "-json", f"-state={self.state_path}")
        payload = json.loads(result.stdout or "{}")
        workers = payload.get("workers", {}).get("value", {})
        if not isinstance(workers, dict):
            raise WorkerProvisioningError("Terraform worker output has an invalid shape")
        return workers


class PhalaWorkerController:
    """Scale only the first N identities of a fixed and validated pool."""

    def __init__(
        self,
        inventory: tuple[WorkerIdentity, ...],
        runner: WorkerTerraformRunner,
        *,
        capacity_guard: WorkerCapacityGuard | None = None,
    ) -> None:
        if not inventory:
            raise WorkerConfigurationError("worker inventory is empty")
        self.inventory = inventory
        self.runner = runner
        self.capacity_guard = capacity_guard
        self._lock = threading.Lock()

    @property
    def maximum(self) -> int:
        return len(self.inventory)

    def _validate_worker_count(self, worker_count: int) -> None:
        if isinstance(worker_count, bool) or not isinstance(worker_count, int):
            raise WorkerConfigurationError("worker_count must be an integer")
        if not 0 <= worker_count <= self.maximum:
            raise WorkerConfigurationError(f"worker_count must be between 0 and {self.maximum}")

    def _validated_training_request(
        self,
        worker_count: int,
        training_config: dict[str, int] | None,
        deployments: dict[str, Any] | None = None,
    ) -> dict[str, int] | None:
        self._validate_worker_count(worker_count)
        if training_config is None:
            return None
        configured = self.runner.current_training_config()
        requested = {
            "rounds": int(training_config.get("rounds", configured.get("rounds", 1))),
            "epoch": int(training_config.get("epoch", configured.get("epoch", 1))),
        }
        if "evaluation_gate_run_id" in training_config or "evaluation_gate_run_id" in configured:
            requested["evaluation_gate_run_id"] = str(training_config.get("evaluation_gate_run_id", ""))
        current = self.runner.status() if deployments is None else deployments
        if current and requested != configured:
            raise WorkerConfigurationError(
                "training configuration cannot mutate an attested worker compose; "
                "reset the workers and contract runtime before starting a new configuration"
            )
        return requested

    def preflight_scale(
        self,
        worker_count: int,
        training_config: dict[str, int] | None = None,
    ) -> None:
        with self._lock:
            self._validate_worker_count(worker_count)
            # Start Training is the authoritative reconciliation boundary. This
            # removes cloud-deleted CVMs from Terraform state without turning
            # frequent UI status polling into repeated Phala API refreshes.
            deployments = self.runner.reconcile()
            self._validated_training_request(
                worker_count,
                training_config,
                deployments,
            )
            additional_workers = max(0, worker_count - len(deployments))
            if additional_workers and self.capacity_guard is not None:
                self.capacity_guard.ensure_capacity(additional_workers)

    def selected_account_addresses(self, worker_count: int) -> list[str]:
        """Return the exact ordered identities that a subsequent scale will use."""
        with self._lock:
            self._validated_training_request(worker_count, None)
            return [identity.account_address for identity in self.inventory[:worker_count]]

    def scale(self, worker_count: int, training_config: dict[str, int] | None = None) -> dict[str, Any]:
        with self._lock:
            self._validate_worker_count(worker_count)
            current = self.runner.status()
            requested = self._validated_training_request(
                worker_count,
                training_config,
                current,
            )
            selected = {identity.key: identity.terraform_value() for identity in self.inventory[:worker_count]}
            if requested is not None:
                self.runner.configure(requested)
            deployments = self.runner.apply(selected)
        return self._public_status(worker_count, deployments)

    def status(self) -> dict[str, Any]:
        with self._lock:
            deployments = self.runner.status()
        return self._public_status(len(deployments), deployments)

    def _public_status(self, desired: int, deployments: dict[str, Any]) -> dict[str, Any]:
        public_workers = []
        for identity in self.inventory:
            deployment = deployments.get(identity.key)
            if deployment is None:
                continue
            public_workers.append(
                {
                    "slot": identity.slot,
                    "worker": identity.key,
                    "account_address": identity.account_address,
                    **deployment,
                }
            )
        return {
            "mode": "phala",
            "desired_worker_count": desired,
            "deployed_worker_count": len(public_workers),
            "maximum_worker_count": self.maximum,
            "workers": public_workers,
        }


def worker_key_service_from_environment(raw: str) -> dict[str, str] | None:
    if not raw.strip():
        return None
    try:
        options = json.loads(raw)
        if options is None:
            return None
        if (
            not isinstance(options, dict)
            or set(options) - {"service_id"} != {"origin", "policy", "trust_policy"}
            or not all(isinstance(value, str) for value in options.values())
        ):
            raise ValueError
        origin = urllib.parse.urlsplit(options["origin"])
        trust = json.loads(options["trust_policy"])
        if (
            origin.scheme != "https"
            or not origin.hostname
            or origin.username is not None
            or origin.password is not None
            or origin.path
            or origin.query
            or origin.fragment
            or not re.fullmatch(r"0x[0-9a-fA-F]{40}", options["policy"])
            or ("service_id" in options and not re.fullmatch(r"[0-9a-f]{64}", options["service_id"]))
            or not isinstance(trust, dict)
            or trust.get("origin") != options["origin"]
        ):
            raise ValueError
    except (TypeError, ValueError):
        raise WorkerConfigurationError("invalid dynamic Worker key service configuration") from None
    return options


def controller_from_environment() -> PhalaWorkerController:
    """Construct the production controller without ever logging its secrets."""

    inventory_json = dynamic_worker_inventory_json_from_environment()
    required = {
        "PHALA_CLOUD_API_KEY": os.environ.get("PHALA_CLOUD_API_KEY", ""),
        "DYNAMIC_WORKER_RPC_URL": os.environ.get("DYNAMIC_WORKER_RPC_URL", ""),
        "DYNAMIC_WORKER_KUBO_API_URL": os.environ.get("DYNAMIC_WORKER_KUBO_API_URL", ""),
        "DYNAMIC_WORKER_KUBO_GATEWAY_URL": os.environ.get("DYNAMIC_WORKER_KUBO_GATEWAY_URL", ""),
        "DYNAMIC_WORKER_IMAGE": os.environ.get("DYNAMIC_WORKER_IMAGE", ""),
    }
    missing = [name for name, value in required.items() if not value.strip()]
    if missing:
        raise WorkerConfigurationError(f"missing dynamic worker configuration: {', '.join(missing)}")
    if not inventory_json:
        raise WorkerConfigurationError("missing dynamic worker configuration: DYNAMIC_WORKER_INVENTORY")

    def integer(name: str, default: int) -> int:
        try:
            return int(os.environ.get(name, str(default)))
        except ValueError as exc:
            raise WorkerConfigurationError(f"{name} must be an integer") from exc

    inventory = load_worker_inventory(inventory_json)
    node = os.environ.get("PHALA_NODE", "").strip() or None
    if node is not None and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,62}", node):
        raise WorkerConfigurationError("PHALA_NODE must be a physical Phala node name")
    telemetry_url = os.environ.get("DYNAMIC_WORKER_TELEMETRY_URL", "").strip()
    if not telemetry_url:
        parsed_rpc_url = urllib.parse.urlsplit(required["DYNAMIC_WORKER_RPC_URL"])
        telemetry_host = re.sub(r"-[0-9]+(?=\.dstack-)", "-8091", parsed_rpc_url.hostname or "")
        if not telemetry_host:
            raise WorkerConfigurationError("could not derive the control API telemetry URL")
        telemetry_url = urllib.parse.urlunsplit((parsed_rpc_url.scheme or "https", telemetry_host, "", "", ""))
    config = WorkerDeploymentConfig(
        phala_cloud_api_key=required["PHALA_CLOUD_API_KEY"],
        worker_image=required["DYNAMIC_WORKER_IMAGE"],
        rpc_url=required["DYNAMIC_WORKER_RPC_URL"],
        kubo_api_url=required["DYNAMIC_WORKER_KUBO_API_URL"],
        kubo_gateway_url=required["DYNAMIC_WORKER_KUBO_GATEWAY_URL"],
        telemetry_url=telemetry_url,
        key_service=worker_key_service_from_environment(os.environ.get("DYNAMIC_WORKER_KEY_SERVICE", "")),
        evaluation_gate_url=(
            telemetry_url if os.environ.get("EVALUATION_GATES_ENABLED", "false").lower() in {"1", "true"} else ""
        ),
        expected_device_registry_address=os.environ.get(
            "DYNAMIC_WORKER_EXPECTED_DEVICE_REGISTRY_ADDRESS",
            "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        ),
        expected_aggregator_address=os.environ.get(
            "DYNAMIC_WORKER_EXPECTED_AGGREGATOR_ADDRESS",
            "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512",
        ),
        expected_gm_storage_address=os.environ.get(
            "DYNAMIC_WORKER_EXPECTED_GM_STORAGE_ADDRESS",
            "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0",
        ),
        expected_medical_signer_registry_address=os.environ.get(
            "DYNAMIC_WORKER_EXPECTED_MEDICAL_SIGNER_REGISTRY_ADDRESS",
            "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9",
        ),
        expected_chain_id=integer("DYNAMIC_WORKER_EXPECTED_CHAIN_ID", 31337),
        eth_eur_price=os.environ.get("ETH_EUR_PRICE", "3000"),
        eth_usd_price=os.environ.get("ETH_USD_PRICE", ""),
        exchange_rate_source=os.environ.get("EXCHANGE_RATE_SOURCE", "manual_configuration"),
        exchange_rate_timestamp_utc=os.environ.get("EXCHANGE_RATE_TIMESTAMP_UTC", ""),
        reference_mainnet_gas_price_gwei=os.environ.get("REFERENCE_MAINNET_GAS_PRICE_GWEI", ""),
        reference_gas_price_source=os.environ.get("REFERENCE_GAS_PRICE_SOURCE", ""),
        reference_gas_price_timestamp_utc=os.environ.get("REFERENCE_GAS_PRICE_TIMESTAMP_UTC", ""),
        region=os.environ.get("PHALA_REGION", "US-WEST-1"),
        os_image=os.environ.get("PHALA_OS_IMAGE", "dstack-dev-0.5.9"),
        node=node,
        epoch=integer("EPOCH", 1),
        round=integer("ROUND", 5),
        dfl_model_seed=os.environ.get("DFL_MODEL_SEED", "42"),
        dfl_train_seed=os.environ.get("DFL_TRAIN_SEED", "42"),
        dfl_train_optimizer=os.environ.get("DFL_TRAIN_OPTIMIZER", "adamw"),
        dfl_train_learning_rate=os.environ.get("DFL_TRAIN_LEARNING_RATE", "0.003"),
        dfl_train_lr_schedule=os.environ.get("DFL_TRAIN_LR_SCHEDULE", "constant"),
        dfl_train_lr_decay_start_round=os.environ.get("DFL_TRAIN_LR_DECAY_START_ROUND", "20"),
        dfl_train_lr_final_factor=os.environ.get("DFL_TRAIN_LR_FINAL_FACTOR", "0.25"),
        dfl_train_weight_decay=os.environ.get("DFL_TRAIN_WEIGHT_DECAY", "0.0001"),
        dfl_grad_clip_norm=os.environ.get("DFL_GRAD_CLIP_NORM", "5"),
        dfl_pos_weight_cap=os.environ.get("DFL_POS_WEIGHT_CAP", "10"),
        gm_update_timeout_ms=integer("GM_UPDATE_TIMEOUT_MS", 30_000),
        gm_update_timeout_loops=integer("GM_UPDATE_TIMEOUT_LOOPS", 2),
        aggregation_update_estimate_ms=integer("AGGREGATION_UPDATE_ESTIMATE_MS", 30_000),
        gm_update_poll_ms=integer("GM_UPDATE_POLL_MS", 5_000),
        dataset_name=os.environ.get("DATASET_NAME", "chestmnist"),
        train_images_src=os.environ.get("TRAIN_IMAGES_SRC", "/dfl/config/training_data/train-images-0.idx3-ubyte"),
        train_labels_src=os.environ.get("TRAIN_LABELS_SRC", "/dfl/config/training_data/train-labels-0.idx1-ubyte"),
        test_images_src=os.environ.get("TEST_IMAGES_SRC", "/dfl/config/test_data/t10k-images.idx3-ubyte"),
        test_labels_src=os.environ.get("TEST_LABELS_SRC", "/dfl/config/test_data/t10k-labels.idx1-ubyte"),
        train_data_src=os.environ.get("TRAIN_DATA_SRC", "/dfl/config/chestmnist/training_data/train-data-0.npz"),
        test_data_src=os.environ.get("TEST_DATA_SRC", "/dfl/config/chestmnist/test_data/test-data.npz"),
        python_service_url=os.environ.get("PYTHON_SERVICE_URL", "http://127.0.0.1:8000"),
        public_ip=os.environ.get("PUBLIC_IP", "127.0.0.1"),
        msg_broker_ip=os.environ.get("MSG_BROKER_IP", "127.0.0.1"),
        pki_ca_url=os.environ.get("DYNAMIC_WORKER_PKI_CA_URL", ""),
        pki_root_fingerprint=os.environ.get("DYNAMIC_WORKER_PKI_ROOT_FINGERPRINT", ""),
        pki_worker_dns_name=os.environ.get("DYNAMIC_WORKER_PKI_WORKER_DNS_NAME", ""),
        pki_worker_enrollment_token=os.environ.get("DYNAMIC_WORKER_PKI_ENROLLMENT_TOKEN", ""),
        sello_scitt_url=os.environ.get("DYNAMIC_WORKER_SELLO_SCITT_URL", ""),
        agent_pop_registry=os.environ.get("DYNAMIC_WORKER_AGENT_POP_REGISTRY", "{}"),
        sello_token_issuer_public_key=os.environ.get(
            "DYNAMIC_WORKER_SELLO_TOKEN_ISSUER_PUBLIC_KEY",
            "",
        ),
    )
    repository_root = Path(__file__).resolve().parents[1]
    module_dir = Path(os.environ.get("DYNAMIC_WORKER_TERRAFORM_MODULE", repository_root / "phala/dynamic-workers"))
    state_dir = Path(os.environ.get("DYNAMIC_WORKER_STATE_DIR", "/run/master-thesis/dynamic-workers"))
    runner = SubprocessTerraformRunner(
        config,
        module_dir=module_dir,
        state_dir=state_dir,
        terraform_bin=os.environ.get("TERRAFORM_BIN", "terraform"),
    )
    capacity_guard = PhalaWorkspaceQuotaGuard(
        required["PHALA_CLOUD_API_KEY"],
        api_prefix=os.environ.get(
            "PHALA_CLOUD_API_PREFIX",
            DEFAULT_PHALA_CLOUD_API_PREFIX,
        ),
        api_version=os.environ.get(
            "PHALA_CLOUD_API_VERSION",
            DEFAULT_PHALA_API_VERSION,
        ),
    )
    return PhalaWorkerController(
        inventory,
        runner,
        capacity_guard=capacity_guard,
    )

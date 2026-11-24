from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from control_api.phala_workers import (
    PhalaWorkerController,
    PhalaWorkspaceQuotaGuard,
    SubprocessTerraformRunner,
    WorkerCapacityError,
    WorkerConfigurationError,
    WorkerDeploymentConfig,
    WorkerProvisioningError,
    controller_from_environment,
    dynamic_worker_inventory_json_from_environment,
    load_worker_inventory,
    redact_terraform_output,
    worker_key_service_from_environment,
)


def inventory_json(count: int = 3) -> str:
    return json.dumps(
        [
            {
                "slot": slot,
                "account_address": "0x" + f"{slot + 1:040x}",
                "private_key": "0x" + f"{slot + 1:064x}",
            }
            for slot in range(count)
        ]
    )


class WorkerKeyServiceConfigTests(unittest.TestCase):
    def test_passes_pinned_key_service_to_worker_configuration(self) -> None:
        origin = "https://kms.example"
        options = {
            "origin": origin,
            "policy": "0x" + "1" * 40,
            "service_id": "2" * 64,
            "trust_policy": json.dumps({"origin": origin}),
        }
        self.assertEqual(worker_key_service_from_environment(json.dumps(options)), options)
        per_ledger = {key: value for key, value in options.items() if key != "service_id"}
        self.assertEqual(worker_key_service_from_environment(json.dumps(per_ledger)), per_ledger)
        self.assertIsNone(worker_key_service_from_environment(""))
        different_trust = dict(options, trust_policy=json.dumps({"origin": "https://other.example"}))
        with self.assertRaises(WorkerConfigurationError):
            worker_key_service_from_environment(json.dumps(different_trust))


class FakeRunner:
    def __init__(self) -> None:
        self.workers: dict[str, dict[str, object]] = {}
        self.training_config: dict[str, int] = {}
        self.reconciled_workers: dict[str, dict[str, object]] | None = None
        self.reconcile_calls = 0

    def configure(self, training_config: dict[str, int]) -> None:
        self.training_config = dict(training_config)

    def current_training_config(self) -> dict[str, int]:
        return dict(self.training_config)

    def apply(self, workers: dict[str, dict[str, object]]) -> dict[str, object]:
        self.workers = {
            key: {
                "app_id": f"app-{key}",
                "primary_cvm_id": f"cvm-{key}",
                "status": "running",
            }
            for key in workers
        }
        return self.workers

    def reconcile(self) -> dict[str, object]:
        self.reconcile_calls += 1
        if self.reconciled_workers is not None:
            self.workers = dict(self.reconciled_workers)
            self.reconciled_workers = None
        return self.workers

    def status(self) -> dict[str, object]:
        return self.workers


class FakeCapacityGuard:
    def __init__(self) -> None:
        self.calls: list[int] = []

    def ensure_capacity(self, additional_workers: int) -> None:
        self.calls.append(additional_workers)


def controller(
    count: int = 3,
    *,
    capacity_guard: FakeCapacityGuard | None = None,
) -> tuple[PhalaWorkerController, FakeRunner]:
    runner = FakeRunner()
    instance = PhalaWorkerController(
        load_worker_inventory(inventory_json(count)),
        runner,
        capacity_guard=capacity_guard,
    )
    return instance, runner


class WorkerInventoryTests(unittest.TestCase):
    def test_explicit_application_names_isolate_evaluation_workers(self) -> None:
        payload = json.loads(inventory_json(2))
        for row in payload:
            row["app_name"] = f"chapter7-recovery-worker-{row['slot']}"
        workers = load_worker_inventory(json.dumps(payload))
        self.assertEqual(workers[0].terraform_value()["app_name"], "chapter7-recovery-worker-0")
        payload[1]["app_name"] = payload[0]["app_name"]
        with self.assertRaises(WorkerConfigurationError):
            load_worker_inventory(json.dumps(payload))
        payload[1]["app_name"] = "invalid;name"
        with self.assertRaises(WorkerConfigurationError):
            load_worker_inventory(json.dumps(payload))

    def test_training_optimization_environment_reaches_dynamic_worker_config(self) -> None:
        environment = {
            "DYNAMIC_WORKER_INVENTORY": inventory_json(1),
            "PHALA_CLOUD_API_KEY": "phak_test",
            "DYNAMIC_WORKER_IMAGE": "ghcr.io/example/worker@sha256:" + "11" * 32,
            "DYNAMIC_WORKER_RPC_URL": "https://runtime-8545.dstack.example",
            "DYNAMIC_WORKER_KUBO_API_URL": "https://runtime-5001.dstack.example",
            "DYNAMIC_WORKER_KUBO_GATEWAY_URL": "https://runtime-8080.dstack.example",
            "DYNAMIC_WORKER_TELEMETRY_URL": "https://runtime-8091.dstack.example",
            "PHALA_NODE": "prod9",
            "DYNAMIC_WORKER_PKI_CA_URL": "https://ca.example.test:9443",
            "DYNAMIC_WORKER_PKI_ROOT_FINGERPRINT": "ab" * 32,
            "DYNAMIC_WORKER_PKI_WORKER_DNS_NAME": "worker.example.test",
            "DYNAMIC_WORKER_PKI_ENROLLMENT_TOKEN": "test-worker-enrollment",
            "DYNAMIC_WORKER_SELLO_SCITT_URL": "https://scitt.example.test",
            "DYNAMIC_WORKER_SELLO_TOKEN_ISSUER_PUBLIC_KEY": "cd" * 32,
            "DYNAMIC_WORKER_AGENT_POP_REGISTRY": '{"registered-agent":"public-key"}',
            "DFL_MODEL_SEED": "101",
            "DFL_TRAIN_SEED": "202",
            "DFL_TRAIN_OPTIMIZER": "adamw",
            "DFL_TRAIN_LEARNING_RATE": "0.0025",
            "DFL_TRAIN_LR_SCHEDULE": "late_cosine",
            "DFL_TRAIN_LR_DECAY_START_ROUND": "12",
            "DFL_TRAIN_LR_FINAL_FACTOR": "0.2",
            "DFL_TRAIN_WEIGHT_DECAY": "0.0002",
            "DFL_GRAD_CLIP_NORM": "4",
            "DFL_POS_WEIGHT_CAP": "8",
        }

        with mock.patch.dict(os.environ, environment, clear=True):
            instance = controller_from_environment()

        self.assertEqual(instance.runner.config.evaluation_gate_url, "")
        with mock.patch.dict(os.environ, {**environment, "EVALUATION_GATES_ENABLED": "true"}, clear=True):
            evaluation_instance = controller_from_environment()
        self.assertEqual(evaluation_instance.runner.config.evaluation_gate_url, "https://runtime-8091.dstack.example")
        values = instance.runner.config.terraform_values()
        self.assertEqual(values["dfl_model_seed"], "101")
        self.assertEqual(values["dfl_train_seed"], "202")
        self.assertEqual(values["dfl_train_optimizer"], "adamw")
        self.assertEqual(values["dfl_train_learning_rate"], "0.0025")
        self.assertEqual(values["dfl_train_lr_schedule"], "late_cosine")
        self.assertEqual(values["dfl_train_lr_decay_start_round"], "12")
        self.assertEqual(values["dfl_train_lr_final_factor"], "0.2")
        self.assertEqual(values["dfl_train_weight_decay"], "0.0002")
        self.assertEqual(values["dfl_grad_clip_norm"], "4")
        self.assertEqual(values["dfl_pos_weight_cap"], "8")
        self.assertEqual(values["os_image"], "dstack-dev-0.5.9")
        self.assertEqual(values["node"], "prod9")
        self.assertEqual(values["pki_ca_url"], "https://ca.example.test:9443")
        self.assertEqual(values["pki_root_fingerprint"], "ab" * 32)
        self.assertEqual(values["pki_worker_dns_name"], "worker.example.test")
        self.assertEqual(values["pki_worker_enrollment_token"], "test-worker-enrollment")
        self.assertEqual(values["sello_token_issuer_public_key"], "cd" * 32)
        self.assertEqual(values["agent_pop_registry"], '{"registered-agent":"public-key"}')
        self.assertIsInstance(instance.capacity_guard, PhalaWorkspaceQuotaGuard)

    def test_deployment_tfvars_include_the_measured_contract_trust_root(self) -> None:
        config = WorkerDeploymentConfig(
            phala_cloud_api_key="phak_test",
            worker_image="ghcr.io/example/worker@sha256:" + "11" * 32,
            rpc_url="https://rpc.example",
            kubo_api_url="https://kubo.example",
            kubo_gateway_url="https://gateway.example",
            telemetry_url="https://telemetry.example",
            expected_device_registry_address="0x" + "11" * 20,
            expected_aggregator_address="0x" + "22" * 20,
            expected_gm_storage_address="0x" + "33" * 20,
            expected_medical_signer_registry_address="0x" + "44" * 20,
            expected_chain_id=31337,
            eth_eur_price="1416.33",
            eth_usd_price="1609.87",
            exchange_rate_source="https://prices.example/ethereum/2026-06-29",
            exchange_rate_timestamp_utc="2026-06-29T00:00:00Z",
            reference_mainnet_gas_price_gwei="0.9291",
            reference_gas_price_source="https://gas.example/2026-06-29",
            reference_gas_price_timestamp_utc="2026-06-29T00:00:00Z",
            dfl_model_seed="101",
            dfl_train_seed="202",
            dfl_train_optimizer="adamw",
            dfl_train_learning_rate="0.0025",
            dfl_train_lr_schedule="late_cosine",
            dfl_train_lr_decay_start_round="12",
            dfl_train_lr_final_factor="0.2",
            dfl_train_weight_decay="0.0002",
            dfl_grad_clip_norm="4",
            dfl_pos_weight_cap="8",
        )

        values = config.terraform_values()

        self.assertEqual(values["expected_device_registry_address"], "0x" + "11" * 20)
        self.assertEqual(values["expected_aggregator_address"], "0x" + "22" * 20)
        self.assertEqual(values["expected_gm_storage_address"], "0x" + "33" * 20)
        self.assertEqual(
            values["expected_medical_signer_registry_address"],
            "0x" + "44" * 20,
        )
        self.assertEqual(values["expected_chain_id"], 31337)
        self.assertEqual(values["eth_eur_price"], "1416.33")
        self.assertEqual(values["eth_usd_price"], "1609.87")
        self.assertEqual(
            values["exchange_rate_source"],
            "https://prices.example/ethereum/2026-06-29",
        )
        self.assertEqual(values["exchange_rate_timestamp_utc"], "2026-06-29T00:00:00Z")
        self.assertEqual(values["reference_mainnet_gas_price_gwei"], "0.9291")
        self.assertEqual(
            values["reference_gas_price_source"],
            "https://gas.example/2026-06-29",
        )
        self.assertEqual(
            values["reference_gas_price_timestamp_utc"],
            "2026-06-29T00:00:00Z",
        )
        self.assertEqual(values["dfl_model_seed"], "101")
        self.assertEqual(values["dfl_train_seed"], "202")
        self.assertEqual(values["dfl_train_optimizer"], "adamw")
        self.assertEqual(values["dfl_train_learning_rate"], "0.0025")
        self.assertEqual(values["dfl_train_lr_schedule"], "late_cosine")
        self.assertEqual(values["dfl_train_lr_decay_start_round"], "12")
        self.assertEqual(values["dfl_train_lr_final_factor"], "0.2")
        self.assertEqual(values["dfl_train_weight_decay"], "0.0002")
        self.assertEqual(values["dfl_grad_clip_norm"], "4")
        self.assertEqual(values["dfl_pos_weight_cap"], "8")
        self.assertNotIn("client_limit", values)
        self.assertNotIn("model_submission_deadline_ms", values)

    def test_inference_receiver_configuration_is_forwarded_without_entering_status(self) -> None:
        config = WorkerDeploymentConfig(
            phala_cloud_api_key="phak_test",
            worker_image="ghcr.io/example/worker@sha256:" + "11" * 32,
            rpc_url="https://rpc.example",
            kubo_api_url="https://kubo.example",
            kubo_gateway_url="https://gateway.example",
            telemetry_url="https://telemetry.example",
            expected_device_registry_address="0x" + "11" * 20,
            expected_aggregator_address="0x" + "22" * 20,
            expected_gm_storage_address="0x" + "33" * 20,
            expected_medical_signer_registry_address="0x" + "44" * 20,
            expected_chain_id=31337,
            pki_ca_url="https://ca.example.test:9443",
            pki_root_fingerprint="ab" * 32,
            pki_worker_dns_name="worker.example.test",
            pki_worker_enrollment_token="test-worker-enrollment",
            sello_scitt_url="https://scitt.example",
            sello_token_issuer_public_key="issuer-public-key",
        )

        values = config.terraform_values()

        self.assertNotIn("sello_required", values)
        self.assertEqual(values["pki_ca_url"], "https://ca.example.test:9443")
        self.assertEqual(values["pki_root_fingerprint"], "ab" * 32)
        self.assertEqual(values["pki_worker_dns_name"], "worker.example.test")
        self.assertEqual(values["pki_worker_enrollment_token"], "test-worker-enrollment")
        self.assertEqual(values["sello_scitt_url"], "https://scitt.example")
        self.assertNotIn("sello_tee_service_signing_seed", values)

    def test_terraform_diagnostics_are_redacted(self) -> None:
        private_key = "0x" + "ab" * 32
        diagnostic = (
            f"key={private_key}\n"
            "token=phak_example-token\n"
            "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----"
        )

        redacted = redact_terraform_output(diagnostic)

        self.assertNotIn(private_key, redacted)
        self.assertNotIn("phak_example-token", redacted)
        self.assertNotIn("secret", redacted)

    def test_inventory_is_ordered_and_never_exposes_keys(self) -> None:
        instance, _runner = controller()

        result = instance.scale(2)

        self.assertEqual(result["desired_worker_count"], 2)
        self.assertEqual([worker["slot"] for worker in result["workers"]], [0, 1])
        serialized = json.dumps(result)
        self.assertNotIn("private_key", serialized)
        self.assertNotIn("BEGIN PRIVATE KEY", serialized)

    def test_selected_account_addresses_match_the_exact_scale_prefix(self) -> None:
        instance, _runner = controller()

        selected = instance.selected_account_addresses(2)
        scaled = instance.scale(2)

        self.assertEqual(
            selected,
            [worker["account_address"] for worker in scaled["workers"]],
        )
        self.assertEqual(selected, ["0x" + f"{slot + 1:040x}" for slot in range(2)])

    def test_scale_down_removes_highest_slots_first(self) -> None:
        instance, _runner = controller()
        instance.scale(3)

        result = instance.scale(1)

        self.assertEqual([worker["worker"] for worker in result["workers"]], ["worker0"])

    def test_only_worker_measured_training_configuration_is_forwarded_to_terraform(self) -> None:
        instance, runner = controller()

        instance.scale(2, {"rounds": 7, "epoch": 3, "client_limit": 1, "model_submission_deadline_ms": 45000})

        self.assertEqual(runner.training_config, {"rounds": 7, "epoch": 3})

    def test_attested_worker_configuration_cannot_be_mutated(self) -> None:
        instance, runner = controller()
        initial = {"rounds": 2, "epoch": 1}
        instance.scale(2, initial)

        with self.assertRaisesRegex(WorkerConfigurationError, "cannot mutate an attested worker compose"):
            instance.scale(2, {"rounds": 3, "epoch": 1, "client_limit": 1})

        self.assertEqual(runner.training_config, initial)

    def test_preflight_reconciles_cloud_deleted_workers_before_config_validation(self) -> None:
        instance, runner = controller()
        runner.training_config = {"rounds": 2, "epoch": 1}
        runner.workers = {
            "worker0": {
                "app_id": "stale-app",
                "primary_cvm_id": "stale-cvm",
                "status": "running",
            }
        }
        runner.reconciled_workers = {}

        instance.preflight_scale(2, {"rounds": 3, "epoch": 2})
        result = instance.scale(2, {"rounds": 3, "epoch": 2})

        self.assertEqual(runner.reconcile_calls, 1)
        self.assertEqual(result["deployed_worker_count"], 2)
        self.assertEqual(runner.training_config, {"rounds": 3, "epoch": 2})

    def test_preflight_rejects_attested_compose_mutation_without_apply(self) -> None:
        instance, runner = controller()
        initial = {"rounds": 2, "epoch": 1}
        instance.scale(2, initial)
        deployments = dict(runner.workers)

        with self.assertRaisesRegex(WorkerConfigurationError, "cannot mutate an attested worker compose"):
            instance.preflight_scale(2, {"rounds": 3, "epoch": 1})

        self.assertEqual(runner.workers, deployments)
        self.assertEqual(runner.training_config, initial)

    def test_preflight_checks_only_capacity_for_additional_workers(self) -> None:
        capacity_guard = FakeCapacityGuard()
        instance, runner = controller(25, capacity_guard=capacity_guard)
        runner.training_config = {"rounds": 2, "epoch": 1}
        runner.workers = {
            f"worker{slot}": {
                "app_id": f"existing-app-{slot}",
                "primary_cvm_id": f"existing-cvm-{slot}",
                "status": "running",
            }
            for slot in range(9)
        }

        instance.preflight_scale(25, {"rounds": 2, "epoch": 1})

        self.assertEqual(capacity_guard.calls, [16])

    def test_preflight_skips_quota_request_without_additional_workers(self) -> None:
        capacity_guard = FakeCapacityGuard()
        instance, runner = controller(2, capacity_guard=capacity_guard)
        runner.training_config = {"rounds": 2, "epoch": 1}
        runner.workers = {
            f"worker{slot}": {
                "app_id": f"existing-app-{slot}",
                "primary_cvm_id": f"existing-cvm-{slot}",
                "status": "running",
            }
            for slot in range(2)
        }

        instance.preflight_scale(2, {"rounds": 2, "epoch": 1})

        self.assertEqual(capacity_guard.calls, [])

    def test_on_chain_round_policy_does_not_mutate_worker_compose(self) -> None:
        instance, runner = controller()
        instance.scale(2, {"rounds": 2, "epoch": 1, "client_limit": 1, "model_submission_deadline_ms": 45000})

        instance.scale(2, {"rounds": 2, "epoch": 1, "client_limit": 2, "model_submission_deadline_ms": 120000})

        self.assertEqual(runner.training_config, {"rounds": 2, "epoch": 1})

    def test_non_contiguous_inventory_is_rejected(self) -> None:
        payload = json.loads(inventory_json(2))
        payload[1]["slot"] = 3
        with self.assertRaisesRegex(WorkerConfigurationError, "contiguous"):
            load_worker_inventory(json.dumps(payload))

    def test_inventory_accepts_all_500_fixed_slots(self) -> None:
        identities = load_worker_inventory(inventory_json(500))

        self.assertEqual(len(identities), 500)
        self.assertEqual(identities[-1].slot, 499)

    def test_inventory_rejects_more_than_500_slots(self) -> None:
        with self.assertRaisesRegex(WorkerConfigurationError, "maximum of 500"):
            load_worker_inventory(inventory_json(501))

    def test_chunked_inventory_is_reassembled_in_numeric_order(self) -> None:
        records = json.loads(inventory_json(3))
        environment = {
            "DYNAMIC_WORKER_INVENTORY_001": json.dumps(records[2:]),
            "DYNAMIC_WORKER_INVENTORY_000": json.dumps(records[:2]),
        }

        restored = json.loads(dynamic_worker_inventory_json_from_environment(environment))

        self.assertEqual([record["slot"] for record in restored], [0, 1, 2])

    def test_inventory_reassembly_fails_closed_for_ambiguous_or_missing_chunks(self) -> None:
        with self.assertRaisesRegex(WorkerConfigurationError, "either"):
            dynamic_worker_inventory_json_from_environment(
                {
                    "DYNAMIC_WORKER_INVENTORY": inventory_json(1),
                    "DYNAMIC_WORKER_INVENTORY_000": inventory_json(1),
                }
            )
        with self.assertRaisesRegex(WorkerConfigurationError, "contiguous"):
            dynamic_worker_inventory_json_from_environment({"DYNAMIC_WORKER_INVENTORY_001": inventory_json(1)})
        with self.assertRaisesRegex(WorkerConfigurationError, "must contain a JSON array"):
            dynamic_worker_inventory_json_from_environment({"DYNAMIC_WORKER_INVENTORY_000": "{}"})

    def test_out_of_range_scale_is_rejected_without_apply(self) -> None:
        instance, runner = controller(2)
        with self.assertRaisesRegex(WorkerConfigurationError, "between 0 and 2"):
            instance.scale(3)
        self.assertEqual(runner.workers, {})
        self.assertEqual(runner.reconcile_calls, 0)


class PhalaWorkspaceQuotaGuardTests(unittest.TestCase):
    @staticmethod
    def quota_payload(
        *,
        vm_slots: object,
        vcpu: object,
        memory_mb: object,
        disk_gb: object,
    ) -> dict[str, object]:
        return {
            "team_slug": "test-team",
            "quotas": {
                "vm_slots": {"remaining": vm_slots},
                "vcpu": {"remaining": vcpu},
                "memory_mb": {"remaining": memory_mb},
                "disk_gb": {"remaining": disk_gb},
            },
        }

    @staticmethod
    def guard() -> PhalaWorkspaceQuotaGuard:
        return PhalaWorkspaceQuotaGuard(
            "phak_test",
            api_prefix="https://cloud-api.example/api/v1",
        )

    def test_exact_workspace_capacity_is_accepted(self) -> None:
        instance = self.guard()
        quota = self.quota_payload(
            vm_slots=3,
            vcpu=3,
            memory_mb=3 * 2_048,
            disk_gb=3 * 20,
        )

        with mock.patch.object(
            instance,
            "_request_json",
            side_effect=[{"workspace": {"slug": "team/name"}}, quota],
        ) as request_json:
            instance.ensure_capacity(3)

        self.assertEqual(
            [call.args for call in request_json.call_args_list],
            [("/auth/me",), ("/workspaces/team%2Fname/quotas",)],
        )

    def test_unlimited_minus_one_capacity_is_accepted(self) -> None:
        instance = self.guard()
        quota = self.quota_payload(
            vm_slots=-1,
            vcpu=-1,
            memory_mb=-1,
            disk_gb=-1,
        )

        with mock.patch.object(
            instance,
            "_request_json",
            side_effect=[{"workspace": {"slug": "enterprise"}}, quota],
        ):
            instance.ensure_capacity(500)

    def test_partial_deployment_capacity_shortage_fails_before_apply(self) -> None:
        instance = self.guard()
        quota = self.quota_payload(
            vm_slots=0,
            vcpu=4,
            memory_mb=8_192,
            disk_gb=0,
        )

        with mock.patch.object(
            instance,
            "_request_json",
            side_effect=[{"workspace": {"slug": "level-one"}}, quota],
        ):
            with self.assertRaisesRegex(
                WorkerCapacityError,
                r"at most 0 additional workers, but 16 are required.*vm_slots.*disk_gb",
            ):
                instance.ensure_capacity(16)

    def test_malformed_quota_values_fail_closed(self) -> None:
        for invalid in (True, -2, "8", None):
            with self.subTest(invalid=invalid):
                instance = self.guard()
                quota = self.quota_payload(
                    vm_slots=invalid,
                    vcpu=8,
                    memory_mb=16_384,
                    disk_gb=160,
                )
                with mock.patch.object(
                    instance,
                    "_request_json",
                    side_effect=[{"workspace": {"slug": "test"}}, quota],
                ):
                    with self.assertRaisesRegex(
                        WorkerProvisioningError,
                        "invalid vm_slots.remaining",
                    ):
                        instance.ensure_capacity(1)

    def test_missing_workspace_slug_fails_closed(self) -> None:
        instance = self.guard()

        with mock.patch.object(
            instance,
            "_request_json",
            return_value={"workspace": {"tier": "LEVEL_1"}},
        ):
            with self.assertRaisesRegex(WorkerProvisioningError, "workspace slug"):
                instance.ensure_capacity(1)

    def test_zero_additional_workers_does_not_call_phala(self) -> None:
        instance = self.guard()

        with mock.patch.object(instance, "_request_json") as request_json:
            instance.ensure_capacity(0)

        request_json.assert_not_called()


class TerraformReconciliationTests(unittest.TestCase):
    def runner(self, state_dir: Path) -> SubprocessTerraformRunner:
        config = WorkerDeploymentConfig(
            phala_cloud_api_key="phak_test",
            worker_image="ghcr.io/example/worker@sha256:" + "11" * 32,
            rpc_url="https://rpc.example",
            kubo_api_url="https://kubo.example",
            kubo_gateway_url="https://gateway.example",
            telemetry_url="https://telemetry.example",
            expected_device_registry_address="0x" + "11" * 20,
            expected_aggregator_address="0x" + "22" * 20,
            expected_gm_storage_address="0x" + "33" * 20,
            expected_medical_signer_registry_address="0x" + "44" * 20,
            expected_chain_id=31337,
        )
        return SubprocessTerraformRunner(
            config,
            module_dir=state_dir / "module",
            state_dir=state_dir,
        )

    def test_evaluation_generation_requires_https_origin_and_clears_for_normal_run(self) -> None:
        from dataclasses import replace

        with tempfile.TemporaryDirectory() as temporary_directory:
            instance = self.runner(Path(temporary_directory))
            with self.assertRaises(WorkerConfigurationError):
                instance.configure({"rounds": 6, "epoch": 1, "evaluation_gate_run_id": "a" * 32})
            instance.config = replace(instance.config, evaluation_gate_url="https://control.example")
            instance.configure({"rounds": 6, "epoch": 1, "evaluation_gate_run_id": "a" * 32})
            self.assertEqual(instance.current_training_config()["evaluation_gate_run_id"], "a" * 32)
            self.assertEqual(instance.config.terraform_values()["evaluation_gate_url"], "https://control.example")
            instance.configure({"rounds": 6, "epoch": 1})
            self.assertEqual(instance.config.evaluation_gate_run_id, "")
            self.assertNotIn("evaluation_gate_run_id", instance.current_training_config())

    def test_reconcile_uses_refresh_only_before_reading_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_dir = Path(temporary_directory)
            instance = self.runner(state_dir)
            instance.state_path.write_text("{}", encoding="utf-8")
            instance.tfvars_path.write_text("{}", encoding="utf-8")
            completed = subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=json.dumps({"workers": {"value": {}}}),
                stderr="",
            )

            with mock.patch.object(instance, "_run", return_value=completed) as run:
                result = instance.reconcile()

            self.assertEqual(result, {})
            self.assertEqual(run.call_args_list[0].args, ("init", "-input=false", "-no-color"))
            refresh_arguments = run.call_args_list[1].args
            self.assertEqual(refresh_arguments[0], "apply")
            self.assertIn("-refresh-only", refresh_arguments)
            self.assertIn(f"-state={instance.state_path}", refresh_arguments)
            self.assertIn(f"-var-file={instance.tfvars_path}", refresh_arguments)
            self.assertEqual(run.call_args_list[2].args[0:2], ("output", "-json"))

    def test_reconcile_without_state_is_a_noop(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            instance = self.runner(Path(temporary_directory))

            with mock.patch.object(instance, "_run") as run:
                result = instance.reconcile()

            self.assertEqual(result, {})
            run.assert_not_called()

    def test_status_initializes_provider_before_opening_existing_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            instance = self.runner(Path(temporary_directory))
            instance.state_path.write_text("{}", encoding="utf-8")
            completed = subprocess.CompletedProcess(args=[], returncode=0, stdout="{}", stderr="")
            with mock.patch.object(instance, "_run", return_value=completed) as run:
                self.assertEqual(instance.status(), {})
                self.assertEqual(instance.status(), {})
            self.assertEqual(run.call_args_list[0].args, ("init", "-input=false", "-no-color"))
            self.assertEqual([call.args[0] for call in run.call_args_list], ["init", "output", "output"])

    def test_reconcile_fails_closed_when_tfvars_are_missing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_dir = Path(temporary_directory)
            instance = self.runner(state_dir)
            instance.state_path.write_text("{}", encoding="utf-8")

            with self.assertRaisesRegex(WorkerProvisioningError, "without its variable file"):
                instance.reconcile()


if __name__ == "__main__":
    unittest.main()

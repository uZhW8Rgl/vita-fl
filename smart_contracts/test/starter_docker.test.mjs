import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";


const script = readFileSync(new URL("../starter_docker.sh", import.meta.url), "utf8");
const deployScript = readFileSync(new URL("../script/Deploy.s.sol", import.meta.url), "utf8");
const gmStorageContract = readFileSync(new URL("../src/core/GMStorage.sol", import.meta.url), "utf8");
const phalaMain = readFileSync(new URL("../../phala/main.tf", import.meta.url), "utf8");
const contractsComposeTemplate = readFileSync(
  new URL("../../phala/dstack-compose.contracts.phala.tftpl", import.meta.url),
  "utf8",
);
const localCompose = readFileSync(new URL("../../compose.yml", import.meta.url), "utf8");
const smartContractsDockerfile = readFileSync(
  new URL("../Dockerfile", import.meta.url),
  "utf8",
);
const phalaEnvExample = readFileSync(
  new URL("../../.env.phala.anvil.example", import.meta.url),
  "utf8",
);
const manualContractsCompose = readFileSync(
  new URL("../../phala/dstack-compose.contracts.template.yml", import.meta.url),
  "utf8",
);
const runtimeOnlyContractsCompose = readFileSync(
  new URL("../../phala/dstack-compose.contracts.runtime-only.yml", import.meta.url),
  "utf8",
);
const phalaTfEnv = readFileSync(new URL("../../phala/tf-env.sh", import.meta.url), "utf8");
const smartContractsWorkflow = readFileSync(
  new URL("../../.github/workflows/publish-smart-contracts.yml", import.meta.url),
  "utf8",
);
const dstackReferenceQuoteHex = readFileSync(
  new URL(
    "../../data/dstack-dev-0.5.9-de9c74f0-reference-tdx-quote",
    import.meta.url,
  ),
  "utf8",
).replace(/^0x/i, "").replace(/\s/g, "");
function shellFunction(name) {
  const start = script.indexOf(`${name}() {`);
  assert.notEqual(start, -1, `${name} must exist in starter_docker.sh`);
  const end = script.indexOf("\n}\n", start);
  assert.notEqual(end, -1, `${name} must have a closing brace`);
  return script.slice(start, end + 3);
}

function runFunction(functionName, invocation, args = []) {
  return spawnSync(
    "bash",
    ["-c", `${shellFunction(functionName)}\n${invocation}`, "--", ...args],
    { encoding: "utf8" },
  );
}

test("deployment address selection ignores calls to the deployed contract", () => {
  const directory = mkdtempSync(join(tmpdir(), "starter-address-"));
  const fixture = join(directory, "run-latest.json");
  writeFileSync(
    fixture,
    JSON.stringify({
      transactions: [
        {
          transactionType: "CREATE",
          contractName: "MedicalSignerRegistry",
          contractAddress: "0x" + "ab".repeat(20),
        },
        {
          transactionType: "CALL",
          contractName: "MedicalSignerRegistry",
          contractAddress: "0x" + "ab".repeat(20),
        },
      ],
    }),
  );

  const result = runFunction(
    "deployed_contract_address",
    'deployed_contract_address "MedicalSignerRegistry" "$1"',
    [fixture],
  );

  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), "0x" + "ab".repeat(20));
});

test("deployment address selection fails closed for duplicate deployments", () => {
  const directory = mkdtempSync(join(tmpdir(), "starter-address-"));
  const fixture = join(directory, "run-latest.json");
  writeFileSync(
    fixture,
    JSON.stringify({
      transactions: [
        {
          transactionType: "CREATE",
          contractName: "DeviceRegistry",
          contractAddress: "0x" + "11".repeat(20),
        },
        {
          transactionType: "CREATE2",
          contractName: "DeviceRegistry",
          contractAddress: "0x" + "22".repeat(20),
        },
      ],
    }),
  );

  const result = runFunction(
    "deployed_contract_address",
    'deployed_contract_address "DeviceRegistry" "$1"',
    [fixture],
  );

  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /expected exactly one deployment/);
});

test("contract receipt accounting keeps receipt fees and Mainnet scenarios separate", () => {
  const directory = mkdtempSync(join(tmpdir(), "starter-cost-"));
  const fixture = join(directory, "run-latest.json");
  const costCsv = join(directory, "transaction-costs.csv");
  writeFileSync(
    fixture,
    JSON.stringify({
      receipts: [
        {
          gasUsed: "21000",
          effectiveGasPrice: "1234567890",
          transactionHash: `0x${"12".repeat(32)}`,
          blockNumber: "1",
          from: `0x${"34".repeat(20)}`,
          to: `0x${"56".repeat(20)}`,
          contractAddress: null,
        },
      ],
    }),
  );

  const result = runFunction(
    "log_broadcast_gas_cost",
    [
      "ETH_EUR_PRICE=3000.25",
      "ETH_USD_PRICE=3500.5",
      "EXCHANGE_RATE_SOURCE=exchange-rate-fixture",
      "EXCHANGE_RATE_TIMESTAMP_UTC=2026-06-29T00:00:00Z",
      "REFERENCE_MAINNET_GAS_PRICE_GWEI=0.9291",
      "REFERENCE_GAS_PRICE_SOURCE=gas-price-fixture",
      "REFERENCE_GAS_PRICE_TIMESTAMP_UTC=2026-06-29T00:00:00Z",
      'TRANSACTION_COST_CSV="$2"',
      'log_broadcast_gas_cost "test" "$1"',
    ].join("\n"),
    [fixture, costCsv],
  );

  assert.equal(result.status, 0, result.stderr);
  const event = JSON.parse(result.stdout.trim());
  assert.equal(event.gasUsed, 21000);
  assert.equal(event.costWei, "25925925690000");
  assert.equal(event.costGwei, "25925.92569");
  assert.equal(event.costEth, "0.00002592592569");
  assert.equal(event.costEur, "0.0777842585514225");
  assert.equal(event.costUsd, "0.090753702877845");
  assert.equal(event.feeBasis, "receipt.effectiveGasPrice");
  assert.equal(event.valuationKind, "receipt_fee_fiat_estimate");
  assert.equal(event.mainnetEstimateWei, "19511100000000");
  assert.equal(event.mainnetEstimateEur, "0.058538177775");
  assert.equal(event.mainnetEstimateKind, "counterfactual_mainnet_equivalent");
});

test("address validation rejects a multi-line value", () => {
  const result = runFunction(
    "require_address",
    'require_address "MEDICAL_SIGNER_REGISTRY_ADDRESS" "$1"',
    [`0x${"ab".repeat(20)}\n0x${"ab".repeat(20)}`],
  );

  assert.notEqual(result.status, 0);
  assert.match(result.stdout, /Invalid MEDICAL_SIGNER_REGISTRY_ADDRESS address/);
});

test("deployment publishes admission metadata and leaves round-zero finalization to W0", () => {
  const imagePolicy = script.lastIndexOf("setExpectedWorkerImageDigest(bytes32)");
  const rolePolicies = script.lastIndexOf("\nprovision_worker_policy_hashes\n");
  const contracts = script.lastIndexOf("\npublish_runtime_contract_manifest\n");
  const admission = script.lastIndexOf("\npublish_runtime_admission_ready_marker\n");
  const declaration = script.lastIndexOf("\nwait_for_bootstrap_recipient_declaration\n");
  const bootstrap = script.lastIndexOf("\nprepare_encrypted_initial_gm\n");
  const ready = script.lastIndexOf("\npublish_runtime_ready_marker\n");

  assert.notEqual(imagePolicy, -1);
  assert.notEqual(rolePolicies, -1);
  assert.notEqual(contracts, -1);
  assert.notEqual(admission, -1);
  assert.equal(declaration, -1);
  assert.equal(bootstrap, -1);
  assert.equal(ready, -1);
  assert.doesNotMatch(script, /tail -f \/dev\/null|KEEP_ALIVE=1/);
  assert.ok(imagePolicy < contracts, "worker image policy must precede admission");
  assert.ok(imagePolicy < rolePolicies, "image policy must precede role-policy provisioning");
  assert.ok(rolePolicies < contracts, "role-policy provisioning must precede admission");
  assert.ok(contracts < admission, "contract manifest must precede admission marker");
});

test("deployment pins an unsigned plaintext initial model and only commits its CID", () => {
  const initialModelFunction = shellFunction("prepare_local_initial_gm");

  assert.match(initialModelFunction, /INITIAL_GM_CID=\$\(add_file_to_kubo/);
  assert.doesNotMatch(initialModelFunction, /openssl|INITIAL_GM_SIG|SIGNING_KEY|signature/i);
  assert.match(deployScript, /vm\.envString\("INITIAL_GM_CID"\)/);
  assert.match(deployScript, /vm\.envAddress\("W0_ACCOUNT_ADDRESS"\)/);
  assert.match(deployScript, /new AggregatorSelection\(\s*initialAggregator\s*\)/);
  assert.doesNotMatch(deployScript, /INITIAL_GM_SIG_CID|INITIAL_GM_SIGNER_ADDRESS/);
  assert.doesNotMatch(gmStorageContract, /function initializeEncryptedBootstrap|bootstrapAuthority/);
});

test("worker policies are pre-rendered from the dynamic worker template", () => {
  assert.match(
    phalaMain,
    /dynamic-workers\/worker-compose\.tftpl[\s\S]*inference_enabled = false/,
  );
  assert.match(
    phalaMain,
    /dynamic-workers\/worker-compose\.tftpl[\s\S]*inference_enabled = true/,
  );
  assert.match(phalaMain, /TRAINING_WORKER_POLICY_APP_COMPOSE_B64\s*=\s*base64encode/);
  assert.match(phalaMain, /INFERENCE_WORKER_POLICY_APP_COMPOSE_B64\s*=\s*base64encode/);
  assert.match(
    contractsComposeTemplate,
    /TRAINING_WORKER_POLICY_APP_COMPOSE_B64: "\$\$\{TRAINING_WORKER_POLICY_APP_COMPOSE_B64\}"/,
  );
  assert.match(
    contractsComposeTemplate,
    /INFERENCE_WORKER_POLICY_APP_COMPOSE_B64: "\$\$\{INFERENCE_WORKER_POLICY_APP_COMPOSE_B64\}"/,
  );
});

test("prod9 base-runtime policy quote is explicit, immutable, and separate from PCCS collateral", () => {
  const referencePath = "data/dstack-dev-0.5.9-de9c74f0-reference-tdx-quote";
  const workerReferencePath = "data/dstack-0.5.12-reference-tdx-quote";
  const containerReferencePath = `/dfl/${referencePath}`;
  const quote = Buffer.from(dstackReferenceQuoteHex, "hex");
  const measurementAt = (offset) => quote.subarray(offset, offset + 48).toString("hex");

  assert.equal(quote.length, 5010);
  assert.equal(
    createHash("sha256").update(quote).digest("hex"),
    "d5a6cd1b0dfb939633804b58fe65788debffd6a16b4ef55e8756777362df8543",
  );
  assert.equal(
    measurementAt(184),
    "f06dfda6dce1cf904d4e2bab1dc370634cf95cefa2ceb2de2eee127c9382698090d7a4a13e14c536ec6c9c3c8fa87077",
  );
  assert.equal(
    measurementAt(376),
    "68102e7b524af310f7b7d426ce75481e36c40f5d513a9009c046e9d37e31551f0134d954b496a3357fd61d03f07ffe96",
  );
  assert.equal(
    measurementAt(424),
    "07e6f51aa763abfe75c3ddfbf4f425fe3f0ceff66d807a75e049303dce9addf68e7218729bd419638af63a370f65878c",
  );
  assert.equal(
    measurementAt(472),
    "a2a58c9a959a4fa44bd6da0c97a2270c051faf12084cfe91ae900e4fdff6cdd4f69a82005e04ee920f231497894d677f",
  );

  assert.ok(
    smartContractsDockerfile.includes(`COPY ${referencePath} ./${referencePath}`),
  );
  assert.ok(smartContractsDockerfile.includes(`COPY ${workerReferencePath} ./${workerReferencePath}`));
  assert.ok(smartContractsWorkflow.includes(`- "${workerReferencePath}"`));
  assert.match(
    phalaEnvExample,
    /^PCCS_QUOTE_PATH=\.\.\/data\/phala_tdx_quote$/m,
  );
  assert.match(
    phalaEnvExample,
    /^TDX_REFERENCE_QUOTE_PATH=\.\.\/data\/dstack-dev-0\.5\.9-de9c74f0-reference-tdx-quote$/m,
  );
  assert.ok(manualContractsCompose.includes(`TDX_REFERENCE_QUOTE_PATH: ${containerReferencePath}`));
  assert.ok(runtimeOnlyContractsCompose.includes(`TDX_REFERENCE_QUOTE_PATH: ${containerReferencePath}`));
  assert.ok(localCompose.includes(`TDX_REFERENCE_QUOTE_PATH: \${TDX_REFERENCE_QUOTE_PATH:-../${referencePath}}`));
  assert.match(contractsComposeTemplate, /TDX_REFERENCE_QUOTE_PATH: "\$\{tdx_reference_quote_path\}"/);
  assert.match(phalaTfEnv, /append_var_if_set "tdx_reference_quote_path" "TDX_REFERENCE_QUOTE_PATH"/);
  assert.ok(smartContractsWorkflow.includes(`- "${referencePath}"`));
  assert.doesNotMatch(script, /DSTACK_REFERENCE_QUOTE_PATH=.*PCCS_QUOTE_PATH/);
  assert.match(script, /TDX_REFERENCE_QUOTE_PATH is required/);
  assert.match(script, /TDX_REFERENCE_QUOTE_PATH must identify a dedicated policy artifact/);
});

test("static and dynamic workers render the same topology without KMS", () => {
  const repo = new URL("../../", import.meta.url);
  const result = spawnSync("python3", [
    "-m", "unittest", "-v",
    "phala.test_runtime_bootstrap.RuntimeBootstrapTests.test_static_and_dynamic_worker_security_topology_render_identically",
  ], {
    cwd: fileURLToPath(repo),
    encoding: "utf8",
    timeout: 60_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.doesNotMatch(result.stderr, /skipped/);
});

test("worker policy derivation rejects missing pre-provisioned input", () => {
  const result = runFunction(
    "derive_worker_policy_hash",
    'derive_worker_policy_hash "training-only" ""',
  );
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /refusing trust-on-first-use/);
});

test("local mock derives deterministic policy references without weakening Phala", () => {
  const digest = "78".repeat(32);
  const result = runFunction(
    "configure_local_mock_worker_policy_references",
    [
      "LOCAL_TDX_MOCK=1",
      `EXPECTED_WORKER_IMAGE_DIGEST=${digest}`,
      "configure_local_mock_worker_policy_references",
      "printf '%s\\n%s\\n' \"$TRAINING_WORKER_POLICY_APP_COMPOSE_B64\" \"$INFERENCE_WORKER_POLICY_APP_COMPOSE_B64\"",
    ].join("\n"),
  );
  assert.equal(result.status, 0, result.stderr);
  const [training, inference] = result.stdout.trim().split("\n");
  assert.ok(training);
  assert.ok(inference);
  assert.notEqual(training, inference);
  const decodedTraining = JSON.parse(Buffer.from(training, "base64").toString("utf8"));
  assert.match(
    decodedTraining.docker_compose_file,
    new RegExp(`local/dfl-worker@sha256:${digest}`),
  );
  assert.doesNotMatch(decodedTraining.docker_compose_file, /ports:/);
  assert.match(
    JSON.parse(Buffer.from(inference, "base64").toString("utf8")).docker_compose_file,
    /ports:\n\s+- "8080:8080"/,
  );
  assert.match(localCompose, /TRAINING_WORKER_POLICY_APP_COMPOSE_B64:/);
  assert.match(localCompose, /INFERENCE_WORKER_POLICY_APP_COMPOSE_B64:/);
});

test("stale bootstrap markers are all cleared before deployment", () => {
  const result = runFunction(
    "clear_runtime_bootstrap_markers",
    [
      "IPFS_PROVIDER=kubo",
      "KUBO_API_URL=http://kubo:5001",
      "curl() { printf '%s\\n' \"$*\" >&2; }",
      "clear_runtime_bootstrap_markers",
    ].join("\n"),
  );

  assert.equal(result.status, 0, result.stderr);
  assert.ok(result.stderr.includes("arg=/runtime/contracts.json"));
  assert.ok(result.stderr.includes("arg=/runtime/admission-ready.json"));
  assert.ok(result.stderr.includes("arg=/runtime/bootstrap-recipients.json"));
  assert.ok(result.stderr.includes("arg=/runtime/ready.json"));
});

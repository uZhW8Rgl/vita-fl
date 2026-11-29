import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { deriveWorkerPolicyIdentity } from "../dist/worker_policy.js";

const IMAGE =
    "ghcr.io/uzhw8rgl/master-thesis-dfl-worker@sha256:"
    + "4c7c8c396efc41715d27794b831c40f9e02d34bffbfd3cc2586afc6ac448d553";
const POLICY_V2_GOLDEN =
    "0x40ac342d778573bc32ac684bacb0828285d30b120533f257d0509fd6ef8b5961";

const dockerCompose = [
    "services:",
    "  dfl-worker:",
    `    image: ${IMAGE}`,
    "    environment:",
    '      ROUND: "1"',
    "",
].join("\n");

const manifest = (overrides = {}) => JSON.stringify({
    docker_compose_file: dockerCompose,
    manifest_version: 2,
    name: "worker-0",
    runner: "docker-compose",
    ...overrides,
});

test("outer-manifest policy v2 matches the Solidity golden vector", () => {
    assert.equal(
        deriveWorkerPolicyIdentity(manifest()).workerPolicyHash,
        POLICY_V2_GOLDEN,
    );
});

test("worker name and safe platform metadata do not change policy", () => {
    const base = deriveWorkerPolicyIdentity(manifest()).workerPolicyHash;
    const platform = deriveWorkerPolicyIdentity(manifest({
        allowed_envs: [],
        features: ["kms", "tproxy-net"],
        gateway_enabled: true,
        kms_enabled: true,
        local_key_provider_enabled: false,
        name: "one-line-deployment",
        no_instance_id: false,
        pre_launch_script: "",
        public_logs: true,
        public_sysinfo: true,
        public_tcbinfo: true,
        secure_time: false,
        storage_fs: "zfs",
        tproxy_enabled: true,
    })).workerPolicyHash;
    assert.equal(platform, base);
});

const approvedPorts = [8001, 8090, 8443].map((port) => ({ port, pp: false }));
const approvedPortPolicy = { ports: approvedPorts, restrict_mode: true };

test("the two observed restrictive Phala port policies allow either field order", () => {
    for (const policy of [
        approvedPortPolicy,
        { restrict_mode: true, ports: [8443, 8001, 8090].map((port) => ({ pp: false, port })) },
        { restrict_mode: true, ports: [8090, 8001].map((port) => ({ pp: false, port })) },
    ]) {
        assert.equal(
            deriveWorkerPolicyIdentity(manifest({ port_policy: policy })).workerPolicyHash,
            POLICY_V2_GOLDEN,
        );
    }
});

test("other gateway policies are rejected", () => {
    for (const policy of [
        null,
        { ports: approvedPorts },
        { ...approvedPortPolicy, restrict_mode: false },
        { ...approvedPortPolicy, fallback: true },
        { ...approvedPortPolicy, ports: approvedPorts.slice(1) },
        { ...approvedPortPolicy, ports: [approvedPorts[0], approvedPorts[2]] },
        { ...approvedPortPolicy, ports: [...approvedPorts, approvedPorts[0]] },
        { ...approvedPortPolicy, ports: [approvedPorts[0], approvedPorts[0], approvedPorts[2]] },
        { ...approvedPortPolicy, ports: [...approvedPorts.slice(0, 2), { port: 22, pp: false }] },
        { ...approvedPortPolicy, ports: [...approvedPorts.slice(0, 2), { port: 8443, pp: true }] },
        { ...approvedPortPolicy, ports: [...approvedPorts.slice(0, 2), { port: 8443 }] },
        { ...approvedPortPolicy, ports: [...approvedPorts.slice(0, 2), { ...approvedPorts[2], host: "any" }] },
    ]) {
        assert.throws(() => deriveWorkerPolicyIdentity(manifest({ port_policy: policy })));
    }
});

test("duplicate fields and alternative port number spellings are rejected", () => {
    const withRawPolicy = (policy) => `${manifest().slice(0, -1)},"port_policy":${policy}}`;
    const policy = JSON.stringify(approvedPortPolicy);
    assert.throws(
        () => deriveWorkerPolicyIdentity(withRawPolicy(policy.replace(
            '"restrict_mode":true',
            '"restrict_mode":false,"restrict_mode":true',
        ))),
        /port policy field duplicated/,
    );
    assert.throws(
        () => deriveWorkerPolicyIdentity(withRawPolicy(policy.replace('"pp":false', '"pp":true,"pp":false'))),
        /port policy entry field duplicated/,
    );
    for (const invalidPort of ["8001.0", "8.001e3", '"8001"']) {
        assert.throws(
            () => deriveWorkerPolicyIdentity(withRawPolicy(policy.replace("8001", invalidPort))),
            /unsupported port policy/,
        );
    }
});

for (const version of ["v0.0.20", "v0.0.21"]) {
    test(`reviewed Phala pre-launch ${version} is accepted and normalized`, () => {
        const fixture = new URL(
            `../../../smart_contracts/data/platform-prelaunch/${version}.json`,
            import.meta.url,
        );
        const appCode = JSON.parse(fs.readFileSync(fixture, "utf8"));
        assert.equal(
            deriveWorkerPolicyIdentity(JSON.stringify(appCode)).workerPolicyHash,
            POLICY_V2_GOLDEN,
        );
        delete appCode.pre_launch_script;
        assert.equal(
            deriveWorkerPolicyIdentity(JSON.stringify(appCode)).workerPolicyHash,
            POLICY_V2_GOLDEN,
        );
    });
}

test("modified platform pre-launch is rejected", () => {
    const fixture = new URL(
        "../../../smart_contracts/data/platform-prelaunch/v0.0.21-modified.json",
        import.meta.url,
    );
    assert.throws(
        () => deriveWorkerPolicyIdentity(fs.readFileSync(fixture, "utf8")),
        /user pre-launch script not allowed/,
    );
});

test("custom root code and alternate runners are rejected", () => {
    assert.throws(
        () => deriveWorkerPolicyIdentity(manifest({
            pre_launch_script: "#!/bin/sh\nid > /tmp/root",
        })),
        /user pre-launch script not allowed/,
    );
    assert.throws(
        () => deriveWorkerPolicyIdentity(manifest({ runner: "bash" })),
        /runner must be docker-compose/,
    );
    assert.throws(
        () => deriveWorkerPolicyIdentity(manifest({ bash_script: "id" })),
        /unknown outer app compose field/,
    );
    assert.throws(
        () => deriveWorkerPolicyIdentity(manifest({ init_script: "id" })),
        /unknown outer app compose field/,
    );
});

test("unsafe outer admin inputs and duplicate fields are rejected", () => {
    assert.throws(
        () => deriveWorkerPolicyIdentity(manifest({
            allowed_envs: ["DSTACK_ROOT_PUBLIC_KEY"],
        })),
        /unsafe outer environment key/,
    );
    assert.throws(
        () => deriveWorkerPolicyIdentity(manifest({
            allowed_envs: ["SELLO_SERVICE_SIGNING_SEED"],
        })),
        /unsafe outer environment key/,
    );
    const duplicate = `{"docker_compose_file":${JSON.stringify(dockerCompose)},`
        + '"manifest_version":2,"manifest_version":2,"runner":"docker-compose"}';
    assert.throws(
        () => deriveWorkerPolicyIdentity(duplicate),
        /outer app compose field duplicated/,
    );
});

test("manifest version 2 and docker-compose runner are mandatory", () => {
    assert.throws(
        () => deriveWorkerPolicyIdentity(manifest({ manifest_version: 3 })),
        /manifest_version must equal 2/,
    );
    const missingRunner = JSON.stringify({
        docker_compose_file: dockerCompose,
        manifest_version: 2,
    });
    assert.throws(
        () => deriveWorkerPolicyIdentity(missingRunner),
        /required outer app compose field missing/,
    );
});

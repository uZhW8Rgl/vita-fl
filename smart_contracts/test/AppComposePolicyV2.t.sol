// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {AppComposePolicy} from "../src/attestation/AppComposeImage.sol";

contract AppComposePolicyV2Test is Test {
    AppComposePolicy private policy;

    string private constant IMAGE =
        "ghcr.io/uzhw8rgl/master-thesis-dfl-worker@sha256:"
        "4c7c8c396efc41715d27794b831c40f9e02d34bffbfd3cc2586afc6ac448d553";
    bytes32 private constant IMAGE_DIGEST =
        0x4c7c8c396efc41715d27794b831c40f9e02d34bffbfd3cc2586afc6ac448d553;
    bytes32 private constant POLICY_V2_GOLDEN =
        0x40ac342d778573bc32ac684bacb0828285d30b120533f257d0509fd6ef8b5961;
    string private constant RESTRICTED_PORTS =
        '[{"port":8001,"pp":false},{"port":8090,"pp":false},{"port":8443,"pp":false}]';

    function setUp() public {
        policy = new AppComposePolicy();
    }

    function testPolicyV2GoldenVector() public view {
        (bytes32 digest, bytes32 policyHash) = policy.identity(_minimal("worker-0"));
        assertEq(digest, IMAGE_DIGEST);
        assertEq(policyHash, POLICY_V2_GOLDEN);
    }

    function testVariableNameAndSafePlatformMetadataDoNotChangePolicy() public view {
        (, bytes32 minimalPolicy) = policy.identity(_minimal("worker-0"));
        (, bytes32 renamedPolicy) = policy.identity(_minimal("worker-499"));
        (, bytes32 platformPolicy) = policy.identity(
            bytes(
                string.concat(
                    '{"allowed_envs":[],"docker_compose_file":"',
                    _escapedCompose(),
                    '","features":["kms","tproxy-net"],"gateway_enabled":true,'
                    '"kms_enabled":true,"local_key_provider_enabled":false,'
                    '"manifest_version":2,"name":"one-line-deployment",'
                    '"no_instance_id":false,"pre_launch_script":"",'
                    '"public_logs":true,"public_sysinfo":true,"public_tcbinfo":true,'
                    '"runner":"docker-compose","secure_time":false,'
                    '"storage_fs":"zfs","tproxy_enabled":true}'
                )
            )
        );

        assertEq(minimalPolicy, renamedPolicy);
        assertEq(minimalPolicy, platformPolicy);
    }

    function testReviewedPlatformPreLaunchV20() public view {
        (, bytes32 policyHash) = policy.identity(
            bytes(vm.readFile("data/platform-prelaunch/v0.0.20.json"))
        );
        assertEq(policyHash, POLICY_V2_GOLDEN);
    }

    function testRestrictedPortPolicyPreservesWorkerIdentity() public view {
        bytes memory observed = _withPortPolicy(string.concat('{"ports":', RESTRICTED_PORTS, ',"restrict_mode":true}'));
        (bytes32 digest, bytes32 policyHash) = policy.identity(observed);
        assertEq(digest, IMAGE_DIGEST);
        assertEq(policyHash, POLICY_V2_GOLDEN);

        bytes memory reordered = _withPortPolicy(
            '{ "restrict_mode" : true, "ports" : [ {"pp":false,"port":8443},'
            '{"port":8001,"pp":false},{"pp":false,"port":8090} ] }'
        );
        assertEq(policy.workerPolicyHash(reordered), POLICY_V2_GOLDEN);

        bytes memory trainingPorts = _withPortPolicy(
            '{"restrict_mode":true,"ports":[{"port":8001,"pp":false},{"port":8090,"pp":false}]}'
        );
        assertEq(policy.workerPolicyHash(trainingPorts), POLICY_V2_GOLDEN);
    }

    function testRejectsUnreviewedGatewayPortPolicies() public {
        string[10] memory invalid = [
            string.concat('{"ports":', RESTRICTED_PORTS, ',"restrict_mode":false}'),
            string.concat('{"ports":', RESTRICTED_PORTS, '}'),
            string.concat('{"ports":', RESTRICTED_PORTS, ',"restrict_mode":true,"extra":true}'),
            string.concat('{"ports":', RESTRICTED_PORTS, ',"restrict_mode":true,"restrict_mode":true}'),
            '{"restrict_mode":true,"ports":[{"port":8001,"pp":false},{"port":8443,"pp":false}]}',
            '{"restrict_mode":true,"ports":[{"port":8001,"pp":false},{"port":8001,"pp":false},{"port":8443,"pp":false}]}',
            '{"restrict_mode":true,"ports":[{"port":8001,"pp":false},{"port":8090,"pp":false},{"port":22,"pp":false}]}',
            '{"restrict_mode":true,"ports":[{"port":8001,"pp":true},{"port":8090,"pp":false},{"port":8443,"pp":false}]}',
            '{"restrict_mode":true,"ports":[{"port":8001.0,"pp":false},{"port":8090,"pp":false},{"port":8443,"pp":false}]}',
            '{"restrict_mode":true,"ports":[{"port":8001,"port":8001},{"port":8090,"pp":false},{"port":8443,"pp":false}]}'
        ];
        for (uint256 i = 0; i < invalid.length; i++) {
            vm.expectRevert(bytes("invalid port_policy"));
            policy.identity(_withPortPolicy(invalid[i]));
        }
    }

    function testReviewedPlatformPreLaunchV21() public view {
        (, bytes32 policyHash) = policy.identity(
            bytes(vm.readFile("data/platform-prelaunch/v0.0.21.json"))
        );
        assertEq(policyHash, POLICY_V2_GOLDEN);
    }

    function testRejectsModifiedPlatformPreLaunch() public {
        bytes memory manifest = bytes(vm.readFile("data/platform-prelaunch/v0.0.21-modified.json"));
        vm.expectRevert(bytes("user pre-launch script not allowed"));
        policy.identity(manifest);
    }

    function testRuntimeRpcEndpointChangesPolicyHash() public view {
        (, bytes32 trustedPolicy) = policy.identity(_withRpc("https://trusted-runtime.example"));
        (, bytes32 proxyPolicy) = policy.identity(_withRpc("https://participant-proxy.example"));

        assertTrue(trustedPolicy != proxyPolicy);
    }

    function testRejectsWrongManifestVersionAndRunner() public {
        vm.expectRevert(bytes("manifest_version must equal 2"));
        policy.identity(
            bytes(
                string.concat(
                    '{"docker_compose_file":"',
                    _escapedCompose(),
                    '","manifest_version":3,"runner":"docker-compose"}'
                )
            )
        );

        vm.expectRevert(bytes("runner must be docker-compose"));
        policy.identity(
            bytes(
                string.concat(
                    '{"docker_compose_file":"',
                    _escapedCompose(),
                    '","manifest_version":2,"runner":"bash"}'
                )
            )
        );
    }

    function testRejectsRootCodeAndAlternativeExecutionFields() public {
        vm.expectRevert(bytes("user pre-launch script not allowed"));
        policy.identity(
            bytes(
                string.concat(
                    '{"docker_compose_file":"',
                    _escapedCompose(),
                    '","manifest_version":2,"pre_launch_script":"#!/bin/sh\\nid > /tmp/root",'
                    '"runner":"docker-compose"}'
                )
            )
        );

        vm.expectRevert(bytes("unknown outer app compose field"));
        policy.identity(
            bytes(
                string.concat(
                    '{"bash_script":"id","docker_compose_file":"',
                    _escapedCompose(),
                    '","manifest_version":2,"runner":"docker-compose"}'
                )
            )
        );

        vm.expectRevert(bytes("unknown outer app compose field"));
        policy.identity(
            bytes(
                string.concat(
                    '{"docker_compose_file":"',
                    _escapedCompose(),
                    '","init_script":"id","manifest_version":2,"runner":"docker-compose"}'
                )
            )
        );
    }

    function testRejectsOuterAdminEnvironmentAndDuplicateFields() public {
        vm.expectRevert(bytes("unsafe outer environment key"));
        policy.identity(
            bytes(
                string.concat(
                    '{"allowed_envs":["DSTACK_ROOT_PUBLIC_KEY"],"docker_compose_file":"',
                    _escapedCompose(),
                    '","manifest_version":2,"runner":"docker-compose"}'
                )
            )
        );

        vm.expectRevert(bytes("unsafe outer environment key"));
        policy.identity(
            bytes(
                string.concat(
                    '{"allowed_envs":["SELLO_SERVICE_SIGNING_SEED"],"docker_compose_file":"',
                    _escapedCompose(),
                    '","manifest_version":2,"runner":"docker-compose"}'
                )
            )
        );

        vm.expectRevert(bytes("outer app compose field duplicated"));
        policy.identity(
            bytes(
                string.concat(
                    '{"docker_compose_file":"',
                    _escapedCompose(),
                    '","manifest_version":2,"manifest_version":2,"runner":"docker-compose"}'
                )
            )
        );
    }

    function _minimal(string memory name) private pure returns (bytes memory) {
        return bytes(
            string.concat(
                '{"docker_compose_file":"',
                _escapedCompose(),
                '","manifest_version":2,"name":"',
                name,
                '","runner":"docker-compose"}'
            )
        );
    }

    function _withPortPolicy(string memory portPolicy) private pure returns (bytes memory) {
        return bytes(
            string.concat(
                '{"docker_compose_file":"',
                _escapedCompose(),
                '","manifest_version":2,"port_policy":',
                portPolicy,
                ',"runner":"docker-compose"}'
            )
        );
    }

    function _withRpc(string memory rpcUrl) private pure returns (bytes memory) {
        return bytes(
            string.concat(
                '{"docker_compose_file":"services:\\n  dfl-worker:\\n    image: ',
                IMAGE,
                '\\n    environment:\\n      RPC_URL: \\"',
                rpcUrl,
                '\\"\\n      EXPECTED_RUNTIME_RPC_URL: \\"',
                rpcUrl,
                '\\"\\n","manifest_version":2,"runner":"docker-compose"}'
            )
        );
    }

    function _escapedCompose() private pure returns (string memory) {
        return string.concat(
            "services:\\n  dfl-worker:\\n    image: ",
            IMAGE,
            '\\n    environment:\\n      ROUND: \\"1\\"\\n'
        );
    }
}

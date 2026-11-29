# VITA-FL

[![CI](https://github.com/uZhW8Rgl/vita-fl/actions/workflows/ci.yml/badge.svg?branch=kms)](https://github.com/uZhW8Rgl/vita-fl/actions/workflows/ci.yml?query=branch%3Akms)

VITA-FL is a master's thesis prototype for confidential decentralised federated
learning and verifiable inference. One Worker image supports local training,
rotating aggregation and inference in Intel TDX-based confidential VMs.
Attestation lets VITA-FL verify the launch configuration and image digest.
Signed records link a prediction requested by an agent to the accepted model
publication and its training contributions.

## Run on Phala Cloud

Set up the deployment profile and shared Terraform state. [Phala setup guide](phala/README.md#one-time-setup)

| Step | Command |
| --- | --- |
| Preview the deployment | `bash phala/start.sh --dry-run` |
| Apply the deployment | `bash phala/start.sh` |

Start training from the web UI. Image or measured configuration changes can
recreate the demo and clear its run state. [Deployment lifecycle](phala/README.md#existing-workers-retries-and-recovery)

## Results

- [24-round ChestMNIST reference run](data/evaluation/authoritative-phala-6w-24r-20260901/README.md)
- [System and evidence test results](https://github.com/uZhW8Rgl/vita-fl-td/tree/kms/validation/chapter7-kms-campaign-update-20261124)

## Technical documentation

[Coordination contracts](smart_contracts/README.md) · [Attested key release](key_service/README.md) · [Native inference](tee_inference/README.md) · [Agent and MCP tools](agent/README.md) · [Transparency log](transparency_log/README.md)

[MIT License](LICENSE.txt)

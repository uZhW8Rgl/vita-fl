import assert from "node:assert/strict";
import { generateKeyPairSync, sign, verify } from "node:crypto";
import test from "node:test";

import { modelUploadSigningPayload, requireModelPackageCid } from "../dist/model_upload.js";

const packageCid = "bafkreigsxaw66sjgknr5nd46x5rkgvacxvf3qaagkwdma4azaufgurqzvi";
const otherCid = "bafkreic4d4saisolfnrk6tgh7p2fbu3g5qvrr2yhcsyhyevhucmuu7tae4";
const legacyCid = "QmcXDDSVbAuYT9pGriS2CnjaTB9RX1aa54C4XDKqmBrPbP";
const commitment = {
    packageCid,
    packageHash: "0xd2b82def49265363d68f9ebf62a35402bd4bb800065586c07019050a6a4619aa",
    round: 7,
    chainId: 31337,
    gmStorageAddress: `0x${"11".repeat(20)}`,
    aggregatorAddress: `0x${"22".repeat(20)}`,
    workerAddress: `0x${"33".repeat(20)}`,
    parentModelCid: otherCid,
    parentSignatureCid: legacyCid,
    parentKeyBundleCid: packageCid,
};

test("model package references accept bare CIDv1 base32 and CIDv0 strings", () => {
    assert.equal(requireModelPackageCid(packageCid), packageCid);
    assert.equal(requireModelPackageCid(legacyCid), legacyCid);
    for (const invalid of [
        undefined,
        [],
        "",
        ` ${packageCid}`,
        `${packageCid}\n`,
        packageCid.toUpperCase(),
        `https://example.test/ipfs/${packageCid}`,
        `/ipfs/${packageCid}`,
        `${packageCid}/model.bin`,
        `${packageCid}?arg=other`,
        `b${"a".repeat(128)}`,
    ]) {
        assert.throws(() => requireModelPackageCid(invalid), /bare IPFS CID/);
    }
});

test("the worker's RSA signature binds the downloaded package and upload context", () => {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const payload = modelUploadSigningPayload(commitment);
    const signature = sign("sha256", payload, privateKey);
    assert.equal(verify("sha256", payload, publicKey, signature), true);
    assert.equal(payload.subarray(-32).toString("hex"), commitment.packageHash.slice(2));

    for (const [field, value] of [
        ["packageCid", otherCid],
        ["packageHash", `0x${"aa".repeat(32)}`],
        ["round", 8],
        ["chainId", 31338],
        ["gmStorageAddress", `0x${"44".repeat(20)}`],
        ["aggregatorAddress", `0x${"55".repeat(20)}`],
        ["workerAddress", `0x${"66".repeat(20)}`],
        ["parentModelCid", legacyCid],
        ["parentSignatureCid", packageCid],
        ["parentKeyBundleCid", otherCid],
    ]) {
        const changed = modelUploadSigningPayload({ ...commitment, [field]: value });
        assert.equal(verify("sha256", changed, publicKey, signature), false, field);
    }
    assert.throws(
        () => modelUploadSigningPayload({ ...commitment, packageHash: "0x1234" }),
        /32-byte SHA-256 digest/,
    );
});

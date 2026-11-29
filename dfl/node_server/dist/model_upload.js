import { createHash } from "node:crypto";
const BARE_IPFS_CID = /^(?:b[a-z2-7]{7,127}|Qm[1-9A-HJ-NP-Za-km-z]{44})$/;
export function requireModelPackageCid(value) {
    // Allow CIDv1 base32 and CIDv0 references. IPFS validates their contents.
    if (typeof value !== "string" || !BARE_IPFS_CID.test(value)) {
        throw new Error("Model package CID must be a bare IPFS CID.");
    }
    return value;
}
function uint256Bytes(value, label) {
    const integer = BigInt(value);
    if (integer < 0n || integer >= (1n << 256n)) {
        throw new Error(`${label} is outside the uint256 range`);
    }
    return Buffer.from(integer.toString(16).padStart(64, "0"), "hex");
}
function addressBytes(value, label) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(value)) {
        throw new Error(`${label} must be a 20-byte Ethereum address`);
    }
    return Buffer.from(value.slice(2), "hex");
}
function sha256Bytes(value) {
    return createHash("sha256").update(value, "utf8").digest();
}
export function modelUploadSigningPayload({ packageCid, packageHash, round, chainId, gmStorageAddress, aggregatorAddress, workerAddress, parentModelCid, parentSignatureCid, parentKeyBundleCid, }) {
    const cid = requireModelPackageCid(packageCid);
    if (!/^0x[0-9a-fA-F]{64}$/.test(packageHash)) {
        throw new Error("Model package hash must be a 32-byte SHA-256 digest.");
    }
    return Buffer.concat([
        sha256Bytes("VITAFL_MODEL_UPLOAD_V2"),
        uint256Bytes(round, "model upload round"),
        uint256Bytes(chainId, "model upload chain id"),
        addressBytes(gmStorageAddress, "GMStorage address"),
        addressBytes(aggregatorAddress, "expected aggregator"),
        addressBytes(workerAddress, "worker address"),
        sha256Bytes(parentModelCid),
        sha256Bytes(parentSignatureCid),
        sha256Bytes(parentKeyBundleCid),
        sha256Bytes(cid),
        Buffer.from(packageHash.slice(2), "hex"),
    ]);
}

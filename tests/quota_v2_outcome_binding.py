"""Disposable, detached binding of #251 archive bytes to an existing observation.

No replacement observations after a crash. No signer CLI, settlement or upload.
The archive is Go JSON (including escaped '>' characters), not Python canonical
JSON. Hash the original file bytes, and compare the decoded checkpoint exactly.
"""
import hashlib
import json

DOMAIN = b"XMESH_QUOTA_V2_NONFINAL_OUTCOME_BINDING_V1\x00"
KIND = "xmesh.quota-v2.nonfinal-outcome-binding"


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate archive field")
        result[key] = value
    return result


def exact(value, *names):
    if type(value) is not dict or set(value) != set(names):
        raise ValueError("unexpected archive shape")


def count(n):
    if type(n) is not int or not 0 <= n < 2**63:
        raise ValueError("invalid outcome byte count")
    return n


def validate_archive(raw, checkpoint):
    if type(raw) is not bytes or not 0 < len(raw) <= 65536 or not raw.endswith(b"\n"):
        raise ValueError("bad archive framing")
    archive = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    exact(archive, "version", "checkpoint", "reads", "writes", "settlementEligible")
    if count(archive["version"]) != 1 or archive["settlementEligible"] is not False:
        raise ValueError("not a nonfinal archive")
    if (json.dumps(archive["checkpoint"], sort_keys=True, allow_nan=False) !=
            json.dumps(checkpoint, sort_keys=True, allow_nan=False)):
        raise ValueError("archive checkpoint differs from signed observation")
    reads, writes = archive["reads"], archive["writes"]
    if type(reads) is not dict or type(writes) is not dict:
        raise ValueError("invalid outcome maps")
    for row in checkpoint["inboundMeters"]:
        for direction in ("uplink", "downlink"):
            name = f"user>>>{row['email']}>>>traffic>>>{direction}"
            total = count(row[direction + "Bytes"])
            if name in reads:
                item = reads.pop(name)
                exact(item, "chargedBytes", "claimedBytes", "invalid")
                if (direction != "uplink" or item["invalid"] is not False or
                        count(item["chargedBytes"]) != total or count(item["claimedBytes"]) > total):
                    raise ValueError("invalid reader balance")
            elif name in writes:
                item = writes.pop(name)
                exact(item, "returnedBytes", "uncertainBytes", "invalid")
                if (item["invalid"] is not False or
                        count(item["returnedBytes"]) + count(item["uncertainBytes"]) != total):
                    raise ValueError("invalid writer balance")
            elif total:
                raise ValueError("uncovered charged direction")
    if reads or writes:
        raise ValueError("unexpected or overlapping outcomes")


def bind(raw_archive, raw_observation, node_id, public_key, signing_key):
    # sign_observation is the reviewed Node module on the fixture import path.
    import sign_observation as obs
    if type(node_id) is not int or type(raw_observation) is not bytes:
        raise ValueError("invalid identity or observation")
    envelope = obs.strict_json(raw_observation)
    if obs.canonical(envelope) + b"\n" != raw_observation:
        raise ValueError("noncanonical observation")
    p = obs.verify_envelope(envelope, node_id, public_key)
    if p["monotonicLedgerFloorVerified"] is not True:
        raise ValueError("unverified ledger floor")
    cp = p["checkpoint"]
    obs.receipt_name(cp)
    validate_archive(raw_archive, cp)
    payload = {
        "schemaVersion": 1, "kind": KIND, "nodeId": node_id,
        "archiveSha256": hashlib.sha256(raw_archive).hexdigest(),
        "observationSha256": hashlib.sha256(raw_observation).hexdigest(),
        "checkpointSha256": p["checkpointSha256"],
        "finalMeterVerified": False, "settlementEligible": False, "refundableBytes": 0,
    }
    signature = obs.sign_bytes(signing_key, DOMAIN + obs.canonical(payload))
    return obs.canonical({"algorithm": "Ed25519", "payload": payload, "signature": signature}) + b"\n"

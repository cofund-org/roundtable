#!/usr/bin/env python3
"""Independent public wire fixtures; --check verifies without rewriting them."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
REFERENCE = HERE / "binding-vectors.json"


def tagged(label, data):
    tag = hashlib.sha256(label.encode()).digest()
    return hashlib.sha256(tag + tag + data).hexdigest()


def fixed(value):
    return bytes.fromhex(value)


def policy_bytes(policy):
    assert (policy["version"], policy["mode"]) == (3, 5)
    result = bytes([3, 5]) + b"".join(
        fixed(policy[key]) for key in ["network", "wallet", "configuration", "history"]
    ) + bytes([len(policy["relays"])])
    for url in policy["relays"]:
        result += struct.pack(">H", len(url.encode())) + url.encode()
    result += bytes([len(policy["roster"])]) + b"".join(
        fixed(item) for pair in policy["roster"] for item in pair
    )
    result += struct.pack(
        ">HHIIQIIII",
        *[policy[key] for key in ["page", "max_page", "max_pages", "max_events", "max_bytes", "timeout_ms", "lifetime", "naming", "refill"]],
    )
    return result


def vectors():
    source = REFERENCE.read_bytes()
    base = json.loads(source)["vectors"][0]
    output = {
        "scope": "Independent Python public encoding vectors only. Network identity is the historical Regtest fixture; network cadence selection is tested separately against exact native Chain identities. No private permission or signing result is represented.",
        "reference_vector_sha256": hashlib.sha256(source).hexdigest(),
        "profiles": [],
    }
    for label, lifetime, margin in [("600-second-cadence", 576, 144), ("30-second-cadence", 11520, 2880)]:
        policy = copy.deepcopy(base["policy"])
        policy.update(lifetime=lifetime, naming=margin, refill=margin)
        encoded_policy = policy_bytes(policy)
        policy_id = tagged("Roundtable/Tally/checkpoint-v1/policy", encoded_policy)
        checkpoint = bytes([1]) + b"".join(
            fixed(value) for value in [policy["network"], policy["wallet"], policy["configuration"], policy_id, policy["roster"][1][0]]
        )
        checkpoint += struct.pack(">QI", 1, 1700000000)
        checkpoint += bytes(32) + b"".join(bytes([value]) * 32 for value in [9, 10, 11, 12])
        checkpoint += bytes([1]) + bytes([13]) * 32 + bytes([32]) + struct.pack(">I", 5)
        checkpoint += bytes([1]) + bytes([13]) * 32 + struct.pack(">I", 1)
        slot_input = fixed(policy_id) + fixed(policy["roster"][1][1]) + fixed(policy["wallet"]) + fixed(policy["configuration"])
        output["profiles"].append({
            "label": label, "policy": policy, "policy_bytes": encoded_policy.hex(), "policy_id": policy_id,
            "slot": tagged("Roundtable/Tally/checkpoint-v1/address", slot_input),
            "checkpoint_bytes": checkpoint.hex(),
            "checkpoint_id": tagged("Roundtable/Tally/checkpoint-v1/state", checkpoint),
        })
    return json.dumps(output, indent=2) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    destination = HERE / "p0-vectors.json"
    expected = vectors()
    if args.check:
        if destination.read_text() != expected:
            raise SystemExit("P0 fixtures differ from the independent encoder")
        print("P0 public wire fixtures match the independent Python encoder")
    else:
        destination.write_text(expected)

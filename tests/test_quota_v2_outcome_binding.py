"""Replay and negative cases using the existing disposable managed Node fixture."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments/xray-dataplane-fence"))
import test_signed_nonfinal_observation as fixture
import sign_observation as obs
from quota_v2_outcome_binding import bind


class BindingTest(unittest.TestCase):
    def setUp(self):
        f = fixture.SignedNonfinalObservationTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        f.write_managed_ledger()
        cp = fixture.checkpoint()
        with patch.object(obs, "inspect_managed_xray", return_value=f.managed_identity), \
                patch.object(obs, "verify_managed_xray_runtime", return_value=True), \
                patch.object(obs.guard, "verify_committed_observed_checkpoint", return_value=f.valid_binding):
            self.obs = obs.create_observation(f.state, 7, cp, f.key, f.output)
        self.archive = {
            "version": 1, "checkpoint": cp, "settlementEligible": False,
            "reads": {"user>>>xmesh-u1--MAIN>>>traffic>>>uplink":
                      {"chargedBytes": 90, "claimedBytes": 80, "invalid": False}},
            "writes": {"user>>>xmesh-u1--MAIN>>>traffic>>>downlink":
                       {"returnedBytes": 11, "uncertainBytes": 9, "invalid": False}},
        }

    def raw(self):
        return json.dumps(self.archive).replace(">", "\\u003e").encode() + b"\n"

    def issue(self, raw=None):
        return bind(self.raw() if raw is None else raw, obs.canonical(self.obs) + b"\n",
                    7, self.f.pub, self.f.key)

    def test_exact_bytes(self):
        first = self.issue()
        self.assertEqual(self.issue(), first)
        payload = json.loads(first)["payload"]
        self.assertEqual(payload["archiveSha256"], hashlib.sha256(self.raw()).hexdigest())
        self.assertIs(payload["settlementEligible"], False)
        self.assertNotEqual(first, self.issue(self.raw().replace(b"\\u003e", b">")))

    def test_reject_before_signing(self):
        read = next(iter(self.archive["reads"].values()))
        write = next(iter(self.archive["writes"].values()))
        with patch.object(obs, "sign_bytes", side_effect=AssertionError("unexpected signature")):
            for obj, change in (
                (read, {"claimedBytes": 91}), (read, {"invalid": 0}),
                (write, {"uncertainBytes": 8}), (write, {"returnedBytes": True}),
                (self.archive, {"settlementEligible": True}),
                (self.archive, {"writes": {}}),
                (self.archive["checkpoint"], {"runtimeId": "0"*64}),
                (self.obs, {"signature": "0"*128}),
            ):
                with patch.dict(obj, change), self.assertRaises(ValueError):
                    self.issue()
            with self.assertRaises(ValueError):
                self.issue(b'{"version":1,' + self.raw()[1:])

    def test_valid_signature_without_floor(self):
        payload = copy.deepcopy(self.obs["payload"])
        payload.update(monotonicLedgerFloorVerified=False, durableAbsoluteFloorBytes=0)
        self.obs.update(payload=payload, signature=obs.sign_bytes(
            self.f.key, obs.DOMAIN + obs.canonical(payload)))
        with self.assertRaisesRegex(ValueError, "ledger floor"):
            self.issue()


if __name__ == "__main__":
    unittest.main()

import gzip
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from radar.backtest import recall
from radar.botocore_models import Operation, Repo, new_operations
from radar.rules import score


def op(name, inp=(), out=(), service="svc"):
    return Operation(service, name, "2020-01-01", list(inp), list(out))


class RuleTests(unittest.TestCase):
    def cats(self, o):
        return score(o).top()

    def test_flags_known_shapes(self):
        self.assertIn("code_exec", self.cats(op("ExecuteCommand", ["cluster", "task", "command"])))
        self.assertIn("pass_role", self.cats(op("CreateDevEndpoint", ["EndpointName", "RoleArn", "PublicKey"])))
        self.assertIn("credential_mint", self.cats(op("SendSSHPublicKey", ["InstanceId", "InstanceOSUser", "SSHPublicKey"])))
        self.assertIn("credential_mint", self.cats(op("GetAuthorizationToken", [], ["authorizationData"])))
        self.assertIn("policy_mutation", self.cats(op("UpdateAssumeRolePolicy", ["RoleName", "PolicyDocument"])))
        self.assertIn("public_exposure", self.cats(op("CreateFunctionUrlConfig", ["FunctionName", "AuthType", "Cors"])))
        self.assertIn("defense_evasion", self.cats(op("StopLogging", ["Name"])))
        self.assertIn("cross_account_share", self.cats(op("ModifySnapshotAttribute", ["SnapshotId", "UserIds"])))

    def test_read_only_noise_suppressed(self):
        self.assertFalse(score(op("DescribeJob", ["JobId", "RoleArn"])).flagged)
        self.assertFalse(score(op("ListPolicies", ["Scope"])).flagged)
        self.assertFalse(score(op("TagResource", ["ResourceArn", "Tags"])).flagged)


def model(ops):
    shapes, operations = {}, {}
    for name, members in ops.items():
        shapes[f"{name}Request"] = {"type": "structure", "members": {m: {"shape": "String"} for m in members}}
        operations[name] = {"name": name, "input": {"shape": f"{name}Request"}}
    shapes["String"] = {"type": "string"}
    return {"operations": operations, "shapes": shapes}


class GitTests(unittest.TestCase):
    """Build a tiny fake botocore repo: commit 1 has the service, commit 2 adds a risky op."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        g = lambda *a: subprocess.run(["git", "-C", str(self.root), *a], check=True, capture_output=True)
        g("init", "-q")
        g("config", "user.email", "t@example.com"), g("config", "user.name", "t")
        path = self.root / "botocore/data/ecs/2014-11-13"
        path.mkdir(parents=True)
        (path / "service-2.json").write_text(json.dumps(model({"ListClusters": [], "RunTask": ["taskDefinition"]})))
        g("add", "."), g("commit", "-qm", "init"), g("tag", "v1")
        # second commit switches to .gz like modern botocore and adds ExecuteCommand
        (path / "service-2.json").unlink()
        (path / "service-2.json.gz").write_bytes(gzip.compress(json.dumps(
            model({"ListClusters": [], "RunTask": ["taskDefinition"], "ExecuteCommand": ["cluster", "task", "command"]})).encode()))
        g("add", "-A"), g("commit", "-qm", "add exec"), g("tag", "v2")
        self.repo = Repo(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_diff(self):
        new = new_operations(self.repo.operations("v1"), self.repo.operations("v2"))
        self.assertEqual([o.key for o in new], ["ecs:ExecuteCommand"])
        self.assertTrue(score(new[0]).flagged)

    def test_backtest_finds_introducing_commit(self):
        [r] = recall(self.repo, [{"service": "ecs", "operation": "ExecuteCommand", "category": "code_exec"}])
        self.assertIsNone(r.error)
        self.assertTrue(r.hit)
        self.assertFalse(r.born_with_service)
        [r2] = recall(self.repo, [{"service": "ecs", "operation": "RunTask", "category": "code_exec"}])
        self.assertTrue(r2.born_with_service)


class LabelTests(unittest.TestCase):
    def test_sheet_roundtrip_keeps_labels_and_scores(self):
        import csv
        from radar.labels import precision_report, read_sheet, write_sheet
        scores = [score(op("ExecuteCommand", ["command"])), score(op("ListCredentialPools", [], ["Credentials"]))]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "s.csv"
            self.assertEqual(write_sheet(path, scores), (2, 0))
            rows = read_sheet(path)
            rows[0].update(label="tp")
            rows[1].update(label="fp", correct_category="none", notes="read-only list")
            with open(path, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=rows[0].keys())
                w.writeheader(), w.writerows(rows)
            self.assertEqual(write_sheet(path, scores), (2, 2))  # labels survive regeneration
            report = precision_report(read_sheet(path))
            self.assertIn("precision (tp / (tp+fp)): 1/2 = 50%", report)
            self.assertIn("read-only list", report)


if __name__ == "__main__":
    unittest.main()

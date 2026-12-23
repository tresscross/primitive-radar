import gzip
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from radar.backtest import recall
from radar.model import Operation, new_operations
from radar.sources.aws import AwsSource
from radar.sources.gcp import GcpSource, normalise_name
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

    def test_noise_fixes_2026_12_22(self):
        # fix 1: bare invoke/execute is weak evidence
        self.assertFalse(score(op("InvokeHarness", ["harnessId", "payload"])).flagged)
        self.assertIn("code_exec", self.cats(op("ExecuteThing", ["Script"])))
        # fix 2: credential noun must follow a mint verb; revoke/delete never mint
        self.assertFalse(score(op("DeleteTokenAuthUser", ["Name"])).flagged)
        self.assertFalse(score(op("RevokeEnrollmentToken", ["Name"], ["Token"])).flagged)
        self.assertFalse(score(op("GetClusterTokenAuthUser", ["Name"])).flagged)
        self.assertIn("credential_mint", self.cats(op("GetCredentialsForIdentity", ["IdentityId"])))
        # fix 3: config objects named *Credentials aren't credentials
        self.assertFalse(score(op("GetDeployment", [], ["InstagramCredentials"])).flagged)
        self.assertIn("credential_mint", self.cats(op("AssumeRole", ["RoleArn"], ["Credentials"])))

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
        self.repo = AwsSource(self.root)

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


def discovery(api, version, methods):
    """methods: {method_id: request members}"""
    resources, schemas = {}, {}
    for mid, members in methods.items():
        *res, meth = mid.split(".")[1:]
        node = resources
        for r in res:
            node = node.setdefault(r, {}).setdefault("resources", {}) if r != res[-1] else node.setdefault(r, {})
        req = mid.replace(".", "_") + "_Req"
        schemas[req] = {"properties": {m: {"type": "string"} for m in members}}
        node.setdefault("methods", {})[meth] = {"id": mid, "request": {"$ref": req}, "parameters": {}}
    return {"name": api, "version": version, "resources": resources, "schemas": schemas}


class GcpTests(unittest.TestCase):
    def test_normalise_name(self):
        self.assertEqual(normalise_name("iam.projects.serviceAccounts.keys.create"), "CreateServiceAccountKey")
        self.assertEqual(normalise_name("iamcredentials.projects.serviceAccounts.generateAccessToken"), "GenerateAccessToken")
        self.assertEqual(normalise_name("compute.instances.insert"), "CreateInstance")
        self.assertEqual(normalise_name("run.projects.locations.jobs.run"), "RunJob")
        self.assertEqual(normalise_name("iam.projects.roles.patch"), "UpdateRole")
        self.assertEqual(normalise_name("logging.projects.sinks.delete"), "DeleteSink")

    def test_gcp_rules(self):
        g = lambda mid, inp=(), out=(): score(Operation(mid.split(".")[0], normalise_name(mid), "v1", list(inp), list(out), provider="gcp", op_id=mid)).top()
        self.assertIn("credential_mint", g("iamcredentials.projects.serviceAccounts.signBlob", ["Payload"]))
        self.assertIn("pass_role", g("cloudfunctions.projects.locations.functions.create", ["Name", "ServiceAccountEmail"]))
        self.assertIn("policy_mutation", g("cloudresourcemanager.projects.setIamPolicy", ["Policy"]))
        self.assertIn("defense_evasion", g("logging.projects.sinks.delete"))
        self.assertEqual(g("compute.instances.list", ["Filter", "ServiceAccount"]), [])

    def test_gcp_source_diff_and_backtest(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            g = lambda *a: subprocess.run(["git", "-C", d, *a], check=True, capture_output=True)
            g("init", "-q"), g("config", "user.email", "t@example.com"), g("config", "user.name", "t")
            doc = root / "iamcredentials/v1/iamcredentials-api.json"
            doc.parent.mkdir(parents=True)
            base = {"iamcredentials.projects.serviceAccounts.generateAccessToken": ["Scope"]}
            doc.write_text(json.dumps(discovery("iamcredentials", "v1", base)))
            alpha = root / "iamcredentials/v1alpha/iamcredentials-api.json"
            alpha.parent.mkdir(parents=True)
            alpha.write_text(json.dumps(discovery("iamcredentials", "v1alpha", {"iamcredentials.projects.serviceAccounts.secret": []})))
            g("add", "."), g("commit", "-qm", "1"), g("tag", "v1")
            doc.write_text(json.dumps(discovery("iamcredentials", "v1", {**base, "iamcredentials.projects.serviceAccounts.signJwt": ["Payload"]})))
            g("add", "."), g("commit", "-qm", "2"), g("tag", "v2")
            src = GcpSource(root)
            new = new_operations(src.operations("v1"), src.operations("v2"))
            self.assertEqual([o.key for o in new], ["iamcredentials.projects.serviceAccounts.signJwt"])  # alpha skipped
            [r] = recall(src, [{"service": "iamcredentials", "operation": "iamcredentials.projects.serviceAccounts.signJwt", "category": "credential_mint"}])
            self.assertTrue(r.hit, r)
            self.assertFalse(r.born_with_service)


class AzureTests(unittest.TestCase):
    def test_rbac_action_and_names(self):
        from radar.sources.azure import op_name, operations_from_spec, rbac_action
        vm = "/subscriptions/{s}/resourceGroups/{rg}/providers/Microsoft.Compute/virtualMachines/{vm}"
        self.assertEqual(rbac_action(vm + "/runCommand", "post"), "Microsoft.Compute/virtualMachines/runCommand/action")
        self.assertEqual(rbac_action("/{scope}/providers/Microsoft.Authorization/roleAssignments/{n}", "put"),
                         "Microsoft.Authorization/roleAssignments/write")
        self.assertEqual(rbac_action(vm + "/providers/Microsoft.Insights/diagnosticSettings/{n}", "delete"),
                         "Microsoft.Insights/diagnosticSettings/delete")
        self.assertEqual(op_name("RoleAssignments_Create"), "CreateRoleAssignment")
        self.assertEqual(op_name("Disks_BeginGrantAccess"), "GrantAccess")
        # same op in two specs with different param names and case -> one key
        a = {"paths": {vm + "/runCommand": {"post": {"operationId": "VirtualMachines_RunCommand"}}}}
        b = {"paths": {vm.replace("{vm}", "{vmName}").lower() + "/runcommand": {"post": {"operationId": "VirtualMachines_RunCommand"}}}}
        self.assertEqual(set(operations_from_spec(a)), set(operations_from_spec(b)))

    def az(self, name, action, inp=(), out=()):
        return Operation("Microsoft.X", name, "2024-01-01", list(inp), list(out), provider="azure", action=action)

    def test_azure_rules(self):
        cats = lambda o: score(o).top()
        self.assertIn("credential_mint", cats(self.az("ListKeys", "Microsoft.Storage/storageAccounts/listKeys/action", out=["Keys"])))
        self.assertIn("code_exec", cats(self.az("CreateVirtualMachineRunCommand", "Microsoft.Compute/virtualMachines/runCommands/write")))
        self.assertIn("policy_mutation", cats(self.az("CreateRoleAssignment", "Microsoft.Authorization/roleAssignments/write")))
        self.assertIn("defense_evasion", cats(self.az("DeleteDiagnosticSetting", "Microsoft.Insights/diagnosticSettings/delete")))
        self.assertIn("pass_role", cats(self.az("CreateWidget", "Microsoft.X/widgets/write",
                                                 inp=["Identity", "Identity.UserAssignedIdentities"])))
        # plain GET listings never flag, even with key-looking outputs
        self.assertEqual(cats(self.az("ListWidgets", "Microsoft.X/widgets/read", out=["Value.Keys"])), [])

    def test_azure_noise_fixes_v2(self):
        cats = lambda o: score(o).top()
        # start/stop returning the resource (with its write-only admin password field)
        self.assertEqual(cats(self.az("Start", "Microsoft.X/clusters/start/action",
                                      out=["Properties.AdministratorLoginPassword"])), [])
        # rotating a password that isn't returned
        self.assertEqual(cats(self.az("RotatePasswords", "Microsoft.X/fabrics/rotatePasswords/action", out=["Status"])), [])
        self.assertIn("credential_mint", cats(self.az("RotateKeys", "Microsoft.X/ns/rotateKeys/action", out=["PrimaryKey"])))
        # the AWS defense_evasion name rule doesn't apply to ARM deletes
        self.assertEqual(cats(self.az("DeleteMonitor", "Microsoft.X/monitors/delete")), [])

    def test_azure_spec_allof_members(self):
        from radar.sources.azure import operations_from_spec
        spec = {"paths": {"/subscriptions/{s}/providers/Microsoft.X/widgets/{w}": {"put": {
            "operationId": "Widgets_CreateOrUpdate",
            "parameters": [{"in": "body", "name": "b", "schema": {"$ref": "#/definitions/Widget"}}],
            "responses": {"201": {"schema": {"$ref": "#/definitions/Widget"}}}}}},
            "definitions": {"Tracked": {"properties": {"identity": {"$ref": "#/definitions/Id"}}},
                            "Id": {"properties": {"userAssignedIdentities": {"type": "object"}}},
                            "Widget": {"allOf": [{"$ref": "#/definitions/Tracked"}],
                                       "properties": {"properties": {"properties": {"script": {"type": "string"}}}}}}}
        (o,) = operations_from_spec(spec).values()
        self.assertEqual(o.name, "CreateWidget")
        self.assertEqual(o.action, "Microsoft.X/widgets/write")
        self.assertIn("Identity.UserAssignedIdentities", o.input_members)
        self.assertIn("Properties.Script", o.input_members)
        self.assertIn("pass_role", score(o).top())


CSDL = b"""<?xml version="1.0" encoding="utf-8"?>
<edmx:Edmx Version="4.0" xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx"><edmx:DataServices>
<Schema Namespace="microsoft.graph" xmlns="http://docs.oasis-open.org/odata/ns/edm">
  <EntityType Name="directoryObject"><Property Name="id" Type="Edm.String"/></EntityType>
  <ComplexType Name="passwordCredential"><Property Name="secretText" Type="Edm.String"/></ComplexType>
  <EntityType Name="application" BaseType="graph.directoryObject">
    <Property Name="appId" Type="Edm.String"/>
    <NavigationProperty Name="owners" Type="Collection(graph.directoryObject)"/>
    <NavigationProperty Name="federatedIdentityCredentials" Type="Collection(graph.federatedIdentityCredential)" ContainsTarget="true"/>
  </EntityType>
  <EntityType Name="federatedIdentityCredential"><Property Name="issuer" Type="Edm.String"/><Property Name="subject" Type="Edm.String"/></EntityType>
  <Action Name="addPassword" IsBound="true">
    <Parameter Name="bindingParameter" Type="graph.application"/>
    <Parameter Name="passwordCredential" Type="graph.passwordCredential"/>
    <ReturnType Type="graph.passwordCredential"/>
  </Action>
  <Function Name="checkThing" IsBound="true"><Parameter Name="bindingParameter" Type="graph.application"/><ReturnType Type="Edm.Boolean"/></Function>
  <EntityContainer Name="GraphService"><EntitySet Name="applications" EntityType="graph.application"/></EntityContainer>
</Schema></edmx:DataServices></edmx:Edmx>"""


class GraphTests(unittest.TestCase):
    def test_csdl_operations_and_rules(self):
        from radar.sources.graph import operations_from_csdl
        ops = operations_from_csdl(CSDL, "graph-beta")
        self.assertEqual(set(ops), {
            "graph-beta action application.addPassword", "graph-beta function application.checkThing",
            "graph-beta create root.applications", "graph-beta create application.federatedIdentityCredentials",
            "graph-beta addref application.owners"})
        add = ops["graph-beta action application.addPassword"]
        self.assertEqual(add.output_members, ["SecretText"])
        self.assertIn("Id", ops["graph-beta create root.applications"].input_members)  # inherited from base type
        self.assertIn("credential_mint", score(add).top())
        self.assertIn("policy_mutation", score(ops["graph-beta addref application.owners"]).top())
        self.assertIn("policy_mutation", score(ops["graph-beta create application.federatedIdentityCredentials"]).top())
        self.assertEqual(score(ops["graph-beta function application.checkThing"]).top(), [])


if __name__ == "__main__":
    unittest.main()

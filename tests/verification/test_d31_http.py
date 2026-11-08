# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D31 pure component cases, authored only. No Docker, application or network execution."""
import base64
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from product_console.store import StoreError
from product_console.local_projects import save_new
from product_console.security import contracts as c
from product_console.security import http_contracts as hc
from product_console.security import http_store as hs
from product_console.security.http_tasks import HTTPTasks
from product_console.security.http_tool import container_args, validate_container
from product_console.security.http_versions import BASE_INDEX, BASE_MANIFEST, BASE_CONFIG, BASE_IMAGE, NODE_VERSION
from product_console.security.docker_cli import DockerCommands
from product_console.security.http_prepare import target_package, reusable_target, target_recipe

ROOT = Path(__file__).resolve().parents[2]


class ArchiveLayoutCases(unittest.TestCase):
    def cached_target(self, root):
        prior = root / ('runtime/d31/preparation/' + '1'*32)
        prior.mkdir(parents=True)
        expected = {'artifacts':[{'id':'frozen-target','sha256':'2'*64}]}
        value = {'schema':'security-http-tool/v1','preparation_directory':prior.relative_to(root).as_posix(),
            'base_manifest':BASE_MANIFEST,'base_config':BASE_CONFIG,'node_version':NODE_VERSION,
            'docker_sha256':'3'*64,'target_started':False,'engine_executed':False,'target_image_id':'sha256:'+'4'*64}
        for path,obj in [(prior/'result.json',value),(prior/'assets.json',expected),
                (root/'tools/security-engines/zap-http/2.17.0/recipes/example/prepared.json',value)]:
            path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(c.encoded(obj))
        (prior/'target-context').mkdir()
        (prior/'target-context/Dockerfile').write_bytes(target_recipe().encode())
        return prior,expected

    def test_exact_completed_target_recipe_can_be_rechecked(self):
        with tempfile.TemporaryDirectory() as td, patch('product_console.security.http_prepare.file_sha',return_value='3'*64):
            root=Path(td);_,expected=self.cached_target(root)
            self.assertEqual(reusable_target(root,expected)['image_id'],'sha256:'+'4'*64)

    def test_changed_target_recipe_not_reused(self):
        with tempfile.TemporaryDirectory() as td, patch('product_console.security.http_prepare.file_sha',return_value='3'*64):
            root=Path(td);prior,expected=self.cached_target(root)
            (prior/'target-context/Dockerfile').write_text('changed','utf-8')
            self.assertIsNone(reusable_target(root,expected))

    def test_changed_target_archives_not_reused(self):
        with tempfile.TemporaryDirectory() as td, patch('product_console.security.http_prepare.file_sha',return_value='3'*64):
            root=Path(td);_,expected=self.cached_target(root)
            self.assertIsNone(reusable_target(root,{'artifacts':[]}))

    def test_build_package_is_not_second_app_root(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); app = root / "juice-shop_20.3.0"
            (app / "build").mkdir(parents=True)
            for package in (app / "package.json", app / "build/package.json"):
                package.write_text(json.dumps({"name":"juice-shop","version":"20.3.0"}), "utf-8")
            (app / "build/app.js").write_text("// prebuilt", "utf-8")
            self.assertEqual(target_package(root), app / "package.json")

    def test_extra_archive_root_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "one").mkdir(); (root / "two").mkdir()
            with self.assertRaisesRegex(ValueError, "HTTP_TARGET_ARCHIVE_ROOT"):
                target_package(root)

    def test_receipt_versioned_by_recipe(self):
        from product_console.security.http_tool import receipt
        with patch("product_console.security.http_tool.recipe", return_value={"sha256":"a"*64}):
            first = receipt(ROOT)
        with patch("product_console.security.http_tool.recipe", return_value={"sha256":"b"*64}):
            second = receipt(ROOT)
        self.assertNotEqual(first, second)
        self.assertEqual(first.name, "prepared.json")


def material(normal=False):
    name = "normal.har" if normal else "positive.har"
    har = json.loads((ROOT/"calibration/http-headers-v1"/name).read_text("utf-8"))
    har["log"]["creator"] = {"name":"platform-header-projection","version":"1"}
    for entry in har["log"]["entries"]:
        for row in entry["response"]["headers"]:
            if row["name"] == "content-security-policy":
                row["value"] = "[redacted-present]"
            if row["name"] == "set-cookie":
                row["value"] = "cookie_0=redacted; HttpOnly; Path=/" if normal else "cookie_0=redacted; Path=/"
    return har


def payload(har=None):
    raw = c.encoded(material() if har is None else har)
    return {"schema":"security-http-intake/v1","name":"固定头部材料","target_version":"http-headers-v1",
            "source_kind":"calibration","collector":"手工对照，非平台现场采集",
            "captured_at":"2026-10-30T00:00:00Z","headers_complete":True,"redaction_confirmed":True,
            "local_original_sha256":None,"original_entry_count":1,"excluded_entry_count":0,
            "har_base64":base64.b64encode(raw).decode("ascii")}


class ContractCases(unittest.TestCase):
    def test_header_projection_roundtrip(self):
        source, raw, har = hc.intake(payload())
        self.assertEqual(source["har_sha256"], c.digest(raw))
        self.assertEqual(source["entry_count"], 1)
        self.assertEqual(har["log"]["entries"][0]["response"]["content"]["text"], "")

    def test_unknown_field_rejected(self):
        value = payload()
        value["unknown"] = True
        with self.assertRaises(StoreError): hc.intake(value)

    def test_full_body_rejected(self):
        value = material()
        value["log"]["entries"][0]["response"]["content"]["text"] = "not-a-header-projection"
        with self.assertRaises(StoreError): hc.intake(payload(value))

    def test_non_scope_origin_rejected(self):
        value = material()
        value["log"]["entries"][0]["request"]["url"] = "http://127.0.0.1:18769/"
        with self.assertRaises(StoreError): hc.intake(payload(value))

    def test_non_get_rejected(self):
        value = material()
        value["log"]["entries"][0]["request"]["method"] = "POST"
        with self.assertRaises(StoreError): hc.intake(payload(value))

    def test_request_headers_rejected(self):
        value = material()
        value["log"]["entries"][0]["request"]["headers"] = [{"name":"x-example","value":"not-uploaded"}]
        with self.assertRaises(StoreError): hc.intake(payload(value))

    def test_unredacted_cookie_rejected(self):
        value = material()
        value["log"]["entries"][0]["response"]["headers"][1]["value"] = "sample_cookie=example"
        with self.assertRaises(StoreError): hc.intake(payload(value))

    def test_boolean_size_rejected(self):
        value = material()
        value["log"]["entries"][0]["response"]["bodySize"] = False
        with self.assertRaises(StoreError): hc.intake(payload(value))

    def test_duplicate_json_key_rejected(self):
        with self.assertRaises(StoreError): hc.load_har(b'{"log":{},"log":{}}')

    def test_scope_counts_must_close(self):
        value = payload()
        value["original_entry_count"] = 2
        with self.assertRaises(StoreError): hc.intake(value)

    def test_unknown_capture_provenance_rejected(self):
        value = payload()
        value["source_kind"] = "platform_capture"
        with self.assertRaises(StoreError): hc.intake(value)

    def test_non_string_source_kind_rejected(self):
        value = payload()
        value["source_kind"] = []
        with self.assertRaises(StoreError): hc.intake(value)

    def test_no_cookie_is_not_applicable(self):
        value = material()
        value["log"]["entries"][0]["response"]["headers"] = [{"name":"content-type","value":"text/html"}]
        source, _, _ = hc.intake(payload(value))
        source["id"] = "hs-"+"1"*32
        plan = hc.plan(source)
        cookie = next(row for row in plan["methods"] if row["alert_ref"]=="10010")
        self.assertFalse(cookie["applicable"])
        self.assertEqual(cookie["applicable_entry_count"], 0)

    def test_plan_has_reasons_sources_conditions_and_gaps(self):
        source, _, _ = hc.intake(payload())
        source["id"] = "hs-"+"1"*32
        plan = hc.plan(source)
        self.assertEqual(plan["requests_to_target"], 0)
        for row in plan["methods"]:
            self.assertTrue(row["reason"] and row["expected_basis"] and row["conditions"] and row["gaps"])
            self.assertEqual(row["applicable_entry_count"], 1)

    def test_frozen_node_and_manifest_types_are_distinct(self):
        self.assertEqual(NODE_VERSION, "22.23.4")
        self.assertEqual(len({BASE_INDEX, BASE_MANIFEST, BASE_CONFIG}), 3)
        self.assertTrue(BASE_IMAGE.endswith(BASE_MANIFEST))


class RepositoryCases(unittest.TestCase):
    def server(self, root, instance="first"):
        return SimpleNamespace(root=Path(root), store=SimpleNamespace(workspace="local-unit", actor="operator"),
                               instance_id=instance, security_task_manager_lock=threading.Lock())

    def test_import_and_plan_confirmation_never_call_docker(self):
        with tempfile.TemporaryDirectory() as root, patch("product_console.security.http_tasks.DockerCommands",
                                                         side_effect=AssertionError("no Docker")):
            manager = HTTPTasks(self.server(root))
            result = manager.create_source(payload(), "source-unit-001")
            source, plan = result["source"], result["plan"]
            approval = manager.approve(source["id"], {"schema":"security-http-confirm/v1",
                "source_sha256":source["har_sha256"],"plan_sha256":plan["sha256"],"confirmed":True},
                "approval-unit-001")
            self.assertEqual(approval["source_id"], source["id"])
            self.assertEqual(manager.source_detail(source["id"])["plan"]["sha256"], plan["sha256"])

    def test_replay_retains_original_bytes(self):
        with tempfile.TemporaryDirectory() as root:
            manager = HTTPTasks(self.server(root))
            first = manager.create_source(payload(), "source-unit-002")
            path = manager.store.directory("sources",first["source"]["id"])/"input.har"
            original = path.read_bytes()
            second = manager.create_source(payload(), "source-unit-002")
            self.assertEqual(first, second)
            self.assertEqual(path.read_bytes(), original)
            changed = payload()
            changed["name"] = "different-name"
            with self.assertRaises(StoreError): manager.create_source(changed, "source-unit-002")
            self.assertEqual(path.read_bytes(), original)

    def test_stale_plan_confirmation_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            manager = HTTPTasks(self.server(root))
            result = manager.create_source(payload(), "source-unit-003")
            with self.assertRaises(StoreError):
                manager.approve(result["source"]["id"], {"schema":"security-http-confirm/v1",
                    "source_sha256":result["source"]["har_sha256"],"plan_sha256":"0"*64,"confirmed":True},
                    "approval-unit-003")

    def test_restart_read_retains_unknown_without_launch(self):
        with tempfile.TemporaryDirectory() as root, patch("product_console.security.http_tasks.DockerCommands",
                                                         side_effect=AssertionError("no Docker")):
            first = HTTPTasks(self.server(root))
            tid = "ht-"+"2"*32
            directory = first.store.directory("tasks",tid)
            request = {"id":tid,"workspace":"local-unit","source_id":"hs-"+"1"*32}
            save_new(directory/"request.json", c.encoded(request))
            state = {"schema":"security-http-task-state/v1","id":tid,"workspace":"local-unit","request_sha256":c.digest(c.encoded(request)),
                     "status":"running","controller_instance":"first","exit_confirmed":False,
                     "container":None,"create_intent":True,"cancel_requested":False,"artifacts":{}}
            hs.append_state(directory,state)
            before = [p.read_bytes() for p in sorted((directory/"events").glob("*.json"))]
            restarted = HTTPTasks(self.server(root,"second"))
            self.assertEqual(restarted.detail(tid)["observed_status"],"execution_unknown")
            self.assertEqual(before,[p.read_bytes() for p in sorted((directory/"events").glob("*.json"))])

    def test_cancel_ack_alone_does_not_release(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)/("ht-"+"2"*32)
            state = {"status":"cancelled","exit_confirmed":False}
            self.assertFalse(hs.released(directory,state))

    def test_event_tampering_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)/("ht-"+"2"*32)
            hs.append_state(directory,{"schema":"security-http-task-state/v1","id":directory.name,"status":"queued"})
            hs.append_state(directory,{"schema":"security-http-task-state/v1","id":directory.name,"status":"running"})
            path = directory/"events/000001.json"
            value = json.loads(path.read_bytes())
            value["previous_sha256"] = "0"*64
            path.write_bytes(c.encoded(value))
            with self.assertRaises(StoreError): hs.load_state(directory)


class ContainerCases(unittest.TestCase):
    def specimen(self):
        request={"id":"ht-"+"3"*32,"image_id":"sha256:"+"4"*64}
        item={"Id":"5"*64,"Image":request["image_id"],"Name":"/security-http-"+request["id"],
              "Config":{"Image":request["image_id"],"Entrypoint":["node"],"Cmd":["/opt/http-worker.mjs"],
                        "Hostname":"security-http-local","User":"65532:65532","WorkingDir":"/tmp","Tty":False,"OpenStdin":True,
                        "Healthcheck":{"Test":["NONE"]},"Env":["HOME=/tmp","JAVA_HOME=/opt/jre"],
                        "Labels":{"security.http.task":request["id"],
                                  "security.http.request":c.digest(c.encoded(request))}},
              "Mounts":[],
              "HostConfig":{"ExtraHosts":["security-http-local:127.0.0.1"],"NetworkMode":"none","ReadonlyRootfs":True,"Privileged":False,
                            "PortBindings":None,"Memory":2*1024**3,"MemorySwap":2*1024**3,
                            "NanoCpus":2000000000,"PidsLimit":128,"AutoRemove":False,
                            "RestartPolicy":{"Name":"no"},"CapDrop":["ALL"],"CapAdd":None,
                            "PidMode":"","IpcMode":"private","SecurityOpt":["no-new-privileges"],
                            "LogConfig":{"Type":"none"},
                            "Tmpfs":{"/tmp":"rw,nosuid,nodev,noexec,size=536870912,mode=1777"}}}
        return request,item

    def test_fixed_profile_accepts_metadata_only(self):
        request,item=self.specimen()
        self.assertEqual(validate_container(item,request),item)
        args=container_args(request)
        self.assertIn("--pull=never",args)
        self.assertIn("--network=none",args)
        self.assertFalse(any("type=bind" in word for word in args))

    def test_host_mount_rejected(self):
        request,item=self.specimen()
        item["Mounts"]=[{"Type":"bind","Destination":"/tmp"}]
        with self.assertRaises(ValueError): validate_container(item,request)

    def test_network_drift_rejected(self):
        request,item=self.specimen()
        item["HostConfig"]["NetworkMode"]="bridge"
        with self.assertRaises(ValueError): validate_container(item,request)

    def test_unexpected_proxy_rejected(self):
        request,item=self.specimen()
        item["Config"]["Env"].append("HTTP_PROXY=http://proxy.invalid")
        with self.assertRaises(ValueError): validate_container(item,request)

    def test_stream_input_type_rejected_before_helper(self):
        cli=object.__new__(DockerCommands)
        with self.assertRaises(ValueError): cli.command(["start"],input_bytes=bytearray(b"example"))



class AdapterCases(unittest.TestCase):
    def artifacts(self):
        from product_console.security.http_tool import EXPECTED_ADDONS
        from product_console.security.http_versions import PLUGIN_IDS
        source, _, har = hc.intake(payload())
        source["id"]="hs-"+"6"*32
        plan=hc.plan(source)
        headers=har["log"]["entries"][0]["response"]["headers"]
        response="HTTP/1.1 200 OK\r\n"+"\r\n".join(h["name"]+": "+h["value"] for h in headers)+"\r\n\r\n"
        raw={"schema":"security-zap-worker/v1","engine":"2.17.0","node":"22.23.4",
             "addons":dict(EXPECTED_ADDONS),"queue_drained":True,"target_requests_allowed":0,
             "effective":{"mode":"safe","sendRequests":False,
                          "scanners":[{"id":p,"enabled":"true","alertThreshold":"MEDIUM"} for p in PLUGIN_IDS]},
             "imports":[{"entry_index":0,"message_id":"1","sendRequests":False}],
             "messages":[{"id":"1","type":"15","requestHeader":"GET http://127.0.0.1:13080/ HTTP/1.1\r\n\r\n",
                          "responseHeader":response}],
             "alerts":[{"pluginId":ref.split("-")[0],"alertRef":ref,"messageId":"1",
                        "risk":"Low","confidence":"Medium"} for ref in ("10021","10038-1","10010")]}
        return {"source":source,"plan":plan,"har":har},raw

    def parse(self, context, raw):
        from product_console.security.adapters.zap_http import ZAPHTTPAdapter
        return ZAPHTTPAdapter().parse({**context,"stdout":c.encoded(raw)})

    def test_candidate_locations_keep_source_and_tool_pointers(self):
        context,raw=self.artifacts()
        result=self.parse(context,raw)
        self.assertEqual(len(result["observations"]),3)

        for row in result["observations"]:
            self.assertEqual(row["source_pointer"],"/log/entries/0/response/headers")
            self.assertTrue(row["raw_pointer"].startswith("/alerts/"))
            self.assertIsNone(row["source_line"])
            self.assertEqual(row["source_kind"],"calibration")
        self.assertFalse(result["formal_evaluation"])

    def test_temporary_history_is_not_an_imported_source(self):
        context,raw=self.artifacts()
        raw['messages'][0]['type']='0'
        with self.assertRaises(StoreError):self.parse(context,raw)

    def test_empty_alerts_still_have_gaps_not_negative_confirmation(self):
        context,raw=self.artifacts()
        raw["alerts"]=[]
        result=self.parse(context,raw)
        self.assertFalse(result["observations"])
        self.assertTrue(all(row["state"]=="not_reported_with_gaps" for row in result["coverage"]))
        self.assertTrue(all(row["negative_confirmation"] is False for row in result["coverage"]))

    def test_missing_message_mapping_is_rejected(self):
        context,raw=self.artifacts()
        raw["alerts"][0]["messageId"]="99"
        with self.assertRaises(StoreError): self.parse(context,raw)

    def test_partial_import_is_rejected(self):
        context,raw=self.artifacts()
        raw["messages"]=[]
        with self.assertRaises(StoreError): self.parse(context,raw)

    def test_queue_not_drained_is_rejected(self):
        context,raw=self.artifacts()
        raw["queue_drained"]=False
        with self.assertRaises(StoreError): self.parse(context,raw)

    def test_cross_rule_identity_is_rejected(self):
        context,raw=self.artifacts()
        raw["alerts"][0]["pluginId"]="10010"
        with self.assertRaises(StoreError): self.parse(context,raw)

    def test_header_difference_is_not_guessed_by_url(self):
        context,raw=self.artifacts()
        raw["messages"][0]["responseHeader"]="HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n\r\n"
        with self.assertRaises(StoreError): self.parse(context,raw)

    def test_request_origin_difference_is_rejected(self):
        context,raw=self.artifacts()
        raw["messages"][0]["requestHeader"]="GET http://127.0.0.1:18769/ HTTP/1.1\r\n\r\n"
        with self.assertRaises(StoreError): self.parse(context,raw)

    def test_addon_drift_is_rejected(self):
        context,raw=self.artifacts()
        raw["addons"]["exim"]="different"
        with self.assertRaises(StoreError): self.parse(context,raw)


if __name__ == "__main__":
    unittest.main()


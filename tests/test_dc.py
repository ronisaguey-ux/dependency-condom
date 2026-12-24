import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DC = REPO / "bin" / "dc"


class DcTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="dc-test-")
        root = Path(self.tmp.name)
        self.hub = root / "hub"
        self.real_web = root / "real-web"
        self.real_bots = root / "real-bots"
        self.hub.mkdir()
        self.real_web.mkdir()
        self.real_bots.mkdir()
        (self.real_web / "app.js").write_text(
            "import './util.js';\n"
            "fetch('http://localhost:8000/api/leads');\n"
            "fetch('http://localhost:8000/api/leads?x=1#frag');\n"
            "fetch('https://api.example.com/v1/x?q=1#frag');\n"
            "const route = '/api/leads';\n")
        (self.real_web / "util.js").write_text("export const x = 1;\n")
        (self.real_bots / "bot.py").write_text(
            "from util import x\nURL = 'http://localhost:8000/api/leads'\n")
        (self.real_bots / "util.py").write_text("x = 1\n")
        os.symlink(self.real_web, self.hub / "web")
        os.symlink(self.real_bots, self.hub / "bots")
        self.cache = root / "cache"
        self.env = dict(os.environ, DC_HUB=str(self.hub), DC_HOME=str(self.cache))

    def tearDown(self):
        self.tmp.cleanup()

    def dc(self, *args, expect=0):
        proc = subprocess.run([str(DC), *args], capture_output=True, text=True, env=self.env, timeout=30)
        if expect is not None and proc.returncode != expect:
            self.fail("dc %s rc=%s out=%s err=%s" % (args, proc.returncode, proc.stdout, proc.stderr))
        return proc

    def test_scan_status_engines(self):
        out = json.loads(self.dc("scan", "--json").stdout)
        self.assertEqual(out["files"], 4)
        self.assertGreater(out["edges"], 0)
        st = json.loads(self.dc("status", "--json").stdout)
        self.assertIn("rust-graph", st["engines"])

    def test_deps_and_url_normalization(self):
        self.dc("scan")
        deps = json.loads(self.dc("deps", str(self.real_web / "util.js"), "--json").stdout)
        self.assertTrue(deps["guarded"])
        self.assertGreaterEqual(deps["dependent_count"], 1)
        app = json.loads(self.dc("deps", str(self.real_web / "app.js"), "--json").stdout)
        tos = [e["to"] for e in app["edges"]]
        self.assertIn("port://localhost:8000/api/leads", tos)
        self.assertIn("url://api.example.com/v1/x", tos)
        self.assertIn("port://localhost:8000/api/leads", tos)
        self.assertTrue(all("?" not in t and "#" not in t for t in tos))

    def test_gate_warn_requires_override(self):
        self.dc("scan")
        target = str(self.real_web / "util.js")
        warn = self.dc("gate", target, "--session", "s1", expect=2)
        verdict = json.loads(warn.stdout)
        self.assertEqual(verdict["action"], "warn")
        self.assertIn("DEPENDENCY-CONDOM WARNING", verdict["message"])
        self.assertIn("app.js", verdict["message"])
        allow = self.dc("gate", target, "--session", "s1", "--override-present")
        self.assertEqual(json.loads(allow.stdout)["action"], "allow")

    def test_override_grant_is_consumed(self):
        self.dc("scan")
        target = str(self.real_web / "util.js")
        self.dc("override", target, "--session", "s2", "--reason", "test")
        first = self.dc("gate", target, "--session", "s2", "--override-present")
        self.assertEqual(json.loads(first.stdout)["reason"], "override-consumed")
        second = self.dc("gate", target, "--session", "s2", expect=2)
        self.assertEqual(json.loads(second.stdout)["action"], "warn")
        # explicit flag alone always allows
        third = self.dc("gate", target, "--session", "s2", "--override-present")
        self.assertEqual(json.loads(third.stdout)["action"], "allow")

    def test_unguarded_passes(self):
        self.dc("scan")
        res = self.dc("gate", str(Path(self.tmp.name) / "outside.txt"), "--session", "s1")
        self.assertEqual(json.loads(res.stdout)["reason"], "not-guarded")

    def test_bash_targets(self):
        self.dc("scan")
        target = str(self.real_web / "util.js")
        out = json.loads(self.dc("bash-targets", "echo hi >> " + target).stdout)
        self.assertEqual([t["path"] for t in out["targets"]], [os.path.realpath(target)])
        out2 = json.loads(self.dc("bash-targets", "sed -i 's/a/b/' " + target).stdout)
        self.assertEqual(len(out2["targets"]), 1)
        out3 = json.loads(self.dc("bash-targets", "echo x >> /tmp/not-guarded.txt").stdout)
        self.assertEqual(out3["targets"], [])

    def test_backup_and_rollback(self):
        self.dc("scan")
        target = self.real_web / "util.js"
        orig = target.read_text()
        self.dc("backup", str(target))
        target.write_text("CHANGED\n")
        res = json.loads(self.dc("rollback", str(target)).stdout)
        self.assertTrue(res["ok"])
        self.assertEqual(target.read_text(), orig)

    def test_verify_syntax_error(self):
        self.dc("scan")
        target = self.real_web / "util.js"
        target.write_text("export const x = (;\n")
        proc = self.dc("verify", str(target), expect=1)
        report = json.loads(proc.stdout)
        self.assertFalse(report["ok"])
        self.assertTrue(report["syntax"])

    def test_mcp_stdio(self):
        lines = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                        "params": {"name": "dc_status", "arguments": {}}}),
        ]) + "\n"
        proc = subprocess.run([str(DC), "serve"], input=lines, capture_output=True, text=True,
                              env=self.env, timeout=30)
        self.assertEqual(proc.returncode, 0)
        responses = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "dependency-condom")
        names = {t["name"] for t in responses[1]["result"]["tools"]}
        self.assertIn("dc_status", names)
        self.assertIn("dc_override", names)
        body = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertIn("hub", body)

    def test_secret_redaction(self):
        secret_file = self.real_bots / "cfg.env"
        token = "123456789:AAbbCCddEEffGGhhIIjjKKllMMnnOOppQQ"
        secret_file.write_text("BOT_TOKEN=" + token + "\nURL=https://api.telegram.org/bot" + token + "/sendMessage\n")
        self.dc("scan")
        graph = (self.cache / "ast-graph.json").read_text()
        self.assertNotIn(token, graph)
        self.assertIn("api.telegram.org/bot[REDACTED]", graph)


if __name__ == "__main__":
    unittest.main()

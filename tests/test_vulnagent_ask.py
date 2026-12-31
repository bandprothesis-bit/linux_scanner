"""Tests for Ask VulnAgent. Run: python3 -m unittest discover tests

What needs DefectDojo's database (who sees what, the limits, the pages) was tested on a running one.
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

DOJO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "defectdojo")
SERVER = os.path.join(DOJO, "server")
SETTINGS = os.path.join(SERVER, "extra_settings")


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SETTINGS, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ask, lookups = load("vulnagent_ask"), load("vulnagent_lookups")
ask.logger.disabled = True
try:
    import bleach  # noqa: F401 - render() needs both
    import markdown
except ImportError:
    markdown = None


class LookupTest(unittest.TestCase):
    def test_every_lookup_has_a_schema_that_allows_nothing_else(self):
        self.assertEqual(set(lookups.NAMES), set(lookups.LOOKUPS))
        self.assertEqual(set(lookups.NAMES), set(lookups.LABELS))
        for tool in lookups.TOOLS:
            self.assertIs(tool["input_schema"]["additionalProperties"], False)

    def test_accepts_what_the_schema_allows(self):
        asked = lookups.check("search_findings", {"severity": ["High"], "found_from": "2026-12-01", "text": " a ", "tag": "", "group": None, "limit": 50})
        self.assertEqual((asked["severity"], str(asked["found_from"]), asked["text"], asked["limit"]), (["High"], "2026-12-01", "a", 50))
        self.assertNotIn("tag", asked)
        self.assertNotIn("group", asked)

    def test_refuses_everything_else(self):
        for name, asked in (
                ("delete_finding", {}), ("overview", []), ("overview", None), ("overview", {"sql": "select 1"}), ("count_findings", {}),
                ("search_findings", {"limit": 51}), ("search_findings", {"limit": 0}), ("search_findings", {"limit": True}),
                ("search_findings", {"limit": 1.5}), ("search_findings", {"skip": -1}), ("search_findings", {"min_epss": float("nan")}),
                ("search_findings", {"severity": "High"}), ("search_findings", {"severity": [["High"]]}), ("search_findings", {"severity": ["High"] * 21}),
                ("search_findings", {"text": "a\0"}), ("search_findings", {"text": "a" * 301}), ("search_findings", {"text": {"icontains": "x"}}),
                ("search_findings", {"found_to": "yesterday"}), ("search_findings", {"known_exploited": "yes"}),
                ("count_findings", {"by": "password"}), ("get_finding", {"id": "1"}), ("get_finding", {"id": 2 ** 40})):
            with self.subTest(name=name, asked=asked), self.assertRaises(lookups.LookupProblem):
                lookups.check(name, asked)

    def test_every_lookup_starts_from_what_the_person_may_see(self):
        with open(os.path.join(SETTINGS, "vulnagent_lookups.py"), encoding="utf-8") as f:
            code = f.read()
        self.assertNotIn("Finding.objects", code)
        self.assertEqual(code.count("Product.objects"), 1)  # the names of machines that were counted before
        for word in ("cursor", ".save(", ".delete(", ".update(", ".create(", "eval(", "subprocess", "requests"):
            self.assertNotIn(word, code)

    def test_long_answers_are_cut_and_say_so(self):
        out = json.loads(lookups.fit({"total": 50, "findings": [{"fix": "x" * 1000}] * 50}))
        self.assertLess(len(json.dumps(out)), lookups.SIZE + 1)
        self.assertGreater(len(out["findings"]), 10)
        self.assertIn("cut", out)
        self.assertNotIn("cut", json.loads(lookups.fit({"findings": [1, 2]})))
        self.assertLess(len(lookups.fit({"description": "x" * 99999})), lookups.SIZE + 20)

    def test_describes_a_lookup_in_words(self):
        self.assertEqual(lookups.describe("search_findings", {"severity": ["High", "Low"], "known_exploited": True, "limit": 5}),
                         "Findings (severity: High, Low; known exploited: yes)")
        self.assertEqual(lookups.describe("rm -rf", "x"), "Unknown lookup")


class Answer:
    def __init__(self, status, data=None, headers=None):
        self.status_code, self.headers, self.data = status, headers or {}, data
        self.content = b"" if data is None else b"x"

    def json(self):
        if isinstance(self.data, str):
            raise ValueError
        return self.data


class ServiceTest(unittest.TestCase):
    def settings(self, **more):
        return {**ask.DEFAULTS, "url": "https://gw.example/default/models/anthropic/v1/messages", "key": "secret", **more}

    def post(self, answer, **more):
        """call() with a stand-in for "requests"; returns what it was asked to send."""
        errors = types.SimpleNamespace(**{name: type(name, (Exception,), {}) for name in (
            "SSLError", "ProxyError", "Timeout", "ConnectionError", "RequestException")})
        requests = types.SimpleNamespace(post=mock.Mock(return_value=answer), exceptions=errors)
        with mock.patch.dict(sys.modules, {"requests": requests}):
            self.result = ask.call(self.settings(**more), {"max_tokens": 1, "messages": []})
        return requests.post.call_args

    def test_sends_the_key_only_as_the_address_wants_it(self):
        good = Answer(200, {"content": []})
        sent = self.post(good)
        self.assertEqual(sent.kwargs["headers"], {"anthropic-version": "2023-06-01", "Authorization": "Bearer secret"})
        self.assertFalse(sent.kwargs["allow_redirects"])
        self.assertIsNone(sent.kwargs["proxies"])
        for host in ("x.services.ai.azure.com", "api.anthropic.com"):
            self.assertEqual(self.post(good, url=f"https://{host}/v1/messages").kwargs["headers"]["x-api-key"], "secret")
        for host in ("api.anthropic.com.example", "evilapi.anthropic.com", "services.ai.azure.com.example"):
            self.assertNotIn("x-api-key", self.post(good, url=f"https://{host}/v1/messages").kwargs["headers"])
        self.assertEqual(self.post(good, proxy="http://p:3128").kwargs["proxies"], {"https": "http://p:3128"})

    def test_says_what_to_do_about_an_error(self):
        for answer, words, again in (
                (Answer(403, {"error": {"code": "LlmCostQuotaExceeded"}}), "budget", None), (Answer(403, {"code": "LlmCostQuotaExceeded"}), "budget", None),
                (Answer(401), "refuses the key", None), (Answer(404, {}), "address or the model name", None),
                (Answer(429, {}, {"retry-after": "7"}), "busy", 7), (Answer(429, {}, {"retry-after": "9999"}), "busy", 120),
                (Answer(529, {}), "problem at the moment", 10), (Answer(503, "<html>"), "problem at the moment", 10),
                (Answer(400, {"error": {"message": "too big"}}), "too big", None), (Answer(200, "<html>"), "not an AI service", None),
                (Answer(200, {"content": "x"}), "not an AI service", None), (Answer(200, []), "not an AI service", None), (Answer(302), "302", None)):
            with self.subTest(status=answer.status_code), self.assertRaises(ask.AskError) as caught:
                self.post(answer)
            self.assertIn(words, str(caught.exception))
            self.assertEqual(caught.exception.again, again)
            self.assertNotIn("secret", str(caught.exception))

    def test_address_must_be_https_and_complete(self):
        self.assertEqual(ask.check_url(" https://a.example/v1/messages "), "https://a.example/v1/messages")
        for url in ("", "http://a.example/v1/messages", "https://a.example", "https://u:p@a.example/v1/messages", "https:///v1/messages",
                    "https://a.example/v1/messages?x=1", "https://a.example:x/v1/messages", "https://a.example/ /v1/messages", "file:///v1/messages"):
            with self.subTest(url=url), self.assertRaises(ask.AskError):
                ask.check_url(url)

    def test_only_allowed_people_may_ask(self):
        def person(*, signed_in=True, boss=False):
            return types.SimpleNamespace(is_authenticated=signed_in, is_superuser=boss)
        self.assertTrue(ask.may_ask(person(boss=True), self.settings()))
        self.assertFalse(ask.may_ask(person(), self.settings()))
        self.assertTrue(ask.may_ask(person(), self.settings(everyone=True)))
        self.assertFalse(ask.may_ask(person(signed_in=False), self.settings(everyone=True)))
        self.assertFalse(ask.may_ask(person(boss=True), None))


class StepTest(unittest.TestCase):
    """_step(): one call of the model, without a database."""

    def setUp(self):
        self.user = object()
        self.start = [{"role": "user", "content": [{"type": "text", "text": "old"}]}, {"role": "assistant", "content": [{"type": "text", "text": "old"}]}]
        self.asked = {"role": "user", "content": [{"type": "text", "text": "Today is ..."}, {"type": "text", "text": "new"}]}
        self.chat = {"id": 1, "system": "S", "tools": "[]", "tokens": 0, "messages": json.dumps([*self.start, self.asked])}
        self.question = {"id": 1, "state": "running", "lookups": [], "answer": "", "problem": "", "calls": 0, "tokens_in": 0, "tokens_out": 0,
                         "start": 2, "asked_by": "me"}

    def step(self, content, why, run=None):
        fake = types.SimpleNamespace(LookupProblem=lookups.LookupProblem, describe=lookups.describe,
                                     run=run or (lambda user, name, asked: ('{"total": 1}', "1 found")))
        reply = {"content": content, "stop_reason": why, "usage": {"input_tokens": 1, "cache_read_input_tokens": 10, "output_tokens": 5}}
        with mock.patch.object(ask, "call", return_value=reply) as self.call, mock.patch.object(ask, "_save", side_effect=lambda q, c=None: q), \
                mock.patch.object(ask, "_lookups", return_value=fake):
            ask._step(self.user, {}, self.chat, self.question)
        return json.loads(self.chat["messages"])

    def test_adds_the_results_and_changes_nothing_before_them(self):
        reply = [{"type": "thinking", "thinking": "", "signature": "x"}, {"type": "tool_use", "id": "a", "name": "overview", "input": {}},
                 {"type": "tool_use", "id": "b", "name": "nope", "input": {}}]

        def run(user, name, asked):
            self.assertIs(user, self.user)
            if name == "nope":
                raise lookups.LookupProblem("There is no lookup with this name.")
            return "{}", "all"
        messages = self.step(reply, "tool_use", run)
        self.assertEqual(messages[:4], [*self.start, self.asked, {"role": "assistant", "content": reply}])
        self.assertEqual([(r["tool_use_id"], r.get("is_error")) for r in messages[4]["content"]], [("a", None), ("b", True)])
        self.assertEqual((self.question["state"], self.question["calls"], self.question["tokens_in"], self.chat["tokens"]), ("running", 1, 11, 16))
        sent = self.call.call_args.args[1]
        self.assertEqual(json.dumps(sent).count("cache_control"), 2)
        self.assertNotIn("cache_control", self.chat["messages"])

    def test_an_error_inside_a_lookup_stays_on_the_server(self):
        def run(*_):
            raise RuntimeError("password=hunter2")
        self.assertNotIn("hunter2", json.dumps(self.step([{"type": "tool_use", "id": "a", "name": "overview", "input": {}}], "tool_use", run)))

    def test_ends_after_the_last_call(self):
        wants = [{"type": "tool_use", "id": "a", "name": "overview", "input": {}}]
        self.question["calls"] = ask.CALLS - 2
        self.assertIn("No more lookups", self.step(wants, "tool_use")[-1]["content"][-1]["text"])
        messages = self.step(wants, "tool_use")
        self.assertEqual((self.question["state"], messages), ("failed", self.start))

    def test_refused_and_cut_answers_leave_the_conversation_as_it_was(self):
        for content, why, words in (([], "refusal", "safety filter"), ([], "end_turn", "no answer"), ([], "model_context_window_exceeded", "too long"),
                                    ([{"type": "text", "text": "x"}, {"type": "tool_use", "id": "a", "name": "overview", "input": {}}], "max_tokens", "no answer"),
                                    ([{"type": "text", "text": "x"}], "refusal", "safety filter")):
            with self.subTest(why=why):
                self.setUp()
                self.assertEqual(self.step(content, why), self.start)
                self.assertEqual((self.question["state"], self.question["answer"]), ("failed", ""))
                self.assertIn(words, self.question["problem"])

    def test_keeps_an_answer(self):
        messages = self.step([{"type": "text", "text": "Hi"}], "end_turn")
        self.assertEqual((self.question["state"], self.question["answer"], messages[-1]["role"]), ("answered", "Hi", "assistant"))


@unittest.skipUnless(markdown, "markdown and bleach are in DefectDojo's image, not here")
class RenderTest(unittest.TestCase):
    def test_shows_no_links_images_or_html_of_the_model(self):
        for text in ("[x](https://evil.example)", "![x](https://evil.example/?d=secret)", "<img src=x onerror=alert(1)>", "<script>alert(1)</script>",
                     "<https://evil.example>", "[x][1]\n\n[1]: https://evil.example", "<a href='https://evil.example'>x</a>", "[x](javascript:alert(1))",
                     "`<img src=x>`", "```\n<script>x</script>\n```", "<div onclick=x>\n\ny\n\n</div>", "&lt;script&gt;", "| <b onmouseover=x> |\n|---|\n| 1 |"):
            with self.subTest(text=text):
                self.assertNotRegex(ask.render(text), r"<(a|img|script|div|b)\b|<[^>]*\s(href|src|on\w+|style|class)=")

    def test_links_only_what_the_server_names(self):
        out = ask.render("See [[machine:7]] and [[finding:x]] [[user:1]].", lambda kind, number: f"<a>{kind} {number}</a>")
        self.assertIn("See <a>machine 7</a> and [[finding:x]] [[user:1]].", out)

    def test_lists_and_tables_work_without_an_empty_line_before(self):
        self.assertIn("<ul>", ask.render("Machines:\n- a\n- b"))
        self.assertEqual(ask.render("- a\n- b\n- c").count("<ul>"), 1)
        table = ask.render("Machines:\n| a | b |\n|---|---|\n| 1 | 2 |\n| 3 | 4 |")
        self.assertEqual((table.count("<table>"), table.count("<tr>")), (1, 3))


class PageTest(unittest.TestCase):
    def test_only_the_rendered_answer_is_marked_as_safe(self):
        self.assertEqual(re.findall(r"\{\{[^}]*safe[^}]*\}\}", "".join(ask.PAGES.values())), ["{{ q.answer|safe }}"])
        self.assertEqual(re.findall(r"innerHTML = (\S+);", ask.PAGE), ["d.answer"])
        self.assertNotIn("safe", ask.LOG_PAGE)

    def test_forms_are_protected_and_the_key_is_never_shown(self):
        for page in (ask.PAGE, ask.SETTINGS_PAGE):
            self.assertIn("csrf_token", page)
        self.assertNotRegex(ask.SETTINGS_PAGE, r"stored\.key|\.key \}\}")

    def test_menu_entries_disappear_with_the_page(self):
        for entry in (ask.entry("  "), ask.menu("  ", ' class="x"')):
            self.assertEqual(len(re.findall(r"\{% if ", entry)), entry.count("{% endif %}"))
            self.assertIn(" as vulnagent_ask", entry)


class ScriptTest(unittest.TestCase):
    def test_scripts_are_correct_shell_and_can_be_run(self):
        for path in (os.path.join(SERVER, "ask.sh"), os.path.join(DOJO, "ask-gateway", "gateway.sh")):
            self.assertEqual(subprocess.run(["bash", "-n", path], check=False).returncode, 0)
            self.assertTrue(os.access(path, os.X_OK))
            self.assertIn("--", subprocess.run([path, "--help"], capture_output=True, text=True, check=True).stdout)

    def test_setup_installs_both_files(self):
        with open(os.path.join(SERVER, "setup.sh"), encoding="utf-8") as f:
            self.assertIn("chmod 644 extra_settings/vulnagent_ask.py extra_settings/vulnagent_lookups.py", f.read())

    def test_gateway_keeps_no_texts_and_no_model_keys(self):
        with open(os.path.join(DOJO, "ask-gateway", "customers.bicep"), encoding="utf-8") as f:
            self.assertIn("payloadCapture: false", f.read())
        with open(os.path.join(DOJO, "ask-gateway", "main.bicep"), encoding="utf-8") as f:
            self.assertIn("disableLocalAuth: true", f.read())


AZ = r'''#!/usr/bin/env python3
"""Stands in for the Azure CLI: keeps the keys and the alias as files."""
import json, os, sys
args, state = sys.argv[1:], os.environ["STATE"]
def option(name): return args[args.index(name) + 1]
def path(name): return os.path.join(state, name)
def read(name):
    if not os.path.exists(path(name)): sys.exit("ERROR: Not Found")
    with open(path(name)) as f: print(f.read())
with open(path("log"), "a") as f: f.write(" ".join(args) + "\n")
if args[:2] == ["account", "show"]: print("sub")
elif args[:2] == ["group", "exists"]: print("true")
elif args[:2] == ["aigateway", "show"]: print("gw.example")
elif args[:3] == ["aigateway", "api-key", "create"]:
    with open(path("key-" + option("--name")), "w") as f: f.write("secret%d" % os.getpid())
elif args[:3] == ["aigateway", "api-key", "list-secrets"]: read("key-" + option("--name"))
elif args[:3] == ["aigateway", "model-provider", "create"]:
    with open(path("models"), "w") as f: json.dump({"value": [{"name": "m-1", "properties": {"deployment": {"modelName": "claude-sonnet-5-6"}}}]}, f)
elif args[:2] == ["deployment", "group"] and "ask-vulnagent-customers" in args:
    customers = json.loads(next(a for a in args if a.startswith("customers="))[10:])
    with open(path("alias-ask-vulnagent"), "w") as f: json.dump({"properties": {"policies": [{"type": "costLimit", "overrides": [
        {"amount": c["monthlyUsd"], "apiKeyResourceId": "/x/apiKeys/" + c["name"]} for c in customers]}, {"type": "requestRateLimit"}]}}, f)
elif args[0] == "rest":
    url = option("--url").split("?")[0]
    if os.path.exists(path("broken")): sys.exit("ERROR: Forbidden")
    if "/apiKeys/" in url and option("--method") == "delete": os.remove(path("key-" + url.split("/")[-1]))
    elif "/apiKeys/" in url: read("key-" + url.split("/")[-1])
    else: read("alias-" + url.split("/")[-1] if "/aliases/" in url else "models")
'''
CURL = '#!/bin/sh\ncat > "$STATE/header"\necho "$*" >> "$STATE/log"\nprintf "{}\\n200"\n'


@unittest.skipUnless(all(any(os.access(os.path.join(d, tool), os.X_OK) for d in os.get_exec_path()) for tool in ("jq", "bash")), "needs jq")
class GatewayTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = folder.name
        for name, text in (("az", AZ), ("curl", CURL)):
            with open(os.path.join(self.dir, name), "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(f.name, 0o755)
        with open(os.path.join(DOJO, "ask-gateway", "gateway.sh"), encoding="utf-8") as f, \
                open(os.path.join(self.dir, "gateway.sh"), "w", encoding="utf-8") as copy:
            copy.write(f.read())

    def run_it(self, *args, code=0):
        done = subprocess.run(["bash", os.path.join(self.dir, "gateway.sh"), *args], capture_output=True, text=True, check=False,
                              env={**os.environ, "PATH": self.dir + os.pathsep + os.environ["PATH"], "STATE": self.dir, "WAIT": "0"})
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        return done.stdout + done.stderr

    def key(self, name):
        with open(os.path.join(self.dir, "keys", name + ".key"), encoding="utf-8") as f:
            return f.read().strip()

    def test_customers_from_the_first_to_the_last(self):
        self.assertIn("setup first", self.run_it("list", code=1))
        self.assertIn("--country", self.run_it("setup", "--name", "vulnagent-ai", "--organization", "A B", "--country", "Greece", code=1))
        self.run_it("setup", "--name", "vulnagent-ai", "--organization", "A B", "--country", "GR")
        out = self.run_it("customer", "customer-a", "50") + self.run_it("customer", "customer-b", "20") + self.run_it("customer", "customer-a", "80")
        self.assertIn("--url https://gw.example/default/models/anthropic/v1/messages --key-file customer-a.key", out)
        self.assertEqual(self.run_it("list"), "customer-a\t80 US dollars each month\ncustomer-b\t20 US dollars each month\n")
        old, other = self.key("customer-a"), self.key("customer-b")
        out += self.run_it("newkey", "customer-a")
        self.assertNotEqual(self.key("customer-a"), old)
        self.assertEqual(self.key("customer-b"), other)
        self.assertEqual(os.stat(os.path.join(self.dir, "keys", "customer-a.key")).st_mode & 0o777, 0o600)
        with open(os.path.join(self.dir, "log"), encoding="utf-8") as f:
            self.assertNotRegex(out + f.read(), r"secret\d")  # neither on the screen nor on a command line
        self.run_it("remove", "customer-a")
        self.assertEqual(self.run_it("list"), "customer-b\t20 US dollars each month\n")
        self.assertFalse(os.path.exists(os.path.join(self.dir, "key-customer-a")))
        self.run_it("setup", "--capacity", "300")
        self.assertEqual(self.run_it("list"), "customer-b\t20 US dollars each month\n")

    def test_a_gateway_with_the_former_name_keeps_its_customers(self):
        self.run_it("setup", "--name", "vulnagent-ai", "--organization", "A B", "--country", "GR")
        self.run_it("customer", "customer-a", "50")
        os.rename(os.path.join(self.dir, "alias-ask-vulnagent"), os.path.join(self.dir, "alias-ask-veltrix"))
        self.assertEqual(self.run_it("list"), "customer-a\t50 US dollars each month\n")
        self.run_it("setup")
        self.assertTrue(os.path.exists(os.path.join(self.dir, "alias-ask-vulnagent")))
        self.assertEqual(self.run_it("list"), "customer-a\t50 US dollars each month\n")

    def test_an_error_never_removes_the_budgets(self):
        self.run_it("setup", "--name", "vulnagent-ai", "--organization", "A B", "--country", "GR")
        self.run_it("customer", "customer-a", "50")
        with open(os.path.join(self.dir, "broken"), "w", encoding="utf-8"):
            pass
        for command in (("customer", "customer-b", "5"), ("remove", "customer-a"), ("newkey", "customer-a"), ("setup",)):
            with self.subTest(command=command):
                self.run_it(*command, code=1)
        os.remove(os.path.join(self.dir, "broken"))
        self.assertEqual(self.run_it("list"), "customer-a\t50 US dollars each month\n")
        for command in (("customer", "A b", "5"), ("customer", "abc", "5.5"), ("customer", "abc", "0"), ("newkey", "nobody")):
            self.run_it(*command, code=1)


if __name__ == "__main__":
    unittest.main()

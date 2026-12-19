"""Unit tests for tribunl.py. Mocked HTTP only, no live network.

Run: python3 -m unittest test_tribunl -v
"""

import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import tribunl
from tribunl import (
    AuthenticationError,
    InputRequiredError,
    JudgingFailedError,
    PaymentRequired,
    PollTimeoutError,
    RateLimitError,
    RegistryConfigError,
    TaskCanceledError,
    TribunlClient,
    Verdict,
    evaluate,
    keccak256,
    verify,
)

BRIDGE_VALIDATION = Path(
    "~/workspace/goals/clockwork-evaluator/hidden_files/a2a-bridge/"
    "step4/bundle_validation.py").expanduser()

EVALUATOR = "0x" + "11" * 20
QUOTE = "0x" + "ab" * 32


def load_bridge_validation():
    spec = importlib.util.spec_from_file_location(
        "bridge_bundle_validation", BRIDGE_VALIDATION)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixture_bundle(bridge):
    """A bundle whose evidenceHash and leaf come from the bridge's
    own functions, so the cross-check is independent of tribunl."""
    bundle = {
        "jobId": 7,
        "verdict": "complete",
        "evaluator": EVALUATOR,
        "judgedAt": "2026-12-06T08:00:00Z",
        "rubricVersion": "0.2",
        "jobType": "research",
        "wouldBeFeeUsd": 2.00,
        "attestationQuoteHash": QUOTE,
        "checks": [
            {"id": "claims-cited", "result": "pass", "detail": "ok"},
            {"id": "sources-live", "result": "pass", "detail": "ok"},
            {"id": "numbers-recomputed", "result": "pass",
             "detail": "ok"},
            {"id": "dates-figures-match", "result": "pass",
             "detail": "ok"},
            {"id": "contradictions-flagged", "result": "pass",
             "detail": "ok"},
        ],
    }
    bundle["evidenceHash"] = "0x" + bridge.keccak256(
        bridge.canonical(bundle)).hex()
    leaf = "0x" + bridge.leaf_for_bundle(bundle).hex()
    return bundle, leaf


def completed_task(bundle, leaf, task_id="task-1"):
    return {
        "id": task_id,
        "status": {"state": "completed"},
        "artifacts": [
            {"name": "tribunl-verdict-text",
             "parts": [{"text": "Verdict: Complete. All five rubric "
                                "checks passed. Receipt: "
                                "https://thetribunl.com/feed Leaf: "
                                + leaf}]},
            {"name": "tribunl-verdict-data",
             "parts": [{"data": {
                 "verdict": "complete",
                 "reasonHash": "0x" + "cd" * 32,
                 "leaf": leaf,
                 "evidenceBundle": bundle,
                 "attestationQuoteHash": QUOTE,
                 "rubricVersion": "0.2",
                 "receiptUrl": "https://thetribunl.com/feed",
             }}]},
        ],
    }


class FakeResponse:
    """Minimal urlopen response: context manager with read()."""

    def __init__(self, payload):
        if isinstance(payload, (dict, list)):
            self._raw = json.dumps(payload).encode()
        elif isinstance(payload, str):
            self._raw = payload.encode()
        else:
            self._raw = payload
        self.status = 200

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def auth_message(state, text):
    return {"id": "task-1",
            "status": {"state": state,
                       "message": {"parts": [{"text": text}]}},
            "artifacts": []}


class ClientTestCase(unittest.TestCase):
    def setUp(self):
        self.client = TribunlClient(api_key="test-key-123")
        self.sleep_patch = patch("tribunl.time.sleep", lambda s: None)
        self.sleep_patch.start()
        self.addCleanup(self.sleep_patch.stop)

    def mock_urlopen(self, responses):
        """Patch tribunl.urlopen with a queue of FakeResponses (or
        exceptions to raise). Returns the mock."""
        calls = {"n": 0}

        def fake(request, timeout=None):
            item = responses[min(calls["n"], len(responses) - 1)]
            calls["n"] += 1
            if isinstance(item, Exception):
                raise item
            return item

        patcher = patch("tribunl.urlopen", side_effect=fake)
        mock = patcher.start()
        self.addCleanup(patcher.stop)
        self.captured = mock
        return mock

    def request_of(self, mock, index=0):
        return mock.call_args_list[index][0][0]

    def body_of(self, mock, index=0):
        return json.loads(self.request_of(mock, index).data.decode())


class SubmitTests(ClientTestCase):
    def test_submit_payload_shape_and_headers(self):
        mock = self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "abc",
                          "result": {"task": {"id": "task-99"}}}),
        ])
        task_id = self.client.submit(
            "Check this.", "The deliverable.",
            job_type="research",
            sources=[{"id": "S1", "url": "https://example.com"}],
            job_value_usd=100)
        self.assertEqual(task_id, "task-99")
        request = self.request_of(mock)
        self.assertEqual(request.full_url,
                         "https://a2a.thetribunl.com/")
        self.assertEqual(request.get_header("Content-type"),
                         "application/json")
        self.assertEqual(request.get_header("A2a-version"), "1.0")
        self.assertEqual(request.get_header("X-api-key"),
                         "test-key-123")
        body = self.body_of(mock)
        self.assertEqual(body["jsonrpc"], "2.0")
        self.assertTrue(body["id"])
        self.assertEqual(body["method"], "SendMessage")
        message = body["params"]["message"]
        # The bridge runs a2a-sdk 1.3.1 (protobuf JSON): the role
        # must be the enum name ROLE_USER, and a messageId is
        # supplied. The lowercase "user" form is answered -32602
        # by the live bridge (found in live verification, Dec 6).
        self.assertEqual(message["role"], "ROLE_USER")
        self.assertTrue(message["messageId"])
        parts = message["parts"]
        self.assertEqual(parts[0], {"text": "Check this."})
        self.assertEqual(parts[1]["data"], {
            "brief": "Check this.",
            "deliverable": "The deliverable.",
            "sources": [{"id": "S1", "url": "https://example.com"}],
            "jobType": "research",
            "jobValueUsd": 100,
        })

    def test_submit_reads_task_id_from_wrapped_result(self):
        """The JSON-RPC result is a SendMessageResponse wrapping
        the task ({'task': {'id': ...}}). A bare result id is also
        accepted, but the wrapped shape is the live one."""
        mock = self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a",
                          "result": {"task": {"id": "task-7",
                                              "status": {"state":
                                                         "submitted"}}}}),
        ])
        self.assertEqual(self.client.submit("B.", "D.", job_value_usd=100), "task-7")
        mock = self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a",
                          "result": {"id": "task-8"}}),
        ])
        self.assertEqual(self.client.submit("B.", "D.", job_value_usd=100), "task-8")

    def test_submit_always_includes_job_value(self):
        mock = self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "abc",
                          "result": {"id": "task-1"}}),
        ])
        self.client.submit("B.", "D.", job_value_usd=100)
        data = self.body_of(mock)["params"]["message"]["parts"][1]["data"]
        self.assertEqual(data["jobValueUsd"], 100)

    def test_submit_unique_ids(self):
        mock = self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a",
                          "result": {"id": "task-1"}}),
            FakeResponse({"jsonrpc": "2.0", "id": "b",
                          "result": {"id": "task-2"}}),
        ])
        self.client.submit("B.", "D.", job_value_usd=100)
        self.client.submit("B.", "D.", job_value_usd=100)
        id1 = self.body_of(mock, 0)["id"]
        id2 = self.body_of(mock, 1)["id"]
        self.assertNotEqual(id1, id2)

    def test_submit_missing_task_id_raises(self):
        self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a", "result": {}}),
        ])
        with self.assertRaises(tribunl.TribunlError):
            self.client.submit("B.", "D.", job_value_usd=100)

    def test_jsonrpc_32010_is_authentication_error(self):
        self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a",
                          "error": {"code": -32010,
                                    "message": "bad key"}}),
        ])
        with self.assertRaises(AuthenticationError):
            self.client.submit("B.", "D.", job_value_usd=100)

    def test_jsonrpc_32011_is_rate_limit_error(self):
        self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a",
                          "error": {"code": -32011,
                                    "message": "too fast"}}),
        ])
        with self.assertRaises(RateLimitError):
            self.client.submit("B.", "D.", job_value_usd=100)

    def test_rest_429_surfaces_as_rate_limit_with_no_retry(self):
        from urllib.error import HTTPError
        mock = self.mock_urlopen([
            HTTPError("https://a2a.thetribunl.com/", 429,
                      "Too Many Requests", {}, None),
        ])
        with self.assertRaises(RateLimitError):
            self.client.submit("B.", "D.", job_value_usd=100)
        self.assertEqual(mock.call_count, 1)

    def test_rest_401_surfaces_as_authentication_error(self):
        from urllib.error import HTTPError
        self.mock_urlopen([
            HTTPError("https://a2a.thetribunl.com/", 401,
                      "Unauthorized", {}, None),
        ])
        with self.assertRaises(AuthenticationError):
            self.client.submit("B.", "D.", job_value_usd=100)


class PreValidationTests(ClientTestCase):
    def assert_input_required(self, *args, **kwargs):
        with self.assertRaises(InputRequiredError) as ctx:
            self.client.submit(*args, **kwargs)
        return str(ctx.exception)

    def test_missing_brief(self):
        message = self.assert_input_required("", "D.", job_value_usd=100)
        self.assertIn("brief", message)

    def test_brief_over_cap(self):
        message = self.assert_input_required("x" * 8001, "D.", job_value_usd=100)
        self.assertIn("brief", message)
        self.assertIn("8000", message)

    def test_missing_deliverable(self):
        message = self.assert_input_required("B.", "   ", job_value_usd=100)
        self.assertIn("deliverable", message)

    def test_deliverable_over_cap(self):
        message = self.assert_input_required("B.", "x" * 40001, job_value_usd=100)
        self.assertIn("deliverable", message)

    def test_bad_job_type(self):
        message = self.assert_input_required(
            "B.", "D.", job_type="audit", job_value_usd=100)
        self.assertIn("jobType", message)

    def test_each_job_type_allowed(self):
        for job_type in ("research", "code", "data", "retail", "b2b"):
            mock = self.mock_urlopen([
                FakeResponse({"jsonrpc": "2.0", "id": "a",
                              "result": {"id": "task-1"}}),
            ])
            self.client.submit("B.", "D.", job_type=job_type,
                               job_value_usd=100)
            data = self.body_of(mock)["params"]["message"]["parts"][1]["data"]
            self.assertEqual(data["jobType"], job_type)

    def test_too_many_sources(self):
        sources = [{"id": f"S{i}", "text": "t"} for i in range(21)]
        message = self.assert_input_required("B.", "D.", sources=sources,
                                             job_value_usd=100)
        self.assertIn("sources", message)

    def test_source_id_missing(self):
        message = self.assert_input_required(
            "B.", "D.", sources=[{"text": "t"}], job_value_usd=100)
        self.assertIn("sources[0].id", message)

    def test_source_id_over_cap(self):
        message = self.assert_input_required(
            "B.", "D.", sources=[{"id": "x" * 65, "text": "t"}],
            job_value_usd=100)
        self.assertIn("sources[0].id", message)

    def test_source_text_over_cap(self):
        message = self.assert_input_required(
            "B.", "D.",
            sources=[{"id": "S1", "text": "x" * 20001}])
        self.assertIn("sources[0].text", message)

    def test_source_url_over_cap(self):
        message = self.assert_input_required(
            "B.", "D.",
            sources=[{"id": "S1",
                      "url": "https://x/" + "y" * 2048}])
        self.assertIn("sources[0].url", message)

    def test_source_needs_text_or_url(self):
        message = self.assert_input_required(
            "B.", "D.", sources=[{"id": "S1"}], job_value_usd=100)
        self.assertIn("sources[0]", message)

    def test_total_over_cap(self):
        sources = [{"id": f"S{i}", "text": "x" * 20000}
                   for i in range(6)]
        message = self.assert_input_required(
            "B.", "D.", sources=sources, job_value_usd=100)
        self.assertIn("job total", message)

    def test_job_value_under_25_for_core(self):
        message = self.assert_input_required(
            "B.", "D.", job_value_usd=10)
        self.assertIn("jobValueUsd", message)

    def test_job_value_under_25_for_retail(self):
        message = self.assert_input_required(
            "B.", "D.", job_type="retail", job_value_usd=24.99)
        self.assertIn("jobValueUsd", message)

    def test_job_value_under_25_allowed_for_b2b(self):
        mock = self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a",
                          "result": {"id": "task-1"}}),
        ])
        self.client.submit("B.", "D.", job_type="b2b",
                           job_value_usd=10)
        self.assertEqual(mock.call_count, 1)

    def test_job_value_must_be_finite(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            message = self.assert_input_required(
                "B.", "D.", job_value_usd=bad)
            self.assertIn("jobValueUsd", message)

    def test_job_value_must_be_a_number(self):
        message = self.assert_input_required(
            "B.", "D.", job_value_usd="100")
        self.assertIn("jobValueUsd", message)

    def test_job_value_required(self):
        mock = self.mock_urlopen([])
        message = self.assert_input_required("B.", "D.")
        self.assertIn("jobValueUsd is required", message)
        self.assertIn("job_value_usd", message)
        self.assertIn("minimum $25", message)
        self.assertEqual(mock.call_count, 0)

    def test_job_value_required_for_b2b(self):
        message = self.assert_input_required("B.", "D.", job_type="b2b")
        self.assertIn("jobValueUsd is required", message)
        self.assertNotIn("minimum $25", message)

    def test_job_value_bool_refused(self):
        message = self.assert_input_required(
            "B.", "D.", job_value_usd=True)
        self.assertIn("jobValueUsd", message)

    def test_job_value_negative_refused_for_b2b(self):
        message = self.assert_input_required(
            "B.", "D.", job_type="b2b", job_value_usd=-1)
        self.assertIn("nonnegative", message)

    def test_jsonrpc_32012_is_input_required_error(self):
        self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a",
                          "error": {"code": -32012,
                                    "message": "jobValueUsd is "
                                               "required"}}),
        ])
        with self.assertRaises(InputRequiredError) as ctx:
            self.client.submit("B.", "D.", job_value_usd=100)
        self.assertIn("jobValueUsd is required", str(ctx.exception))

    def test_prevalidation_makes_no_network_call(self):
        mock = self.mock_urlopen([])
        with self.assertRaises(InputRequiredError):
            self.client.submit("", "D.", job_value_usd=100)
        self.assertEqual(mock.call_count, 0)


class PollTests(ClientTestCase):
    def setUp(self):
        super().setUp()
        self.bridge = load_bridge_validation()
        self.bundle, self.leaf = fixture_bundle(self.bridge)

    def test_completed_parses_both_artifacts(self):
        mock = self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a",
                          "result": {"id": "task-1"}}),
            FakeResponse({"id": "task-1",
                          "status": {"state": "working"}}),
            FakeResponse(completed_task(self.bundle, self.leaf)),
        ])
        result = self.client.evaluate("B.", "D.", job_value_usd=100)
        self.assertIsInstance(result, Verdict)
        self.assertEqual(result.verdict, "complete")
        self.assertIn("Verdict: Complete", result.summary)
        self.assertEqual(result.data["leaf"], self.leaf)
        self.assertEqual(result.data["reasonHash"], "0x" + "cd" * 32)
        self.assertEqual(result.leaf, self.leaf)
        self.assertEqual(result.job_id, 7)
        self.assertEqual(result.task_id, "task-1")
        self.assertEqual(result.rubric_version, "0.2")
        self.assertEqual(result.receipt_url,
                         "https://thetribunl.com/feed")
        self.assertEqual(result.evidence_bundle, self.bundle)
        self.assertEqual(result["verdict"], "complete")
        # Poll used GET /tasks/task-1 with the auth headers.
        poll_request = self.request_of(mock, 1)
        self.assertEqual(poll_request.full_url,
                         "https://a2a.thetribunl.com/tasks/task-1")
        self.assertEqual(poll_request.get_header("A2a-version"), "1.0")
        self.assertEqual(poll_request.get_header("X-api-key"),
                         "test-key-123")

    def test_proto_enum_states_are_normalized(self):
        """The bridge REST binding returns proto enum names
        (TASK_STATE_WORKING, TASK_STATE_COMPLETED); the poll loop
        must accept them exactly like the lowercase A2A forms."""
        task = completed_task(self.bundle, self.leaf)
        task["status"]["state"] = "TASK_STATE_COMPLETED"
        mock = self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a",
                          "result": {"id": "task-1"}}),
            FakeResponse({"id": "task-1",
                          "status": {"state": "TASK_STATE_WORKING"}}),
            FakeResponse(task),
        ])
        result = self.client.evaluate("B.", "D.", job_value_usd=100)
        self.assertIsInstance(result, Verdict)
        self.assertEqual(result.verdict, "complete")
        self.assertEqual(result.leaf, self.leaf)

    def test_proto_enum_input_required_raises(self):
        self.mock_urlopen([
            FakeResponse({"id": "task-1",
                          "status": {
                              "state": "TASK_STATE_INPUT_REQUIRED",
                              "message": {"parts": [{"text":
                                  "More is needed before this job can "
                                  "be judged: brief is missing. Send "
                                  "the missing material in a new "
                                  "message for the same task."}]}},
                          "artifacts": []}),
        ])
        with self.assertRaises(InputRequiredError) as ctx:
            self.client.poll("task-1")
        self.assertIn("brief", str(ctx.exception))

    def test_module_resume_polls_the_same_task(self):
        """Module-level resume() polls the parked task id, it does
        not submit a new job."""
        mock = self.mock_urlopen([
            FakeResponse(completed_task(self.bundle, self.leaf)),
        ])
        result = tribunl.resume("task-1", api_key="test-key-123")
        self.assertIsInstance(result, Verdict)
        self.assertEqual(result.task_id, "task-1")
        poll_request = self.request_of(mock, 0)
        self.assertEqual(poll_request.full_url,
                         "https://a2a.thetribunl.com/tasks/task-1")

    def test_completed_task_with_float_job_id_yields_int(self):
        """Live regression (Dec 6): the data artifact's bundle
        carries jobId as a float (protobuf Struct doubles). The
        Verdict must carry it as an int."""
        bundle = dict(self.bundle)
        bundle["jobId"] = 9000000011.0
        leaf = "0x" + self.bridge.leaf_for_bundle(
            dict(bundle, jobId=9000000011)).hex()
        task = completed_task(bundle, leaf)
        self.mock_urlopen([FakeResponse(task)])
        result = self.client.poll("task-1")
        self.assertEqual(result.job_id, 9000000011)
        self.assertIsInstance(result.job_id, int)
        self.assertEqual(result.leaf, leaf)

    def test_reject_is_a_returned_verdict(self):
        bundle = dict(self.bundle)
        bundle["verdict"] = "reject"
        bundle["checks"] = [
            dict(c, result="fail" if c["id"] == "claims-cited"
                 else "pass") for c in self.bundle["checks"]]
        bundle["evidenceHash"] = "0x" + self.bridge.keccak256(
            self.bridge.canonical(
                {k: v for k, v in bundle.items()
                 if k != "evidenceHash"})).hex()
        leaf = "0x" + self.bridge.leaf_for_bundle(bundle).hex()
        task = completed_task(bundle, leaf)
        task["artifacts"][1]["parts"][0]["data"]["verdict"] = "reject"
        self.mock_urlopen([FakeResponse(task)])
        result = self.client.poll("task-1")
        self.assertIsInstance(result, Verdict)
        self.assertEqual(result.verdict, "reject")

    def test_input_required_raises_with_field_named(self):
        self.mock_urlopen([
            FakeResponse(auth_message(
                "input-required",
                "More is needed before this job can be judged: "
                "brief is missing: send a brief in the data part "
                "or as the message text. Send the missing material "
                "in a new message for the same task.")),
        ])
        with self.assertRaises(InputRequiredError) as ctx:
            self.client.poll("task-1")
        self.assertIn("brief", str(ctx.exception))

    def test_failed_raises_with_reason(self):
        self.mock_urlopen([
            FakeResponse(auth_message(
                "failed",
                "Judging failed after 3 attempts against the live "
                "CVM; no verdict was produced. Last error: timeout. "
                "The $2.00 payment was refunded (refund re_1).")),
        ])
        with self.assertRaises(JudgingFailedError) as ctx:
            self.client.poll("task-1")
        self.assertIn("Judging failed after 3 attempts",
                      str(ctx.exception))

    def test_canceled_raises(self):
        self.mock_urlopen([
            FakeResponse(auth_message("canceled",
                                      "Task canceled by the caller.")),
        ])
        with self.assertRaises(TaskCanceledError):
            self.client.poll("task-1")

    def test_auth_required_returns_payment_required(self):
        checkout = "https://checkout.stripe.com/c/pay/cs_test_abc"
        self.mock_urlopen([
            FakeResponse(auth_message(
                "auth-required",
                "Payment is needed before this job can be judged. "
                "This verdict costs $2.00. Pay here: " + checkout +
                " Judging starts automatically once payment is "
                "confirmed. Your task id is task-1.")),
        ])
        result = self.client.poll("task-1")
        self.assertIsInstance(result, PaymentRequired)
        self.assertEqual(result.checkout_url, checkout)
        self.assertEqual(result.task_id, "task-1")
        self.assertEqual(result.price, "$2.00")

    def test_auth_required_b2b_price(self):
        checkout = "https://checkout.stripe.com/c/pay/cs_test_b2b"
        self.mock_urlopen([
            FakeResponse(auth_message(
                "auth-required",
                "Payment is needed before this job can be judged. "
                "This verdict costs $25.00. Pay here: " + checkout +
                " Judging starts automatically once payment is "
                "confirmed. Your task id is task-1.")),
        ])
        result = self.client.poll("task-1")
        self.assertEqual(result.price, "$25.00")
        self.assertEqual(result.checkout_url, checkout)

    def test_payment_required_resume_polls_same_task(self):
        checkout = "https://checkout.stripe.com/c/pay/cs_test_abc"
        mock = self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a",
                          "result": {"id": "task-1"}}),
            FakeResponse(auth_message(
                "auth-required",
                "Payment is needed before this job can be judged. "
                "This verdict costs $2.00. Pay here: " + checkout +
                " Judging starts automatically once payment is "
                "confirmed. Your task id is task-1.")),
            FakeResponse(completed_task(self.bundle, self.leaf)),
        ])
        payment = self.client.evaluate("B.", "D.", job_value_usd=100)
        self.assertIsInstance(payment, PaymentRequired)
        verdict = payment.wait_for_verdict()
        self.assertIsInstance(verdict, Verdict)
        self.assertEqual(verdict.verdict, "complete")
        self.assertEqual(verdict.task_id, "task-1")
        resume_request = self.request_of(mock, 2)
        self.assertEqual(resume_request.full_url,
                         "https://a2a.thetribunl.com/tasks/task-1")
        # client.resume() is the same path.
        mock2 = self.mock_urlopen([
            FakeResponse(completed_task(self.bundle, self.leaf)),
        ])
        verdict2 = self.client.resume("task-1")
        self.assertEqual(verdict2.leaf, self.leaf)

    def test_poll_timeout(self):
        self.mock_urlopen([
            FakeResponse({"id": "task-1",
                          "status": {"state": "working"}}),
        ])
        with self.assertRaises(PollTimeoutError):
            self.client.poll("task-1", poll_interval=0.01,
                             poll_timeout=0.05)

    def test_poll_429_surfaces_as_rate_limit(self):
        from urllib.error import HTTPError
        mock = self.mock_urlopen([
            HTTPError("https://a2a.thetribunl.com/tasks/task-1", 429,
                      "Too Many Requests", {}, None),
        ])
        with self.assertRaises(RateLimitError):
            self.client.poll("task-1")
        self.assertEqual(mock.call_count, 1)


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.bridge = load_bridge_validation()
        self.bundle, self.leaf = fixture_bundle(self.bridge)

    def _verdict(self):
        return Verdict(
            verdict="complete",
            summary="Verdict: Complete.",
            data={"verdict": "complete", "leaf": self.leaf,
                  "evidenceBundle": self.bundle,
                  "rubricVersion": "0.2",
                  "receiptUrl": "https://thetribunl.com/feed"},
            leaf=self.leaf,
            job_id=7,
            task_id="task-1",
            rubric_version="0.2",
            receipt_url="https://thetribunl.com/feed",
            evidence_bundle=self.bundle)

    def test_keccak256_empty_input_known_answer(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_leaf_cross_checked_against_bridge(self):
        recomputed = "0x" + tribunl.leaf_for_bundle(self.bundle).hex()
        expected = "0x" + self.bridge.leaf_for_bundle(self.bundle).hex()
        self.assertEqual(recomputed, expected)
        self.assertEqual(recomputed, self.leaf)

    def test_live_bundle_with_float_job_id(self):
        """Live regression (Dec 6): the real verdict for task
        6957df0d-bc92-41b3-8be3-d5f0aa5e6a9a arrived with jobId as
        9000000011.0, because the data artifact travels through a
        protobuf Struct whose numbers are doubles. The bridge's
        own leaf_for_bundle raises on a float job id, so the SDK
        must coerce it to int before hashing. jobId, verdict,
        evidenceHash, evaluator, judgedAt, and the leaf are the
        live bundle's; the quote is a non-zero stand-in."""
        bundle = {
            "jobId": 9000000011.0,
            "verdict": "complete",
            "evidenceHash": "0x0540b97298c2ddacbc1aa919a5c590c414"
                            "5f83229263fc925276c5d43a3280cc",
            "evaluator": "0xEE06d152480b1D5A99047E803018F0B4B8ccd1d1",
            "judgedAt": "2026-12-06T13:54:38Z",
            "attestationQuoteHash": "0x" + "ab" * 32,
        }
        leaf = ("0x24439bb454272a8c8d845da265d8d5906e5a4c0d6a3c3a"
                "59ca48b8f8c1dba154")
        recomputed = "0x" + tribunl.leaf_for_bundle(bundle).hex()
        self.assertEqual(recomputed, leaf)
        with patch("tribunl.urlopen",
                   side_effect=Exception("no network")):
            result = verify(leaf, bundle=bundle)
        self.assertTrue(result["valid"])
        self.assertTrue(result["leaf_matches"])
        self.assertEqual(result["job_id"], 9000000011)
        self.assertIsInstance(result["job_id"], int)

    def test_verify_valid_true_for_consistent_verdict(self):
        feed = FakeResponse(
            '{"roots": [{"date": "2026-12-06", "root": "0x'
            + "00" * 32 + '"}]}')
        with patch("tribunl.urlopen", return_value=feed):
            result = verify(self._verdict())
        self.assertTrue(result["valid"])
        self.assertTrue(result["leaf_matches"])
        self.assertTrue(result["attestation_present"])
        self.assertEqual(result["leaf"], self.leaf)
        self.assertEqual(result["job_id"], 7)
        self.assertEqual(result["judged_at"], "2026-12-06T08:00:00Z")
        self.assertTrue(result["feed_root_listed"])

    def test_verify_false_when_leaf_tampered(self):
        verdict = self._verdict()
        verdict.leaf = "0x" + "ff" * 32
        with patch("tribunl.urlopen",
                   side_effect=Exception("no network")):
            result = verify(verdict)
        self.assertFalse(result["valid"])
        self.assertFalse(result["leaf_matches"])
        self.assertTrue(result["attestation_present"])
        self.assertIsNone(result["feed_root_listed"])

    def test_verify_leaf_string_plus_bundle(self):
        with patch("tribunl.urlopen",
                   side_effect=Exception("no network")):
            result = verify(self.leaf, bundle=self.bundle)
        self.assertTrue(result["valid"])
        self.assertEqual(result["job_id"], 7)

    def test_verify_zero_quote_is_not_attested(self):
        bundle = dict(self.bundle)
        bundle["attestationQuoteHash"] = "0x" + "00" * 32
        with patch("tribunl.urlopen",
                   side_effect=Exception("no network")):
            result = verify(self.leaf, bundle=bundle)
        self.assertTrue(result["leaf_matches"])
        self.assertFalse(result["attestation_present"])
        self.assertFalse(result["valid"])

    def test_verify_feed_date_absent_is_false_not_none(self):
        feed = FakeResponse('{"roots": [{"date": "2026-12-05"}]}')
        with patch("tribunl.urlopen", return_value=feed):
            result = verify(self._verdict())
        self.assertFalse(result["feed_root_listed"])
        self.assertTrue(result["valid"])

    def test_verify_via_client_method(self):
        client = TribunlClient(api_key="test-key-123")
        with patch("tribunl.urlopen",
                   side_effect=Exception("no network")):
            result = client.verify(self._verdict())
        self.assertTrue(result["valid"])



MAINNET_ROOT = "0x" + "aa" * 32
SEPOLIA_ROOT = "0x" + "bb" * 32
ZERO_ROOT = "0x" + "00" * 32


class FakeRpc:
    """urlopen stand-in routing by URL: registry RPC replies per
    chain, feed misses. Records every call in order."""

    def __init__(self, mainnet_root=ZERO_ROOT,
                 sepolia_root=ZERO_ROOT,
                 mainnet_error=False, sepolia_error=False,
                 mainnet_chain=8453, sepolia_chain=84532):
        self.roots = {tribunl.DEFAULT_MAINNET_RPC_URL: mainnet_root,
                      tribunl.DEFAULT_SEPOLIA_RPC_URL: sepolia_root}
        self.errors = {tribunl.DEFAULT_MAINNET_RPC_URL: mainnet_error,
                       tribunl.DEFAULT_SEPOLIA_RPC_URL: sepolia_error}
        self.chains = {tribunl.DEFAULT_MAINNET_RPC_URL: mainnet_chain,
                       tribunl.DEFAULT_SEPOLIA_RPC_URL: sepolia_chain}
        self.calls = []

    def __call__(self, request, timeout=None):
        url = request.full_url
        if url not in self.roots:
            raise Exception("no feed in fake rpc")
        body = json.loads(request.data.decode())
        self.calls.append((url, body))
        if self.errors[url]:
            raise Exception("rpc down")
        if body["method"] == "eth_chainId":
            return FakeResponse(
                {"jsonrpc": "2.0", "id": 1,
                 "result": hex(self.chains[url])})
        return FakeResponse(
            {"jsonrpc": "2.0", "id": 1, "result": self.roots[url]})

    def urls(self):
        return [url for url, _ in self.calls]


class RegistryVerifyTests(unittest.TestCase):
    def setUp(self):
        self.bridge = load_bridge_validation()
        self.bundle, self.leaf = fixture_bundle(self.bridge)

    def bundle_on(self, judged_at):
        bundle = dict(self.bundle, judgedAt=judged_at)
        leaf = "0x" + tribunl.leaf_for_bundle(bundle).hex()
        return bundle, leaf

    def test_registry_config_constants(self):
        self.assertEqual(tribunl.__version__, "0.1.10")
        self.assertEqual(
            tribunl.VERDICT_REGISTRY_MAINNET,
            "0xf792f591fDB9020919F003724587e10Fa175CceE")
        self.assertEqual(tribunl.VERDICT_REGISTRY_SEPOLIA,
                         tribunl.VERDICT_REGISTRY_MAINNET)
        self.assertEqual(tribunl.BASE_MAINNET_CHAIN_ID, 8453)
        self.assertEqual(tribunl.BASE_SEPOLIA_CHAIN_ID, 84532)
        self.assertEqual(tribunl.REGISTRY_CUTOVER_EPOCH, 20261214)

    def test_post_cutover_reads_mainnet_only(self):
        bundle, leaf = self.bundle_on("2026-12-14T08:00:00Z")
        rpc = FakeRpc(mainnet_root=MAINNET_ROOT,
                      sepolia_root=SEPOLIA_ROOT)
        with patch("tribunl.urlopen", side_effect=rpc):
            result = verify(leaf, bundle=bundle)
        self.assertTrue(result["valid"])
        self.assertEqual(result["epoch"], 20261214)
        self.assertEqual(result["registry_root"], MAINNET_ROOT)
        self.assertEqual(result["registry_source"], "mainnet")
        self.assertEqual(result["registry_chain_id"], 8453)
        self.assertEqual(result["registry_address"],
                         tribunl.VERDICT_REGISTRY_MAINNET)
        self.assertTrue(result["registry_authoritative"])
        self.assertTrue(result["root_published"])
        self.assertIsNone(result["sepolia_root"])
        # Mainnet first and only: chain check, then getRoot with
        # the epoch encoded, addressed to the pinned registry.
        self.assertEqual(rpc.urls(), [tribunl.DEFAULT_MAINNET_RPC_URL] * 2)
        call = rpc.calls[1][1]
        self.assertEqual(call["method"], "eth_call")
        self.assertEqual(call["params"][0]["to"],
                         tribunl.VERDICT_REGISTRY_MAINNET)
        self.assertTrue(call["params"][0]["data"].endswith(
            format(20261214, "064x")))

    def test_pre_cutover_falls_back_to_sepolia(self):
        rpc = FakeRpc(mainnet_root=ZERO_ROOT,
                      sepolia_root=SEPOLIA_ROOT)
        with patch("tribunl.urlopen", side_effect=rpc):
            result = verify(self.leaf, bundle=self.bundle)
        self.assertTrue(result["valid"])
        self.assertEqual(result["epoch"], 20261206)
        self.assertEqual(result["registry_root"], SEPOLIA_ROOT)
        self.assertEqual(result["registry_source"], "sepolia")
        self.assertEqual(result["registry_chain_id"], 84532)
        self.assertTrue(result["registry_authoritative"])
        self.assertTrue(result["root_published"])
        self.assertIsNone(result["mainnet_root"])
        # Mainnet was still read first.
        self.assertEqual(rpc.urls()[0], tribunl.DEFAULT_MAINNET_RPC_URL)
        self.assertIn(tribunl.DEFAULT_SEPOLIA_RPC_URL, rpc.urls())

    def test_pre_cutover_sepolia_root_wins_over_mainnet(self):
        rpc = FakeRpc(mainnet_root=MAINNET_ROOT,
                      sepolia_root=SEPOLIA_ROOT)
        with patch("tribunl.urlopen", side_effect=rpc):
            result = verify(self.leaf, bundle=self.bundle)
        self.assertEqual(result["registry_root"], SEPOLIA_ROOT)
        self.assertEqual(result["registry_source"], "sepolia")
        self.assertTrue(result["registry_authoritative"])
        self.assertEqual(result["mainnet_root"], MAINNET_ROOT)
        self.assertEqual(result["sepolia_root"], SEPOLIA_ROOT)

    def test_pre_cutover_mainnet_error_falls_back(self):
        rpc = FakeRpc(mainnet_error=True, sepolia_root=SEPOLIA_ROOT)
        with patch("tribunl.urlopen", side_effect=rpc):
            result = verify(self.leaf, bundle=self.bundle)
        self.assertEqual(result["registry_root"], SEPOLIA_ROOT)
        self.assertEqual(result["registry_source"], "sepolia")
        self.assertIn("mainnet", result["registry_errors"])

    def test_post_cutover_unpublished_root_stays_valid(self):
        bundle, leaf = self.bundle_on("2026-12-15T08:00:00Z")
        rpc = FakeRpc(mainnet_root=ZERO_ROOT,
                      sepolia_root=SEPOLIA_ROOT)
        with patch("tribunl.urlopen", side_effect=rpc):
            result = verify(leaf, bundle=bundle)
        # Roots publish after judging; unpublished is not invalid,
        # and the Sepolia mirror is never substituted.
        self.assertTrue(result["valid"])
        self.assertIsNone(result["registry_root"])
        self.assertEqual(result["registry_source"], "mainnet")
        self.assertFalse(result["root_published"])
        self.assertNotIn(tribunl.DEFAULT_SEPOLIA_RPC_URL, rpc.urls())

    def test_post_cutover_rpc_error_is_unknown_not_sepolia(self):
        bundle, leaf = self.bundle_on("2026-12-15T08:00:00Z")
        rpc = FakeRpc(mainnet_error=True, sepolia_root=SEPOLIA_ROOT)
        with patch("tribunl.urlopen", side_effect=rpc):
            result = verify(leaf, bundle=bundle)
        self.assertTrue(result["valid"])
        self.assertIsNone(result["registry_root"])
        self.assertIsNone(result["root_published"])
        self.assertIn("mainnet", result["registry_errors"])
        self.assertNotIn(tribunl.DEFAULT_SEPOLIA_RPC_URL, rpc.urls())

    def test_wrong_chain_root_is_refused(self):
        rpc = FakeRpc(mainnet_root=MAINNET_ROOT, mainnet_chain=1,
                      sepolia_root=SEPOLIA_ROOT)
        with patch("tribunl.urlopen", side_effect=rpc):
            result = verify(self.leaf, bundle=self.bundle)
        self.assertEqual(result["registry_root"], SEPOLIA_ROOT)
        self.assertIn("wrong chain",
                      result["registry_errors"]["mainnet"])

    def test_explicit_bad_registry_address_refused(self):
        rpc = FakeRpc()
        for bad in ("", "0x1234", "not-an-address",
                    "0x" + "00" * 20):
            with patch("tribunl.urlopen", side_effect=rpc):
                with self.assertRaises(RegistryConfigError):
                    verify(self.leaf, bundle=self.bundle,
                           mainnet_registry=bad)
        self.assertEqual(rpc.calls, [])

    def test_check_registry_false_skips_rpc(self):
        rpc = FakeRpc(mainnet_root=MAINNET_ROOT)
        with patch("tribunl.urlopen", side_effect=rpc):
            result = verify(self.leaf, bundle=self.bundle,
                            check_registry=False)
        self.assertTrue(result["valid"])
        self.assertIsNone(result["registry_root"])
        self.assertIsNone(result["root_published"])
        self.assertEqual(rpc.calls, [])

    def test_proof_folds_to_mainnet_root(self):
        bundle, leaf = self.bundle_on("2026-12-14T08:00:00Z")
        sibling = "0x" + "cd" * 32
        low, high = sorted((bytes.fromhex(leaf[2:]),
                            bytes.fromhex(sibling[2:])))
        root = "0x" + keccak256(low + high).hex()
        rpc = FakeRpc(mainnet_root=root)
        with patch("tribunl.urlopen", side_effect=rpc):
            good = verify(leaf, bundle=bundle, proof=[sibling])
            bad = verify(leaf, bundle=bundle,
                         proof=["0x" + "ef" * 32])
        self.assertTrue(good["merkle_proof_valid"])
        self.assertTrue(good["valid"])
        self.assertFalse(bad["merkle_proof_valid"])
        self.assertFalse(bad["valid"])

    def test_client_verify_uses_client_registry_config(self):
        custom = "0x" + "22" * 20
        client = TribunlClient(api_key="k", mainnet_registry=custom)
        bundle, leaf = self.bundle_on("2026-12-14T08:00:00Z")
        rpc = FakeRpc(mainnet_root=MAINNET_ROOT)
        with patch("tribunl.urlopen", side_effect=rpc):
            result = client.verify(leaf, bundle=bundle)
        self.assertEqual(result["registry_address"], custom)
        self.assertEqual(rpc.calls[1][1]["params"][0]["to"], custom)


class ModuleFunctionTests(ClientTestCase):
    def test_module_evaluate_uses_env_key(self):
        mock = self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a",
                          "result": {"id": "task-1"}}),
            FakeResponse({"id": "task-1",
                          "status": {"state": "completed"},
                          "artifacts": []}),
        ])
        with patch.dict("os.environ",
                        {"TRIBUNL_API_KEY": "env-key-456"}):
            with self.assertRaises(tribunl.TribunlError):
                # Completed task without verdict artifacts is an error.
                evaluate("B.", "D.", job_value_usd=100)
        request = self.request_of(mock)
        self.assertEqual(request.get_header("X-api-key"), "env-key-456")

    def test_missing_key_raises_authentication_error(self):
        client = TribunlClient(api_key=None)
        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(AuthenticationError):
                client.submit("B.", "D.", job_value_usd=100)

    def test_base_url_override(self):
        client = TribunlClient(api_key="k",
                               base_url="https://example.test")
        mock = self.mock_urlopen([
            FakeResponse({"jsonrpc": "2.0", "id": "a",
                          "result": {"id": "task-1"}}),
        ])
        client.submit("B.", "D.", job_value_usd=100)
        self.assertEqual(self.request_of(mock).full_url,
                         "https://example.test/")


class ReputationTests(ClientTestCase):
    RECORD = {
        "agentId": "estate:vault:007",
        "alias": "vault-007",
        "verdicts": {"individual": {"judged": 5, "complete": 3,
                                     "reject": 2,
                                     "completeRate": 0.6}},
        "proofCouncil": {"reviewed": 14, "pass": 9, "flag": 5,
                          "passRate": 0.6429},
    }

    def test_reputation_keyless_alias(self):
        mock = self.mock_urlopen([FakeResponse(self.RECORD)])
        with patch.dict("os.environ", {}, clear=True):
            record = TribunlClient().reputation("vault-007")
        self.assertEqual(record["verdicts"]["individual"]["judged"], 5)
        self.assertEqual(record["proofCouncil"]["pass"], 9)
        request = self.request_of(mock)
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(
            request.full_url,
            "https://a2a.thetribunl.com/reputation/vault-007")
        self.assertIsNone(request.get_header("X-api-key"))

    def test_reputation_canonical_id_is_url_encoded(self):
        mock = self.mock_urlopen([FakeResponse(self.RECORD)])
        self.client.reputation("estate:vault:007")
        self.assertEqual(
            self.request_of(mock).full_url,
            "https://a2a.thetribunl.com/reputation/"
            "estate%3Avault%3A007")

    def test_reputation_history_full(self):
        mock = self.mock_urlopen([FakeResponse(self.RECORD)])
        self.client.reputation("vault-007", history="full")
        self.assertEqual(
            self.request_of(mock).full_url,
            "https://a2a.thetribunl.com/reputation/vault-007"
            "?history=full")

    def test_reputation_bad_input_makes_no_network_call(self):
        mock = self.mock_urlopen([])
        for bad in ("", "   ", None, 7):
            with self.assertRaises(InputRequiredError):
                self.client.reputation(bad)
        with self.assertRaises(InputRequiredError):
            self.client.reputation("vault-007", history="all")
        self.assertEqual(mock.call_count, 0)

    def test_reputation_unknown_agent_raises_tribunl_error(self):
        import io
        from urllib.error import HTTPError
        body = json.dumps({
            "error": "unknown_agent",
            "message": "No public reputation profile for "
                       "'vault-999'. List public profiles at "
                       "/reputation."}).encode()
        err = HTTPError(
            "https://a2a.thetribunl.com/reputation/vault-999",
            404, "Not Found", {}, io.BytesIO(body))
        self.mock_urlopen([err])
        with self.assertRaises(tribunl.TribunlError) as ctx:
            self.client.reputation("vault-999")
        self.assertIn("No public reputation profile", str(ctx.exception))

    def test_module_reputation_keyless(self):
        mock = self.mock_urlopen([FakeResponse(self.RECORD)])
        with patch.dict("os.environ", {}, clear=True):
            record = tribunl.reputation("vault-007")
        self.assertEqual(record["agentId"], "estate:vault:007")
        self.assertIsNone(
            self.request_of(mock).get_header("X-api-key"))


class PrecedentTests(ClientTestCase):
    RESULT = {
        "denominator": {"searched": 528, "matched": 14,
                        "complete": 9, "reject": 5},
        "results": [
            {"jobId": 2026121401, "agentId": "estate:vault:001",
             "outcome": "reject", "rubric": "core",
             "epoch": "2026-12-14",
             "citation": "Tribunl verdict 2026121401, "
                         "estate:vault:001, reject, rubric core "
                         "0.2, epoch 2026-12-14"},
        ],
    }

    def test_precedent_keyless_no_filters(self):
        mock = self.mock_urlopen([FakeResponse(self.RESULT)])
        with patch.dict("os.environ", {}, clear=True):
            result = TribunlClient().precedent()
        self.assertEqual(result["denominator"]["matched"], 14)
        self.assertEqual(result["denominator"]["reject"], 5)
        self.assertEqual(
            result["results"][0]["outcome"], "reject")
        request = self.request_of(mock)
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.full_url,
                         "https://a2a.thetribunl.com/precedent")
        self.assertIsNone(request.get_header("X-api-key"))

    def test_precedent_all_filters_encoded(self):
        mock = self.mock_urlopen([FakeResponse(self.RESULT)])
        self.client.precedent(
            q="citation missing", rubric="core",
            check="claims-cited", outcome="reject",
            agent="estate:vault:007", date_from="2026-12-01",
            date_to="2026-12-14", limit=10, offset=20)
        self.assertEqual(
            self.request_of(mock).full_url,
            "https://a2a.thetribunl.com/precedent"
            "?q=citation+missing&rubric=core"
            "&check=claims-cited&outcome=reject"
            "&agent=estate%3Avault%3A007"
            "&from=2026-12-01&to=2026-12-14"
            "&limit=10&offset=20")

    def test_precedent_empty_filters_omitted(self):
        mock = self.mock_urlopen([FakeResponse(self.RESULT)])
        self.client.precedent(q="  ", outcome="complete")
        self.assertEqual(
            self.request_of(mock).full_url,
            "https://a2a.thetribunl.com/precedent"
            "?outcome=complete")

    def test_precedent_bad_input_makes_no_network_call(self):
        mock = self.mock_urlopen([])
        for kwargs in ({"outcome": "pass"},
                       {"outcome": "REJECT"},
                       {"outcome": 7},
                       {"limit": 0},
                       {"limit": 101},
                       {"limit": -1},
                       {"limit": 2.5},
                       {"limit": True},
                       {"limit": "10"},
                       {"offset": -1},
                       {"offset": 1.5},
                       {"offset": False}):
            with self.assertRaises(InputRequiredError):
                self.client.precedent(**kwargs)
        self.assertEqual(mock.call_count, 0)

    def test_precedent_limit_bounds_allowed(self):
        mock = self.mock_urlopen([FakeResponse(self.RESULT)])
        self.client.precedent(limit=1)
        self.client.precedent(limit=100, offset=0)
        self.assertTrue(self.request_of(mock, 0).full_url.endswith(
            "/precedent?limit=1"))
        self.assertTrue(self.request_of(mock, 1).full_url.endswith(
            "/precedent?limit=100&offset=0"))

    def test_precedent_rate_limit_raises(self):
        import io
        from urllib.error import HTTPError
        body = json.dumps({
            "error": "rate_limited",
            "message": "rate limited"}).encode()
        err = HTTPError(
            "https://a2a.thetribunl.com/precedent",
            429, "Too Many Requests", {}, io.BytesIO(body))
        self.mock_urlopen([err])
        with self.assertRaises(RateLimitError):
            self.client.precedent(outcome="reject")

    def test_module_precedent_keyless(self):
        mock = self.mock_urlopen([FakeResponse(self.RESULT)])
        with patch.dict("os.environ", {}, clear=True):
            result = tribunl.precedent(rubric="core",
                                       outcome="reject")
        self.assertEqual(result["denominator"]["searched"], 528)
        request = self.request_of(mock)
        self.assertEqual(
            request.full_url,
            "https://a2a.thetribunl.com/precedent"
            "?rubric=core&outcome=reject")
        self.assertIsNone(request.get_header("X-api-key"))



class RubricMarketplaceTests(ClientTestCase):
    LIST = {"rubrics": [
        {"id": "acme/research-citations@1.0.0", "author": "acme",
         "slug": "research-citations", "latestVersion": "1.0.0",
         "title": "Research citations", "purpose": "Cited work",
         "category": "research", "priceTier": "free",
         "house": False,
         "stats": {"verdicts": 3, "complete": 2, "reject": 1,
                   "appeals": 0, "lastJudgedAt": None}}],
        "count": 1}

    def test_list_rubrics_keyless_and_filters(self):
        mock = self.mock_urlopen([FakeResponse(self.LIST)])
        with patch.dict("os.environ", {}, clear=True):
            result = TribunlClient().list_rubrics(
                q="citations", author="acme",
                category="research")
        self.assertEqual(result["count"], 1)
        self.assertFalse(result["rubrics"][0]["house"])
        request = self.request_of(mock)
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(
            request.full_url,
            "https://a2a.thetribunl.com/rubrics"
            "?q=citations&author=acme&category=research")
        self.assertIsNone(request.get_header("X-api-key"))

    def test_get_rubric_by_parts_and_id(self):
        mock = self.mock_urlopen([
            FakeResponse({"id": "acme/research-citations@1.0.0"}),
            FakeResponse({"id": "acme/research-citations@1.0.0"}),
        ])
        self.client.get_rubric("acme", "research-citations",
                               version="1.0.0")
        self.client.get_rubric("acme/research-citations@1.0.0")
        self.assertEqual(
            self.request_of(mock, 0).full_url,
            "https://a2a.thetribunl.com/rubrics/acme"
            "/research-citations?version=1.0.0")
        self.assertEqual(
            self.request_of(mock, 1).full_url,
            self.request_of(mock, 0).full_url)

    def test_get_rubric_bad_input_no_network(self):
        mock = self.mock_urlopen([])
        for args in (("", "x"), ("acme", ""), ("noslash",)):
            with self.assertRaises(InputRequiredError):
                self.client.get_rubric(*args)
        self.assertEqual(mock.call_count, 0)

    def test_publish_rubric_posts_with_key(self):
        mock = self.mock_urlopen([FakeResponse(
            {"id": "acme/research-citations@1.0.0",
             "author": "acme", "slug": "research-citations",
             "version": "1.0.0", "contentHash": "sha256:abc",
             "priceTier": "free", "house": False})])
        result = self.client.publish_rubric(
            slug="research-citations", version="1.0.0",
            title="Research citations",
            purpose="Every claim is cited.",
            checks=[{"id": "claims-cited",
                     "description": "Claims carry citations",
                     "evidence": "Source list",
                     "rule": "Pass when every claim cites a "
                             "source"}],
            outcomeRule="Complete when every check passes.")
        self.assertEqual(result["priceTier"], "free")
        request = self.request_of(mock)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.full_url,
                         "https://a2a.thetribunl.com/rubrics")
        self.assertEqual(request.get_header("X-api-key"),
                         "test-key-123")
        body = self.body_of(mock)
        self.assertEqual(body["slug"], "research-citations")
        self.assertEqual(body["checks"][0]["id"], "claims-cited")

    def test_publish_rubric_bad_input_no_network(self):
        mock = self.mock_urlopen([])
        bad = [
            {},
            {"slug": "Bad Slug", "version": "1.0.0",
             "title": "T", "purpose": "P", "checks": [],
             "outcomeRule": "R"},
            {"slug": "ok", "version": "1.0.0", "title": "T",
             "purpose": "P", "outcomeRule": "R",
             "checks": [{"id": "a", "description": "d"}]},
            {"slug": "ok", "version": "1.0.0", "title": "T",
             "purpose": "P", "outcomeRule": "R",
             "checks": [
                 {"id": "a", "description": "d",
                  "evidence": "e", "rule": "r"},
                 {"id": "a", "description": "d",
                  "evidence": "e", "rule": "r"}]},
        ]
        for body in bad:
            with self.assertRaises(InputRequiredError):
                self.client.publish_rubric(body)
        self.assertEqual(mock.call_count, 0)

    def test_submit_with_marketplace_rubric(self):
        mock = self.mock_urlopen([FakeResponse(
            {"jsonrpc": "2.0", "id": "a",
             "result": {"task": {"id": "task-1"}}})])
        self.client.submit(
            "B.", "D.", job_value_usd=100,
            rubric="acme/research-citations@1.0.0")
        data = self.body_of(mock)["params"]["message"]["parts"][1]["data"]
        self.assertEqual(data["rubric"],
                         "acme/research-citations@1.0.0")

    def test_submit_bad_rubric_no_network(self):
        mock = self.mock_urlopen([])
        for rubric in ("core", "acme/slug", "Acme/Slug@1.0.0",
                       "acme/slug@latest", ""):
            with self.assertRaises(InputRequiredError):
                self.client.submit("B.", "D.", job_value_usd=100,
                                   rubric=rubric)
        self.assertEqual(mock.call_count, 0)

    def test_module_rubric_functions(self):
        mock = self.mock_urlopen([
            FakeResponse(self.LIST),
            FakeResponse({"id": "acme/x@1.0.0"}),
        ])
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(tribunl.list_rubrics()["count"], 1)
            tribunl.get_rubric("acme", "x")
        self.assertIsNone(
            self.request_of(mock, 0).get_header("X-api-key"))


if __name__ == "__main__":
    unittest.main()

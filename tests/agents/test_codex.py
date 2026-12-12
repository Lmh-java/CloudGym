"""Codex adapter: turns are model round trips, not codex 'turns'; stop reason from the stream."""

from __future__ import annotations

import unittest

from harness.agents.base import AgentCall
from harness.agents.codex import CodexAdapter, round_trips


def _call() -> AgentCall:
    return AgentCall(provider="codex", prompt="do the thing", cwd=None)


def _item(kind: str, **extra) -> dict:
    return {"type": "item.completed", "item": {"type": kind, **extra}}


class CodexTurnTests(unittest.TestCase):
    def test_round_trips_count_tool_items_plus_final_message(self) -> None:
        events = [{"type": "thread.started", "thread_id": "t1", "model": "gpt-5.5"}, {"type": "turn.started"},
                  _item("reasoning"), _item("command_execution"), _item("agent_message", text="looking"),
                  _item("command_execution"), _item("mcp_tool_call"), _item("agent_message", text="done"),
                  {"type": "turn.completed", "usage": {"input_tokens": 10}}]
        self.assertEqual(round_trips(events), 4)
        result = CodexAdapter().parse_stream(_call(), events=events, stderr="", output_text=None)
        self.assertEqual((result.num_turns, result.stop_reason, result.partial), (4, "end_turn", False))
        self.assertEqual(result.text, "looking\ndone")

    def test_failed_turn_reports_error(self) -> None:
        events = [{"type": "thread.started", "thread_id": "t1"}, {"type": "turn.started"},
                  {"type": "error", "message": "Selected model is at capacity"}, {"type": "turn.failed"}]
        result = CodexAdapter().parse_stream(_call(), events=events, stderr="", output_text=None)
        self.assertEqual((result.num_turns, result.stop_reason, result.partial), (None, "error", True))

    def test_empty_stream(self) -> None:
        result = CodexAdapter().parse_stream(_call(), events=[], stderr="", output_text=None)
        self.assertEqual((result.num_turns, result.stop_reason, result.partial), (None, None, True))


class CodexCostTests(unittest.TestCase):
    def test_cost_is_the_list_price_of_the_final_usage(self) -> None:
        events = [{"type": "thread.started", "thread_id": "t1", "model": "gpt-5.5"}, {"type": "turn.started"},
                  _item("agent_message", text="done"),
                  {"type": "turn.completed", "usage": {"input_tokens": 1_000_000, "cached_input_tokens": 0,
                                                       "output_tokens": 0}}]
        result = CodexAdapter().parse_stream(_call(), events=events, stderr="", output_text=None)
        self.assertAlmostEqual(result.cost_usd, 5.0)   # gpt-5.5 uncached input, $/1M

    def test_unknown_model_leaves_cost_unset(self) -> None:
        events = [{"type": "thread.started", "thread_id": "t1", "model": "gpt-9-nova"},
                  {"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 10}}]
        result = CodexAdapter().parse_stream(_call(), events=events, stderr="", output_text=None)
        self.assertIsNone(result.cost_usd)


class CodexOpenRouterTests(unittest.TestCase):
    """The codex-openrouter route sets CLOUDGYM_CODEX_PROVIDER in the cell's environment."""

    ENV = {"CLOUDGYM_CODEX_PROVIDER": "openrouter", "CLOUDGYM_CODEX_BASE_URL": "https://openrouter.ai/api/v1",
           "OPENROUTER_API_KEY": "sk-or-1"}

    def test_provider_overrides_only_on_the_openrouter_route(self) -> None:
        call = AgentCall(provider="codex", prompt="p", model="openai/gpt-5.5", safe_mode=False, env=self.ENV)
        argv = CodexAdapter().command(call, schema_path=None, output_path=None)
        overrides = [argv[i + 1] for i, a in enumerate(argv) if a == "-c"]
        self.assertIn('model_provider="openrouter"', overrides)
        self.assertIn('model_providers.openrouter.base_url="https://openrouter.ai/api/v1"', overrides)
        self.assertIn('model_providers.openrouter.env_key="OPENROUTER_API_KEY"', overrides)
        self.assertIn('model_providers.openrouter.wire_api="responses"', overrides)
        self.assertNotIn("sk-or-1", " ".join(argv), "the key travels in the environment, never argv")
        self.assertEqual(argv[argv.index("--model") + 1], "openai/gpt-5.5")
        login = AgentCall(provider="codex", prompt="p", model="gpt-5.6-sol", safe_mode=False)
        self.assertNotIn("-c", CodexAdapter().command(login, schema_path=None, output_path=None))

    def test_reports_the_arm_model_and_prices_it(self) -> None:
        call = AgentCall(provider="codex", prompt="p", model="openai/gpt-5.5", env=self.ENV)
        events = [{"type": "thread.started", "thread_id": "t1"}, _item("agent_message", text="done"),
                  {"type": "turn.completed", "usage": {"input_tokens": 1_000_000, "cached_input_tokens": 0,
                                                       "output_tokens": 0}}]
        result = CodexAdapter().parse_stream(call, events=events, stderr="", output_text=None)
        self.assertEqual(result.model, "gpt-5.5")
        self.assertAlmostEqual(result.cost_usd, 5.0)

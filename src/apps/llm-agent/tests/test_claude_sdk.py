"""Claude SDK turn streaming — injected fake SDK (no network/CLI).

Guards that token deltas reach the stream callback as they arrive without duplicating
the complete AssistantMessage text, and that the option enabling them stays set.
"""
import asyncio
import sys
import types
import unittest

from llm_agent import claude_sdk


class TextBlock:
    def __init__(self, text):
        self.text = text


class AssistantMessage:
    def __init__(self, content, parent_tool_use_id=None):
        self.content = content
        self.parent_tool_use_id = parent_tool_use_id


class ResultMessage:
    def __init__(self, usage):
        self.usage = usage


class StreamEvent:
    def __init__(self, event, parent_tool_use_id=None):
        self.event = event
        self.parent_tool_use_id = parent_tool_use_id


def _delta(text):
    return StreamEvent({"type": "content_block_delta", "delta": {"type": "text_delta", "text": text}})


class ClaudeSdkStreamingTest(unittest.TestCase):
    def _run_with(self, messages):
        async def query(prompt, options):
            for message in messages:
                yield message

        fake = types.SimpleNamespace(query=query, AssistantMessage=AssistantMessage, TextBlock=TextBlock,
                                     ResultMessage=ResultMessage, StreamEvent=StreamEvent)
        previous = sys.modules.get("claude_agent_sdk")
        sys.modules["claude_agent_sdk"] = fake
        try:
            chunks = []
            result = asyncio.run(claude_sdk._run("hi", object(), chunks.append))
        finally:
            if previous is None:
                del sys.modules["claude_agent_sdk"]
            else:
                sys.modules["claude_agent_sdk"] = previous
        return result, chunks

    def test_streams_text_deltas_once_and_returns_full_answer(self):
        result, chunks = self._run_with([
            _delta("Hel"), _delta("lo"),
            AssistantMessage([TextBlock("Hello")]),
            ResultMessage({"input_tokens": 3, "output_tokens": 2}),
        ])
        self.assertEqual(chunks, ["Hel", "lo"])
        self.assertEqual(result.answer, "Hello")
        self.assertEqual(result.turn_tokens, 5)
        self.assertEqual(result.iterations, 1)

    def test_falls_back_to_complete_message_without_deltas(self):
        result, chunks = self._run_with([
            AssistantMessage([TextBlock("Hello")]),
            ResultMessage({"input_tokens": 1, "output_tokens": 1}),
        ])
        self.assertEqual(chunks, ["Hello"])
        self.assertEqual(result.answer, "Hello")

    def test_options_request_partial_messages(self):
        captured = {}

        class FakeOptions:
            def __init__(self, **kw):
                captured.update(kw)

        fake = types.SimpleNamespace(ClaudeAgentOptions=FakeOptions)
        previous = sys.modules.get("claude_agent_sdk")
        sys.modules["claude_agent_sdk"] = fake
        try:
            claude_sdk._options("", False, 0)
        finally:
            if previous is None:
                del sys.modules["claude_agent_sdk"]
            else:
                sys.modules["claude_agent_sdk"] = previous
        self.assertTrue(captured.get("include_partial_messages"))

"""v0.2 chat-quality fix (2026-12-18): reasoning must not reach the chat. Sample shape from the live test (nvidia/nemotron-3.5-lightning:free):
the reply starts with "Here's a thinking process:", a blank line, "1.  **Analyze User Input:**" with indented sub-points, and is cut off
before any final answer. The final-answer HEADING heuristic is an ASSUMPTION (no complete leaked reply was captured)."""
from __future__ import annotations

from ultron.models import CHAT_PROMPT, REASONING_ONLY, SYSTEM_PROMPT, strip_reasoning

LEAK = ("Here's a thinking process:\n\n1.  **Analyze User Input:**\n    *   The user wrote: \"helo\".\n    *   Intent: a greeting.\n"
        "2.  **Determine the Response:**\n    *   Reply briefly and warmly.\n3.  **Draft the Reply:**\n    *   \"Hello! How can")


def test_cut_off_thinking_process_becomes_the_fixed_message():
    assert strip_reasoning(LEAK) == REASONING_ONLY


def test_thinking_process_with_a_final_answer_heading_keeps_only_the_answer():
    assert strip_reasoning(LEAK + "\n\n**Final Answer:**\nHello! How can I help?") == "Hello! How can I help?"
    assert strip_reasoning("  \n" + LEAK + "\n\nAnswer:\nHi.") == "Hi."   # leading whitespace is fine


def test_think_blocks_are_removed_including_an_unclosed_one():
    assert strip_reasoning("<think>plan\nmore</think>\n\nHello!") == "Hello!"
    assert strip_reasoning("Hi.<think>never closed, cut off") == "Hi."
    assert strip_reasoning("<think>only reasoning") == REASONING_ONLY


def test_a_normal_numbered_answer_is_unchanged():
    t = "Steps:\n1.  **Open** the file.\n    *   Check it.\n2.  **Save** it."
    assert strip_reasoning(t) == t
    mid = "Sure. Here's a thinking process: it is a way to plan."   # the phrase must START the reply
    assert strip_reasoning(mid) == mid


def test_empty_stays_empty_and_plain_text_is_trimmed():
    assert strip_reasoning("") == "" and strip_reasoning("  hi \n") == "hi"


def test_prompts_tell_the_model_not_to_show_reasoning():
    line = "Answer directly. Do not show your reasoning."
    assert line in CHAT_PROMPT and line in SYSTEM_PROMPT

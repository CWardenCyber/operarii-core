"""The Agent: model + tools + loop.

Everything AROUND the loop is built for you: calling the model, running a tool,
logging. The loop itself, Agent.run(), is yours to write. That is the part that
makes "I built an AI agent from scratch" true, so it is left as a guided TODO.

How one turn of the loop works (the whole idea in five lines):
    1. Send the conversation so far + the tool menu to the model.
    2. The model replies. Save its reply into the conversation.
    3. If it asked for tools (stop_reason == "tool_use"), run each one.
    4. Send the results back as the next user message, then go to step 1.
    5. If it didn't ask for tools (stop_reason == "end_turn"), you're done.

Analogy: a manager (the model) and an assistant (your loop). The manager can't
leave the office; it writes requests ("look up X"). The assistant runs the
errand, brings back the result, and the manager decides the next request,
until the manager says "done." The step limit is the assistant's rule:
"after 15 errands I stop, whatever you say." Where the analogy breaks: the
manager forgets everything between requests. Your loop must hand it the whole
conversation every time, which is why `messages` keeps growing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .registry import ToolRegistry
from .runlog import RunLog

PREVIEW_CHARS = 500     # how much of each tool result the run log keeps (fix #2, 2026-12-01)


@dataclass
class AgentResult:
    final_text: str      # the model's last plain-text reply
    steps: int           # how many model calls were made
    stop_reason: str     # "end_turn", "max_steps", or another API stop reason


class Agent:
    def __init__(self, client: Any, model: str, system_prompt: str,
                 registry: ToolRegistry, runlog: RunLog,
                 max_steps: int = 15, max_tokens: int = 2_000):
        self.client = client            # anthropic.Anthropic(), or a fake in tests
        self.model = model
        self.system_prompt = system_prompt
        self.registry = registry
        self.runlog = runlog
        self.max_steps = max_steps
        self.max_tokens = max_tokens

    # ---------------------------------------------------- built for you ----

    def call_model(self, messages: list[dict[str, Any]]) -> Any:
        """One request to the model. Returns the API's Message object, which has:
            .stop_reason  "tool_use" when it wants tools, "end_turn" when done
            .content      a list of blocks; each has .type ("text" or "tool_use")
                          text blocks have .text
                          tool_use blocks have .id, .name, .input
        """
        response = self.client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=self.system_prompt,
            tools=self.registry.schemas(),
            messages=messages,
        )
        self.runlog.event("model_reply", stop_reason=response.stop_reason,
                          blocks=[getattr(b, "type", "?") for b in response.content])
        return response

    def run_tool(self, block: Any) -> dict[str, Any]:
        """Run ONE tool_use block and return the matching tool_result block,
        ready to put inside the next user message."""
        result, is_error = self.registry.dispatch(block.name, block.input)
        self.runlog.event("tool", name=block.name, input=block.input,
                          is_error=is_error, result_chars=len(result),
                          summary=self.registry.summarize(block.name, result, is_error),
                          preview=result[:PREVIEW_CHARS])
        return {
            "type": "tool_result",
            "tool_use_id": block.id,     # ties this result to the request it answers
            "content": result,
            "is_error": is_error,
        }

    @staticmethod
    def final_text(response: Any) -> str:
        """Join the text blocks of a reply into one string."""
        return "\n".join(b.text for b in response.content if getattr(b, "type", "") == "text").strip()

    # ------------------------------------------------------- YOUR PART ----

    def run(self, task: str) -> AgentResult:
        """The agent loop. Write this yourself, one numbered step at a time.

        Step 0. Start the conversation:
                messages = [{"role": "user", "content": task}]
                self.runlog.event("start", task_chars=len(task))

        Step 1. Loop at most self.max_steps times. A `for step in range(...)`
                loop gives you the hard stop for free.

        Step 2. Inside the loop, ask the model:
                response = self.call_model(messages)

        Step 3. Save the model's reply into the conversation. The API wants
                the assistant message to carry the reply's content blocks:
                messages.append({"role": "assistant", "content": response.content})

        Step 4. If response.stop_reason is NOT "tool_use", the model is done.
                Log it and return:
                AgentResult(self.final_text(response), step + 1, response.stop_reason)
            
        Step 5. Otherwise, run every tool_use block in response.content
                (there can be more than one) with self.run_tool(block), and
                collect the tool_result dicts in a list.

        Step 6. Send all the results back in ONE user message:
                messages.append({"role": "user", "content": results})
                ...then let the loop go around again.

        Step 7. If the loop finishes without returning, the step limit hit.
                Log it and return AgentResult("", self.max_steps, "max_steps").

        The test tests/test_agent_loop.py checks all of this with a fake model.
        It fails until you write this method, and passes when the loop is right.
        """
        messages = [{"role": "user", "content": task}]
        self.runlog.event("start", task_chars=len(task))

        for step in range(self.max_steps):
            response = self.call_model(messages)
            messages.append({"role": "assistant", "content": response.content})

            if response.stop_reason != "tool_use":
                self.runlog.event("done", steps=step + 1, stop_reason=response.stop_reason)
                return AgentResult(self.final_text(response), step + 1, response.stop_reason)

            results = []
            for block in response.content:
                if block.type == "tool_use":
                    results.append(self.run_tool(block))

            messages.append({"role": "user", "content": results})

        self.runlog.event("max_steps", steps=self.max_steps)
        return AgentResult("", self.max_steps, "max_steps")
        

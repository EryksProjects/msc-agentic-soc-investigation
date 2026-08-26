"""LLM client setup and lightweight usage tracking for the agent.

The rest of the project calls get_llm() rather than constructing the OpenAI
client directly. That keeps model selection, environment loading, token totals,
and cost estimation in one small place.
"""

from __future__ import annotations

from typing import Any

from dotenv import load_dotenv
from langchain_openai import ChatOpenAI


TOKEN_USAGE_TOTALS = {
    "input_tokens": 0,
    "output_tokens": 0,
    "total_tokens": 0,
}
GPT_5_5_INPUT_COST_PER_MILLION_TOKENS = 1.25
GPT_5_5_OUTPUT_COST_PER_MILLION_TOKENS = 10.00


def _usage_from_response(response: Any) -> dict[str, int]:
    """Extract token usage from the response format LangChain provides."""

    usage = getattr(response, "usage_metadata", None) or {}
    input_tokens = usage.get("input_tokens", 0)
    output_tokens = usage.get("output_tokens", 0)
    total_tokens = usage.get("total_tokens", 0)

    if not total_tokens:
        response_metadata = getattr(response, "response_metadata", None) or {}
        token_usage = response_metadata.get("token_usage", {})
        input_tokens = token_usage.get("prompt_tokens", input_tokens)
        output_tokens = token_usage.get("completion_tokens", output_tokens)
        total_tokens = token_usage.get("total_tokens", total_tokens)

    return {
        "input_tokens": int(input_tokens or 0),
        "output_tokens": int(output_tokens or 0),
        "total_tokens": int(total_tokens or 0),
    }


def _accumulate_token_usage(response: Any) -> None:
    """Add one response's token usage to the process-wide totals."""

    usage = _usage_from_response(response)
    for key, value in usage.items():
        TOKEN_USAGE_TOTALS[key] += value


def get_token_usage_totals() -> dict[str, int]:
    """Return accumulated token usage for all LLM calls in this run."""

    return dict(TOKEN_USAGE_TOTALS)


def estimate_api_cost(token_usage: dict[str, int] | None = None) -> dict[str, float]:
    """Estimate API cost using the GPT-5.5 pricing configured for this project."""

    usage = token_usage or TOKEN_USAGE_TOTALS
    input_cost = (
        usage.get("input_tokens", 0) / 1_000_000
    ) * GPT_5_5_INPUT_COST_PER_MILLION_TOKENS
    output_cost = (
        usage.get("output_tokens", 0) / 1_000_000
    ) * GPT_5_5_OUTPUT_COST_PER_MILLION_TOKENS

    return {
        "input_cost_usd": input_cost,
        "output_cost_usd": output_cost,
        "total_cost_usd": input_cost + output_cost,
    }


class TokenCountingChatOpenAI:
    """Tiny ChatOpenAI wrapper that records token usage after each API call."""

    def __init__(self, llm: ChatOpenAI) -> None:
        self._llm = llm

    def invoke(self, *args: Any, **kwargs: Any) -> Any:
        """Invoke the wrapped model and accumulate token usage."""

        response = self._llm.invoke(*args, **kwargs)
        _accumulate_token_usage(response)
        return response

    def __getattr__(self, name: str) -> Any:
        """Delegate other ChatOpenAI attributes to the wrapped model."""

        return getattr(self._llm, name)


def get_llm() -> TokenCountingChatOpenAI:
    """Load environment variables and return the configured chat model."""

    load_dotenv()
    return TokenCountingChatOpenAI(ChatOpenAI(model="gpt-5.6-luna"))

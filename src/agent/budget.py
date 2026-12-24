"""Operator-set run budgets. A model cannot read or change the limits."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Budgets:
    tool_calls: int = 10  # including the seed call
    page_size_retries: int = 2  # smaller-page repeats after RESULT_TOO_LARGE, not counted above
    model_turns: int = 12  # including repairs; the last one is submit-only
    repairs: int = 2
    run_wall_clock_sec: float = 600.0
    model_timeout_sec: float = 120.0
    tool_turn_output_tokens: int = 1024
    submit_output_tokens: int = 4096
    total_tokens: int = 200_000
    input_context_tokens: int = 12_000
    view_bytes: int = 8_192
    context_bytes: int = 24_576
    flow_details: int = 6  # scripted policy

    def __post_init__(self) -> None:
        bounds = (
            (self.tool_calls, 1, 10),
            (self.page_size_retries, 0, 2),
            (self.model_turns, 1, 12),
            (self.repairs, 0, 2),
            (self.run_wall_clock_sec, 1, 1800),
            (self.model_timeout_sec, 1, 600),
            (self.tool_turn_output_tokens, 64, 4096),
            (self.submit_output_tokens, 64, 8192),
            (self.total_tokens, 1, 1_000_000),
            (self.input_context_tokens, 1, 128_000),
            (self.view_bytes, 1, 24_576),
            (self.context_bytes, 1, 262_144),
            (self.flow_details, 0, 6),
        )
        for value, low, high in bounds:
            if type(value) not in (int, float) or not low <= value <= high:
                raise ValueError("budget out of range")

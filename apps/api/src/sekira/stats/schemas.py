"""Request/response schemas for the stats module."""

from __future__ import annotations

from pydantic import (
    BaseModel,
)

from sekira.llm_profiles.schemas import LLMMetricsOut, LLMModelStatsOut, LLMRoleStatsOut


class RunStatsOut(BaseModel):
    total_runs: int
    active_runs: int
    by_status: dict[str, int]
    stop_reasons: dict[str, int]
    tool_calls_total: int
    tool_calls_per_run: float
    llm_calls_total: int
    avg_iterations: float
    total_tokens: int
    cost_usd: float


class DailyStatsOut(BaseModel):
    day: str
    llm_calls: int
    input_tokens: int
    output_tokens: int
    cost_usd: float


class LLMStatsResponse(BaseModel):
    totals: LLMMetricsOut
    by_model: list[LLMModelStatsOut]
    by_role: list[LLMRoleStatsOut]
    runs: RunStatsOut
    daily: list[DailyStatsOut]


class CoverageGapOut(BaseModel):
    id: str
    kind: str
    value: str
    status: str
    discovered: bool
    tested: bool


class CompanyCoverageOut(BaseModel):
    company_id: str
    company_name: str
    total_assets: int
    discovered_assets: int
    tested_assets: int
    covered_assets: int
    coverage_pct: float
    gaps: list[CoverageGapOut]


class CoverageTotalsOut(BaseModel):
    total_assets: int
    tested_assets: int
    covered_assets: int
    coverage_pct: float


class CoverageResponse(BaseModel):
    companies: list[CompanyCoverageOut]
    totals: CoverageTotalsOut

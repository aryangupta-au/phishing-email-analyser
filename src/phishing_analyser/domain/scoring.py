"""Weighted scoring and verdict bands.

Weights live on each Finding so the score is fully explainable: an analyst
can see exactly which signals added up to the total. The score is capped
at 100 and mapped to a verdict band.
"""
from __future__ import annotations
from .models import Finding

BANDS = (
    (70, "High confidence phishing"),
    (45, "Likely phishing"),
    (20, "Suspicious"),
    (0, "Low risk"),
)
VERDICTS = tuple(name for _, name in reversed(BANDS))

SEVERITY_FOR_WEIGHT = ((30, "critical"), (18, "high"), (10, "medium"), (1, "low"), (0, "info"))


def severity_for(weight: int) -> str:
    for threshold, name in SEVERITY_FOR_WEIGHT:
        if weight >= threshold:
            return name
    return "info"


def make_finding(code: str, category: str, weight: int, title: str,
                 detail: str, evidence: str = "") -> Finding:
    return Finding(code=code, category=category, severity=severity_for(weight),
                   weight=weight, title=title, detail=detail, evidence=evidence)


def total_score(findings: list[Finding]) -> int:
    return max(0, min(100, sum(f.weight for f in findings)))


def verdict_for_score(score: int) -> str:
    for threshold, name in BANDS:
        if score >= threshold:
            return name
    return "Low risk"

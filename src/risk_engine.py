import json
import logging
from typing import List, Optional
from pydantic import BaseModel, Field

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


class VulnerabilityFinding(BaseModel):
    cve_id: Optional[str] = Field(default="N/A-CUSTOM")
    title: str
    cvss_score: float = Field(..., ge=0.0, le=10.0)
    epss_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    asset_criticality: float = Field(..., ge=1.0, le=5.0)


def classify_tier(score: float) -> str:
    if score >= 80.0:
        return "Critical"
    if score >= 60.0:
        return "High"
    if score >= 35.0:
        return "Medium"
    return "Low"


def calculate_composite_risk(finding: VulnerabilityFinding) -> dict:
    """
    Calculates a normalized 0-100 composite risk score.
    Standard weights: 40% CVSS, 40% EPSS, 20% Asset Criticality.
    Fallback (if EPSS is None): 70% CVSS, 30% Asset Criticality.
    """
    cvss_norm = (finding.cvss_score / 10.0) * 100.0
    crit_norm = (finding.asset_criticality / 5.0) * 100.0

    if finding.epss_score is None:
        logger.warning(
            "Missing EPSS score for %s (%s); applying CVSS/criticality fallback.",
            finding.cve_id,
            finding.title,
        )
        composite = (0.70 * cvss_norm) + (0.30 * crit_norm)
    else:
        epss_norm = finding.epss_score * 100.0
        composite = (0.40 * cvss_norm) + (0.40 * epss_norm) + (0.20 * crit_norm)

    composite = round(composite, 2)
    return {
        "cve_id": finding.cve_id,
        "title": finding.title,
        "composite_risk_score": composite,
        "risk_tier": classify_tier(composite),
    }


def prioritize_findings(findings: List[VulnerabilityFinding]) -> List[dict]:
    scored = [calculate_composite_risk(f) for f in findings]
    return sorted(scored, key=lambda x: x["composite_risk_score"], reverse=True)


if __name__ == "__main__":
    sample_findings = [
        VulnerabilityFinding(
            cve_id="CVE-2024-3094",
            title="Remote Code Execution in Web Dependency",
            cvss_score=9.8,
            epss_score=0.92,
            asset_criticality=5.0,
        ),
        VulnerabilityFinding(
            cve_id="CVE-2025-1042",
            title="Newly Disclosed SQL Injection (No EPSS Yet)",
            cvss_score=9.8,
            epss_score=None,
            asset_criticality=4.0,
        ),
        VulnerabilityFinding(
            title="Missing X-Frame-Options Header",
            cvss_score=4.3,
            epss_score=0.02,
            asset_criticality=2.0,
        ),
    ]
    ranked = prioritize_findings(sample_findings)
    print(json.dumps(ranked, indent=2))

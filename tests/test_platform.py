import pytest
from src.risk_engine import VulnerabilityFinding, calculate_composite_risk, prioritize_findings
from src.ssrf_guard import validate_target_url


# --- White-Box Tests: Risk Engine ---

def test_composite_risk_standard_calculation():
    finding = VulnerabilityFinding(
        cve_id="CVE-2024-0001",
        title="Critical RCE",
        cvss_score=10.0,
        epss_score=1.0,
        asset_criticality=5.0,
    )
    result = calculate_composite_risk(finding)
    assert result["composite_risk_score"] == 100.0
    assert result["risk_tier"] == "Critical"


def test_composite_risk_null_epss_fallback():
    """Verifies fallback weighting when EPSS is None (prevents TypeError)."""
    finding = VulnerabilityFinding(
        cve_id="CVE-2025-9999",
        title="Zero-Day SQLi",
        cvss_score=9.8,
        epss_score=None,
        asset_criticality=4.0,
    )
    result = calculate_composite_risk(finding)
    # Expected: 0.70 * 98.0 + 0.30 * 80.0 = 68.6 + 24.0 = 92.6
    assert result["composite_risk_score"] == 92.6
    assert result["risk_tier"] == "Critical"


def test_prioritize_findings_descending_order():
    low = VulnerabilityFinding(title="Low Issue", cvss_score=3.0, epss_score=0.01, asset_criticality=1.0)
    high = VulnerabilityFinding(title="High Issue", cvss_score=9.0, epss_score=0.85, asset_criticality=5.0)
    ranked = prioritize_findings([low, high])
    assert ranked[0]["title"] == "High Issue"
    assert ranked[1]["title"] == "Low Issue"


# --- Black-Box Tests: SSRF Validator ---

def test_ssrf_allows_public_domain():
    result = validate_target_url("https://example.com")
    assert result["allowed"] is True


def test_ssrf_normalizes_whitespace_and_uppercase_scheme():
    """Verifies defect fix for leading whitespace and uppercase HTTP:// scheme."""
    result = validate_target_url("   HTTP://example.com/app   ")
    assert result["allowed"] is True


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://192.168.1.50/admin",
        "http://10.0.0.5/api",
        "http://127.0.0.1:8000",
        "http://169.254.169.254/latest/meta-data/",
        "ftp://example.com/file",
        "file:///etc/passwd",
    ],
)
def test_ssrf_blocks_internal_and_invalid_targets(blocked_url):
    result = validate_target_url(blocked_url)
    assert result["allowed"] is False

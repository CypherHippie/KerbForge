from kerbforge.cve70229.assessment import evaluate_build


def test_server_2022_below_fixed_build_is_potentially_unpatched():
    result = evaluate_build({
        "ProductName": "Windows Server 2022",
        "Version": "10.0.20348",
        "BuildNumber": "20348",
        "UBR": 5000,
        "IsDomainController": True,
        "NtdsServiceState": "Running",
    })
    assert result["status"] == "POTENTIALLY_UNPATCHED"
    assert result["minimum_fixed_ubr"] == 5761


def test_server_2022_at_fixed_build():
    result = evaluate_build({
        "ProductName": "Windows Server 2022",
        "Version": "10.0.20348",
        "BuildNumber": "20348",
        "UBR": 5761,
        "IsDomainController": True,
    })
    assert result["status"] == "PATCHED_BASELINE_OR_LATER"


def test_server_2025_uses_server_threshold_not_windows_11_threshold():
    result = evaluate_build({
        "ProductName": "Windows Server 2025",
        "Version": "10.0.26100",
        "BuildNumber": "26100",
        "UBR": 33000,
    })
    assert result["minimum_fixed_ubr"] == 33650
    assert result["status"] == "POTENTIALLY_UNPATCHED"


def test_unknown_build_is_not_guessed():
    result = evaluate_build({
        "ProductName": "Unknown Windows",
        "Version": "10.0.99999",
        "BuildNumber": "99999",
        "UBR": 1,
    })
    assert result["status"] == "UNKNOWN_BUILD"

"""Tests for the transit agent's TLS-policy version parsing (run_transit_agent)."""
import pytest

from run_transit_agent import MINIMUM_TLS, policy_min_tls


@pytest.mark.parametrize("policy,expected", [
    ("ELBSecurityPolicy-TLS-1-2-2017-01", (1, 2)),
    ("ELBSecurityPolicy-TLS-1-2-Ext-2018-06", (1, 2)),
    ("ELBSecurityPolicy-FS-1-2-Res-2020-10", (1, 2)),
    ("ELBSecurityPolicy-TLS13-1-2-2021-06", (1, 2)),
    ("ELBSecurityPolicy-TLS13-1-3-2021-06", (1, 3)),
    ("ELBSecurityPolicy-TLS-1-1-2017-01", (1, 1)),
    ("ELBSecurityPolicy-FS-1-1-2019-08", (1, 1)),
    ("ELBSecurityPolicy-TLS-1-0-2015-04", (1, 0)),
    ("ELBSecurityPolicy-TLS13-1-0-2021-06", (1, 0)),
    # Legacy policies with no version token negotiate down to TLS 1.0.
    ("ELBSecurityPolicy-2016-08", (1, 0)),
    ("ELBSecurityPolicy-FS-2018-06", (1, 0)),
    # Unknown / custom names: fail closed.
    (None, None),
    ("", None),
    ("something-custom", None),
])
def test_policy_min_tls(policy, expected):
    assert policy_min_tls(policy) == expected


def _compliant(policy):
    m = policy_min_tls(policy)
    return m is not None and m >= MINIMUM_TLS


def test_strong_policies_are_compliant():
    for p in ["ELBSecurityPolicy-TLS-1-2-2017-01",
              "ELBSecurityPolicy-TLS13-1-2-2021-06",
              "ELBSecurityPolicy-FS-1-2-Res-2020-10"]:
        assert _compliant(p) is True


def test_weak_or_unknown_policies_are_not_compliant():
    # Includes the FS-2018-06 / 2016-08 cases the old literal denylist missed.
    for p in ["ELBSecurityPolicy-TLS-1-1-2017-01",
              "ELBSecurityPolicy-FS-1-1-2019-08",
              "ELBSecurityPolicy-FS-2018-06",
              "ELBSecurityPolicy-2016-08",
              "ELBSecurityPolicy-TLS13-1-0-2021-06",
              None, "custom-policy"]:
        assert _compliant(p) is False

from pathlib import Path
import pytest

from sigma_to_spl.config import default_config
from sigma_to_spl.converter import Converter


RULES_DIR = Path(__file__).parent.parent / "rules"


def test_convert_dns_tunneling_rule():
    rule_path = RULES_DIR / "network" / "dns-tunneling-high-entropy-subdomains.yml"
    assert rule_path.exists(), f"Rule file not found: {rule_path}"

    converter = Converter(default_config())
    result = converter.convert_file(rule_path)

    assert result
    assert "ERROR" not in result
    assert "qtype_name" in result or "query" in result


def test_convert_directory_no_crash():
    converter = Converter(default_config())
    results = converter.convert_directory(RULES_DIR)

    assert len(results) > 0
    errors = [name for name, spl in results.items() if spl.startswith("# ERROR")]
    assert not errors, f"Conversion errors: {errors}"


def test_index_prefix_joins_search_without_leading_pipe():
    """The index prefix must attach to the base search terms with a space, never a
    newline + leading pipe. A leading pipe in SPL must precede a command, not bare
    search terms. Regression: SPL containing a later `| table`/`| where` previously
    tripped a `"|" in spl` heuristic that prepended `index=...\\n| <searchterms>`."""
    from sigma.collection import SigmaCollection
    from sigma_to_spl.postprocess import PostProcessor

    pp = PostProcessor(default_config())
    # Minimal rule whose SPL output carries a trailing `| table` command.
    rule = list(
        SigmaCollection.from_yaml(
            """
title: Has Trailing Table Command
logsource:
    product: azure
    service: auditlogs
detection:
    sel:
        FieldA: value
    condition: sel
"""
        )
    )[0]

    result = pp._inject_index('FieldA="value" | table FieldA', rule)

    assert "\n| " not in result, f"index prefix produced an illegal leading pipe:\n{result}"
    assert result.startswith("index=network FieldA=")

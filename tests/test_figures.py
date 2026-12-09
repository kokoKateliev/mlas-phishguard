"""The report figures can be redrawn from the committed artifacts (skipped when matplotlib is not installed)."""

import pytest

pytest.importorskip("matplotlib")

from ml import figures  # noqa: E402
from ml.config import load_config  # noqa: E402


def test_figures_build_from_committed_artifacts(tmp_path):
    paths = figures.build_all(load_config(), tmp_path)
    assert [p.name for p in paths] == ["confusion_matrix.png", "pr_curves.png", "ablation.png", "lab_asr.png"]
    assert all(p.stat().st_size > 5_000 for p in paths)

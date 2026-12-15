
import os
import shutil
import pytest

from pathlib import Path

from apptainer_lint.parser import parse_definition
from apptainer_lint.bootstrap import identify_bootstrap
from apptainer_lint.resolvers import resolve_dependencies


DEFINITIONS = Path(__file__).parent / "definitions"


@pytest.mark.skipif(
    not shutil.which("apptainer")
    or os.getenv("RUN_INTEGRATION_TESTS") != "1",
    reason="Apptainer integration tests are disabled"
)
def test_missing_package():
    definition = parse_definition(
        DEFINITIONS / "missing_package.def"
    )

    bootstrap = identify_bootstrap(definition)

    diagnostics = resolve_dependencies(
        definition,
        bootstrap
    )

    assert any(
        diagnostic.code == "W206"
        for diagnostic in diagnostics
    ), [str(d) for d in diagnostics]

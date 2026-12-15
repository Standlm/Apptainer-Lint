
import argparse
import sys
from pathlib import Path

from apptainer_lint.parser import parse_definition
from apptainer_lint.syntax import validate_definition
from apptainer_lint.bootstrap import identify_bootstrap
from apptainer_lint.shell import validate_shell_syntax
from apptainer_lint.dependencies import check_dependencies
from apptainer_lint.resolvers import resolve_dependencies


def lint_file(def_file, resolve=False):
    print(f"\nLinting {def_file}")

    definition = parse_definition(def_file)
    bootstrap = identify_bootstrap(definition)

    diagnostics = validate_definition(definition)

    diagnostics.extend(
        validate_shell_syntax(definition)
    )

    diagnostics.extend(
        check_dependencies(definition, bootstrap)
    )

    if resolve and not any(
        d.severity == "ERROR" for d in diagnostics
    ):
        diagnostics.extend(
            resolve_dependencies(definition, bootstrap)
        )

    for diagnostic in diagnostics:
        print(diagnostic)

    errors = sum(
        d.severity == "ERROR" for d in diagnostics
    )

    warnings = sum(
        d.severity == "WARNING" for d in diagnostics
    )

    print(f"{errors} errors, {warnings} warnings")

    return errors


def main():
    parser = argparse.ArgumentParser(
        description="Apptainer definition file linter"
    )

    parser.add_argument(
        "files",
        nargs="+",
        type=Path
    )

    parser.add_argument(
        "--resolve",
        action="store_true",
        help="Resolve packages against bootstrap repositories"
    )

    args = parser.parse_args()
    total_errors = 0

    for file in args.files:
        if file.suffix != ".def" or not file.is_file():
            print(f"Invalid definition file: {file}")
            total_errors += 1
            continue

        try:
            total_errors += lint_file(file, args.resolve)

        except (OSError, UnicodeError) as error:
            print(f"Unable to read {file}: {error}")
            total_errors += 1

    return 1 if total_errors else 0


if __name__ == "__main__":
    sys.exit(main())


import argparse

from pathlib import Path

from apptainer_lint.parser import parse_definition
from apptainer_lint.bootstrap import identify_bootstrap
from apptainer_lint.syntax import validate_definition
from apptainer_lint.shell import validate_shell_syntax
from apptainer_lint.dependencies import check_dependencies
from apptainer_lint.resolvers import resolve_dependencies


def lint_file(path, resolve=True):

    print(f"\nLinting: {path}")

    # Parse the Apptainer definition file.
    definition = parse_definition(path)

    diagnostics = list(definition.diagnostics)

    # Validate definition file syntax.
    diagnostics.extend(
        validate_definition(definition)
    )

    # Identify the bootstrap distribution.
    bootstrap = identify_bootstrap(definition)

    # Validate shell syntax.
    diagnostics.extend(
        validate_shell_syntax(definition)
    )

    # Perform static dependency checks.
    diagnostics.extend(
        check_dependencies(
            definition,
            bootstrap
        )
    )

    # Resolve packages against repository metadata.
    # Skip resolution if syntax errors are present.
    if resolve and not any(
        diagnostic.severity == "ERROR"
        for diagnostic in diagnostics
    ):

        diagnostics.extend(
            resolve_dependencies(
                definition,
                bootstrap
            )
        )

    # Sort diagnostics by line number.
    diagnostics.sort(
        key=lambda diagnostic: (
            diagnostic.line is None,
            diagnostic.line or 0
        )
    )

    errors = 0
    warnings = 0

    # Display diagnostics.
    for diagnostic in diagnostics:

        if diagnostic.severity == "ERROR":
            errors += 1

        elif diagnostic.severity == "WARNING":
            warnings += 1

        location = str(path)

        if diagnostic.line is not None:
            location += f":{diagnostic.line}"

        print(
            f"{location}: "
            f"{diagnostic.severity} "
            f"{diagnostic.code}: "
            f"{diagnostic.message}"
        )

    # Display linting summary.
    if not diagnostics:

        print("No issues found.")

    print(
        f"\n{errors} error(s), "
        f"{warnings} warning(s)"
    )

    return errors


def main():

    parser = argparse.ArgumentParser(
        prog="apptainer-lint",
        description=(
            "Static syntax and dependency analysis "
            "for Apptainer definition files."
        )
    )

    parser.add_argument(
        "files",
        nargs="+",
        type=Path,
        help="Apptainer definition files to lint"
    )

    parser.add_argument(
        "--syntax-only",
        action="store_true",
        help="Skip online package dependency resolution"
    )

    # Backward compatibility.
    # Resolution is now enabled by default.
    parser.add_argument(
        "--resolve",
        action="store_true",
        help=argparse.SUPPRESS
    )

    args = parser.parse_args()

    total_errors = 0

    for path in args.files:

        if not path.exists():

            print(f"ERROR: File not found: {path}")

            total_errors += 1

            continue

        if not path.is_file():

            print(f"ERROR: Not a file: {path}")

            total_errors += 1

            continue

        if path.suffix.lower() != ".def":

            print(
                f"ERROR: Expected a .def file: {path}"
            )

            total_errors += 1

            continue

        try:

            total_errors += lint_file(
                path,
                resolve=not args.syntax_only
            )

        except (OSError, UnicodeError) as error:

            print(
                f"ERROR: Unable to read {path}: "
                f"{error}"
            )

            total_errors += 1

    return 1 if total_errors else 0


if __name__ == "__main__":

    raise SystemExit(main())

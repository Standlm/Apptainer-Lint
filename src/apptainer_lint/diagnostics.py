
from dataclasses import dataclass


@dataclass
class Diagnostic:
    code: str
    message: str
    severity: str = "ERROR"
    line: int | None = None

    def __str__(self):
        location = (
            f"Line {self.line}: "
            if self.line is not None
            else ""
        )

        return (
            f"[{self.severity}] {self.code}: "
            f"{location}{self.message}"
        )

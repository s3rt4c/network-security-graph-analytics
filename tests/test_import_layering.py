"""
Import layering between the data import service and the API package.

Each check runs in a clean interpreter, because modules already imported by the
test session would hide a circular import.
"""

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_clean(code: str) -> None:
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "first, second",
    [
        ("src.services.import_service", "src.api.app"),
        ("src.api.app", "src.services.import_service"),
    ],
    ids=["service-first", "api-first"],
)
def test_service_and_api_import_in_either_order(first, second):
    _run_clean(f"import {first}\nimport {second}")


def test_service_import_does_not_load_api_or_create_an_application():
    _run_clean(
        """
import sys
import fastapi

created = []
original_init = fastapi.FastAPI.__init__

def recording_init(self, *args, **kwargs):
    created.append(self)
    original_init(self, *args, **kwargs)

fastapi.FastAPI.__init__ = recording_init

import src.services.import_service

loaded = sorted(m for m in sys.modules if m == "src.api" or m.startswith("src.api."))
assert not loaded, loaded
assert not created, created
"""
    )


def test_api_models_re_export_the_service_result_classes():
    _run_clean(
        """
import src.api.models as api_models
import src.services.import_models as import_models

for name in (
    "FileValidationResult",
    "ImportValidationResponse",
    "ImportCapabilities",
    "ImportResultResponse",
):
    assert getattr(api_models, name) is getattr(import_models, name), name
"""
    )

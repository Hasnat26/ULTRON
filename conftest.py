"""Repo-root pytest hook: pytest.ini puts every sandbox under .pytest_tmp/pytest, and .pytest_tmp is git-ignored, so a fresh clone does not have it."""
import os

os.makedirs(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".pytest_tmp"), exist_ok=True)

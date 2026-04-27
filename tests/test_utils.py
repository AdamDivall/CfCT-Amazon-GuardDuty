"""Tests for utility functions."""
import importlib
import os
import sys

import pytest


def _import_index():
    """Import the index module fresh (needed because module-level env var reads)."""
    # Remove cached module if present
    if 'lambda.index' in sys.modules:
        del sys.modules['lambda.index']
    if 'index' in sys.modules:
        del sys.modules['index']

    # Add lambda dir to path so we can import index directly
    lambda_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'lambda')
    if lambda_dir not in sys.path:
        sys.path.insert(0, lambda_dir)

    import index
    return index


class TestChunks:
    """Tests for the chunks() utility function."""

    def test_chunks_even_split(self):
        index = _import_index()
        result = list(index.chunks([1, 2, 3, 4], 2))
        assert result == [[1, 2], [3, 4]]

    def test_chunks_uneven_split(self):
        index = _import_index()
        result = list(index.chunks([1, 2, 3, 4, 5], 2))
        assert result == [[1, 2], [3, 4], [5]]

    def test_chunks_empty_list(self):
        index = _import_index()
        result = list(index.chunks([], 50))
        assert result == []

    def test_chunks_single_item(self):
        index = _import_index()
        result = list(index.chunks([1], 50))
        assert result == [[1]]

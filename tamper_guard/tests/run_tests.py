# -*- coding: utf-8 -*-
"""统一测试入口：优先使用 pytest（含 test_v13.py 与 test_v14.py）；
未安装 pytest 时退回 unittest（仅运行 unittest 风格用例，test_v14.py 会被跳过）。"""
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_PLUGIN = os.path.dirname(_HERE)
if _PLUGIN not in sys.path:
    sys.path.insert(0, _PLUGIN)

if __name__ == '__main__':
    try:
        import pytest
    except ImportError:
        pytest = None
    if pytest is not None:
        sys.exit(pytest.main(['-q', _HERE]))
    suite = unittest.defaultTestLoader.discover(_HERE, pattern='test_*.py')
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if res.wasSuccessful() else 1)

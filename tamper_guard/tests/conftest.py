# -*- coding: utf-8 -*-
"""pytest 全局夹具：确保插件目录在 sys.path 首位，并隔离测试数据目录。"""
import os
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_PLUGIN = os.path.dirname(_HERE)
if _PLUGIN not in sys.path:
    sys.path.insert(0, _PLUGIN)

# unittest 测试（test_v13.py）会在导入前自行设置 TG_DATA_DIR；
# 这里只兜底，保证 pytest 单独收集 test_v14.py 时也不会写到生产数据目录。
if not os.environ.get('TG_DATA_DIR'):
    os.environ['TG_DATA_DIR'] = os.path.join(tempfile.mkdtemp(prefix='tg_pytest_'), 'data')

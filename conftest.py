"""
Pytest configuration and shared fixtures for banned_functions tests.

Since banned_functions.py depends on IDAPython (idaapi, idc, idautils),
which is only available inside IDA Pro, we mock these modules so that
the script can be imported and tested in a standard Python environment.
"""
import sys
import types
from unittest.mock import MagicMock

import pytest


def create_ida_mocks():
    """Create mock modules for idaapi, idc, and idautils."""
    idaapi_mock = types.ModuleType("idaapi")
    idc_mock = types.ModuleType("idc")
    idautils_mock = types.ModuleType("idautils")

    # idaapi functions used by the script
    idaapi_mock.get_import_module_qty = MagicMock(return_value=0)
    idaapi_mock.get_import_module_name = MagicMock(return_value="")
    idaapi_mock.enum_import_names = MagicMock(return_value=True)
    idaapi_mock.add_bpt = MagicMock()
    idaapi_mock.del_bpt = MagicMock()

    # idc functions used by the script
    idc_mock.BPT_SOFT = 1

    return idaapi_mock, idc_mock, idautils_mock


@pytest.fixture(autouse=True)
def mock_ida_modules(monkeypatch):
    """Inject mock IDA modules before each test and reset global state."""
    idaapi_mock, idc_mock, idautils_mock = create_ida_mocks()

    monkeypatch.setitem(sys.modules, "idaapi", idaapi_mock)
    monkeypatch.setitem(sys.modules, "idc", idc_mock)
    monkeypatch.setitem(sys.modules, "idautils", idautils_mock)

    yield {
        "idaapi": idaapi_mock,
        "idc": idc_mock,
        "idautils": idautils_mock,
    }


@pytest.fixture
def fresh_module(mock_ida_modules):
    """Import a fresh copy of banned_functions with reset global state.

    Returns a tuple of (module, ida_mocks_dict) so tests can configure
    mock behavior and inspect calls.
    """
    # Remove cached module to force re-import with fresh globals
    if "banned_functions" in sys.modules:
        del sys.modules["banned_functions"]

    import banned_functions

    # Inject builtins that IDA normally provides into the module namespace
    idaapi = mock_ida_modules["idaapi"]
    banned_functions.XrefsTo = MagicMock(return_value=[])
    banned_functions.XrefTypeName = MagicMock(return_value="")
    banned_functions.CodeRefsTo = MagicMock(return_value=[])
    banned_functions.DataRefsTo = MagicMock(return_value=[])
    banned_functions.check_bpt = MagicMock(return_value=0)
    banned_functions.enable_bpt = MagicMock()
    banned_functions.BPT_SOFT = 1

    return banned_functions, mock_ida_modules

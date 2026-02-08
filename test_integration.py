"""Integration tests that exercise the full ToggleBreakpoints -> iatCallback pipeline.

These tests simulate IDA's behavior: ToggleBreakpoints calls enum_import_names
which in turn invokes iatCallback for each import. We wire the mock so that
enum_import_names actually calls the callback, creating a realistic end-to-end flow.
"""
from unittest.mock import MagicMock


def make_xref(xref_type_name, module):
    """Helper: create a mock xref object and configure XrefTypeName."""
    xref = MagicMock()
    xref.type = hash(xref_type_name) & 0xFF
    module.XrefTypeName.return_value = xref_type_name
    return xref


class TestEndToEndDirectIAT:
    """Full pipeline: ToggleBreakpoints -> enum_import_names -> iatCallback
    for a PE/COFF binary with direct IAT calls."""

    def _setup_enum_callback(self, mod, mocks, imports_by_module):
        """Wire enum_import_names to actually invoke iatCallback."""
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = len(imports_by_module)
        module_names = list(imports_by_module.keys())
        idaapi.get_import_module_name.side_effect = module_names

        def fake_enum(idx, callback):
            mod_name = module_names[idx]
            for addr, func_name, ordinal in imports_by_module[mod_name]:
                callback(addr, func_name, ordinal)
            return True

        idaapi.enum_import_names.side_effect = fake_enum

    def test_single_module_with_banned_and_safe_functions(self, fresh_module, capsys):
        mod, mocks = fresh_module

        xref = make_xref("Code_Near_Call", mod)
        mod.XrefsTo.return_value = [xref]
        mod.CodeRefsTo.return_value = [0x401000]
        mod.check_bpt.return_value = 0

        self._setup_enum_callback(mod, mocks, {
            "msvcrt.dll": [
                (0x600000, "strcpy", 1),
                (0x600008, "malloc", 2),
                (0x600010, "free", 3),
                (0x600018, "sprintf", 4),
            ]
        })

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()

        assert "strcpy" in captured.out
        assert "sprintf" in captured.out
        assert "malloc" not in captured.out.split("banned functions were found")[1]
        assert mod.bpflag == 1
        assert mod.codeflag == 1
        assert mocks["idaapi"].add_bpt.call_count == 2  # strcpy + sprintf

    def test_multiple_modules_with_banned_functions(self, fresh_module, capsys):
        mod, mocks = fresh_module

        xref = make_xref("Code_Near_Call", mod)
        mod.XrefsTo.return_value = [xref]
        mod.CodeRefsTo.return_value = [0x401000, 0x402000]
        mod.check_bpt.return_value = 0

        self._setup_enum_callback(mod, mocks, {
            "kernel32.dll": [
                (0x600000, "lstrcpyA", 1),
                (0x600008, "CreateFileA", 2),
            ],
            "msvcrt.dll": [
                (0x700000, "gets", 1),
                (0x700008, "printf", 2),
            ]
        })

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()

        assert "lstrcpyA" in captured.out
        assert "gets" in captured.out
        assert "Breakpoints added" in captured.out

    def test_no_banned_functions_end_to_end(self, fresh_module, capsys):
        mod, mocks = fresh_module

        self._setup_enum_callback(mod, mocks, {
            "kernel32.dll": [
                (0x600000, "CreateFileA", 1),
                (0x600008, "CloseHandle", 2),
            ]
        })

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()
        assert "No banned functions found" in captured.out

    def test_toggle_add_then_delete_cycle(self, fresh_module, capsys):
        """Run ToggleBreakpoints twice to verify the add-then-delete cycle.

        First run: BPs don't exist -> adds them.
        Second run: BPs exist -> deletes them.

        Note: Because iatCallback uses 'name not in checked' to skip
        already-processed functions, the second call won't re-process
        them. This test documents that the toggle relies on IDA session
        state rather than re-scanning imports.
        """
        mod, mocks = fresh_module
        idaapi = mocks["idaapi"]

        xref = make_xref("Code_Near_Call", mod)
        mod.XrefsTo.return_value = [xref]
        mod.CodeRefsTo.return_value = [0x401000]
        mod.check_bpt.return_value = 0

        imports = {
            "msvcrt.dll": [
                (0x600000, "strcpy", 1),
            ]
        }

        # First run: adds breakpoints
        self._setup_enum_callback(mod, mocks, imports)
        mod.ToggleBreakpoints()
        captured = capsys.readouterr()
        assert "Added BP" in captured.out
        assert idaapi.add_bpt.call_count == 1

        # Re-setup because side_effect lists are consumed
        self._setup_enum_callback(mod, mocks, imports)

        # Second run: strcpy is already in checked, so it's skipped
        # This documents the current toggle design
        mod.ToggleBreakpoints()
        captured2 = capsys.readouterr()
        # No new BPs added or deleted for already-checked functions
        assert idaapi.add_bpt.call_count == 1  # Still 1 from first run


class TestEndToEndELF:
    """Full pipeline for ELF binaries (GOT/PLT pattern)."""

    def _setup_enum_callback(self, mod, mocks, imports_by_module):
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = len(imports_by_module)
        module_names = list(imports_by_module.keys())
        idaapi.get_import_module_name.side_effect = module_names

        def fake_enum(idx, callback):
            mod_name = module_names[idx]
            for addr, func_name, ordinal in imports_by_module[mod_name]:
                callback(addr, func_name, ordinal)
            return True

        idaapi.enum_import_names.side_effect = fake_enum

    def test_elf_binary_end_to_end(self, fresh_module, capsys):
        mod, mocks = fresh_module

        xref = make_xref("Code_Near_Jump", mod)
        mod.XrefsTo.return_value = [xref]
        mod.DataRefsTo.return_value = [0x601000]

        call_count = [0]
        def code_refs_side_effect(addr, flag):
            call_count[0] += 1
            if call_count[0] % 2 == 1:
                return [0x400500]  # PLT stub
            else:
                return [0x400A00]  # Actual caller
        mod.CodeRefsTo.side_effect = code_refs_side_effect
        mod.check_bpt.return_value = 0

        self._setup_enum_callback(mod, mocks, {
            "libc.so.6": [
                (0x500000, "strcpy", 1),
                (0x500008, "read", 2),
            ]
        })

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()

        assert "ELF" in captured.out
        assert "GOT" in captured.out
        assert "strcpy" in captured.out
        assert mod.codeflag == 2


class TestEndToEndIntermediaryJmp:
    """Full pipeline for PE/COFF with intermediary jmp to IAT."""

    def _setup_enum_callback(self, mod, mocks, imports_by_module):
        idaapi = mocks["idaapi"]
        idaapi.get_import_module_qty.return_value = len(imports_by_module)
        module_names = list(imports_by_module.keys())
        idaapi.get_import_module_name.side_effect = module_names

        def fake_enum(idx, callback):
            mod_name = module_names[idx]
            for addr, func_name, ordinal in imports_by_module[mod_name]:
                callback(addr, func_name, ordinal)
            return True

        idaapi.enum_import_names.side_effect = fake_enum

    def test_intermediary_jmp_end_to_end(self, fresh_module, capsys):
        mod, mocks = fresh_module

        xref = make_xref("Data_Read", mod)
        mod.XrefsTo.return_value = [xref]
        mod.DataRefsTo.return_value = [0x500000]
        mod.CodeRefsTo.return_value = [0x401000]
        mod.check_bpt.return_value = 0

        self._setup_enum_callback(mod, mocks, {
            "msvcrt.dll": [
                (0x600000, "strcpy", 1),
            ]
        })

        mod.ToggleBreakpoints()
        captured = capsys.readouterr()

        assert "intermediary jmp to IAT" in captured.out
        assert "strcpy" in captured.out
        assert mod.codeflag == 0  # Not set to 1 for Data_Read path
        assert mod.bpflag == 1

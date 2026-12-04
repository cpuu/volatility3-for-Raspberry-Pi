# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Module ELF reconstruction regressions for allocation and index handling."""

from types import SimpleNamespace as NS
from unittest.mock import patch
import struct
import pytest
from volatility3.framework.symbols.linux.utilities.modules import ModuleExtract


@pytest.mark.parametrize(
    "bits,arch,machine,size",
    [(32, "Intel32", 3, 52), (64, "Intel64", 62, 64), (64, "AArch64", 183, 64)],
)
def test_elf_machine_matches_architecture(bits, arch, machine, size):
    header = ModuleExtract._make_elf_header(bits, 128, 4, arch)
    assert len(header) == size
    assert struct.unpack_from("<H", header, 18)[0] == machine
    assert header[4] == (1 if bits == 32 else 2)


def test_aarch64_cannot_be_mislabeled_as_elf32():
    with pytest.raises(ValueError):
        ModuleExtract._make_elf_header(32, 128, 4, "AArch64")


@pytest.mark.parametrize("info", [0, 1, 2, 17, 18, 33, 34])
def test_preserves_valid_local_global_weak_and_mapping_symbol_info(info):
    sym = NS(st_info=info)
    assert ModuleExtract._get_st_info_for_sym(sym, 4096, ".text") == bytes([info])


@pytest.mark.parametrize(
    "name", [".plt", ".text.ftrace_trampoline", ".init.plt", ".text.hot"]
)
def test_arm64_code_sections_are_executable(name):
    assert ModuleExtract._calc_sect_flags(name) & 4


@pytest.mark.parametrize("name", [".strtab", ".symtab", ".shstrtab"])
def test_rebuilt_metadata_is_not_marked_allocated(name):
    assert ModuleExtract._calc_sect_flags(name) == 0


def test_reconstruction_excludes_freed_sections_and_remaps_symbols_to_final_order():
    reads = []
    memory = {4096: bytes(range(256)), 20480: bytes(256)}
    memory[20480] = memory[20480][:176] + b"\x00fn\x00" + bytes(76)

    def read(address, size):
        reads.append((address, size))
        for base, content in memory.items():
            if base <= address and address + size <= base + len(content):
                return content[address - base : address - base + size]
        raise AssertionError("Read crossed a gap or freed allocation")

    layer = NS(read=read, metadata={"architecture": "AArch64"})
    syms = [
        NS(st_name=0, st_value=0, st_info=0, st_shndx=0, st_other=0, st_size=0),
        NS(st_name=1, st_value=4100, st_info=2, st_shndx=37, st_other=0, st_size=8),
    ]

    def get_type(name):
        return NS(size={"Elf64_Sym": 24, "Elf64_Ehdr": 64, "Elf64_Shdr": 64}[name])

    kernel = NS(
        layer_name="kernel",
        symbol_table_name="symbols",
        get_type=get_type,
        object=lambda *a, **k: syms,
    )
    context = NS(modules={"kernel": kernel}, layers={"kernel": layer})
    section_specs = [
        (".data", 20480),
        (".init.text", 36864),
        (".text", 4096),
        (".strtab", 38912),
        (".symtab", 38400),
    ]
    sections = [
        NS(address=addr, get_name=lambda name=name: name)
        for name, addr in section_specs
    ]
    module = NS(
        mem=[NS(base=4096, size=256), NS(base=20480, size=256), NS(base=0, size=0)],
        has_member=lambda name: name == "mem",
        section_symtab=20608,
        section_strtab=20656,
        num_symtab=2,
        get_sections=lambda: iter(sections),
        sect_attrs=NS(nsections=5),
        vol=NS(offset=20480),
    )
    with patch(
        "volatility3.framework.symbols.linux.utilities.modules.symbols.symbol_table_is_64bit",
        return_value=True,
    ):
        data = ModuleExtract.extract_module(context, "kernel", module)
    offset = struct.unpack_from("<Q", data, 40)[0]
    count = struct.unpack_from("<H", data, 60)[0]
    headers = [
        struct.unpack_from("<IIQQQQIIQQ", data, offset + i * 64) for i in range(count)
    ]
    assert count == 6
    text, data_section, strings, symbols = headers[1:5]
    assert (text[3], text[5]) == (4096, 256)
    assert (data_section[3], data_section[5]) == (20480, 128)
    assert symbols[6] == 3
    assert symbols[7] == 2
    assert data[symbols[4] : symbols[4] + 24] == bytes(24)
    sym = struct.unpack_from("<IBBHQQ", data, symbols[4] + 24)
    assert sym == (1, 2, 0, 1, 4, 8)
    assert data[text[4] + sym[4] : text[4] + sym[4] + sym[5]] == bytes(range(4, 12))
    assert all((address < 36864 for address, size in reads))

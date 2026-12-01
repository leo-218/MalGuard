import struct
import pytest

@pytest.fixture
def pe_bytes():
    """A minimal inert PE32 image constructed as bytes; never executed."""
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14C, 1, 0, 0, 0, 224, 0x102)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x10B)
    struct.pack_into("<I", data, optional+4, 512)
    struct.pack_into("<I", data, optional+16, 0x1000)
    struct.pack_into("<I", data, optional+20, 0x1000)
    struct.pack_into("<I", data, optional+28, 0x400000)
    struct.pack_into("<I", data, optional+32, 0x1000)
    struct.pack_into("<I", data, optional+36, 512)
    struct.pack_into("<I", data, optional+56, 0x2000)
    struct.pack_into("<I", data, optional+60, 512)
    struct.pack_into("<H", data, optional+68, 3)
    struct.pack_into("<I", data, optional+92, 16)
    section = optional + 224
    struct.pack_into("<8sIIIIIIHHI", data, section, b".text\0\0\0", 512, 0x1000, 512, 512, 0, 0, 0, 0, 0x60000020)
    data[512] = 0xC3
    return bytes(data)

@pytest.fixture
def pe_file(tmp_path, pe_bytes):
    path = tmp_path / "mau_tieng_Viet.exe"
    path.write_bytes(pe_bytes)
    return path

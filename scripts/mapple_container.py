"""Bounds and provenance checks for the diagnostic MAPPLEPL staging container."""
import hashlib
import struct

HEADER = struct.Struct('<8sII7Q608s')
SEGMENT = struct.Struct('<4Q')


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def validate(payload, kernel_bytes, build_report):
    if len(payload) < HEADER.size:
        raise ValueError('truncated MAPPLEPL header')
    magic, version, count, base, entry, adt_offset, phys_base, top, mem_size, adt_size, command = HEADER.unpack_from(payload)
    expected_segments = build_report['kernel']['segments']
    if magic != b'MAPPLEPL' or version != 1 or count != len(expected_segments) or not 1 <= count <= 64:
        raise ValueError('MAPPLEPL header/version/segment count mismatch')
    if adt_offset != len(payload) or any((phys_base, mem_size, adt_size)):
        raise ValueError('MAPPLEPL must end at ADT offset with physical fields unset')
    terminator = command.find(b'\0')
    if terminator < 0 or any(command[terminator:]):
        raise ValueError('invalid MAPPLEPL command line field')
    expected_top = (max(s['vmaddr'] + s['vmsize'] for s in expected_segments) + 4095) & ~4095
    if base != min(s['vmaddr'] for s in expected_segments) or top != expected_top:
        raise ValueError('MAPPLEPL virtual bounds differ from build report')
    ranges = []
    actual = []
    table_end = HEADER.size + count * SEGMENT.size
    for index, expected in enumerate(expected_segments):
        va, size, offset, length = SEGMENT.unpack_from(payload, HEADER.size + index * SEGMENT.size)
        if (va, size, length) != (expected['vmaddr'], expected['vmsize'], expected['filesize']):
            raise ValueError('MAPPLEPL segment metadata differs from build report')
        if offset < table_end or offset + length > adt_offset or offset & 7:
            raise ValueError('MAPPLEPL segment data bounds/alignment invalid')
        if any(payload[offset + length: min(adt_offset, (offset + length + 7) & ~7)]):
            raise ValueError('MAPPLEPL segment padding is not zero')
        if any(offset < end and start < offset + length for start, end in ranges):
            raise ValueError('MAPPLEPL segment data overlaps')
        ranges.append((offset, offset + length))
        actual.append(dict(name=expected['name'], vmaddr=va, vmsize=size,
                           filesize=length, sha256=sha256(payload[offset:offset + length])))
    cursor = table_end
    for start, end in sorted(ranges):
        if start < cursor:
            raise ValueError('MAPPLEPL segment data overlaps or is out of bounds')
        if any(payload[cursor:start]):
            raise ValueError('MAPPLEPL contains nonzero data outside segments')
        cursor = end
    if any(payload[cursor:adt_offset]):
        raise ValueError('MAPPLEPL trailing padding is not zero')
    if not any(s['vmaddr'] <= entry < s['vmaddr'] + s['filesize'] and s['protection'] & 4
               for s in expected_segments):
        raise ValueError('MAPPLEPL entry is outside executable segment')
    if entry != int(build_report['kernel']['entry_va'], 16):
        raise ValueError('MAPPLEPL entry differs from build report')
    return dict(valid=True, format='MAPPLEPL-v1', bytes=len(payload), sha256=sha256(payload),
                segment_count=count, segments=actual, kernel_sha256=sha256(kernel_bytes),
                physical_fields_unassigned=True)

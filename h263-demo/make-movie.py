#!/usr/bin/env python3
"""make-movie.py IN.mov OUT.bin: prepares a silent FFmpeg movie for QuickTime on a 68k Mac.

QuickTime reads a movie one chunk at a time. FFmpeg puts the whole of a silent movie in one
chunk, and this gives it chunks of 12 pictures. It also copies the movie's index to a 'moov'
resource, where older versions of QuickTime look for it. The result is a MacBinary file.
Needs macresources."""
import os
import struct
import sys

from macresources import Resource, make_file

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'mac', 'tools'))
from disk import write_macbinary  # noqa: E402

PER_CHUNK = 12
TABLES = (b'moov', b'trak', b'mdia', b'minf', b'stbl')


def atoms(b, start, end):
    while start < end:
        size, kind = struct.unpack('>I4s', b[start:start + 8])
        yield kind, start, size
        start += size


def find(b, start, end, path):
    for kind, at, size in atoms(b, start, end):
        if kind == path[0]:
            return (at, size) if len(path) == 1 else find(b, at + 8, at + size, path[1:])
    sys.exit(f'The movie has no {path[0].decode()} atom.')


def atom(kind, data):
    return struct.pack('>I4s', 8 + len(data), kind) + data


def numbers(b, table, skip, width=1):
    at, _ = find(b, 0, len(b), TABLES + (table,))
    count, = struct.unpack('>I', b[at + skip - 4:at + skip])
    return struct.unpack(f'>{count * width}I', b[at + skip:at + skip + 4 * count * width])


def rechunk(b):
    sizes = numbers(b, b'stsz', 20)
    chunks = numbers(b, b'stco', 16)
    runs = numbers(b, b'stsc', 16, 3)
    offsets = []
    for i, at in enumerate(chunks, 1):
        for _ in range([n for first, n in zip(runs[::3], runs[1::3]) if first <= i][-1]):
            offsets.append(at)
            at += sizes[len(offsets) - 1]
    if len(offsets) != len(sizes) or any(a + n != c for a, n, c in zip(offsets, sizes, offsets[1:])):
        sys.exit('The pictures are not in one piece, so the movie may have another track.')
    new = offsets[::PER_CHUNK]
    rows = [(1, PER_CHUNK, 1)]
    if len(sizes) % PER_CHUNK:
        rows.append((len(new), len(sizes) % PER_CHUNK, 1))
    tables = {
        b'stco': struct.pack(f'>II{len(new)}I', 0, len(new), *new),
        b'stsc': struct.pack('>II', 0, len(rows)) + b''.join(struct.pack('>III', *r) for r in rows),
    }

    def rebuild(at, size, kind):
        if kind in tables:
            return atom(kind, tables[kind])
        if kind in TABLES:
            return atom(kind, b''.join(rebuild(p, n, k) for k, p, n in atoms(b, at + 8, at + size)))
        return b[at:at + size]

    at, size = find(b, 0, len(b), (b'moov',))
    if at + size != len(b):
        sys.exit("The index has to be at the end of the file. Leave out FFmpeg's faststart flag.")
    return b[:at], rebuild(at, size, b'moov')


source, out = sys.argv[1:]
data, index = rechunk(open(source, 'rb').read())
# The resource's index points to the data in this file, which QuickTime 2 calls an alias.
rsrc = make_file([Resource(b'moov', 128, name='Movie', data=index.replace(b'url ', b'alis'))])
name = os.path.splitext(os.path.basename(source))[0] + '.mov'
write_macbinary(out, name, b'MooV', b'TVOD', 0, data + index, rsrc)
print('Wrote', out)

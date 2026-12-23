#!/usr/bin/env python

import lief
import sys

STUB_PATH = r'stage-01\bin\stub.exe'
INPUT = sys.argv[1]
OUTPUT = 'out.exe'

if len(sys.argv) > 2:
    OUTPUT = sys.argv[2]

pe_out = lief.PE.parse(STUB_PATH)
pe_in = lief.PE.parse(INPUT)
dos_stub = pe_out.dos_stub.tobytes()

pe_out.optional_header.subsystem = pe_in.optional_header.subsystem
pe_out.optional_header.imagebase = pe_in.optional_header.imagebase

with open(INPUT, 'rb') as f:
    payload = f.read()

# add payload section
s = lief.PE.Section('.x')
s.content = list(payload)
pe_out.add_section(s, lief.PE.SECTION_TYPES.DATA)

# create final executable and restore original DOS stub
pe_out.write(OUTPUT)

with open(OUTPUT, 'rb+') as f:
    f.seek(0x40)
    f.write(dos_stub)

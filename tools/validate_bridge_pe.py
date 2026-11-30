from pathlib import Path
import hashlib, json, struct

p=Path("bridge-out/bridge_payload.dll")
b=p.read_bytes()
pe=struct.unpack_from("<I",b,0x3c)[0]
assert b[pe:pe+4] == b"PE\0\0"
assert struct.unpack_from("<H",b,pe+4)[0] == 0x14c
opt=pe+24
assert struct.unpack_from("<H",b,opt)[0] == 0x10b
imp=struct.unpack_from("<II",b,opt+96+8)
assert imp == (0,0), imp
secs=struct.unpack_from("<H",b,pe+6)[0]
assert secs==2, secs
sec_names=[]
sec_off=opt+struct.unpack_from("<H",b,pe+20)[0]
for i in range(secs):
    off=sec_off+i*40
    sec_names.append(b[off:off+8].split(b"\0")[0].decode("ascii"))
assert sec_names==[".text",".reloc"], sec_names
rel_rva,rel_size=struct.unpack_from("<II",b,opt+96+5*8)
assert (rel_rva,rel_size)==(0x3000,0x160),(hex(rel_rva),hex(rel_size))
# Map RVA to raw offset using the section table.
rel_raw=None
for i in range(secs):
    off=sec_off+i*40
    vs,va,raw_size,raw_ptr=struct.unpack_from("<IIII",b,off+8)
    if va<=rel_rva<va+max(vs,raw_size):
        rel_raw=raw_ptr+rel_rva-va
        break
assert rel_raw is not None
page,block_size=struct.unpack_from("<II",b,rel_raw)
assert (page,block_size)==(0x1000,0x160),(hex(page),hex(block_size))
entries=[struct.unpack_from("<H",b,rel_raw+8+2*i)[0] for i in range((block_size-8)//2)]
highlow=sum(1 for x in entries if x>>12==3)
assert highlow==172, highlow
assert all((x>>12)==3 or x==0 for x in entries)
print(json.dumps({
    "size":len(b),
    "sha256":hashlib.sha256(b).hexdigest(),
    "machine":"i386",
    "pe":"PE32",
    "sections":sec_names,
    "imports":imp,
    "relocation_directory":{"rva":hex(rel_rva),"size":hex(rel_size),"highlow_entries":highlow},
    "result":"PASS"
},indent=2))

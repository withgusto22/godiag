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
sections=[]
for i in range(secs):
    off=sec_off+i*40
    name=b[off:off+8].split(b"\0")[0].decode("ascii")
    sec_names.append(name)
    vs,va,raw_size,raw_ptr=struct.unpack_from("<IIII",b,off+8)
    sections.append((name,vs,va,raw_size,raw_ptr))
assert sec_names==[".text",".reloc"], sec_names

def rva_to_raw(rva):
    for _,vs,va,raw_size,raw_ptr in sections:
        if va <= rva < va + max(vs,raw_size):
            off=raw_ptr+rva-va
            assert 0 <= off < len(b), hex(off)
            return off
    raise AssertionError("unmapped RVA "+hex(rva))

rel_rva,rel_size=struct.unpack_from("<II",b,opt+96+5*8)
assert rel_rva==0x3000 and rel_size>=8,(hex(rel_rva),hex(rel_size))
cursor=rva_to_raw(rel_rva)
end=cursor+rel_size
blocks=[]
highlow=0
entry_types=set()
while cursor<end:
    assert cursor+8<=end
    page,block_size=struct.unpack_from("<II",b,cursor)
    assert page%0x1000==0 and block_size>=8 and block_size%4==0
    assert cursor+block_size<=end
    entries=[struct.unpack_from("<H",b,cursor+8+2*i)[0]
             for i in range((block_size-8)//2)]
    for entry in entries:
        typ=entry>>12
        entry_types.add(typ)
        if typ==3: highlow+=1
    blocks.append((page,block_size))
    cursor+=block_size
assert cursor==end
assert highlow>0 and entry_types.issubset({0,3}),(highlow,entry_types)
print(json.dumps({
    "size":len(b),
    "sha256":hashlib.sha256(b).hexdigest(),
    "machine":"i386",
    "pe":"PE32",
    "sections":sec_names,
    "imports":imp,
    "relocation_directory":{"rva":hex(rel_rva),"size":hex(rel_size),
                            "blocks":[{"page":hex(page),"size":hex(size)} for page,size in blocks],
                            "highlow_entries":highlow},
    "result":"PASS"
},indent=2))

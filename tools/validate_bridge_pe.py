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
print(json.dumps({
    "size":len(b),
    "sha256":hashlib.sha256(b).hexdigest(),
    "machine":"i386",
    "pe":"PE32",
    "sections":secs,
    "imports":imp,
    "result":"PASS"
},indent=2))

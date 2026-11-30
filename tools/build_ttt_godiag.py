#!/usr/bin/env python3
import argparse, hashlib, json, re, struct
from pathlib import Path

A=lambda n,a:(n+a-1)&~(a-1)
def U16(b,o): return struct.unpack_from("<H",b,o)[0]
def U32(b,o): return struct.unpack_from("<I",b,o)[0]
def P16(b,o,v): struct.pack_into("<H",b,o,v)
def P32(b,o,v): struct.pack_into("<I",b,o,v)

def checksum(data, off):
    c=0; i=0
    while i<len(data):
        if off<=i<off+4: i+=2; continue
        w=data[i] | ((data[i+1]<<8) if i+1<len(data) else 0)
        c=(c&0xffff)+w+(c>>16); c=(c&0xffff)+(c>>16); i+=2
    c=(c&0xffff)+(c>>16); return (c&0xffff)+len(data)

def pe(b):
    if b[:2]!=b"MZ": raise ValueError("MZ")
    nt=U32(b,0x3c)
    if b[nt:nt+4]!=b"PE\0\0": raise ValueError("PE")
    fh=nt+4; n=U16(b,fh+2); osz=U16(b,fh+16); opt=fh+20; so=opt+osz
    if U16(b,opt)!=0x10b: raise ValueError("PE32 required")
    ss=[]
    for i in range(n):
        o=so+i*40; vs,va,rs,rp=struct.unpack_from("<IIII",b,o+8)
        ss.append(dict(name=b[o:o+8].split(b"\0")[0],vs=vs,va=va,rs=rs,rp=rp,chars=U32(b,o+36),off=o))
    def raw(r):
        for s in ss:
            if s["va"]<=r<s["va"]+max(s["vs"],s["rs"]):
                q=s["rp"]+r-s["va"]
                if q<len(b): return q
        raise ValueError("unmapped RVA "+hex(r))
    return dict(nt=nt,fh=fh,opt=opt,osz=osz,so=so,n=n,ss=ss,raw=raw)

def reloc_blocks(b,rva,size,raw):
    at=raw(rva); end=at+size; out=[]
    while at<end:
        if at+8>end: raise ValueError("truncated reloc")
        page,sz=struct.unpack_from("<II",b,at)
        if sz<8 or sz%4 or at+sz>end: raise ValueError("bad reloc block")
        es=[U16(b,at+8+2*i) for i in range((sz-8)//2)]
        out.append((page,es,sz,at)); at+=sz
    if at!=end: raise ValueError("reloc parse mismatch")
    return out

def block_bytes(page, entries):
    es=list(entries)
    if len(es)%2: es.append(0)
    return struct.pack("<II",page,8+2*len(es))+b"".join(struct.pack("<H",x) for x in es)

def map_symbol(map_path, symbol, image_base):
    text=Path(map_path).read_text(errors="replace")
    for line in text.splitlines():
        if re.search(r"\b"+re.escape(symbol)+r"\b",line):
            m=re.search(r"\b([0-9A-Fa-f]{8,16})\s+"+re.escape(symbol)+r"\b",line)
            if m:
                va=int(m.group(1),16)
                return va-image_base
    raise ValueError("TLS callback symbol absent from linker map: "+symbol)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--input",required=True)
    ap.add_argument("--payload",required=True)
    ap.add_argument("--map",required=True)
    ap.add_argument("--output",required=True)
    ap.add_argument("--report",required=True)
    a=ap.parse_args()
    original=Path(a.input).read_bytes()
    if hashlib.sha256(original).hexdigest()!="5e58692d58ca3fe282a3a5eeb2f534c31178a701e78c102497eee4cbfd7d3696":
        raise SystemExit("input is not the selected ttt(1).exe")
    ob=bytearray(original); pe0=pe(ob); fh,opt,so=pe0["fh"],pe0["opt"],pe0["so"]
    if pe0["n"]!=6 or U16(ob,fh)!=0x14c or U32(ob,opt+28)!=0x400000 or U32(ob,opt+56)!=0x11da000:
        raise SystemExit("unexpected source PE identity")
    fa,sa=U32(ob,opt+36),U32(ob,opt+32)
    if fa!=0x200 or sa!=0x1000: raise SystemExit("unexpected PE alignment")
    pb=Path(a.payload).read_bytes(); pp=pe(pb)
    if pp["n"]!=2: raise SystemExit("payload must have .text plus .reloc")
    ts=next((s for s in pp["ss"] if s["name"]==b".text"),None)
    if not ts or ts["va"]!=0x1000: raise SystemExit("payload .text missing or at unexpected RVA")
    if U32(pb,pp["opt"]+96+8)!=0: raise SystemExit("payload has imports; it must be freestanding")
    tls_off=map_symbol(a.map,"_TTT_GD_TlsBootstrap@12",0x400000)
    state_rva=map_symbol(a.map,"_g_BootstrapState",0x400000)
    install_count_rva=map_symbol(a.map,"_g_CallbackInstallCount",0x400000)
    if not (0<=tls_off<ts["vs"]): raise SystemExit("TLS callback symbol not within payload .text")
    rr,rs=struct.unpack_from("<II",pb,pp["opt"]+96+5*8)
    pr=reloc_blocks(pb,rr,rs,pp["raw"])
    text=bytearray(pb[ts["rp"]:ts["rp"]+ts["rs"]])
    new_va=0x11da000
    delta=new_va-ts["va"]
    new_relocs={}
    patched=0
    for page,entries,_,_ in pr:
        for ent in entries:
            typ=ent>>12; off=ent&0xfff
            if typ==0: continue
            if typ!=3: raise SystemExit("unsupported payload relocation type "+str(typ))
            site=page+off-ts["va"]
            if site<0 or site+4>len(text): raise SystemExit("reloc patch site outside .text")
            old=U32(text,site); new=(old+delta)&0xffffffff; P32(text,site,new)
            newpage=new_va+(page-ts["va"])
            new_relocs.setdefault(newpage,[]).append((3<<12)|off)
            patched+=1
    vs=ts["vs"]; rsraw=A(ts["rs"],fa); rp=A(len(ob),fa)
    if rp!=len(ob): ob.extend(b"\0"*(rp-len(ob)))
    ob.extend(bytes(text).ljust(rsraw,b"\0"))
    imgsize=A(new_va+vs,sa)
    # Preserve first TLS callback; append ours in slot 2.
    tls_rva,tls_size=struct.unpack_from("<II",ob,opt+96+9*8)
    if tls_rva!=0x11d65a0 or tls_size!=0x18: raise SystemExit("unexpected TLS directory")
    tls_raw=pe0["raw"](tls_rva); callbacks_va=U32(ob,tls_raw+12)
    callbacks_rva=callbacks_va-0x400000; callbacks_raw=pe0["raw"](callbacks_rva)
    original_cb=U32(ob,callbacks_raw)
    if original_cb!=0x15d9200 or U32(ob,callbacks_raw+4)!=0: raise SystemExit("unexpected original TLS callback array")
    callback_va=0x400000+new_va+tls_off
    P32(ob,callbacks_raw+4,callback_va)
    # Reuse the ABSOLUTE pad word in the existing first relocation block.
    br,bs=struct.unpack_from("<II",ob,opt+96+5*8)
    oldrel=reloc_blocks(ob,br,bs,pe0["raw"])
    if len(oldrel)!=2 or oldrel[0][0]!=0x11d6000 or oldrel[0][2]!=0x14 or oldrel[0][1][-1]!=0:
        raise SystemExit("original relocation layout mismatch")
    P16(ob,oldrel[0][3]+8+2*(len(oldrel[0][1])-1),(3<<12)|0x5c4)
    append=b"".join(block_bytes(pg,es) for pg,es in sorted(new_relocs.items()))
    reloc_append_at=pe0["raw"](br)+bs
    last_raw_end=max(s["rp"]+s["rs"] for s in pe0["ss"])
    if reloc_append_at+len(append)>last_raw_end: raise SystemExit("insufficient reserved raw space for base relocations")
    ob[reloc_append_at:reloc_append_at+len(append)]=append
    new_reloc_size=bs+len(append)
    struct.pack_into("<II",ob,opt+96+5*8,br,new_reloc_size)
    if so+7*40>U32(ob,opt+60): raise SystemExit("no free PE header slot for section 7")
    h=so+6*40; ob[h:h+40]=b"\0"*40; ob[h:h+8]=b".godiag\0"
    struct.pack_into("<IIIIIIHHI",ob,h+8,vs,new_va,rsraw,rp,0,0,0,0,0xe0000060)
    P16(ob,fh+2,7); P32(ob,opt+56,imgsize); P32(ob,opt+4,U32(ob,opt+4)+rsraw)
    P32(ob,opt+64,0); c=checksum(ob,opt+64); P32(ob,opt+64,c)
    Path(a.output).write_bytes(ob)
    # Parse the result independently and check the relocation chain.
    nb=Path(a.output).read_bytes(); np=pe(nb)
    bl=reloc_blocks(nb,br,new_reloc_size,np["raw"])
    if len(bl)!=2+len(new_relocs): raise SystemExit("final relocation block count mismatch")
    if not any((x>>12)==3 and (x&0xfff)==0x5c4 for x in bl[0][1]): raise SystemExit("TLS HIGHLOW missing")
    if U32(nb,callbacks_raw+4)!=callback_va: raise SystemExit("TLS callback pointer mismatch")
    if U32(nb,np["opt"]+64)!=checksum: raise SystemExit("PE checksum mismatch")
    report={
      "source_sha256":hashlib.sha256(original).hexdigest(),
      "candidate_sha256":hashlib.sha256(nb).hexdigest(),
      "candidate_size":len(nb),
      "machine":"0x014c","sections":np["n"],"image_base":"0x00400000",
      "entry_rva":"0x11d9000","size_of_image":hex(imgsize),"checksum":hex(checksum),
      "added_section":{"name":".godiag","rva":hex(new_va),"virtual_size":hex(vs),"raw_ptr":hex(rp),"raw_size":hex(rsraw)},
      "tls":{"original_callback_va":hex(original_cb),"added_callback_va":hex(callback_va),"added_callback_rva":hex(new_va+tls_off)},
      "relocations":{"new_directory_size":hex(new_reloc_size),"payload_highlow_count":patched,
                     "payload_pages":[hex(x) for x in sorted(new_relocs)],"tls_callback":"HIGHLOW at RVA 0x11d65c4"},
      "bootstrap_state_rva":hex(new_va+state_rva-0x1000),
      "callback_install_count_rva":hex(new_va+install_count_rva-0x1000),
      "payload_imports":0,
      "status":"STATIC_BUILD_CREATED_NOT_YET_WINDOWS_RUNTIME_VALIDATED"
    }
    Path(a.report).write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__": main()

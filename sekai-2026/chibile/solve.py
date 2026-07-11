#!/usr/bin/env python3
r"""
Chibile (Sekai CTF 2026, rev) — integrated solve pipeline.

STATUS: SOLVED. Flag = SEKAI{Th4nk5_F0R_Pl4y1ng_My_Chibi_G4m3__5t4y_tun3d_f0r_my_n3xt_0n3}
(rendered in the phase-2 image -> flag.png). um_attest is fetched from a Windows box over
SSH (caller.exe runs the unpacked eac_nocrt.dll); everything else runs headless here.
Set UM_ATTEST_HEX to bypass the SSH fetch (must match the run's nonce).

Pipeline:
  phase-1: build JSON {phase:1, nonce, um_attest, km_attest, pid, ts, client_build}
           -> secure_channel() (emulates chibile.exe FUN_14000a760 with Unicorn,
              forwarding the BCL2/BCM1 RSA-OAEP+AES-CBC+HMAC framing to the live server)
           -> server returns {sid, c_um, lh_um, c_km, lh_km}
  decode : PROTOCOL.md  -> secret_um (12 chars), secret_km (12 chars)
  phase-2: build JSON {phase:2, nonce, sid, typed_um, typed_km, ...} -> server returns flag image
"""
import os, sys, struct, socket, time, json, hmac, hashlib
import pefile
from unicorn import *
from unicorn.x86_const import *
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256

HERE = os.path.dirname(os.path.abspath(__file__))
PEPATH = os.path.join(HERE, "rev_chibile", "chibile.exe")
SERVER_HOST = os.environ.get("SERVER_HOST", "INSTANCE-ID.chals.sekai.team")  # per-instance host
SERVER_PORT = 1337
FUN_A760 = 0x14000a760           # secure channel transport in chibile.exe
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

# ---- baked half-keys (candidates; BK_kernel = unreferenced 32B blob in eac_shield.sys) ----
BK_KERNEL = bytes.fromhex("4e912cd763ba18ef057ac3398651fd20a8146dbf429ed037cb60851cf32974ae")  # = CONST32
# BK_USER: baked in eac_nocrt.dll (packed) or chibile.exe — NOT YET LOCATED. Fill when found.
BK_USER = bytes.fromhex(os.environ.get("BK_USER_HEX", "9a47d31eb8056cf283217eca4d901b665fe80ab377c429d13ca6528b14ff9d70"))

# ---- kernel attestation, fully reversed from eac_shield.sys IOCTL 0x22e014 ----
CONST32_KERNEL = bytes.fromhex("4e912cd763ba18ef057ac3398651fd20a8146dbf429ed037cb60851cf32974ae")
def km_attest(um_attest: bytes, nonce: bytes) -> bytes:
    inner = hmac.new(b"CHIBILE-GATE-V1", um_attest + CONST32_KERNEL, hashlib.sha256).digest()
    return hmac.new(inner, b"KM-ATTEST" + nonce, hashlib.sha256).digest()

import subprocess
# token32 = HMAC(key@0x6f1, "secret-room"); key@0x6f1 from chibile.exe self-hash of .text.
# Recovered by Unicorn-emulating chibile.exe init + HMAC chain.
TOKEN32 = "78a39767f1c301728aa1f169ffe9b4863207805ad6f2396c606c86bc32c1d31e"
# The unpacked anti-cheat DLL is run on any Windows host over SSH; supply via env.
WINBOX  = os.environ.get("WINBOX", "WINDOWS_BOX_IP")
WINUSER = os.environ.get("WINUSER", "user")
WINPW   = os.environ.get("WINPW", "")
def um_attest(nonce: bytes) -> bytes:
    """um_attest = eac_nocrt.dll export ord1 cmd10(token32, nonce). Computed on the Windows
    box via caller.exe (the DLL self-unpacks)."""
    h = os.environ.get("UM_ATTEST_HEX")
    if h:
        return bytes.fromhex(h)
    cmd = ["sshpass","-p",WINPW,"ssh","-o","StrictHostKeyChecking=no","-o","UserKnownHostsFile=/dev/null",
           WINUSER+"@"+WINBOX, "cd C:\\Users\\"+WINUSER+"\\ctfs & caller.exe %s %s & type caller_out.txt" % (TOKEN32, nonce.hex())]
    out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=40).decode("latin1")
    for line in out.splitlines():
        if line.startswith("UM="):
            return bytes.fromhex(line[3:].strip())
    raise RuntimeError("um_attest fetch failed:\n"+out)

# ---- PROTOCOL.md secret decode ----
def rotl8(x, n): return ((x << n) | (x >> (8 - n))) & 0xff
def rotr8(x, n): return ((x >> n) | (x << (8 - n))) & 0xff

def decode_user(C, LH, BK):
    DK = hmac.new(BK, LH, hashlib.sha256).digest()
    out = bytearray()
    for i in range(len(C)):
        b, j = i // 32, i % 32
        KS = hmac.new(DK, b"UM-KS" + struct.pack("<I", b), hashlib.sha256).digest()
        out.append(rotl8(C[i] ^ KS[j], 3) ^ BK[j])
    return bytes(out)

def decode_kernel(C, LH, BK):
    DK = hmac.new(BK, LH, hashlib.sha256).digest()
    out = bytearray()
    for i in range(len(C)):
        b, j = i // 32, i % 32
        KS = hmac.new(DK, b"KM-KS" + struct.pack("<I", b), hashlib.sha256).digest()
        out.append(rotr8(C[i] ^ DK[(i * 7) % 32], 3) ^ KS[j])
    return bytes(out)

# ================= secure channel emulation (verified byte-exact) =================
def secure_channel(reqjson: bytes, nonce16: bytes) -> bytes:
    """Emulate chibile.exe FUN_14000a760: build the BCL2 frame for `reqjson`, send to the
    live server, return the decrypted server response (4-byte magic + inner JSON)."""
    pe = pefile.PE(PEPATH); base = pe.OPTIONAL_HEADER.ImageBase
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    pr = lambda x: (x + 0xfff) & ~0xfff
    uc.mem_map(base, pr(pe.OPTIONAL_HEADER.SizeOfImage)); uc.mem_write(base, pe.header)
    for s in pe.sections: uc.mem_write(base + s.VirtualAddress, s.get_data())
    STACK=0x10000000; uc.mem_map(STACK,0x200000)
    HEAP=0x30000000; uc.mem_map(HEAP,0x4000000); heap=[HEAP+0x1000]
    SCR=0x20000000; uc.mem_map(SCR,0x100000); scr=[SCR+0x1000]
    HOOK=0xCAFE0000; uc.mem_map(HOOK,0x10000)
    TEB=0x7ff000000000; uc.mem_map(TEB,0x10000); uc.mem_write(TEB+0x30,struct.pack("<Q",TEB))
    uc.reg_write(UC_X86_REG_GS_BASE,TEB)
    uc.mem_write(0x140003a44, b"\x90"*5) if False else None
    def alloc(n):
        p=heap[0]; heap[0]=(heap[0]+n+0xf)&~0xf; return p
    def salloc(n):
        p=scr[0]; scr[0]=(scr[0]+n+0xf)&~0xf; return p
    def rd(a,n): return bytes(uc.mem_read(a,n))
    def wr(a,b): uc.mem_write(a,b)
    def rcstr(a):
        o=b""
        while True:
            c=rd(a,1)
            if c==b"\x00": break
            o+=c; a+=1
        return o
    def rwstr(a):
        o=b""
        while True:
            c=rd(a,2)
            if c==b"\x00\x00": break
            o+=c; a+=2
        return o.decode("utf-16le","replace")
    sent=[None]; sock=[None]; handles={}; hid=[0xB000]
    def newh(d):
        h=hid[0]; hid[0]+=1; handles[h]=d; return h
    sent_map={}
    ORD={115:"WSAStartup",116:"WSACleanup",23:"socket",21:"setsockopt",19:"send",16:"recv",4:"connect",3:"closesocket"}
    i=0
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in entry.imports:
            nm = imp.name.decode() if imp.name else ORD.get((imp.ordinal or 0)&0xffff, "Ord_%d"%(imp.ordinal or 0))
            s=HOOK+8*i; i+=1; sent_map[s]=nm; uc.mem_write(imp.address, struct.pack("<Q",s))
    def bc(name, arg):
        u32=lambda i: arg(i)&0xffffffff
        if name=="BCryptGenRandom": wr(arg(1), os.urandom(u32(2))); return 0
        if name=="BCryptOpenAlgorithmProvider":
            wr(arg(0), struct.pack("<Q", newh({"algo":rwstr(arg(1)),"hmac":bool(arg(3)&8),"chain":None}))); return 0
        if name=="BCryptSetProperty":
            if rwstr(arg(1))=="ChainingMode": handles[arg(0)]["chain"]=rwstr(arg(2))
            return 0
        if name=="BCryptGetProperty":
            if rwstr(arg(1))=="ObjectLength": wr(arg(2),struct.pack("<I",0x300)); wr(arg(4),struct.pack("<I",4))
            return 0
        if name=="BCryptGenerateSymmetricKey":
            wr(arg(1), struct.pack("<Q", newh({"kind":"aes","key":rd(arg(4), u32(5))}))); return 0
        if name=="BCryptImportKeyPair":
            blob=rd(arg(4), u32(5)); mg,bl,ce,cm,_,_=struct.unpack("<6I",blob[:24])
            e=int.from_bytes(blob[24:24+ce],"big"); n=int.from_bytes(blob[24+ce:24+ce+cm],"big")
            wr(arg(3), struct.pack("<Q", newh({"kind":"rsa","rsa":RSA.construct((n,e))}))); return 0
        if name=="BCryptEncrypt":
            k=handles[arg(0)]; data=rd(arg(1),u32(2)); pout=arg(6); pres=arg(8); fl=u32(9)
            if k["kind"]=="rsa":
                ct=PKCS1_OAEP.new(k["rsa"],hashAlgo=SHA256).encrypt(data)
            else:
                iv=rd(arg(4),u32(5)) if arg(4) else b"\0"*16
                if fl&1:
                    p=16-(len(data)%16); data=data+bytes([p])*p
                ct=AES.new(k["key"],AES.MODE_CBC,iv).encrypt(data)
            wr(pres,struct.pack("<I",len(ct)))
            if pout: wr(pout,ct)
            return 0
        if name=="BCryptDecrypt":
            k=handles[arg(0)]; data=rd(arg(1),u32(2)); pout=arg(6); pres=arg(8); fl=u32(9)
            iv=rd(arg(4),u32(5)) if arg(4) else b"\0"*16
            pt=AES.new(k["key"],AES.MODE_CBC,iv).decrypt(data)
            if pout and (fl&1):
                pad=pt[-1]; pt=pt[:-pad]
            wr(pres,struct.pack("<I",len(pt)))
            if pout: wr(pout,pt)
            return 0
        if name=="BCryptCreateHash":
            alg=handles[arg(0)]; csec=u32(5)
            if alg.get("hmac"):
                o={"hmac":hmac.new(rd(arg(4),csec) if arg(4) else b"",digestmod=hashlib.sha256)}
            else:
                o={"md":hashlib.sha256()}
            wr(arg(1),struct.pack("<Q",newh(o))); return 0
        if name=="BCryptHashData":
            o=handles[arg(0)]; (o.get("hmac") or o.get("md")).update(rd(arg(1),u32(2))); return 0
        if name=="BCryptFinishHash":
            o=handles[arg(0)]; wr(arg(1),(o.get("hmac") or o.get("md")).digest()); return 0
        return 0
    def snprintf(arg):
        buf,size,fmt=arg(0),arg(1),arg(2); f=rcstr(fmt).decode("latin1"); out="";ai=3;i=0
        while i<len(f):
            c=f[i]
            if c=='%':
                j=i+1; length=""
                while j<len(f) and f[j] in "0123456789.+-# ": j+=1
                while j<len(f) and f[j]=='l': length+='l'; j+=1
                conv=f[j] if j<len(f) else ''
                v=arg(ai); ai+=1
                if conv=='s': out+=rcstr(v).decode("latin1")
                elif conv in 'dui': out+=str(v if length=='ll' else (v&0xffffffff))
                elif conv in 'xX': out+=format(v&0xffffffff,conv)
                else: out+='%'+conv
                i=j+1
            else: out+=c; i+=1
        ob=out.encode("latin1")[:size-1]; wr(buf,ob+b"\x00"); return len(ob)
    def hookcall(name):
        a=lambda i: uc.reg_read([UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9][i])
        rsp=uc.reg_read(UC_X86_REG_RSP)
        arg=lambda i: a(i) if i<4 else struct.unpack("<Q",rd(rsp+0x28+8*(i-4),8))[0]
        ret=0
        if name=="malloc": ret=alloc(arg(0))
        elif name=="free": ret=0
        elif name=="memcpy": d,s,n=arg(0),arg(1),arg(2); wr(d,rd(s,n)); ret=d
        elif name=="memset": d,v,n=arg(0),arg(1),arg(2); wr(d,bytes([v&0xff])*n); ret=d
        elif name=="strstr":
            h=rcstr(arg(0)); k=rcstr(arg(1)); p=h.find(k); ret=(arg(0)+p) if p>=0 else 0
        elif name=="strncpy":
            d,s,n=arg(0),arg(1),arg(2); src=rcstr(s)[:n]; wr(d,src+b"\x00"*(n-len(src))); ret=d
        elif name=="snprintf": ret=snprintf(arg)
        elif name=="_time64":
            ret=int(time.time())
            if arg(0): wr(arg(0),struct.pack("<q",ret))
        elif name=="GetCurrentProcessId": ret=4242
        elif name.startswith("BCrypt"): ret=bc(name,arg)
        elif name in ("WSAStartup","WSACleanup","setsockopt","closesocket"): ret=0
        elif name=="socket": ret=1
        elif name=="getaddrinfo":
            sa=salloc(16); ai=salloc(0x30); uc.mem_write(ai,b"\x00"*0x30)
            wr(ai+4,struct.pack("<I",2)); wr(ai+8,struct.pack("<I",1)); wr(ai+0xc,struct.pack("<I",6))
            wr(ai+0x10,struct.pack("<Q",16)); wr(ai+0x20,struct.pack("<Q",sa)); wr(ai+0x28,struct.pack("<Q",0))
            wr(arg(3),struct.pack("<Q",ai)); ret=0
        elif name=="freeaddrinfo": ret=0
        elif name=="connect":
            try: sock[0]=socket.create_connection((SERVER_HOST,SERVER_PORT),timeout=20); ret=0
            except Exception as e: print("connect fail",e); ret=-1
        elif name=="send":
            data=rd(arg(1),arg(2)&0xffffffff); sock[0].sendall(data); ret=len(data)
        elif name=="recv":
            try: d=sock[0].recv(arg(2)&0xffffffff)
            except Exception as e: print("recv err",e); ret=-1; d=None
            if d is not None:
                if not d: print("[server closed connection -> request rejected]"); ret=0
                else: wr(arg(1),d); ret=len(d)
        uc.reg_write(UC_X86_REG_RAX, ret & 0xffffffffffffffff)
        nrsp=uc.reg_read(UC_X86_REG_RSP); ra=struct.unpack("<Q",rd(nrsp,8))[0]
        uc.reg_write(UC_X86_REG_RSP,nrsp+8); uc.reg_write(UC_X86_REG_RIP,ra)
    uc.hook_add(UC_HOOK_CODE, lambda u,a,s,x: hookcall(sent_map[a]) if a in sent_map else None)
    def cpuid(u,x):
        u.reg_write(UC_X86_REG_RAX,0x16);u.reg_write(UC_X86_REG_RBX,0x756e6547)
        u.reg_write(UC_X86_REG_RCX,0x6c65746e);u.reg_write(UC_X86_REG_RDX,0x49656e69);return True
    uc.hook_add(UC_HOOK_INSN,cpuid,None,1,0,UC_X86_INS_CPUID)
    host_p=salloc(len(SERVER_HOST)+1); wr(host_p,SERVER_HOST.encode()+b"\x00")
    nonce_p=salloc(16); wr(nonce_p,nonce16)
    json_p=salloc(len(reqjson)+1); wr(json_p,reqjson+b"\x00")
    op=salloc(8); wr(op,b"\0"*8); ol=salloc(8); wr(ol,b"\0"*8)
    SENT=0x44444444; rsp=STACK+0x100000
    uc.reg_write(UC_X86_REG_RSP,rsp); wr(rsp,struct.pack("<Q",SENT))
    wr(rsp+0x28,struct.pack("<Q",nonce_p)); wr(rsp+0x30,struct.pack("<Q",op)); wr(rsp+0x38,struct.pack("<Q",ol))
    uc.reg_write(UC_X86_REG_RCX,host_p); uc.reg_write(UC_X86_REG_RDX,SERVER_PORT)
    uc.reg_write(UC_X86_REG_R8,json_p); uc.reg_write(UC_X86_REG_R9,len(reqjson))
    try: uc.emu_start(FUN_A760, SENT, timeout=60*1000000, count=50000000)
    except UcError as e: print("UcError",e,hex(uc.reg_read(UC_X86_REG_RIP)))
    outptr=struct.unpack("<Q",rd(op,8))[0]; outlen=struct.unpack("<I",rd(ol,4))[0]
    return rd(outptr,outlen) if (outptr and outlen) else b""

def parse_inner(resp: bytes) -> dict:
    s = resp.find(b"{"); e = resp.rfind(b"}")
    return json.loads(resp[s:e+1]) if s>=0 else {}

def hexbytes(v):
    try: return bytes.fromhex(v)
    except Exception:
        import base64; return base64.b64decode(v)

def main():
    nonce = os.urandom(16)
    um = um_attest(nonce)
    km = km_attest(um, nonce)
    req = {"phase":1,"nonce":nonce.hex(),"um_attest":um.hex(),"km_attest":km.hex(),
           "pid":4242,"ts":int(time.time()),"client_build":"CHIBILE-R3-20260615"}
    print("[*] phase-1:", json.dumps(req))
    resp = secure_channel(json.dumps(req,separators=(",",":")).encode(), nonce)
    if not resp:
        print("[!] no phase-1 response (server rejected attestations)"); return
    inner = parse_inner(resp); print("[*] phase-1 response:", inner)
    sid=inner["sid"]; c_um=hexbytes(inner["c_um"]); lh_um=hexbytes(inner["lh_um"])
    c_km=hexbytes(inner["c_km"]); lh_km=hexbytes(inner["lh_km"])
    s_um = decode_user(c_um, lh_um, BK_USER)
    s_km = decode_kernel(c_km, lh_km, BK_KERNEL)
    print("[*] secret_um:", s_um, "in-alphabet:", all(chr(c) in ALPHABET for c in s_um))
    print("[*] secret_km:", s_km, "in-alphabet:", all(chr(c) in ALPHABET for c in s_km))
    # phase-2: type the secrets back -> server returns flag image
    nonce2 = os.urandom(16)
    req2 = {"phase":2,"nonce":nonce2.hex(),"sid":sid,
            "typed_um":s_um.decode(),"typed_km":s_km.decode(),
            "ts":int(time.time()),"client_build":"CHIBILE-R3-20260615"}
    resp2 = secure_channel(json.dumps(req2,separators=(",",":")).encode(), nonce2)
    open(os.path.join(HERE,"flag_image.bin"),"wb").write(resp2)
    print("[*] phase-2 response saved to flag_image.bin (%d bytes) — flag is in the image" % len(resp2))

if __name__ == "__main__":
    main()

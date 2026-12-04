#!/usr/bin/env python3
"""Build F = Build E + 'boot at highest P-state' hook for Wolfdale (CPUID 1067x).
The POST step hook table (E000:77CE) is moved to E000:FB20 and a new hook for step 0x95 is added. The hook:
 if CPU is 06_17: make sure EIST (MISC_ENABLE bit16) is on (only if not locked), then request the maximum state
 reported in IA32_PERF_STATUS[47:32] through IA32_PERF_CTL (MSR 199h).
usage: build_f.py in_E.BIN out.BIN"""
import sys,os,struct,hashlib
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import build_d as bd, lh5
src,dst=sys.argv[1],sys.argv[2]
img=open(src,'rb').read()
bd.check_checksums(img); bd.check_early_c_patches(img); bd.parse_microcodes(img)
ents,end,mods=bd.decompress_all(img)
m=bytearray(mods['669F1P63.BIN'])
def put(off,b):
    assert not any(m[off:off+len(b)]),('not free',hex(off)); m[off:off+len(b)]=b
# old hook table
o=0x77CE; old=bytearray()
while m[o]!=0xFF: old+=m[o:o+3]; o+=3
assert len(old)==30 and m[0x779F:0x77A2]==bytes.fromhex('BECE77')
TAB=0xFB20; HOOK=0xFB50
h=bytearray()
h+=bytes.fromhex('66B801000000 0FA2 6625F00FFF0F 663D70060100')      # cpuid(1); eax&=0x0FFF0FF0; cmp eax,0x10670
jne1=len(h); h+=b'\x75\x00'
h+=bytes.fromhex('66B9A0010000 0F32')                                # rdmsr 1A0
h+=bytes.fromhex('66A900000100')                                     # test eax,0x10000   (EIST on?)
jnz=len(h); h+=b'\x75\x00'
h+=bytes.fromhex('66A900001000')                                     # test eax,0x100000  (select lock?)
jne2=len(h); h+=b'\x75\x00'
h+=bytes.fromhex('660D00000100 0F30')                                # or eax,0x10000 ; wrmsr
have=len(h)
h+=bytes.fromhex('66B998010000 0F32')                                # rdmsr 198 (edx[15:0]=max ratio:VID)
h+=bytes.fromhex('660FB7C2 6633D2 66B999010000 0F30')                # movzx eax,dx ; xor edx,edx ; wrmsr 199
done=len(h); h+=b'\xC3'
h[jne1+1]=done-(jne1+2); h[jnz+1]=have-(jnz+2); h[jne2+1]=done-(jne2+2)
put(HOOK,bytes(h))
tab=bytes(old)+bytes([0x95])+struct.pack('<H',HOOK)+b'\xFF'
put(TAB,tab)
assert HOOK>TAB+len(tab)
m[0x77A0:0x77A2]=struct.pack('<H',TAB)
main=bytes(m)
out=bd.repack_first_lha_entry(img,ents,end,main)
e2,end2,m2=bd.decompress_all(out)
assert m2['669F1P63.BIN']==main
for k in mods:
    if k!='669F1P63.BIN': assert m2[k]==mods[k]
bd.check_checksums(out); bd.check_early_c_patches(out); bd.parse_microcodes(out)
open(dst,'wb').write(out); open(dst+'.main','wb').write(main)
print('ok',dst,hashlib.sha256(out).hexdigest(),'chain end',hex(end2),'hook len',len(h))

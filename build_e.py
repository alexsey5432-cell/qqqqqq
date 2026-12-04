#!/usr/bin/env python3
"""Build E = DIAG (C + D table + POST markers) + PPMINIT.ROM: Core-2 table entry 06_0E (Yonah, not LGA775) -> 06_17 (Wolfdale).
usage: build_e.py in_DIAG.BIN out.BIN   (needs lh5.py, lh5_encode.py, build_d.py next to it)"""
import sys,os,struct,hashlib
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import build_d as bd, lh5, lh5_encode
src,dst=sys.argv[1],sys.argv[2]
img=open(src,'rb').read()
bd.check_checksums(img); bd.check_early_c_patches(img); bd.parse_microcodes(img)
ents,end,mods=bd.decompress_all(img)
ppm=bytearray(mods['PPMINIT.ROM'])
assert ppm[0x11AC:0x11B2]==bytes.fromhex('f9c300 0e0600'.replace(' ','')),ppm[0x11AC:0x11B2].hex()
assert ppm[0x11AE:0x11BA]==bytes.fromhex('000e0600 000f0600 00160600'.replace(' ',''))
ppm[0x11AF]=0x17                                     # 00060E00 -> 00061700
ppm=bytes(ppm)
comp=lh5_encode.compress(ppm)
assert lh5.lh5(comp,len(ppm))==ppm                   # round-trip with decoder
i=[e['name'] for e in ents].index('PPMINIT.ROM'); e=ents[i]
hdr=bytearray(img[e['off']:e['dstart']]); hl=hdr[0]; assert hl+2==len(hdr)
nl=hdr[21]; co=22+nl
assert struct.unpack_from('<I',hdr,7)[0]==e['psz']
struct.pack_into('<I',hdr,7,len(comp)); struct.pack_into('<H',hdr,co,lh5.crc16(ppm)); hdr[1]=sum(hdr[2:2+hl])&0xFF
chain=img[:e['off']]+bytes(hdr)+comp+img[e['end']:end+1]
assert len(chain)<bd.MICROCODE_START,hex(len(chain))
out=bytearray(chain+b'\xFF'*(bd.MICROCODE_START-len(chain))+img[bd.MICROCODE_START:])
assert len(out)==0x80000
out[0x6BFFE]=sum(out[:0x6BFFE])&0xFF
out=bytes(out)
# verification
bd.check_checksums(out); bd.check_early_c_patches(out); bd.parse_microcodes(out)
e2,end2,m2=bd.decompress_all(out)
assert [x['name'] for x in e2]==[x['name'] for x in ents]
for k in mods:
    assert m2[k]==(ppm if k=='PPMINIT.ROM' else mods[k]),k
assert out[bd.MICROCODE_START:0x6BFFE]==img[bd.MICROCODE_START:0x6BFFE] and out[0x6BFFF:]==img[0x6BFFF:]
open(dst,'wb').write(out)
print('ok',dst,hashlib.sha256(out).hexdigest(),'chain end',hex(end2),'PPMINIT packed',len(comp),'(was',e['psz'],')')

#!/usr/bin/env python3
# [76] Gibberish SOLVER — 9999 CJK chars = a Malbolge program (esolang; "Hello World" filename hint).
# CJK char -> Malbolge source char = chr((cp - min_cp) + 33). Run -> prints flag (UTF-8).
data=open('handouts/txt',encoding='utf-8').read()
cps=[ord(c) for c in data]; base=min(cps)
src=''.join(chr((c-base)+33) for c in cps)        # offset 0..93 -> ASCII 33..126
xlat1=('+b(29e*j1VMEKLyC})8&m#~W>qxdRp0wkrUo[D7,XTcA"lI.v%{gJh4G\\-=O@5`_3i<?Z\';FNQuY]szf$!BS/|t:Pn6^Ha')
xlat2=('5z]&gqtyfr$(we4{WP)H-Zn,[%\\3dL+Q;>U!pJS72FhOA1CB6v^=I_0/8|jsb9m<.TVac`uY*MK\'X~xDl}REokN:#?G"i@')
TAB=[[1,1,2],[0,0,2],[0,2,1]]                      # Malbolge "crazy" op table [a][d]
def crz(x,y):
    r=0;p=1
    for _ in range(10): r+=TAB[x%3][y%3]*p;x//=3;y//=3;p*=3
    return r
mem=[0]*59049;i=0
for ch in src:
    c=ord(ch)
    if 33<=c<=126: mem[i]=c;i+=1
for j in range(i,59049): mem[j]=crz(mem[j-1],mem[j-2])
a=c=d=0;out=bytearray()
while True:
    m=mem[c]; instr='o' if not(33<=m<=126) else xlat1[(m-33+c)%94]
    if instr=='j':d=mem[d]
    elif instr=='i':c=mem[d]
    elif instr=='*':a=mem[d]=(mem[d]//3+(mem[d]%3)*19683)
    elif instr=='p':a=mem[d]=crz(a,mem[d])
    elif instr=='<':out.append(a&255)
    elif instr=='/':a=59048
    elif instr=='v':break
    if 33<=mem[c]<=126:mem[c]=ord(xlat2[mem[c]-33])
    c=(c+1)%59049;d=(d+1)%59049
print("raw hex :",out.hex())
print("FLAG    :",out.decode('utf-8'))

import sys,numpy as np
from PIL import Image
rom=open('main.bin','rb').read()
mem=bytearray(4096)
# CHIP-8 font
font=[0xF0,0x90,0x90,0x90,0xF0,0x20,0x60,0x20,0x20,0x70,0xF0,0x10,0xF0,0x80,0xF0,0xF0,0x10,0xF0,0x10,0xF0,
0x90,0x90,0xF0,0x10,0x10,0xF0,0x80,0xF0,0x10,0xF0,0xF0,0x80,0xF0,0x90,0xF0,0xF0,0x10,0x20,0x40,0x40,
0xF0,0x90,0xF0,0x90,0xF0,0xF0,0x90,0xF0,0x10,0xF0,0xF0,0x90,0xF0,0x90,0x90,0xE0,0x90,0xE0,0x90,0xE0,
0xF0,0x80,0x80,0x80,0xF0,0xE0,0x90,0x90,0x90,0xE0,0xF0,0x80,0xF0,0x80,0xF0,0xF0,0x80,0xF0,0x80,0x80]
for i,b in enumerate(font): mem[i]=b
for i,b in enumerate(rom): mem[0x200+i]=b
V=[0]*16; I=0; PC=0x200; stack=[]; dt=0; st=0
disp=np.zeros((32,64),dtype=np.uint8)
import random
halt=False
for cyc in range(200000):
    op=(mem[PC]<<8)|mem[PC+1]; PC=(PC+2)&0xFFF
    n=op&0xF; nn=op&0xFF; nnn=op&0xFFF; x=(op>>8)&0xF; y=(op>>4)&0xF; hi=op>>12
    if op==0x00E0: disp[:]=0
    elif op==0x00EE: PC=stack.pop() if stack else PC
    elif hi==1:
        if nnn==(PC-2): halt=True; break  # infinite loop = done
        PC=nnn
    elif hi==2: stack.append(PC); PC=nnn
    elif hi==3: PC=(PC+2)&0xFFF if V[x]==nn else PC
    elif hi==4: PC=(PC+2)&0xFFF if V[x]!=nn else PC
    elif hi==5: PC=(PC+2)&0xFFF if V[x]==V[y] else PC
    elif hi==6: V[x]=nn
    elif hi==7: V[x]=(V[x]+nn)&0xFF
    elif hi==8:
        if n==0:V[x]=V[y]
        elif n==1:V[x]|=V[y]
        elif n==2:V[x]&=V[y]
        elif n==3:V[x]^=V[y]
        elif n==4:s=V[x]+V[y];V[0xF]=1 if s>255 else 0;V[x]=s&0xFF
        elif n==5:V[0xF]=1 if V[x]>=V[y] else 0;V[x]=(V[x]-V[y])&0xFF
        elif n==6:V[0xF]=V[x]&1;V[x]>>=1
        elif n==7:V[0xF]=1 if V[y]>=V[x] else 0;V[x]=(V[y]-V[x])&0xFF
        elif n==0xE:V[0xF]=(V[x]>>7)&1;V[x]=(V[x]<<1)&0xFF
    elif hi==9: PC=(PC+2)&0xFFF if V[x]!=V[y] else PC
    elif hi==0xA: I=nnn
    elif hi==0xB: PC=(nnn+V[0])&0xFFF
    elif hi==0xC: V[x]=random.randint(0,255)&nn
    elif hi==0xD:
        V[0xF]=0
        for r in range(n):
            sp=mem[(I+r)&0xFFF]
            for c in range(8):
                if sp&(0x80>>c):
                    px=(V[x]+c)%64; py=(V[y]+r)%32
                    if disp[py,px]: V[0xF]=1
                    disp[py,px]^=1
    elif hi==0xE: pass  # keys: skip (no input) -> treat as not pressed
    elif hi==0xF:
        if nn==0x07:V[x]=dt
        elif nn==0x0A:V[x]=0  # wait key -> just give 0
        elif nn==0x15:dt=V[x]
        elif nn==0x18:st=V[x]
        elif nn==0x1E:I=(I+V[x])&0xFFF
        elif nn==0x29:I=(V[x]&0xF)*5
        elif nn==0x33:mem[I]=V[x]//100;mem[I+1]=(V[x]//10)%10;mem[I+2]=V[x]%10
        elif nn==0x55:
            for k in range(x+1):mem[(I+k)&0xFFF]=V[k]
        elif nn==0x65:
            for k in range(x+1):V[k]=mem[(I+k)&0xFFF]
    if dt>0:dt-=1
print("cycles run, halt=",halt,"at PC",hex(PC),"pixels set:",int(disp.sum()))
img=Image.fromarray((disp*255).astype(np.uint8)).resize((64*10,32*10),Image.NEAREST)
img.save('artifacts/cassette_screen.png')

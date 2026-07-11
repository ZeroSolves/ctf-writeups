#!/usr/bin/env python3
# Driver/menu helpers for heapshifter. Import or run phases.
from pwn import *
import sys

context.arch = 'amd64'
context.log_level = 'info'

EXE = './hs'
LIBC = './lib/libc.so.6'

XOR_KEY = bytes([0x53, 0x68, 0x1f, 0x74, 0x21, 0x6d, 0x65, 0x90])

def xenc(data, size):
    b = bytearray(data.ljust(size, b'\x00'))
    for i in range(len(b)):
        b[i] ^= XOR_KEY[i & 7]
    return bytes(b)

class HS:
    def __init__(self, io):
        self.io = io
    def menu(self):
        self.io.recvuntil(b'> ')
    def alloc(self, idx, size):
        io=self.io
        io.sendline(b'1'); io.recvuntil(b'slot: '); io.sendline(str(idx).encode())
        io.recvuntil(b'size: '); io.sendline(str(size).encode())
        io.recvuntil(b'bytes)'); self.menu()
    def free(self, idx):
        io=self.io
        io.sendline(b'2'); io.recvuntil(b'slot: '); io.sendline(str(idx).encode())
        io.recvuntil(b'dropped'); self.menu()
    def edit(self, idx, raw_after_xor):
        # raw_after_xor: the bytes that will land in memory AFTER binary's xor.
        io=self.io
        io.sendline(b'3'); io.recvuntil(b'slot: '); io.sendline(str(idx).encode())
        io.send(raw_after_xor)   # send the pre-xored bytes already? No: caller passes desired; we xor here
        io.recvuntil(b're-shifted'); self.menu()
    def edit_want(self, idx, desired, size):
        self.edit(idx, xenc(desired, size))
    def peek(self, idx, size):
        io=self.io
        io.sendline(b'4'); io.recvuntil(b'slot: '); io.sendline(str(idx).encode())
        data = io.recvn(size)
        self.menu()
        return data
    def leave(self):
        self.io.sendline(b'5')

def start(mode):
    if mode == 'local':
        return process([EXE])
    elif mode == 'gdb':
        return process([EXE])
    elif mode == 'remote':
        return remote('13.238.150.105', 36970)

#!/usr/bin/env python3
"""Pure Python ChaCha20 stream cipher."""
import struct,sys
def qr(s,a,b,c,d):
    s[a]=(s[a]+s[b])&0xffffffff; s[d]^=s[a]; s[d]=((s[d]<<16)|(s[d]>>16))&0xffffffff
    s[c]=(s[c]+s[d])&0xffffffff; s[b]^=s[c]; s[b]=((s[b]<<12)|(s[b]>>20))&0xffffffff
    s[a]=(s[a]+s[b])&0xffffffff; s[d]^=s[a]; s[d]=((s[d]<<8)|(s[d]>>24))&0xffffffff
    s[c]=(s[c]+s[d])&0xffffffff; s[b]^=s[c]; s[b]=((s[b]<<7)|(s[b]>>25))&0xffffffff
def chacha20_block(key,counter,nonce):
    s=list(struct.unpack("<4I",b"expand 32-byte k"))+list(struct.unpack("<8I",key))+[counter]+list(struct.unpack("<3I",nonce))
    w=list(s)
    for _ in range(10):
        qr(w,0,4,8,12);qr(w,1,5,9,13);qr(w,2,6,10,14);qr(w,3,7,11,15)
        qr(w,0,5,10,15);qr(w,1,6,11,12);qr(w,2,7,8,13);qr(w,3,4,9,14)
    return struct.pack("<16I",*[(w[i]+s[i])&0xffffffff for i in range(16)])
def chacha20(key,nonce,data):
    out=b""
    for i in range(0,len(data),64):
        block=chacha20_block(key,i//64+1,nonce)
        chunk=data[i:i+64]
        out+=bytes(a^b for a,b in zip(chunk,block))
    return out
if __name__=="__main__":
    key=bytes(range(32));nonce=bytes(range(12));pt=b"Hello ChaCha20!"
    ct=chacha20(key,nonce,pt);dt=chacha20(key,nonce,ct)
    assert dt==pt; print(f"ChaCha20 OK: {ct.hex()} -> {dt.decode()}")

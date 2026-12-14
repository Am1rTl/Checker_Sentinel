#!/usr/bin/env python3
"""Generate synthetic classic PCAP for local tests, without sending any network traffic."""
import argparse
import ipaddress
import struct
from pathlib import Path


def packet(sport, reply=False, reset=False):
    src, dst = '192.0.2.1', '192.0.2.2'
    a,b,seq,ack,flags=sport,31337,100,0,2
    if reply:
        src,dst=dst,src
        a,b,seq,ack,flags=b,a,200,101,20 if reset else 18
    tcp=struct.pack('!HHIIBBHHH',a,b,seq,ack,0x50,flags,1024,0,0)
    ip=struct.pack('!BBHHHBBH',0x45,0,40,0,0,64,6,0)+ipaddress.ip_address(src).packed+ipaddress.ip_address(dst).packed
    return b'\0'*12+b'\x08\x00'+ip+tcp


def write_demo(path, count, degraded=False):
    with open(path,'wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,128,1))
        def record(us, data):
            sec,frac=divmod(us,1000000);f.write(struct.pack('<IIII',sec,frac,len(data),len(data)));f.write(data)
        for i in range(count):
            t=1700000000000000+i*100000
            port=10000+i%49999
            if port >= 31337:port += 1
            record(t,packet(port))
            if not degraded or i%5 != 0:
                record(t+(50000 if degraded else 2000),packet(port,reply=True,reset=degraded and i%7==0))


def main(argv=None):
    p=argparse.ArgumentParser(prog='checker-sentinel demo', description=__doc__);p.add_argument('--out',type=Path,default=Path('demo'));p.add_argument('--connections',type=int,default=1000);a=p.parse_args(argv)
    if not 1<=a.connections<=1000000:p.error('connections must be in 1..1000000')
    a.out.mkdir(parents=True,exist_ok=True)
    for name,degraded in [('healthy.pcap',False),('degraded.pcap',True)]:write_demo(a.out/name,a.connections,degraded)

if __name__=='__main__':main()

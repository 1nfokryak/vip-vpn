"""Локальное сравнение двух изолированных EXE, без TUN и изменения системных прокси."""
from loopback import *
import statistics, threading

def transfer(p, mib):
    chunk=b"x"*65536
    with socket.socket() as dest:
        dest.settimeout(10)
        dest.bind(("127.0.0.1",0))
        dest.listen(1)
        dst=dest.getsockname()[1]
        def serve():
            conn,_=dest.accept()
            with conn:
                conn.settimeout(12)
                assert conn.recv(1)==b"?"
                for _ in range(mib*16):
                    conn.sendall(chunk)
        sender=threading.Thread(target=serve,daemon=True)
        sender.start()
        start=time.perf_counter()
        with socket.create_connection(("127.0.0.1",p),10) as stream:
            stream.sendall(f"CONNECT 127.0.0.1:{dst} HTTP/1.1\r\nHost: 127.0.0.1:{dst}\r\n\r\n".encode())
            header=b""
            while not header.endswith(b"\r\n\r\n"):
                part=stream.recv(256)
                assert part
                header+=part
            assert b"200" in header
            stream.sendall(b"?")
            buf=bytearray(256*1024)
            count=stream.recv_into(buf)
            first=time.perf_counter()
            while count<mib*1024*1024:
                n=stream.recv_into(buf)
                assert n
                count+=n
            elapsed=time.perf_counter()-first
        sender.join(timeout=3)
        assert count==mib*1024*1024
        return count/elapsed/1024/1024, (first-start)*1000

def benchmark(path,rules,srv):
    p=port()
    assert p!=srv
    with tempfile.TemporaryDirectory(dir=qa) as tmp:
        base=pathlib.Path(tmp)
        local=base/"VIP VPN.exe"
        shutil.copyfile(path,local)
        data=base/"settings"
        data.mkdir()
        with client(local,data) as h:
            show(h,112,137)
            button(h,132)
            until(lambda:checked(h,132))
            fill(h,154,str(p))
            dismiss(h,137)
            if rules:
                post(h,0x111,180,0)
                dlg=until(lambda:opened(h,193))
                fill(h,187,"\r\n".join(f"r{i}.example" for i in range(rules)))
                button(h,191)
                until(lambda:send(get(dlg,193),0x18b,0,0)==rules)
                dismiss(h,140)
            show(h,121,151)
            fill(h,151,f"ss://aes-128-gcm:loopback-only@127.0.0.1:{srv}")
            fill(h,150,"Изолированный замер")
            dismiss(h,140)
            show(h,112,137)
            assert checked(h,132) and int(read(h,154))==p
            dismiss(h)
            button(h,133)
            until(lambda:read(h,133)=="Отключить")
            show(h,111,176)
            until(lambda:"Подключено. Ответ HTTPS" in read(h,176),20)
            dismiss(h)
            transfer(p,16)
            if os.environ.get("VIP_BENCH_PAIRED"):
                values=[transfer(p,16) for _ in range(5)]
            elif os.environ.get("VIP_BENCH_LATENCY"):
                values=[transfer(p,1) for _ in range(65)]
            else:
                values=[transfer(p,64) for _ in range(7)]
            button(h,133)
            until(lambda:read(h,133)=="Подключить",10)
            assert free(p)
            return values

if __name__=="__main__":
    latency=os.environ.get("VIP_BENCH_LATENCY")
    paired=os.environ.get("VIP_BENCH_PAIRED")
    groups={"1.1":[],"1.2":[]}
    if latency: groups["empty"]=[]
    srv=port()
    with server(srv):
        order=("1.1","empty","1.2","1.2","empty","1.1") if latency else ("1.1","1.2","1.2","1.1")
        for v in (order*3 if paired else order):
            values=benchmark(sys.argv[1] if v=="1.1" else sys.argv[2],1000 if v=="1.2" else 0,srv)
            groups[v].extend(values)
            print(v,[round(ms if latency else speed,2) for speed,ms in values],flush=True)
    for name,rows in groups.items():
        print(name,len(rows),"x16 MiB" if paired else "x1 MiB" if latency else "x64 MiB",round(statistics.median(x for x,y in rows),2),"MiB/s",round(statistics.median(y for x,y in rows),3),"ms, p90",round(statistics.quantiles([y for x,y in rows],n=10)[8],3),"ms")


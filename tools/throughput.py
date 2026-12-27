"""Локальное сравнение двух изолированных EXE, без TUN и изменения системных прокси."""
from loopback import *
import statistics, threading

def transfer(p, mib):
    chunk=b"x"*65536
    serve_error=[]
    with socket.socket() as dest:
        dest.settimeout(10)
        dest.bind(("127.0.0.1",0))
        dest.listen(1)
        dst=dest.getsockname()[1]
        def serve():
            try:
                conn,_=dest.accept()
                with conn:
                    conn.settimeout(12)
                    if conn.recv(1)!=b"?":
                        raise RuntimeError("Неожиданный стартовый байт от клиента")
                    for _ in range(mib*16):
                        conn.sendall(chunk)
            except BaseException as exc:
                serve_error.append(exc)
        sender=threading.Thread(target=serve,daemon=True)
        sender.start()
        try:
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
        finally:
            sender.join(timeout=3)
        if sender.is_alive():
            raise TimeoutError("Поток локального отправителя не завершился вовремя")
        if serve_error:
            raise RuntimeError("Ошибка в потоке локального отправителя") from serve_error[0]
        assert count==mib*1024*1024
        return count/elapsed/1024/1024, (first-start)*1000

def benchmark(path,rules,srv,mode):
    p=port()
    assert p!=srv
    qa.mkdir(parents=True,exist_ok=True)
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
            if mode=="paired":
                values=[transfer(p,16) for _ in range(5)]
            elif mode=="latency":
                values=[transfer(p,1) for _ in range(65)]
            else:
                values=[transfer(p,64) for _ in range(7)]
            button(h,133)
            until(lambda:read(h,133)=="Подключить",10)
            assert free(p)
            return values

def parse_args(argv=None):
    parser=argparse.ArgumentParser(description="Локальное сравнение двух изолированных EXE.")
    parser.add_argument("--baseline",type=pathlib.Path,required=True,help="Путь к базовому EXE")
    parser.add_argument("--candidate",type=pathlib.Path,required=True,help="Путь к проверяемому EXE")
    parser.add_argument("--rules",type=int,default=1000,help="Число правил маршрутизации для проверяемого EXE")
    parser.add_argument("--mode",choices=("standard","paired","latency"),default=None,help="Режим замера")
    args=parser.parse_args(argv)
    if args.rules<0:
        parser.error("--rules должно быть >= 0")
    if args.mode is None:
        env_paired=bool(os.environ.get("VIP_BENCH_PAIRED"))
        env_latency=bool(os.environ.get("VIP_BENCH_LATENCY"))
        if env_paired and env_latency:
            parser.error("VIP_BENCH_PAIRED и VIP_BENCH_LATENCY взаимоисключающие")
        args.mode="paired" if env_paired else "latency" if env_latency else "standard"
    return args

def main(argv=None):
    args=parse_args(argv)
    os.environ["VIP_VPN_NO_AUTO_UPDATE"]="1"
    os.environ["VIP_VPN_INSTANCE_SUFFIX"]=QA_INSTANCE_SUFFIX
    latency=args.mode=="latency"
    paired=args.mode=="paired"
    groups={"baseline":[],"candidate":[]}
    if latency:groups["empty"]=[]
    srv=port()
    with server(srv):
        order=("baseline","empty","candidate","candidate","empty","baseline") if latency else ("baseline","candidate","candidate","baseline")
        for v in (order*3 if paired else order):
            exe=args.baseline if v=="baseline" else args.candidate
            rule_count=args.rules if v=="candidate" else 0
            values=benchmark(exe,rule_count,srv,args.mode)
            groups[v].extend(values)
            print(v,[round(ms if latency else speed,2) for speed,ms in values],flush=True)
    for name,rows in groups.items():
        print(name,len(rows),"x16 MiB" if paired else "x1 MiB" if latency else "x64 MiB",round(statistics.median(x for x,y in rows),2),"MiB/s",round(statistics.median(y for x,y in rows),3),"ms, p90",round(statistics.quantiles([y for x,y in rows],n=10)[8],3),"ms")

if __name__=="__main__":
    main()


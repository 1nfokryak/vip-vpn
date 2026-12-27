"""Проверка одиночного EXE через Win32. Профили, порты и рабочая папка одноразовые."""
import argparse, contextlib, hashlib, json, shutil, socket, tempfile
from pathlib import Path
from window import *

EXPECTED_CORE_SHA256 = "221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6"
QA_INSTANCE_SUFFIX = os.environ.get("VIP_VPN_INSTANCE_SUFFIX", "qa").strip() or "qa"
CURL_EXE = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "curl.exe"

def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()

def verify_core_hash(core_path=None):
    target = Path(core_path) if core_path is not None else (root / "core" / "sing-box.exe")
    if not target.is_file():
        raise FileNotFoundError(f"Не найдено ядро {target}")
    actual = sha256_file(target)
    if actual != EXPECTED_CORE_SHA256:
        raise ValueError(f"Несовпадение SHA-256 для {target}: {actual}")
    return target

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

def free(p):
    with socket.socket() as sock:
        try:sock.bind(("127.0.0.1",p))
        except OSError:return False
        return True

def choose(hwnd,num,index):
    parent=current(hwnd)
    ctrl=get(parent,num)
    assert send(ctrl,0x14e,index,0)==index
    send(parent,0x111,num|0x10000,ctrl)

def checked(hwnd,num):
    return send(get(current(hwnd),num),0xf0,0,0)==1

def show(hwnd,num,expected):
    button(hwnd,num)
    popup=until(lambda:opened(hwnd,expected))
    send(popup,0,0,0)
    return popup

def dismiss(hwnd,num=141):
    button(hwnd,num)
    until(lambda:closed(hwnd))
    send(hwnd,0,0,0)  # дождаться возврата из обработчика, в том числе обновления списка

def confirm(hwnd,num):
    parent=current(hwnd)
    def find_owned_msgbox():
        if enabled(parent):return None
        dlg=find_next(None,None,"#32770","VIP VPN by mistmanager")
        while dlg:
            if owned(dlg,4)==parent:return dlg
            dlg=find_next(None,dlg,"#32770","VIP VPN by mistmanager")
        return None
    dlg=until(find_owned_msgbox)
    ctrl=until(lambda:get(dlg,num) or (get(dlg,2) if num==1 else None))
    post(ctrl,0xf5,0,0)
    until(lambda:enabled(parent))

@contextlib.contextmanager
def client(exe,data,suffix=QA_INSTANCE_SUFFIX):
    cls=window_class(suffix)
    assert not find(cls,None),f"Закройте предыдущую копию QA-клиента ({cls}) перед проверкой"
    env=dict(os.environ,LOCALAPPDATA=str(data),VIP_VPN_NO_AUTO_UPDATE="1")
    if suffix:
        env["VIP_VPN_INSTANCE_SUFFIX"]=suffix
    else:
        env.pop("VIP_VPN_INSTANCE_SUFFIX",None)
    proc=subprocess.Popen([str(exe)],cwd=exe.parent,env=env)
    try:
        hwnd=until(lambda:find(cls,None),10)
        pid=t.DWORD()
        getpid(hwnd,c.byref(pid))
        assert pid.value==proc.pid
        until(lambda:visible(hwnd) and get(hwnd,112))
        yield hwnd
        post(hwnd,0x10,0,0)
        assert proc.wait(timeout=8)==0
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)

@contextlib.contextmanager
def server(p):
    core_path=verify_core_hash()
    cfg={"log":{"disabled":True},"inbounds":[{"type":"shadowsocks","listen":"127.0.0.1","listen_port":p,"method":"aes-128-gcm","password":"loopback-only"}],"outbounds":[{"type":"direct"}]}
    srv=subprocess.Popen([str(core_path),"run","-c","stdin"],stdin=subprocess.PIPE,creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        srv.stdin.write(json.dumps(cfg).encode())
        srv.stdin.close()
        until(lambda:not free(p))
        yield
    finally:
        srv.terminate()
        srv.wait(timeout=5)

def check_forms(hwnd,p,srv,rounds):
    assert not get(hwnd,120) and not enabled(get(hwnd,133))
    find_next=fn(u,"FindWindowExW",H,H,H,S,S)
    tips=find_next(None,None,"tooltips_class32",None)
    while tips and owned(tips,4)!=hwnd:
        tips=find_next(None,tips,"tooltips_class32",None)
    assert tips and send(tips,0x400+13,0,0)==12, "Проверьте подсказки кнопок"
    first=capture(hwnd,"ready")
    scale=first.width/222
    def box(a,b,x,y):
        return tuple(round(i*scale) for i in [a,b,x,y])
    assert abs(first.height-531*scale)<3
    assert first.getpixel((round(13*scale),round(35*scale)))==(0,0,0)
    logo=box(12,33,210,89)
    before=first.crop(logo).tobytes()
    until(lambda:capture(hwnd,"logo-2").crop(logo).tobytes()!=before,2)
    assert not get(hwnd,154)
    dlg=show(hwnd,112,137)
    capture(dlg,"settings")
    assert checked(hwnd,130)
    button(hwnd,132)
    until(lambda:checked(hwnd,132))
    fill(hwnd,154,"45678")
    post(get(dlg,154),0x100,0x1B,0)
    until(lambda:closed(hwnd))
    dlg=show(hwnd,112,137)
    assert checked(hwnd,130) and read(hwnd,154)=="20808","Esc изменил настройки"
    fill(hwnd,154,"1")
    button(hwnd,137)
    confirm(hwnd,1)
    assert opened(hwnd,137) and read(hwnd,154)=="1"
    button(hwnd,138)
    until(lambda:read(hwnd,154)=="20808")
    button(hwnd,132)
    until(lambda:checked(hwnd,132))
    fill(hwnd,154,str(p))
    dismiss(hwnd,137)
    dlg=show(hwnd,103,153)
    capture(dlg,"rel-manual")
    choose(hwnd,152,3)
    until(lambda:read(hwnd,154)=="8388" and enabled(get(dlg,156)))
    choose(hwnd,152,0)
    until(lambda:read(hwnd,154)=="443" and not enabled(get(dlg,156)))
    choose(hwnd,158,1)
    until(lambda:enabled(get(dlg,159)))
    dismiss(hwnd,109)
    dlg=show(hwnd,105,151)
    capture(dlg,"subscription")
    fill(hwnd,151,"test")
    button(hwnd,140)
    confirm(hwnd,1)
    dismiss(hwnd)
    post(hwnd,0x100,0x70,0)
    dlg=until(lambda:opened(hwnd,141))
    capture(dlg,"help")
    dismiss(hwnd)
    if rounds:stress(hwnd,rounds)
    dlg=show(hwnd,121,151)
    capture(dlg,"add")
    fill(hwnd,151,f"ss://aes-128-gcm:loopback-only@127.0.0.1:{srv}")
    fill(hwnd,150,"Локальная проверка")
    dismiss(hwnd,140)
    assert send(get(hwnd,120),0x18b,0,0)==1
    post(get(hwnd,120),0x100,0x71,0)
    dlg=until(lambda:opened(hwnd,150))
    assert read(hwnd,150)=="Локальная проверка" and not read(hwnd,151)
    fill(hwnd,150,"Тестовый сервер")
    dismiss(hwnd,140)
    capture(hwnd,"profile")

def check_connection(hwnd,p,srv,data):
    show(hwnd,112,137)
    assert checked(hwnd,132) and read(hwnd,154)==str(p),"Разрешён только тестовый порт и локальный режим"
    dismiss(hwnd)
    assert send(get(hwnd,120),0x188,0,0)==0 and free(p)
    with server(srv):
        button(hwnd,134)
        until(lambda:read(hwnd,133)=="Отменить")
        until(lambda:read(hwnd,133)=="Подключить",20)
        assert closed(hwnd)
        capture(hwnd,"verified")
        core=list((data/"VIP VPN"/"core").glob("*/sing-box.exe"))
        assert len(core)==1
        assert sha256_file(core[0])==EXPECTED_CORE_SHA256
        log=show(hwnd,111,176)
        assert "Проверка HTTPS прошла" in read(hwnd,176)
        dismiss(hwnd)
        button(hwnd,133)
        until(lambda:read(hwnd,133)=="Отключить")
        until(lambda:not free(p),10)
        log=show(hwnd,111,176)
        try:
            until(lambda:"Подключено. Ответ HTTPS" in read(hwnd,176),22)
        except RuntimeError:
            print("Последние события изолированного клиента",read(hwnd,176).splitlines()[-3:])
            raise
        for scheme in ("http","socks5h"):
            result=subprocess.check_output([str(CURL_EXE),"--silent","--show-error","--fail","--noproxy","","--max-time","10","--proxy",f"{scheme}://127.0.0.1:{p}","https://www.gstatic.com/generate_204","--write-out","%{response_code}","--output","NUL"],text=True)
            assert result=="204"
            print(scheme,result)
        time.sleep(1.2) # период обновления счётчиков трафика — одна секунда
        assert "loopback-only" not in read(hwnd,176)
        capture(log,"traffic")
        dismiss(hwnd)
        capture(hwnd,"connected")
        dlg=show(hwnd,112,137)
        assert not enabled(get(dlg,137)) and not enabled(get(dlg,132))
        dlg=show(hwnd,180,193)
        fill(hwnd,187,"example.org")
        button(hwnd,191)
        until(lambda:send(get(dlg,193),0x18b,0,0)==1)
        dismiss(hwnd,140)
        assert not free(p)
        post(hwnd,0x111,180,0)
        dlg=until(lambda:opened(hwnd,193))
        assert send(get(dlg,193),0x18b,0,0)==1
        dismiss(hwnd)
        button(hwnd,106)
        until(lambda:not visible(hwnd))
        post(hwnd,0x800c,0,0)
        until(lambda:visible(hwnd))
        button(hwnd,133)
        until(lambda:read(hwnd,133)=="Подключить",10)
        until(lambda:free(p))
        capture(hwnd,"disconnected")
        print("Порт освобождён")
        # Занятый тестовый порт должен дать штатную ошибку, а не зависание.
        with socket.socket() as other:
            other.bind(("127.0.0.1",p))
            other.listen()
            button(hwnd,133)
            confirm(hwnd,1)
            until(lambda:read(hwnd,133)=="Подключить")
            assert not free(p)
        assert free(p)
        print("Отказ при занятом порте обработан")
    button(hwnd,123)
    confirm(hwnd,6)
    until(lambda:not get(hwnd,120))
    assert not enabled(get(hwnd,133))

def script():
    parser=argparse.ArgumentParser()
    parser.add_argument("exe",type=pathlib.Path,nargs="?",default=root/"target"/"release"/"vip-vpn.exe")
    parser.add_argument("--rounds",type=int,default=0)
    args=parser.parse_args()
    os.environ["VIP_VPN_NO_AUTO_UPDATE"]="1"
    os.environ["VIP_VPN_INSTANCE_SUFFIX"]=QA_INSTANCE_SUFFIX
    qa.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=qa) as tmp:
        base=pathlib.Path(tmp)
        data=base/"данные"
        exe=base/"клиент"/"VIP VPN by mistmanager.exe"
        data.mkdir()
        exe.parent.mkdir()
        shutil.copyfile(args.exe,exe)
        p,srv=port(),port()
        assert p!=srv
        with client(exe,data) as hwnd:
            check_forms(hwnd,p,srv,args.rounds)
        assert (data/"VIP VPN"/"profiles.dpapi").exists()
        with client(exe,data) as hwnd:
            check_connection(hwnd,p,srv,data)
        assert list(exe.parent.iterdir())==[exe]
        print("Одиночный EXE, формы, профиль, повторный запуск и локальное подключение проверены")

if __name__=="__main__":script()

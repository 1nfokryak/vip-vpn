"""Падение основного Shadowsocks и выбор только явно разрешённого резерва."""
from loopback import *

def exercise(exe):
    os.environ["VIP_VPN_NO_AUTO_UPDATE"]="1"
    os.environ["VIP_VPN_INSTANCE_SUFFIX"]=QA_INSTANCE_SUFFIX
    verify_core_hash()
    qa.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=qa) as tmp:
        base=pathlib.Path(tmp)
        local=base/"VIP VPN.exe"
        shutil.copyfile(exe,local)
        data=base/"data"
        data.mkdir()
        p,a,b = port(),port(),port()
        assert len({p,a,b})==3
        with client(local,data) as h:
            show(h,121,151)
            fill(h,151,f"ss://aes-128-gcm:loopback-only@127.0.0.1:{a}#Основной\r\nss://aes-128-gcm:loopback-only@127.0.0.1:{b}#Резервный")
            dismiss(h,140)
            assert send(get(h,120),0x18b,0,0)==2
            assert send(get(h,120),0x188,0,0)==0
            dlg=show(h,112,137)
            button(h,132)
            until(lambda:checked(h,132))
            fill(h,154,str(p))
            choose(h,185,2)
            dismiss(h,137)
        with client(local,data) as h,server(b):
            show(h,112,137)
            assert checked(h,132) and int(read(h,154))==p and read(h,185)=="2. Резервный"
            dismiss(h)
            with server(a):
                button(h,133)
                until(lambda:read(h,133)=="Отключить")
                log=show(h,111,176)
                until(lambda:"Подключено. Ответ HTTPS" in read(h,176),20)
                assert send(get(h,120),0x188,0,0)==0
                assert not free(p)
            start=time.monotonic()
            until(lambda:"Нет ответа HTTPS" in read(h,176),50)
            assert not free(p)
            until(lambda:"Выбран доверенный резервный сервер" in read(h,176),45)
            elapsed=time.monotonic()-start
            assert send(get(h,120),0x188,0,0)==1, "Огонь должен перейти на резерв"
            assert "loopback-only" not in read(h,176)
            result=subprocess.check_output([str(CURL_EXE),"--silent","--show-error","--fail","--noproxy","","--max-time","12","--proxy",f"http://127.0.0.1:{p}","https://www.gstatic.com/generate_204","--write-out","%{response_code}","--output","NUL"],text=True)
            assert result=="204"
            time.sleep(1.25)
            capture(log,"reserve-log")
            dismiss(h)
            capture(h,"reserve")
            button(h,133)
            until(lambda:read(h,133)=="Подключить",10)
            assert send(get(h,120),0x188,0,0)==0 and free(p)
            print("Основной сервер отключён. Резерв ответил",result,"через",round(elapsed,2),"с. Порт освобождён.")

if __name__=="__main__":
    exercise(pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else root/"target"/"release"/"vip-vpn.exe")

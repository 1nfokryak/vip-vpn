"""Проверки новой формы через Win32 на временном профиле, без запуска TUN."""
from loopback import *

def count(hwnd):
    return send(get(current(hwnd),193),0x18b,0,0)

def add(hwnd,text,via,count_after):
    fill(hwnd,187,text)
    button(hwnd,via)
    until(lambda:count(hwnd)==count_after and not read(hwnd,187))

def saved(hwnd):
    post(hwnd,0x111,180,0)
    return until(lambda:opened(hwnd,193))

def exercise(exe,picker=False):
    os.environ["VIP_VPN_NO_AUTO_UPDATE"]="1"
    os.environ["VIP_VPN_INSTANCE_SUFFIX"]=QA_INSTANCE_SUFFIX
    qa.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=qa) as tmp:
        base=pathlib.Path(tmp)
        local=base/"VIP VPN.exe"
        shutil.copyfile(exe,local)
        data=base/"settings"
        data.mkdir()
        with client(local,data) as h:
            dlg=show(h,112,137)
            capture(dlg,"settings")
            assert checked(h,181) and checked(h,182) and checked(h,183) and not checked(h,184)
            assert enabled(get(dlg,184))
            fill(h,154,"48211")
            dlg=show(h,180,193)
            assert count(h)==0
            add(h,"https://Example.org/some/path?test=123\r\n=video.example.org\r\nDiscord.exe",190,3)
            add(h,"shop.example.org\r\n192.168.10.0/24\r\n"+r"C:\Games\Launcher.exe",191,6)
            add(h,"*.example.org",190,6)
            assert not read(h,187)
            time.sleep(.15)
            capture(dlg,"routes")
            fill(h,192,"DiScOrD")
            until(lambda:count(h)==1)
            button(h,194)
            button(h,196)
            until(lambda:count(h)==6)
            choose(h,189,1)
            until(lambda:read(h,187).lower().endswith(".exe"))
            fill(h,187,"")
            if picker:
                button(h,188)
                picker=until(lambda:find("#32770","Выберите приложение"),8)
                assert owned(picker,4)==dlg
                combo=until(lambda:get(picker,1148))
                child=fn(u,"FindWindowExW",H,H,H,S,S)
                field=until(lambda:child(combo,None,"Edit",None) or child(child(combo,None,"ComboBox",None) or combo,None,"Edit",None))
                time.sleep(.45)
                file=str(pathlib.Path(os.environ["windir"])/"System32"/"notepad.exe")
                buf=c.create_unicode_buffer(file)
                assert send(field,12,0,c.addressof(buf))
                actual=c.create_unicode_buffer(512)
                until(lambda:send(field,13,512,c.addressof(actual)) and actual.value==file)
                ok=until(lambda:get(picker,1) if enabled(get(picker,1)) else None)
                post(picker,0x111,1,ok)
                until(lambda:enabled(dlg),8)
                until(lambda:read(h,187).lower().endswith("\\notepad.exe"))
                fill(h,187,"")
                print("Выбор .exe через системный диалог проверен")
            choose(h,186,1)
            button(h,140)
            dlg=until(lambda:opened(h,137))
            assert read(h,154)=="48211"
            dismiss(h)
            saved(h)
            assert count(h)==0
            for i in range(10):
                dismiss(h)
                saved(h)
            add(h,"https://www.gstatic.com/generate_204\r\n10.0.0.0/8\r\nchrome.exe",191,3)
            add(h,"=www.gstatic.com\r\n2001:db8::/32",190,5)
            fill(h,187,"https://valid.example\r\n*.!!")
            button(h,190)
            confirm(h,1)
            assert count(h)==5
            fill(h,187,"")
            button(h,195)
            until(lambda:count(h)==4)
            dismiss(h,140)
        with client(local,data) as h:
            saved(h)
            assert count(h)==4
            fill(h,192,"gstat")
            until(lambda:count(h)==2)
            dismiss(h)
            dlg=show(h,112,137)
            assert read(h,154)=="20808" and checked(h,130)
            dismiss(h)
        print("Проверены пакетный ввод, поиск, процессы, изменение, отмена и сохранение маршрутов.")

def parse_args(argv=None):
    parser=argparse.ArgumentParser(description="Проверка формы маршрутов VIP VPN на временном профиле.")
    parser.add_argument("exe",type=pathlib.Path,nargs="?",default=root/"target"/"release"/"vip-vpn.exe",help="Путь к тестируемому EXE")
    parser.add_argument("--picker",action="store_true",help="Проверить системный диалог выбора .exe")
    return parser.parse_args(argv)

if __name__=="__main__":
    args=parse_args()
    exercise(args.exe,picker=args.picker)

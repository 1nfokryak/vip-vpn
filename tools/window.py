"""Проверка собранного окна через Win32. Тестовые профили только в target/qa."""
import ctypes as c
from ctypes import wintypes as t
import sys, time, os, pathlib, subprocess
from PIL import Image

root=pathlib.Path(__file__).resolve().parents[1]
qa=root/"target"/"qa"
u=c.WinDLL("user32",use_last_error=True)
g=c.WinDLL("gdi32",use_last_error=True)
u.SetProcessDPIAware()
H=t.HANDLE
U=t.UINT
I=c.c_int
L=c.c_ssize_t
P=c.c_void_p
S=c.c_wchar_p
def fn(lib,name,restype,*args):
    f=getattr(lib,name)
    f.argtypes=args
    f.restype=restype
    return f
find=fn(u,"FindWindowW",H,S,S)
find_next=fn(u,"FindWindowExW",H,H,H,S,S)
get=fn(u,"GetDlgItem",H,H,I)
send=fn(u,"SendMessageW",L,H,U,L,L)
post=fn(u,"PostMessageW",I,H,U,L,L)
settext=fn(u,"SetWindowTextW",I,H,S)
gettext=fn(u,"GetWindowTextW",I,H,S,I)
visible=fn(u,"IsWindowVisible",I,H)
enabled=fn(u,"IsWindowEnabled",I,H)
getdc=fn(u,"GetDC",H,H)
dcnew=fn(g,"CreateCompatibleDC",H,H)
bmpnew=fn(g,"CreateCompatibleBitmap",H,H,I,I)
select=fn(g,"SelectObject",H,H,H)
grab=fn(u,"PrintWindow",I,H,H,U)
getbits=fn(g,"GetDIBits",I,H,H,U,U,P,P,U)
width=fn(u,"GetClientRect",I,H,P)
release=fn(u,"ReleaseDC",I,H,H)
ddc=fn(g,"DeleteDC",I,H)
delete=fn(g,"DeleteObject",I,H)
BASE_CLASS="MistManager.VipVPN.1"
BASE_DIALOG="MistManager.VipVPN.Dialog"

def instance_suffix(suffix=None):
    raw=os.environ.get("VIP_VPN_INSTANCE_SUFFIX","") if suffix is None else suffix
    return raw.strip()

def window_class(suffix=None):
    suf=instance_suffix(suffix)
    return f"{BASE_CLASS}.{suf}" if suf else BASE_CLASS

def dialog_class(suffix=None):
    suf=instance_suffix(suffix)
    return f"{BASE_DIALOG}.{suf}" if suf else BASE_DIALOG

CLASS=window_class()
DIALOG=dialog_class()
owned=fn(u,"GetWindow",H,H,U)
getpid=fn(u,"GetWindowThreadProcessId",U,H,P)
def dialog(hwnd):
    candidates=(dialog_class(),BASE_DIALOG) if instance_suffix() else (BASE_DIALOG,)
    seen=set()
    for cls in candidates:
        if cls in seen:continue
        seen.add(cls)
        win=find_next(None,None,cls,None)
        while win:
            if owned(win,4)==hwnd:return win
            win=find_next(None,win,cls,None)
    return None

def current(hwnd):
    return dialog(hwnd) or hwnd

def button(hwnd,num,mouse=False):
    target=until(lambda:get(current(hwnd),num))
    assert enabled(target),f"Кнопка отключена {num}"
    if mouse:
        assert post(target,0x201,1,0x00070007)
        assert post(target,0x202,0,0x00070007)
    else:
        assert post(target,0xf5,0,0)

def fill(hwnd,num,text):
    buf=c.create_unicode_buffer(text)
    assert send(get(current(hwnd),num),12,0,c.addressof(buf))

def read(hwnd,num):
    target=get(current(hwnd),num)
    n=send(target,14,0,0)+1
    buf=c.create_unicode_buffer(n)
    send(target,13,n,c.addressof(buf))
    return buf.value

def opened(hwnd,num):
    popup=dialog(hwnd)
    return popup if popup and visible(popup) and get(popup,num) and not enabled(hwnd) else None

def closed(hwnd):
    return enabled(hwnd) and not dialog(hwnd)

def stress(hwnd,rounds):
    pid=t.DWORD()
    getpid(hwnd,c.byref(pid))
    kernel=c.WinDLL("kernel32",use_last_error=True)
    proc=fn(kernel,"OpenProcess",H,U,I,U)(0x1000,0,pid.value)
    resources=fn(u,"GetGuiResources",t.DWORD,H,t.DWORD)
    assert proc
    try:
        before=[resources(proc,i) for i in [0,1]]
        count=0
        for step in range(rounds):
            for src,dst in ((112,137),(103,153),(111,176),(101,141),(121,151),(105,151)):
                button(hwnd,src,step%2==1)
                popup=until(lambda:opened(hwnd,dst))
                if step%3==0:button(hwnd,141,step%2==1)
                elif step%3==1:button(hwnd,109,True)
                else:post(popup,0x10,0,0)
                until(lambda:closed(hwnd))
                count+=2
        after=[resources(proc,i) for i in [0,1]]
        print("Переходов",count,"GDI/USER",before,"->",after)
        assert all(y-x<=5 for x,y in zip(before,after))
    finally:
        fn(kernel,"CloseHandle",I,H)(proc)

def until(f,seconds=4):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        res=f()
        if res:return res
        time.sleep(.015)
    raise RuntimeError("Ожидание элемента истекло")
def capture(hwnd,name):
    qa.mkdir(parents=True,exist_ok=True)
    r=t.RECT()
    assert width(hwnd,c.byref(r))
    w,h=r.right,r.bottom
    dc=getdc(hwnd)
    if not dc:
        raise RuntimeError("GetDC failed")
    mem=None
    bmp=None
    old=None
    try:
        mem=dcnew(dc)
        if not mem:
            raise RuntimeError("CreateCompatibleDC failed")
        bmp=bmpnew(dc,w,h)
        if not bmp:
            raise RuntimeError("CreateCompatibleBitmap failed")
        old=select(mem,bmp)
        assert grab(hwnd,mem,2)
        if old:
            select(mem,old)
            old=None
        info=(c.c_int*12)(40,w,-h,0x200001,0,w*h*4,0,0,0,0,0,0)
        buf=c.create_string_buffer(w*h*4)
        assert getbits(mem,bmp,0,h,buf,c.byref(info),0)
        img=Image.frombytes("RGB",(w,h),buf.raw,"raw","BGRX")
        img.save(qa/(name+".png"))
        print("Кадр",name,w,h)
        return img
    finally:
        if old and mem:select(mem,old)
        if bmp:delete(bmp)
        if mem:ddc(mem)
        release(hwnd,dc)
def value(ctrl):
    a=c.create_unicode_buffer(65536)
    gettext(ctrl,a,len(a))
    return a.value

if __name__=="__main__":
    raw_args=sys.argv[1:]
    allow_live="--allow-live" in raw_args
    actions=[a for a in raw_args if a!="--allow-live"]
    is_live=not instance_suffix()
    destructive=("button","set","close")
    if is_live and not allow_live:
        for arg in actions:
            op,_,_=arg.partition(":")
            if op in destructive:
                raise SystemExit(
                    f"Операция '{op}' на активном окне {CLASS} заблокирована. "
                    "Задайте VIP_VPN_INSTANCE_SUFFIX для изолированного QA или передайте --allow-live."
                )
    cls=window_class()
    hwnd=until(lambda:find(cls,None))
    print("Окно",value(hwnd),hwnd,"visible",visible(hwnd),"class",cls)
    for arg in actions:
        op,_,val=arg.partition(":")
        if op=="shot":capture(current(hwnd),val)
        elif op=="button":
            button(hwnd,int(val))
            time.sleep(.15)
        elif op=="stress":stress(hwnd,int(val))
        elif op=="select":
            b=until(lambda:get(hwnd,120))
            assert send(b,0x186,int(val),0)==int(val)
            send(hwnd,0x111,120|0x10000,b)
        elif op=="label":
            num,expected=val.split(":",1)
            until(lambda:read(hwnd,int(num))==expected,16)
        elif op=="wait":until(lambda:get(current(hwnd),int(val)))
        elif op=="set":
            num,_,s=val.partition(":")
            fill(hwnd,int(num),s)
        elif op=="choice":
            num,i=map(int,val.split(":"))
            b=get(current(hwnd),num)
            send(b,0x14e,i,0)
            send(current(hwnd),0x111,num|0x10000,b)
            time.sleep(.07)
        elif op=="close":post(current(hwnd),0x10,0,0)
        elif op=="show":post(hwnd,0x800c,0,0)
        elif op=="dialog":
            popup=until(lambda:fn(u,"GetLastActivePopup",H,H)(hwnd) if not enabled(hwnd) else None)
            assert popup!=hwnd
            capture(popup,val)
        elif op=="answer":
            popup=until(lambda:fn(u,"GetLastActivePopup",H,H)(hwnd) if not enabled(hwnd) else None)
            assert popup!=hwnd
            ctrl=get(popup,int(val)) or (get(popup,2) if val=="1" else None)
            assert ctrl
            post(ctrl,0xf5,0,0)
            until(lambda:enabled(hwnd))
        elif op=="exit":until(lambda:not find(cls,None))
        elif op=="pause":time.sleep(float(val))
        elif op=="has":assert get(current(hwnd),int(val))
        elif op=="read":
            assert int(val) in [133,176,154,170]
            a=c.create_unicode_buffer(65536)
            send(get(current(hwnd),int(val)),13,len(a),c.addressof(a));print(a.value)
        else:raise ValueError(op)

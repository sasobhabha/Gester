import sys,importlib.util
from pathlib import Path
spec=importlib.util.spec_from_file_location("sc",Path(__file__).resolve().parent/"slotcensus.py")
sc=importlib.util.module_from_spec(spec); spec.loader.exec_module(sc)
c=sc.Cache(sys.argv[1])
print("images",len(c.images),"segs",len(c.seg))
for want in ("/System/Library/PrivateFrameworks/WebCore.framework/WebCore","/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore","/System/Library/Frameworks/WebKit.framework/WebKit"):
    for a,p in c.images:
        if p==want:
            _a,segs,_s=c.macho_info(a)
            t=segs.get("__TEXT")
            print(want.split("/")[-1], hex(a), hex(t[0]) if t else None, hex(t[1]) if t else None)

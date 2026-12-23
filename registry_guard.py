"""RegistryGuard - Windows Registry Change Monitoring System
Author: Siddheshwar Sanjay Bhange | Unified Mentor Cybersecurity Internship
Run: python registry_guard.py --baseline | --scan | --monitor 10
"""
import argparse,hashlib,json,os,time
from datetime import datetime
try:
 import winreg
except ImportError:
 winreg=None
KEYS=[("HKCU",r"Software\Microsoft\Windows\CurrentVersion\Run"),("HKLM",r"Software\Microsoft\Windows\CurrentVersion\Run"),
("HKCU",r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),("HKLM",r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
("HKLM",r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"),("HKLM",r"Software\Policies\Microsoft\Windows Defender"),
("HKLM",r"System\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile"),
("HKLM",r"Software\Microsoft\Windows\CurrentVersion\Policies\System")]
HIVES={"HKCU":getattr(winreg,"HKEY_CURRENT_USER",None),"HKLM":getattr(winreg,"HKEY_LOCAL_MACHINE",None)}
SUS=["appdata","\\temp\\","powershell -enc","cmd /c","wscript","mshta",".scr",".vbs",".bat"]
def read(h,p):
 if not winreg: return {"Demo":"C:\\Windows\\System32\\demo.exe"}
 out={}
 try:
  with winreg.OpenKey(HIVES[h],p) as k:
   i=0
   while True:
    try:
     n,v,_=winreg.EnumValue(k,i);out[n]=str(v);i+=1
    except OSError: break
 except OSError: pass
 return out
def snap(): return {f"{h}\\{p}":read(h,p) for h,p in KEYS}
def digest(s): return hashlib.sha256(json.dumps(s,sort_keys=True).encode()).hexdigest()
def sev(path,name,new):
 low=(new or "").lower()
 if any(x in low for x in SUS): return "Critical","Suspicious autorun / LOLBin"
 if "Defender" in path and "Disable" in name: return "Critical","Defender tampering"
 if "Firewall" in path: return "Critical","Firewall tampering"
 if "Winlogon" in path and name.lower()=="shell": return "Critical","Shell replacement"
 if name=="EnableLUA" and new=="0": return "High","UAC disabled"
 return "Medium","Registry change"
def compare(b,c):
 a=[]
 for path in set(b)|set(c):
  for n in set(b.get(path,{}))|set(c.get(path,{})):
   o,v=b.get(path,{}).get(n),c.get(path,{}).get(n)
   if o!=v:
    s,p=sev(path,n,v);a.append({"time":datetime.now().isoformat(timespec="seconds"),"key":path,"value":n,"change":"Added" if o is None else "Deleted" if v is None else "Modified","old":o,"new":v,"severity":s,"pattern":p})
 return a
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--baseline",action="store_true");ap.add_argument("--scan",action="store_true");ap.add_argument("--monitor",type=int,default=0);a=ap.parse_args();s=snap()
 if a.baseline or not os.path.exists("baseline.json"):
  json.dump({"hash":digest(s),"snapshot":s},open("baseline.json","w"),indent=2);print("[+] Baseline SHA-256:",digest(s));return
 base=json.load(open("baseline.json"))
 while True:
  c=snap();al=compare(base["snapshot"],c);print("Integrity:", "OK" if digest(c)==base["hash"] else "FAILED","| Alerts:",len(al))
  for x in al: print(f"[{x['severity']}] {x['change']} {x['key']} :: {x['value']} -> {x['new']} ({x['pattern']})")
  json.dump(al,open("alerts.json","w"),indent=2)
  if not a.monitor: break
  time.sleep(a.monitor)
if __name__=="__main__": main()

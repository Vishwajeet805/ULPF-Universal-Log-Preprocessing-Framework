"""Create/update a private, offline RBAC directory. Restart server after edits."""
import argparse, getpass, json, os, sys, tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ulpf.rbac import NAME, ROLES, user_record, PasswordDirectory

p=argparse.ArgumentParser(description=__doc__)
p.add_argument("file",type=Path);p.add_argument("username");p.add_argument("role",choices=sorted(ROLES))
a=p.parse_args()
if not NAME.fullmatch(a.username): p.error("invalid username")
data={"version":1,"users":{}}
if a.file.exists():
    PasswordDirectory(a.file)
    data=json.loads(a.file.read_text(encoding="utf-8"))
password=getpass.getpass("Password (12–256 characters): ")
if password!=getpass.getpass("Confirm password: "): p.error("passwords do not match")
data["users"][a.username]=user_record(a.role,password)
a.file.parent.mkdir(parents=True,exist_ok=True)
fd,tmp=tempfile.mkstemp(dir=a.file.parent)
try:
    with os.fdopen(fd,"w",encoding="utf-8") as f: json.dump(data,f,indent=2);f.flush();os.fsync(f.fileno())
    PasswordDirectory(tmp)
    os.replace(tmp,a.file)
finally:
    if os.path.exists(tmp): os.unlink(tmp)
print("User directory updated; keep it private and restart ULPF.")

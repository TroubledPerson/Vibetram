"""Disabled Cargo Configure handoff candidate. No production caller enables it."""
import pathlib,re,json,hashlib,time,ctypes
from openssl_direct_output import WinAPI,key,plan,sha,Stop
ACTIVE_IN_PRODUCTION=False
CONFIGURE_PIN={"bytes":144858,"sha256":"622e9c7013848b2b14adf5e5d20cadd5cc1555928bfcb9b9715c0099ae578e36"}
TEMPLATE_PIN={"bytes":85121,"sha256":"cc02bca6ac2c5a32c89661d391bc1c610116fa2c98f7a202a41056c05a25f8b8"}
FRAME=4096
def need(ok,code):
 if not ok:raise Stop(code)
def canonical(value):
 need(type(value) is str and 3<=len(value)<=2048,"HANDOFF_PATH_BOUND")
 p=pathlib.PureWindowsPath(value)
 need(p.is_absolute() and re.fullmatch(r"[A-Za-z]:\\",p.anchor) is not None and str(p)==value and len(p.parts)<=24,"HANDOFF_PATH_CANONICAL")
 for part in p.parts[1:]:
  need(not part.endswith((" ",".")) and not any(c in part for c in ':*?"<>|') and not re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?",part),"HANDOFF_PATH_COMPONENT")
 return p
def source_scope(work,source,prefix,target):
 work=canonical(work);source=canonical(source);prefix=canonical(prefix)
 need(target=="linux-aarch64" and prefix.is_relative_to(work),"HANDOFF_TARGET_SCOPE")
 rel=prefix.relative_to(work).as_posix()
 need(re.fullmatch(r"target/aarch64-linux-android/ci-test/build/openssl-sys-[a-f0-9]{1,64}/out/openssl-build/install",rel) is not None,"HANDOFF_CARGO_PREFIX")
 need(source==prefix.parent/"build"/"src","HANDOFF_CARGO_SOURCE")
 return source
def wire(row,seq):
 need(type(row) is dict and type(seq) is int and 0<seq<=3,"HANDOFF_FRAME_SCOPE")
 body=json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
 need(0<len(body)<=FRAME-128,"HANDOFF_FRAME_BOUND")
 header=("VH01%08x%08x%s1\n"%(seq,len(body),hashlib.sha256(body).hexdigest())).encode()
 need(len(header)==86,"HANDOFF_HEADER")
 return header+b" "*(128-len(header))+body+b" "*(FRAME-128-len(body))
def decode(first,body,last,expected):
 need(type(expected) is int and 0<expected<=3,"HANDOFF_EXPECTED_SEQUENCE")
 need(type(first) is bytes and type(last) is bytes and len(first)==len(last)==128,"HANDOFF_HEADER_BOUND")
 if first!=last or first[84:85]==b"0":return None
 need(first[:4]==b"VH01" and first[84:86]==b"1\n","HANDOFF_HEADER_FORMAT")
 need(re.fullmatch(b"[a-f0-9]{16}",first[4:20]) is not None and re.fullmatch(b"[a-f0-9]{64}",first[20:84]) is not None,"HANDOFF_HEADER_VALUES")
 seq=int(first[4:12],16);size=int(first[12:20],16)
 need(0<size<=FRAME-128 and seq==expected and len(body)>=size,"HANDOFF_FRAME_SEQUENCE")
 body=body[:size];need(hashlib.sha256(body).hexdigest().encode()==first[20:84],"HANDOFF_FRAME_HASH")
 row=json.loads(body);need(type(row) is dict,"HANDOFF_FRAME_OBJECT");return row
class ParentLease:
 def __init__(self,api,job,pid,created,verify_image):
  need(type(pid) is int and pid>0 and type(created) is int and created>0 and job is not None,"HANDOFF_PARENT_TOKEN")
  self.api=api;self.job=job;self.h=None;self.closed=False
  try:
   need(pid in api.members(job),"HANDOFF_PARENT_NOT_OWNED")
   self.h=api.open_member(job,pid);self.row=api.snapshot(self.h)
   need((self.row["pid"],self.row["creationFiletime"])==(pid,created) and not self.row["exited"],"HANDOFF_PARENT_IDENTITY")
   evidence=verify_image(self.h,self.row)
   need(evidence.get("observedWhileAlive") is True and tuple(evidence.get("processIdentity",()))==(pid,created) and evidence.get("ownerJob")==job,"HANDOFF_PARENT_IMAGE")
   self.check()
  except BaseException as primary:
   try:self.close()
   except BaseException:primary.add_note("HANDOFF_PARENT_CLOSE")
   raise
 def check(self):
  need(not self.closed and self.h is not None,"HANDOFF_PARENT_CLOSED")
  r=self.api.snapshot(self.h)
  need((r["pid"],r["creationFiletime"])==(self.row["pid"],self.row["creationFiletime"]) and not r["exited"] and self.api.in_job(self.h,self.job),"HANDOFF_PARENT_EXIT_OR_CHANGE")
 def close(self):
  if not self.closed:
   self.closed=True
   if self.h is not None:need(self.api.close(self.h) is not False,"HANDOFF_PARENT_CLOSE")
class Inputs:
 def __init__(self,api,root,pins,tick):
  self.api=api;self.root=root;self.pins=pins;self.tick=tick;self.rows=[];self.handles=[];self.paths={};self.closed=False
  try:
   for name in ("Configure","Configurations/unix-Makefile.tmpl"):
    path=root.joinpath(*name.split("/"));part=pathlib.PureWindowsPath(path.anchor)
    for i,component in enumerate(path.parts):
     if i:part=part/component
     token=str(part).lower()
     if token in self.paths:continue
     self.tick();directory=i<len(path.parts)-1;h=api.open(part,"directory" if directory else "input");self.handles.append(h)
     row=api.info(h);identity=key(row,directory);self.rows.append((h,identity,directory,row["bytes"]));self.paths[token]=h
     if not directory:
      pin=pins[name];need(row["bytes"]==pin["bytes"],"HANDOFF_INPUT_SIZE")
      data=api.read(h,pin["bytes"]+1,self.tick);need(len(data)==pin["bytes"] and sha(data)==pin["sha256"],"HANDOFF_INPUT_HASH")
   self.verify()
   try:h=api.open(root/"Makefile","input")
   except OSError as error:
    code=getattr(error,"winerror",None)
    if code is None:code=error.errno
    need(code==2,"HANDOFF_OUTPUT_ABSENCE_UNKNOWN")
   else:
    try:api.close(h)
    finally:raise Stop("HANDOFF_PREEXISTING_MAKEFILE")
  except BaseException as primary:
   try:self.close()
   except BaseException:primary.add_note("HANDOFF_INPUT_CLOSE")
   raise
 def verify(self):
  need(not self.closed,"HANDOFF_INPUT_CLOSED")
  for h,identity,directory,size in self.rows:
   self.tick();row=self.api.info(h);need(key(row,directory)==identity and (directory or row["bytes"]==size),"HANDOFF_INPUT_CHANGED")
 def apply(self):
  self.verify();h=None;primary=None
  try:
   h=self.api.open(self.root/"Makefile","output");row=self.api.info(h);identity=key(row,False);need(0<row["bytes"]<=8*1024**2,"HANDOFF_MAKEFILE_BOUND")
   before=self.api.read(h,row["bytes"]+1,self.tick);need(len(before)==row["bytes"],"HANDOFF_MAKEFILE_SIZE")
   proposed,planned=plan(before);need(len(proposed)<=8*1024**2,"HANDOFF_WRITE_BOUND")
   self.verify();need(key(self.api.info(h),False)==identity,"HANDOFF_OUTPUT_CHANGED")
   self.api.write(h,proposed,self.tick);need(key(self.api.info(h),False)==identity and self.api.info(h)["bytes"]==len(proposed),"HANDOFF_OUTPUT_CHANGED")
   need(self.api.read(h,len(proposed)+1,self.tick)==proposed,"HANDOFF_READBACK");self.verify()
   return {"inputSHA256":sha(before),"outputSHA256":sha(proposed),"inputBytes":len(before),"outputBytes":len(proposed),"cTargets":planned["cTargets"],"outputIdentity":list(identity[0]),"outputCreated":identity[1],"productionEnabled":False}
  except BaseException as error:primary=error;raise
  finally:
   if h is not None:
    try:need(self.api.close(h) is not False,"HANDOFF_OUTPUT_CLOSE")
    except BaseException:
     if primary is not None:primary.add_note("HANDOFF_OUTPUT_CLOSE")
     else:raise
 def close(self):
  if self.closed:return
  self.closed=True;failed=False
  for h in reversed(self.handles):
   try:failed=self.api.close(h) is False or failed
   except BaseException:failed=True
  self.handles=[];need(not failed,"HANDOFF_INPUT_CLOSE")
class Session:
 def __init__(self,work,nonce,parent,api=None,*,pins=None,fixture=False,clock=time.monotonic,sample=lambda:None):
  need(re.fullmatch("[a-f0-9]{32}",nonce) is not None,"HANDOFF_NONCE")
  need(pins is None or fixture is True,"HANDOFF_TEST_PINS_DISABLED")
  self.work=str(canonical(work));self.nonce=nonce;self.parent=parent;self.api=api or WinAPI();self.pins=pins or {"Configure":CONFIGURE_PIN,"Configurations/unix-Makefile.tmpl":TEMPLATE_PIN}
  self.clock=clock;self.sample=sample;self.started=clock();self.state="BOUND";self.lease=None;self.closed=False;self.fatal=None
 def tick(self):
  self.sample();need(self.clock()-self.started<120,"HANDOFF_LEASE_DEADLINE");self.parent.check()
 def request(self,row):
  need(self.fatal is None and not self.closed,"HANDOFF_LATCHED_OR_CLOSED")
  try:
   self.tick();need(type(row) is dict and row.get("nonce")==self.nonce,"HANDOFF_REQUEST_NONCE")
   if self.state=="BOUND":
    need(set(row)=={"phase","seq","nonce","source","prefix","target"} and row["phase"]=="BEGIN" and type(row["seq"]) is int and row["seq"]==1,"HANDOFF_BEGIN_SCHEMA")
    root=source_scope(self.work,row["source"],row["prefix"],row["target"]);self.source=str(root)
    self.lease=Inputs(self.api,root,self.pins,self.tick);self.state="LEASED"
    return {"nonce":self.nonce,"seq":1,"state":"NATIVE_INPUT_LEASE_READY","parentPID":self.parent.row["pid"],"parentCreation":self.parent.row["creationFiletime"]}
   need(self.state=="LEASED" and set(row)=={"phase","seq","nonce","source","status"} and row["phase"]=="END" and type(row["seq"]) is int and row["seq"]==2 and row["source"]==self.source and type(row["status"]) is int and 0<=row["status"]<=255,"HANDOFF_END_SCHEMA")
   if row["status"]==0:
    result=self.lease.apply();state="COMMITTED"
   else:result={"writerSkipped":True};state="ABORTED"
   self.lease.close();self.lease=None;self.parent.check();self.parent.close();self.closed=True;self.state=state
   return {"nonce":self.nonce,"seq":2,"state":state,"status":row["status"],"result":result,"heldInputsClosed":True}
  except BaseException as primary:
   self.fatal=type(primary).__name__;self.state="FATAL"
   try:self.close()
   except BaseException:primary.add_note("HANDOFF_FAILURE_CLOSE")
   raise
 def close(self):
  failed=False
  if self.lease is not None:
   try:self.lease.close()
   except BaseException:failed=True
   self.lease=None
  try:self.parent.close()
  except BaseException:failed=True
  self.closed=True;need(not failed,"HANDOFF_FINAL_CLOSE")
def candidate_environment(env,mode=None):
 need(not any(k.startswith("VIBETRAM_CONFIGURE_HANDOFF_") for k in env),"HANDOFF_UNREVIEWED_ENV")
 if mode is None:return env.copy()
 need(mode=="qualification","HANDOFF_PRODUCTION_ACTIVATION_DISABLED")
 need(env.get("VIBETRAM_OPENSSL_CARGO_BRIDGE")=="1","HANDOFF_BRIDGE_REQUIRED")
 result=env.copy();result["VIBETRAM_CONFIGURE_HANDOFF_MODE"]="qualification";return result

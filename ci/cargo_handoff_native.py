"""Native slot/job adapters for the disabled handoff candidate."""
import ctypes,pathlib,hashlib
from cargo_configure_handoff import canonical,need,wire,decode,FRAME
from openssl_direct_output import WinAPI,key
def share_job_query(source_owned,target_owned):
 api=target_owned.api
 need(source_owned.assigned and target_owned.assigned and not source_owned.closed and not target_owned.closed,"HANDOFF_DUP_OWNERSHIP")
 before=api.snapshot(target_owned.process);original=source_owned.api.snapshot(source_owned.process)
 need(not before["exited"] and not original["exited"] and (before["pid"],before["creationFiletime"])==(target_owned.initial["pid"],target_owned.initial["creationFiletime"]) and (original["pid"],original["creationFiletime"])==(source_owned.initial["pid"],source_owned.initial["creationFiletime"]),"HANDOFF_DUP_IDENTITY")
 need(api.in_job(target_owned.process,target_owned.job) and source_owned.api.in_job(source_owned.process,source_owned.job),"HANDOFF_DUP_JOB")
 need(not api.in_job(target_owned.process,source_owned.job),"HANDOFF_QUERY_HANDLE_SELF_CYCLE")
 out=api.w.HANDLE();current=api.k.GetCurrentProcess()
 api.ok(api.k.DuplicateHandle(current,source_owned.job,target_owned.process,api.c.byref(out),4,False,0))
 need(api.snapshot(target_owned.process)==before and source_owned.api.snapshot(source_owned.process)==original,"HANDOFF_DUP_IDENTITY_CHANGED")
 return {"handle":out.value,"pid":before["pid"],"creationFiletime":before["creationFiletime"],"rights":"JOB_OBJECT_QUERY","inheritable":False}
class SlotAPI(WinAPI):
 def open(self,path,role):
  if role!="channel":return super().open(path,role)
  h=self.k.CreateFileW(str(path),0xC0000000,3,None,3,0x02200000,None)
  if h==ctypes.c_void_p(-1).value:raise ctypes.WinError(ctypes.get_last_error())
  return h
 def seek_at(self,h,offset):self.check(self.k.SetFilePointerEx(h,offset,None,0))
 def read_at(self,h,offset,size):
  self.seek_at(h,offset);b=ctypes.create_string_buffer(size);n=self.w.DWORD()
  self.check(self.k.ReadFile(h,b,size,ctypes.byref(n),None));need(n.value==size,"HANDOFF_SLOT_SHORT_READ");return b.raw
 def write_at(self,h,offset,data):
  self.seek_at(h,offset);b=ctypes.create_string_buffer(data);n=self.w.DWORD()
  self.check(self.k.WriteFile(h,b,len(data),ctypes.byref(n),None));need(n.value==len(data),"HANDOFF_SLOT_SHORT_WRITE")
class FixedSlot:
 def __init__(self,path,api=None,check=lambda:None):
  self.path=canonical(str(path));self.api=api or SlotAPI();self.check=check;self.held=[];self.closed=False;self.rows=[];self.last_header=None
  try:
   part=pathlib.PureWindowsPath(self.path.anchor)
   for i,name in enumerate(self.path.parts):
    if i:part=part/name
    directory=i<len(self.path.parts)-1;h=self.api.open(part,"directory" if directory else "channel");self.held.append(h);row=self.api.info(h);identity=key(row,directory)
    self.rows.append((h,identity,directory,row["bytes"]))
   self.h=self.held[-1];need(self.rows[-1][3]==FRAME,"HANDOFF_SLOT_SIZE");self.verify()
  except BaseException as primary:
   try:self.close()
   except BaseException:primary.add_note("HANDOFF_SLOT_CLOSE")
   raise
 def verify(self):
  need(not self.closed,"HANDOFF_SLOT_CLOSED")
  for h,identity,directory,size in self.rows:
   self.check();row=self.api.info(h);need(key(row,directory)==identity and (directory or row["bytes"]==FRAME),"HANDOFF_SLOT_REPLACED")
 def get(self,seq):
  self.verify();a=self.api.read_at(self.h,0,128);body=self.api.read_at(self.h,128,FRAME-128);b=self.api.read_at(self.h,0,128);self.verify()
  if a==b and self.last_header==a:
   length=int(a[12:20],16);need(hashlib.sha256(body[:length]).hexdigest().encode()==a[20:84],"HANDOFF_FRAME_HASH");return None
  row=decode(a,body,b,seq)
  if row is not None:self.last_header=a
  return row
 def put(self,row,seq):
  data=wire(row,seq);self.verify()
  self.api.write_at(self.h,84,b"0");self.api.write_at(self.h,128,data[128:]);self.api.write_at(self.h,0,data[:84]+b"0"+data[85:128]);self.api.write_at(self.h,84,b"1")
  self.api.check(self.api.k.FlushFileBuffers(self.h));self.verify()
 def close(self):
  if self.closed:return
  self.closed=True;failed=False
  for h in reversed(self.held):
   try:failed=self.api.close(h) is False or failed
   except BaseException:failed=True
  self.held=[];need(not failed,"HANDOFF_SLOT_CLOSE")
class DisabledGuardAdapter:
 # Injected service must own its worker through the existing OwnedProcess API.
 # No existing Guard/cloud_build call constructs or enables this adapter.
 def __init__(self,service):self.service=service;self.bound=False;self.started=False
 def before_start(self,argv,cwd,env):
  need(env.get("VIBETRAM_CONFIGURE_HANDOFF_MODE")=="qualification","HANDOFF_PRODUCTION_ACTIVATION_DISABLED")
  args=[str(x) for x in argv]
  need(pathlib.PureWindowsPath(args[0]).name.lower()=="cargo.exe" and "--locked" in args and "--target" in args and args[args.index("--target")+1]=="aarch64-linux-android" and "--profile" in args and args[args.index("--profile")+1]=="ci-test","HANDOFF_CARGO_COMMAND")
  need(not self.started,"HANDOFF_REENTRY")
  try:prepared=self.service.prepare(cwd,env)
  except BaseException as primary:
   try:self.service.cancel_owned_job();self.service.finish_owned_job(False)
   except BaseException:primary.add_note("HANDOFF_PREPARE_CLEANUP")
   raise
  self.started=True;return prepared
 def after_start(self,owned):
  need(self.started and not self.bound and owned.assigned and owned.initial and not owned.closed,"HANDOFF_COMMAND_BINDING")
  need(owned.api.in_job(owned.process,owned.job),"HANDOFF_ROOT_JOB")
  self.service.bind_owned_command(owned);self.bound=True
 def tick(self):
  need(self.bound,"HANDOFF_UNBOUND_COMMAND");self.service.sample_nonblocking()
 def before_return(self,code):
  need(self.started and (self.bound or code!=0),"HANDOFF_UNBOUND_COMMAND")
  if code!=0:self.service.cancel_owned_job()
  proof=self.service.finish_owned_job(code==0)
  need(proof.get("activeMembers")==0 and proof.get("processTreeExitIndependentlyVerified") is True and proof.get("handlesClosed") is True,"HANDOFF_COMPANION_CLEANUP")
  need(code!=0 or proof.get("completedCallbacks")==1,"HANDOFF_NOT_EXERCISED")
  return proof

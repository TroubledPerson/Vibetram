"""Owned companion worker for the disabled Configure handoff candidate."""
import pathlib,json,time,os,sys,hashlib,ctypes
from types import SimpleNamespace
from cargo_configure_handoff import Session,ParentLease,source_scope,canonical,need
from cargo_handoff_native import FixedSlot
from census_supervisor import WindowsProductionJobAPI
from cargo_handoff_service import WORKER_SITE_MODULES

def worker_failure_site(error):
 directory=pathlib.Path(__file__).resolve().parent
 paths={os.path.normcase(str(directory/(name+".py"))):name for name in WORKER_SITE_MODULES}
 tb=error.__traceback__;result=None
 while tb is not None:
  name=paths.get(os.path.normcase(tb.tb_frame.f_code.co_filename))
  helper=name=="cargo_configure_handoff" and tb.tb_frame.f_code.co_name=="need"
  if name is not None and 1<=tb.tb_lineno<=10000 and (not helper or result is None):result={"module":name,"line":tb.tb_lineno}
  tb=tb.tb_next
 return result
def member(api,job,pid,created=None):
 need(type(pid) is int and pid>0 and pid in api.members(job),"HANDOFF_MEMBER_NOT_OWNED")
 h=api.open_member(job,pid)
 try:
  row=api.snapshot(h);need(not row["exited"] and (created is None or row["creationFiletime"]==created),"HANDOFF_MEMBER_CREATION")
  return h,row
 except BaseException:
  api.close(h);raise
ANDROID_IDENTITY_KEYS=("CC_aarch64_linux_android","CXX_aarch64_linux_android","CFLAGS_aarch64_linux_android","CXXFLAGS_aarch64_linux_android")
def worker_identity_environment(source):
 # os.environ handles case-insensitive lookups on Windows but copying it to
 # dict loses that behavior. Restore only these canonical lookup names for the
 # existing Android identity validators. Nothing is forwarded to a child.
 env=dict(source)
 for key in ANDROID_IDENTITY_KEYS:
  alias=key.upper()
  if alias in env:
   need(key not in env or env[key]==env[alias],"HANDOFF_ENV_KEY_CONFLICT")
   env[key]=env.pop(alias)
 return env

def verify_parent(api,job,path,digest,env):
 from process_image import remember
 view=SimpleNamespace(api=api,job=job,closed=False,image_evidence={},image_failures={})
 def verify(h,row):
  saved=remember(view,h,row,env,expected=path);need(saved["file"]["sha256"]==digest,"HANDOFF_PARENT_IMAGE_PIN");return saved
 return verify
def run_worker(descriptor):
 descriptor=pathlib.Path(descriptor);need(descriptor.is_absolute() and descriptor.name=="descriptor.bin" and descriptor.parent.name=="configure-handoff" and descriptor.parent.parent.name=="ci-work","HANDOFF_DESCRIPTOR_SCOPE")
 api=WindowsProductionJobAPI();desc=req=reply=progress=None;root_handle=None;job=None;session=None;report=None;code=3;cleanup=[];counter=0
 try:
  desc=FixedSlot(descriptor);spec=desc.get(1);need(type(spec) is dict,"HANDOFF_DESCRIPTOR_MISSING")
  expected={"nonce","rootPID","rootCreation","helperPID","helperCreation","queryJob","parentImage","parentImageSHA256","fixture","pins","maxSeconds"}
  need(set(spec)==expected and spec["maxSeconds"]>0 and spec["maxSeconds"]<=5400,"HANDOFF_DESCRIPTOR_SCHEMA")
  need(type(spec["fixture"]) is bool and (not spec["fixture"] or os.environ.get("VIBETRAM_HANDOFF_LOCAL_FIXTURE")=="1"),"HANDOFF_FIXTURE_DISABLED")
  own=api.snapshot(api.k.GetCurrentProcess());need((own["pid"],own["creationFiletime"])==(spec["helperPID"],spec["helperCreation"]),"HANDOFF_HELPER_IDENTITY")
  job=spec["queryJob"];need(type(job) is int and job>0 and not api.in_job(api.k.GetCurrentProcess(),job),"HANDOFF_SEPARATE_COMPANION_JOB")
  root_handle,root_row=member(api,job,spec["rootPID"],spec["rootCreation"])
  if not spec["fixture"]:
   need(spec["pins"] is None and spec["parentImageSHA256"]=="c0e2fb0e8be3962cdc7aa1391f104df6502191029ec15977a37623afb32c7b36","HANDOFF_FIXED_PERL_PIN")
  work=str(descriptor.parent.parent);nonce=spec["nonce"]
  req=FixedSlot(descriptor.parent/"request.bin");reply=FixedSlot(descriptor.parent/"reply.bin");progress=FixedSlot(descriptor.parent/"progress.bin")
  started=time.monotonic();last_pulse=started-1;sequence=1
  def pulse(state):
   nonlocal counter,last_pulse
   counter+=1;progress.put({"nonce":nonce,"counter":counter,"state":state},1);last_pulse=time.monotonic()
  def root_check():
   row=api.snapshot(root_handle);need((row["pid"],row["creationFiletime"])==(root_row["pid"],root_row["creationFiletime"]),"HANDOFF_ROOT_IDENTITY")
   need(not row["exited"] or session is not None and session.closed,"HANDOFF_ROOT_EXITED_EARLY")
  pulse("BOUND")
  while True:
   need(time.monotonic()-started<spec["maxSeconds"],"HANDOFF_WORKER_DEADLINE");root_check()
   if session is not None and not session.closed:session.lease.verify()
   request=req.get(sequence)
   if request is not None:
    need(request.get("nonce")==nonce,"HANDOFF_NONCE")
    if sequence==1:
     need(set(request)=={"phase","seq","nonce","source","prefix","target","nativePID"},"HANDOFF_NATIVE_BEGIN")
     source_scope(work,request["source"],request["prefix"],request["target"])
     held,row=member(api,job,request["nativePID"])
     try:
      parent=ParentLease(api,job,row["pid"],row["creationFiletime"],verify_parent(api,job,spec["parentImage"],spec["parentImageSHA256"],worker_identity_environment(os.environ)))
     finally:api.close(held)
     session=Session(work,nonce,parent,pins=spec["pins"],fixture=spec["fixture"],sample=root_check)
     body=dict(request);del body["nativePID"];ack=session.request(body);reply.put(ack,1);sequence=2;pulse("LEASED")
    elif sequence==2:
     ack=session.request(request);reply.put(ack,2);sequence=3;pulse(ack["state"])
    else:
     need(set(request)=={"phase","seq","nonce"} and request["phase"]=="STOP" and request["seq"]==3 and session is not None and session.closed and session.state in ("COMMITTED","ABORTED"),"HANDOFF_STOP_INCOMPLETE")
     report={"state":"PASS","completedCallbacks":1,"callbackState":session.state,"heldInputsClosed":True,"productionEnabled":False};code=0;break
   if time.monotonic()-last_pulse>=.2:pulse("BOUND" if session is None else session.state)
   time.sleep(.02)
 except BaseException as error:
  report={"state":"FAILED","errorClass":type(error).__name__,"errno":getattr(error,"errno",None),"winerror":getattr(error,"winerror",None),"code":error.args[0] if error.args and isinstance(error.args[0],str) and __import__("re").fullmatch("[A-Z_0-9]{1,80}",error.args[0]) else None,"productionEnabled":False}
  site=worker_failure_site(error)
  if site is not None:report["site"]=site
  if reply is not None:
   try:reply.put({"nonce":spec["nonce"],"seq":min(sequence,2),"state":"FAILED"},min(sequence,2))
   except BaseException:cleanup.append("REJECTION_RECEIPT")
 finally:
  if session is not None:
   try:session.close()
   except BaseException:cleanup.append("SESSION_CLOSE")
  for slot in (req,reply,progress,desc):
   if slot is not None:
    try:slot.close()
    except BaseException:cleanup.append("SLOT_CLOSE")
  for handle in (root_handle,job):
   if handle is not None:
    try:api.close(handle)
    except BaseException:cleanup.append("PROCESS_OR_QUERY_CLOSE")
  if cleanup:code=3;report["state"]="FAILED"
  report["cleanupErrors"]=cleanup
 print(json.dumps(report,separators=(",",":")),flush=True)
 return code
if __name__=="__main__":
 need(len(sys.argv)==3 and sys.argv[1]=="--worker","HANDOFF_NO_PRODUCTION_ENTRY")
 sys.exit(run_worker(sys.argv[2]))

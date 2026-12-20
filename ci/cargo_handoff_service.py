"""Disabled-owned companion service. Explicit qualification only; no automatic activation."""
import pathlib,os,sys,json,time,hashlib
from cargo_configure_handoff import canonical,candidate_environment,need
from cargo_handoff_native import FixedSlot,share_job_query
from openssl_direct_output import WinAPI,key,sha
from census_supervisor import OwnedProcess

WORKER_NATIVE_CHECKS=(
 "DIRECT_PLAN_COMPILER_ROLE","DIRECT_PLAN_C_RECIPE","DIRECT_PLAN_DEPENDENCY",
 "DIRECT_PLAN_EXACT_DIFF","DIRECT_PLAN_INPUT_BOUND","DIRECT_PLAN_LINE_BOUND",
 "DIRECT_PLAN_NEWLINE","DIRECT_PLAN_OBJECT_RULE","DIRECT_PLAN_OPERATION",
 "DIRECT_PLAN_PREFIX","DIRECT_PLAN_REPLAY_OR_NUL","DIRECT_PLAN_REQUIRED_TARGETS",
 "DIRECT_PLAN_SOURCE_BINDING","DIRECT_PLAN_TARGET_BOUND","DIRECT_PLAN_TARGET_PATH",
 "EXECUTABLE_ABSOLUTE_SCOPE","EXECUTABLE_ANCESTOR_CHANGED","EXECUTABLE_ANCESTOR_LINK_OR_TYPE",
 "EXECUTABLE_IDENTITY_CHANGED","EXECUTABLE_LINK_OR_TYPE","EXECUTABLE_PE_HEADER",
 "EXECUTABLE_SIZE_BOUND","HOST_LLD_BINDING_BOUND","HOST_LLD_EXACT_ROUTE",
 "HOST_LLD_IDENTITY_SCHEMA","HOST_LLD_OFFICIAL_PIN","IMAGE_ABSOLUTE_PATH",
 "IMAGE_CAPTURE_OWNED_JOB","IMAGE_CAPTURE_REQUIRES_LIVE_HELD_IDENTITY","IMAGE_HELD_IDENTITY_CHANGED",
 "IMAGE_ROOT_EXECUTABLE_BINDING","OWNED_IMAGE_CAPTURE_PREVIOUSLY_FAILED","OWNED_JOB_ACTIVE_BOUND",
 "OWNED_JOB_DUPLICATE_MEMBER","OWNED_JOB_IDENTITY_CHANGED","OWNED_JOB_MEMBER_BOUND",
 "WRITER_APPLY_TYPE","WRITER_CLEANUP_FAILED","WRITER_DEADLINE",
 "WRITER_FAILURE","WRITER_HARDLINK","WRITER_IDENTITY_CHANGED",
 "WRITER_INPUT_SIZE_CHANGED","WRITER_INPUT_TYPE","WRITER_MANIFEST_SCOPE",
 "WRITER_OUTPUT_BOUND","WRITER_OUTPUT_SIZE","WRITER_PIN",
 "WRITER_PIN_HASH","WRITER_PIN_SIZE","WRITER_PRIMARY_OS_ERROR",
 "WRITER_PRODUCTION_DISABLED","WRITER_READBACK","WRITER_REPARSE",
 "WRITER_ROOT_SCOPE","WRITER_SHORT_WRITE",
)

WORKER_SITE_MODULES=("cargo_handoff_worker","cargo_configure_handoff","cargo_handoff_native","openssl_direct_output","process_image","census_supervisor","build_guard","host_linker","ndk_linker","ndk_compilers","ndk_input_metadata","reparse_metadata")
def bounded_worker_site(site):
 if type(site) is not dict or set(site)!={"module","line"}:return None
 module=site["module"];line=site["line"]
 if type(module) is str and module in WORKER_SITE_MODULES and type(line) is int and 1<=line<=10000:
  return {"module":module,"line":line}
 return None

def bounded_worker_report(output):
 """Whitelist structural worker evidence; never expose exception text or paths."""
 need(type(output) is bytes and 0<len(output)<=4096,"HANDOFF_WORKER_RESULT_BOUND")
 def unique(pairs):
  row={}
  for key,value in pairs:
   need(key not in row,"HANDOFF_WORKER_DUPLICATE_KEY");row[key]=value
  return row
 row=json.loads(output,object_pairs_hook=unique,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("NONFINITE")))
 need(type(row) is dict and row.get("productionEnabled") is False,"HANDOFF_WORKER_SCHEMA")
 errors=row.get("cleanupErrors")
 need(type(errors) is list and len(errors)<=8 and all(x in ("REJECTION_RECEIPT","SESSION_CLOSE","SLOT_CLOSE","PROCESS_OR_QUERY_CLOSE") for x in errors),"HANDOFF_WORKER_CLEANUP_SCHEMA")
 passed={"state","completedCallbacks","callbackState","heldInputsClosed","productionEnabled","cleanupErrors"}
 failed={"state","errorClass","errno","winerror","code","productionEnabled","cleanupErrors"}
 if set(row)==passed:
  need(row["state"] in ("PASS","FAILED") and type(row["completedCallbacks"]) is int and row["completedCallbacks"]==1 and row["callbackState"] in ("COMMITTED","ABORTED") and row["heldInputsClosed"] is True,"HANDOFF_WORKER_PASS_SCHEMA")
  need(row["state"]!="PASS" or not errors,"HANDOFF_WORKER_PASS_CLEANUP")
 else:
  import re
  need(set(row) in (failed,failed|{"site"}) and row["state"]=="FAILED","HANDOFF_WORKER_FAILURE_SCHEMA")
  if "site" in row:row["site"]=bounded_worker_site(row["site"])
  need(type(row["errorClass"]) is str and re.fullmatch("[A-Za-z][A-Za-z0-9_]{0,79}",row["errorClass"]),"HANDOFF_WORKER_ERROR_CLASS")
  for name in ("errno","winerror"):
   need(row[name] is None or type(row[name]) is int and -2147483648<=row[name]<=2147483647,"HANDOFF_WORKER_ERROR_NUMBER")
  code=row["code"]
  if code is not None and not (type(code) is str and (code in WORKER_NATIVE_CHECKS or re.fullmatch("(?:HANDOFF|DIRECT|WRITER|PARENT|MODULE)_[A-Z_0-9]{1,70}",code))):row["code"]=None
 return row

class ReadPins:
 def __init__(self,pins,sample=lambda:None):
  self.api=WinAPI();self.handles=[];self.rows=[];self.closed=False;self.sample=sample
  try:
   need(type(pins) is dict and 1<=len(pins)<=12,"HANDOFF_SCRIPT_PIN_COUNT")
   cached=set()
   for path,digest in pins.items():
    path=canonical(str(path));need(type(digest) is str and len(digest)==64,"HANDOFF_SCRIPT_PIN")
    part=pathlib.PureWindowsPath(path.anchor)
    for i,name in enumerate(path.parts):
     if i:part=part/name
     token=str(part).lower()
     if token in cached:continue
     cached.add(token);directory=i<len(path.parts)-1;self.sample();h=self.api.open(part,"directory" if directory else "input");self.handles.append(h);row=self.api.info(h);identity=key(row,directory)
     self.rows.append((h,identity,directory,row["bytes"]))
     if not directory:
      need(0<row["bytes"]<=262144,"HANDOFF_SCRIPT_SIZE")
      data=self.api.read(h,row["bytes"]+1,self.sample);need(len(data)==row["bytes"] and sha(data)==digest,"HANDOFF_SCRIPT_HASH")
   self.verify()
  except BaseException as primary:
   try:self.close()
   except BaseException:primary.add_note("HANDOFF_SCRIPT_CLOSE")
   raise
 def verify(self):
  need(not self.closed,"HANDOFF_SCRIPT_CLOSED")
  for h,identity,directory,size in self.rows:
   self.sample();row=self.api.info(h);need(key(row,directory)==identity and (directory or row["bytes"]==size),"HANDOFF_SCRIPT_CHANGED")
 def close(self):
  if self.closed:return
  self.closed=True;bad=False
  for h in reversed(self.handles):
   try:bad=self.api.close(h) is False or bad
   except BaseException:bad=True
  self.handles=[];need(not bad,"HANDOFF_SCRIPT_CLOSE")
class Companion:
 def __init__(self,work,parent_image,parent_sha,scripts,*,fixture=False,pins=None,worker_entry=None,worker_env=None,sample=lambda:None):
  self.work=pathlib.Path(str(canonical(str(work))));need(self.work.name=="ci-work","HANDOFF_WORK_ROLE")
  self.parent_image=str(canonical(str(parent_image)));self.parent_sha=parent_sha;self.scripts=scripts;self.fixture=fixture;self.pins=pins;self.worker_entry=pathlib.Path(worker_entry or pathlib.Path(__file__).with_name("cargo_handoff_worker.py"));self.worker_env=worker_env;self.sample=sample
  need(fixture or parent_sha=="c0e2fb0e8be3962cdc7aa1391f104df6502191029ec15977a37623afb32c7b36","HANDOFF_EXPECTED_PERL")
  need(pins is None or fixture is True,"HANDOFF_FIXTURE_PINS_DISABLED")
  self.proc=None;self.started=False;self.bound=False;self.cancelled=False;self.slots={};self.code_pins=None;self.counter=0;self.last_pulse=None;self.finished=False;self.error=None;self.proof=None;self.root_code=None
 def prepare(self,cwd,env):
  need(not self.started and not self.finished,"HANDOFF_SERVICE_REENTRY")
  need(env.get("VIBETRAM_CONFIGURE_HANDOFF_MODE")=="qualification","HANDOFF_SERVICE_DISABLED")
  # New helper requires an additional 128 MiB admission beyond the retained launch reserve.
  import ctypes
  class Memory(ctypes.Structure):
   _fields_=[("length",ctypes.c_ulong),("load",ctypes.c_ulong)]+[(n,ctypes.c_ulonglong) for n in ("total","available","pageTotal","pageAvailable","virtualTotal","virtualAvailable","extended")]
  memory=Memory();memory.length=ctypes.sizeof(memory);need(ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)) and memory.available>=2550136832 and memory.pageAvailable>=2550136832,"HANDOFF_AUXILIARY_RAM_ADMISSION")
  self.sample();self.code_pins=ReadPins(self.scripts,self.sample)
  directory=self.work/"configure-handoff";need(not directory.exists(),"HANDOFF_FRESH_CHANNELS");directory.mkdir()
  for name in ("request","reply","progress","descriptor"):
   path=directory/(name+".bin")
   with path.open("xb") as f:need(f.write(b"0"*4096)==4096,"HANDOFF_CHANNEL_PREALLOC")
   self.slots[name]=FixedSlot(path,check=self.sample)
  import uuid
  self.nonce=uuid.uuid4().hex;self.env=env.copy();self.cwd=pathlib.Path(cwd);self.started=True
  result=env.copy();result.update(VIBETRAM_CONFIGURE_HANDOFF_NONCE=self.nonce,VIBETRAM_CONFIGURE_HANDOFF_REQUEST=str(directory/"request.bin"),VIBETRAM_CONFIGURE_HANDOFF_REPLY=str(directory/"reply.bin"))
  if not self.fixture:
   need(result.get("PERL5OPT")=="-MVibetram::ConfigurePaths","HANDOFF_PERL_MODULE_BASE")
   result["PERL5OPT"]+=" -MVibetram::ConfigureHandoffCandidate"
  return result
 def bind_owned_command(self,owned):
  need(self.started and not self.bound,"HANDOFF_SERVICE_BIND")
  self.root=owned;self.proc=OwnedProcess();child_env=(self.worker_env or self.env).copy()
  child_env.update(PYTHONDONTWRITEBYTECODE="1",PYTHONNOUSERSITE="1")
  if self.fixture:child_env["VIBETRAM_HANDOFF_LOCAL_FIXTURE"]="1"
  from process_image import remember
  def capture(worker,h,row):
   initial=worker.initial
   primary=(row["pid"],row["creationFiletime"])==(initial["pid"],initial["creationFiletime"])
   evidence=remember(worker,h,row,child_env,self.sample,str(sys.executable) if primary else None)
   if not primary:return evidence
   shared=share_job_query(owned,worker)
   descriptor={"nonce":self.nonce,"rootPID":owned.initial["pid"],"rootCreation":owned.initial["creationFiletime"],"helperPID":row["pid"],"helperCreation":row["creationFiletime"],"queryJob":shared["handle"],"parentImage":self.parent_image,"parentImageSHA256":self.parent_sha,"fixture":self.fixture,"pins":self.pins,"maxSeconds":30 if self.fixture else 5400}
   self.slots["descriptor"].put(descriptor,1);self.shared_query=shared
   return evidence
  self.code_pins.verify()
  self.proc.start([sys.executable,"-B",self.worker_entry,"--worker",self.work/"configure-handoff/descriptor.bin"],self.cwd,child_env,pipes=True,image_capture=capture)
  self.proc.stdin.close();self.bound=True;self.last_pulse=time.monotonic()
 def sample_nonblocking(self):
  need(self.bound and not self.finished,"HANDOFF_SERVICE_NOT_ACTIVE")
  self.sample()
  if self.proc.poll() is not None:
   self.error={"state":"WORKER_EXITED","exit":self.proc.returncode}
   raise AssertionError("HANDOFF_COMPANION_EXITED_EARLY")
  self.proc.observe()
  import ctypes
  class MemoryCounters(ctypes.Structure):
   _fields_=[("cb",ctypes.c_ulong),("faults",ctypes.c_ulong)]+[(name,ctypes.c_size_t) for name in ("peak","working","quotaPeakPaged","quotaPaged","quotaPeakNonPaged","quotaNonPaged","pagefile","peakPagefile","private")]
  counters=MemoryCounters();counters.cb=ctypes.sizeof(counters)
  need(ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(self.proc.process),ctypes.byref(counters),counters.cb) and counters.working<=134217728,"HANDOFF_AUXILIARY_MEMORY_CAP")
  pulse=self.slots["progress"].get(1)
  if pulse is not None:
   need(set(pulse)=={"nonce","counter","state"} and pulse["nonce"]==self.nonce and type(pulse["counter"]) is int and self.counter<pulse["counter"]<=30000 and pulse["state"] in ("BOUND","LEASED","COMMITTED","ABORTED"),"HANDOFF_PULSE")
   self.counter=pulse["counter"];self.last_pulse=time.monotonic()
  need(time.monotonic()-self.last_pulse<1,"HANDOFF_COMPANION_MISSED_PULSE")
 def cancel_owned_job(self):
  if self.proc is not None and not self.cancelled:
   self.cancelled=True
   if not self.proc.closed and self.proc.api.active_count(self.proc.job)>0:self.proc.api.terminate(self.proc.job)
 def finish_owned_job(self,success):
  need(not self.finished,"HANDOFF_SERVICE_FINISH_REPLAY");self.finished=True;failure=None;report=None;proof=None
  try:
   if self.proc is None:
    need(not self.bound,"HANDOFF_WORKER_MISSING")
    report={"state":"NOT_STARTED","completedCallbacks":0}
   else:
    if success:
     need(not self.cancelled,"HANDOFF_CANCELLED_SUCCESS")
     self.slots["request"].put({"phase":"STOP","seq":3,"nonce":self.nonce},3)
    else:self.cancel_owned_job()
    started=time.monotonic()
    while self.proc.poll() is None:
     self.sample();self.proc.observe();need(time.monotonic()-started<3,"HANDOFF_COMPANION_STOP_DEADLINE");time.sleep(.01)
    proof=self.proc.finish(False,seconds=max(.001,3-(time.monotonic()-started)))
    output=self.proc.stdout.read(4097);need(len(output)<=4096,"HANDOFF_WORKER_RESULT_BOUND")
    if success:
     report=bounded_worker_report(output);need(self.proc.returncode==0 and report.get("state")=="PASS" and report.get("completedCallbacks")==1 and report.get("callbackState")=="COMMITTED" and report.get("heldInputsClosed") is True and not report.get("cleanupErrors"),"HANDOFF_WORKER_RESULT")
    else:
     report={"state":"CANCELLED","completedCallbacks":0,"terminationIssued":self.cancelled,"failureDiagnosticState":"UNAVAILABLE"}
     if output:
      try:report.update(failureDiagnostic=bounded_worker_report(output),failureDiagnosticState="RETAINED")
      except (AssertionError,ValueError,TypeError):report["failureDiagnosticState"]="REJECTED" 
    need(proof["activeMembers"]==0 and proof["processTreeExitIndependentlyVerified"],"HANDOFF_WORKER_ZERO_MEMBERS")
  except BaseException as error:failure=error
  finally:
   if self.proc is not None:
    try:
     if proof is None and self.proc.closed:proof=self.proc.teardown
     elif proof is None and not self.proc.stop_attempted:proof=self.proc.finish(not self.cancelled)
    except BaseException as error:
     if failure is None:failure=error
    try:self.proc.close()
    except BaseException as error:
     if failure is None:failure=error
   for slot in self.slots.values():
    try:slot.close()
    except BaseException as error:
     if failure is None:failure=error
   if self.code_pins is not None:
    try:self.code_pins.close()
    except BaseException as error:
     if failure is None:failure=error
  if failure:raise failure
  if self.proc is None:return {"activeMembers":0,"processTreeExitIndependentlyVerified":True,"handlesClosed":True,"completedCallbacks":0,"workerStarted":False}
  self.proof={**proof,"handlesClosed":True,"completedCallbacks":report["completedCallbacks"],"workerReport":report,"workerStarted":True}
  return self.proof

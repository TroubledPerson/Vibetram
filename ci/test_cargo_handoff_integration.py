"""Focused disabled-supervisor tests; controlled Python fixtures only."""
import unittest,types,pathlib,io,os,sys,time,json,hashlib,ctypes
from unittest.mock import patch
import cargo_handoff_native as n
import build_guard as g
import census_supervisor as cs
import host_linker,process_image,msvc_probe,failure_lifecycle
RESOURCE=lambda:None
EVENTS=[]
PROOF={"activeMembers":0,"processTreeExitIndependentlyVerified":True,"handlesClosed":True,"completedCallbacks":1}
class Service:
 def __init__(self,fail=None,proof=None):self.fail=fail;self.proof=PROOF.copy() if proof is None else proof
 def call(self,name):
  EVENTS.append(name)
  if self.fail==name:raise AssertionError("FIXTURE_"+name.upper())
 def prepare(self,cwd,env):self.call("prepare");return dict(env,PREPARED="1")
 def bind_owned_command(self,p):self.call("bind")
 def sample_nonblocking(self):self.call("tick")
 def cancel_owned_job(self):self.call("cancel")
 def finish_owned_job(self,success):self.call("finish_ok" if success else "finish_fail");return self.proof
class API:
 def in_job(self,h,j):return True
class Root:
 def __init__(self):self.assigned=True;self.initial={"pid":3,"creationFiletime":9};self.closed=False;self.process=3;self.job=4;self.api=API();self.cleanup_errors=[];self.teardown=PROOF.copy();self.returncode=0
 def start(self,args,cwd,env,**kw):EVENTS.append("root_start");self.env=env;return self
 def poll(self):EVENTS.append("root_poll");return self.returncode
 def finish(self,*args,**kwargs):EVENTS.append("root_finish");return self.teardown
 def close(self):EVENTS.append("root_close");self.closed=True
class File:
 def __init__(self,name):self.name=name
 def __truediv__(self,name):return File(name)
 def open(self,*a,**kw):return io.BytesIO()
 def stat(self):return types.SimpleNamespace(st_size=0)
 def read_text(self,**kw):return ""
 def write_text(self,s,**kw):EVENTS.append("report")
 def exists(self):return False
class Sampler:
 def __init__(self,callback):self.callback=callback;self.count=0;self.max_gap=0
 def tick(self):self.count+=1;self.callback()
class Supervision(unittest.TestCase):
 def setUp(self):
  EVENTS.clear();self.service=Service();self.adapter=n.DisabledGuardAdapter(self.service);self.root=Root();self.env={"VIBETRAM_CONFIGURE_HANDOFF_MODE":"qualification"}
  self.obj=g.Guard.__new__(g.Guard);self.obj.work=File("ci-work");self.obj.root=File("root");self.obj.env=self.env;self.obj.count=0;self.obj.start=time.monotonic();self.obj.last_completed_bytes=0;self.obj.commands=[];self.obj.supervision_samples=0;self.obj.supervision_max_gap=0;self.obj.pending_reparse=None;self.obj.reparse_result=None
  self.obj.check=lambda *a:(0,0);self.obj._resource_sample=lambda:EVENTS.append("resource");self.obj.report=lambda:{}
  self.patches=[patch.object(g,"Sampler",Sampler),patch.object(g,"OwnedProcess",lambda:self.root),patch.object(g,"qualified_executable",lambda args,env,s:(args,{"fixture":True})),patch.object(host_linker,"verify_runtime",lambda *a:None),patch.object(msvc_probe,"compiler_completion",lambda *a:EVENTS.append("compiler_completion")),patch.object(failure_lifecycle,"capture_images",lambda *a:[{"heldIdentityVerified":True}]),patch.object(failure_lifecycle,"freeze_failure",self.freeze)]
  for p in self.patches:p.start();self.addCleanup(p.stop)
 def freeze(self,p,*a):
  if p is not None:p.finish(True);p.close()
  return {"teardownDiagnostic":PROOF.copy(),"teardownFailures":[],"phaseProcessId":3,"knownParentExitObserved":True}
 def run_guard(self,adapter=True):
  return self.obj.run([r"C:\qualified\cargo.exe","test","--locked","--profile","ci-test","--target","aarch64-linux-android"],configure_handoff=self.adapter if adapter else None)
 def test_success_order_and_closed_companion(self):
  self.run_guard();self.assertLess(EVENTS.index("prepare"),EVENTS.index("root_start"));self.assertLess(EVENTS.index("root_start"),EVENTS.index("bind"));self.assertLess(EVENTS.index("finish_ok"),EVENTS.index("root_close"));self.assertIn("tick",EVENTS);self.assertEqual(self.obj.commands[0]["configureHandoff"],PROOF)
 def test_default_has_no_handoff_or_environment_change(self):
  self.run_guard(False);self.assertNotIn("prepare",EVENTS);self.assertNotIn("configureHandoff",self.obj.commands[0]);self.assertIs(self.root.env,self.env)
 def test_prepared_environment_used_for_root(self):
  self.run_guard();self.assertEqual(self.root.env["PREPARED"],"1");self.assertNotIn("PREPARED",self.env)
 def test_bind_failure_cleans_both(self):
  self.service.fail="bind"
  with self.assertRaisesRegex(AssertionError,"FIXTURE_BIND"):self.run_guard()
  self.assertIn("finish_fail",EVENTS);self.assertIn("root_close",EVENTS)
 def test_poll_failure_cancels_before_root_teardown(self):
  self.service.fail="tick"
  with self.assertRaisesRegex(AssertionError,"FIXTURE_TICK"):self.run_guard()
  self.assertLess(EVENTS.index("cancel"),EVENTS.index("root_finish"))
 def test_nonzero_root_skips_success(self):
  self.root.returncode=7
  with self.assertRaisesRegex(AssertionError,"SUBPROCESS_FAILED"):self.run_guard()
  self.assertNotIn("finish_ok",EVENTS);self.assertIn("finish_fail",EVENTS)
 def test_prepare_failure_never_starts_root(self):
  self.service.fail="prepare"
  with self.assertRaisesRegex(AssertionError,"FIXTURE_PREPARE"):self.run_guard()
  self.assertNotIn("root_start",EVENTS);self.assertIn("finish_fail",EVENTS)
 def test_cleanup_failure_preserves_primary(self):
  self.service.fail="bind"
  def broken(success):EVENTS.append("broken_finish");raise RuntimeError("FIXTURE_CLOSE")
  self.service.finish_owned_job=broken
  with self.assertRaisesRegex(AssertionError,"FIXTURE_BIND") as e:self.run_guard()
  self.assertTrue(any("HANDOFF_CLEANUP_FAILED" in x for x in e.exception.__notes__));self.assertIn("root_close",EVENTS)
 def test_zero_proof_rejected(self):
  self.service.proof=dict(PROOF,activeMembers=1)
  with self.assertRaisesRegex(AssertionError,"HANDOFF_COMPANION_CLEANUP"):self.run_guard()
  self.assertIn("root_close",EVENTS)
 def test_missing_callback_rejected(self):
  self.service.proof=dict(PROOF,completedCallbacks=0)
  with self.assertRaisesRegex(AssertionError,"HANDOFF_NOT_EXERCISED"):self.run_guard()
 def test_activation_missing_fails_before_start(self):
  self.env.clear()
  with self.assertRaisesRegex(AssertionError,"HANDOFF_PRODUCTION_ACTIVATION_DISABLED"):self.run_guard()
  self.assertNotIn("root_start",EVENTS)
 def test_wrong_adapter_rejected(self):
  with self.assertRaisesRegex(AssertionError,"HANDOFF_ADAPTER_UNQUALIFIED"):
   self.obj.run([r"C:\qualified\cargo.exe"],configure_handoff=object())
  self.assertNotIn("root_start",EVENTS)
 def test_wrong_target_denied(self):
  with self.assertRaisesRegex(AssertionError,"HANDOFF_CARGO_COMMAND"):
   self.adapter.before_start([r"C:\qualified\cargo.exe","test","--locked","--profile","ci-test","--target","x86_64-pc-windows-msvc"],File("root"),self.env)
  self.assertEqual(EVENTS,[])
class AdapterTests(unittest.TestCase):
 def setUp(self):EVENTS.clear();self.service=Service();self.a=n.DisabledGuardAdapter(self.service)
 def begin(self):return self.a.before_start([r"C:\qualified\cargo.exe","test","--locked","--profile","ci-test","--target","aarch64-linux-android"],"cwd",{"VIBETRAM_CONFIGURE_HANDOFF_MODE":"qualification"})
 def test_returns_prepared_copy(self):self.assertEqual(self.begin()["PREPARED"],"1")
 def test_reentry_fatal(self):
  self.begin()
  with self.assertRaisesRegex(AssertionError,"HANDOFF_REENTRY"):self.begin()
 def test_no_tick_before_bind(self):
  with self.assertRaisesRegex(AssertionError,"HANDOFF_UNBOUND_COMMAND"):self.a.tick()
 def test_missing_identity_fatal(self):
  self.begin();p=Root();p.initial=None
  with self.assertRaisesRegex(AssertionError,"HANDOFF_COMMAND_BINDING"):self.a.after_start(p)
 def test_wrong_job_fatal(self):
  self.begin();p=Root();p.api.in_job=lambda *a:False
  with self.assertRaisesRegex(AssertionError,"HANDOFF_ROOT_JOB"):self.a.after_start(p)
 def test_success_without_binding_denied(self):
  self.begin()
  with self.assertRaisesRegex(AssertionError,"HANDOFF_UNBOUND_COMMAND"):self.a.before_return(0)
class QueryTests(unittest.TestCase):
 def fake(self,same=False,changed=False):
  calls=[]
  class K:
   def GetCurrentProcess(self):return -1
   def DuplicateHandle(self,source,job,target,out,rights,inherit,options):calls.append((rights,inherit,options));out._obj.value=88;return True
  class A:
   w=types.SimpleNamespace(HANDLE=ctypes.c_void_p);c=ctypes;k=K()
   def snapshot(self,h):return {"pid":h,"creationFiletime":h*10,"exited":False}
   def in_job(self,h,j):return same or (h,j) in ((1,10),(2,20))
   def ok(self,value):self.assertion=value
  api=A()
  def root(p,j):return types.SimpleNamespace(api=api,assigned=True,closed=False,process=p,job=j,initial={"pid":p,"creationFiletime":p*10})
  return root(1,10),root(2,20),calls
 def test_cycle_rejected_before_duplicate(self):
  a,b,calls=self.fake(True)
  with self.assertRaisesRegex(AssertionError,"HANDOFF_QUERY_HANDLE_SELF_CYCLE"):n.share_job_query(a,b)
  self.assertEqual(calls,[])
 def test_query_only_noninheritable(self):
  a,b,calls=self.fake();row=n.share_job_query(a,b);self.assertEqual(calls,[(4,False,0)]);self.assertEqual(row["handle"],88)
 def test_closed_ownership_denied(self):
  a,b,calls=self.fake();a.closed=True
  with self.assertRaisesRegex(AssertionError,"HANDOFF_DUP_OWNERSHIP"):n.share_job_query(a,b)
  self.assertEqual(calls,[])
 def test_changed_creation_denied(self):
  a,b,calls=self.fake();b.initial["creationFiletime"]=99
  with self.assertRaisesRegex(AssertionError,"HANDOFF_DUP_IDENTITY"):n.share_job_query(a,b)
  self.assertEqual(calls,[])
from test_cargo_configure_handoff import native_enabled,native_resource
RESOURCE=native_resource
@unittest.skipUnless(native_enabled(),"explicit native handoff qualification")
class RealSeparateJobs(unittest.TestCase):
 def test_sibling_query_handle_and_self_cycle(self):
  import msvcrt
  RESOURCE(True)
  class Memory(ctypes.Structure):
   _fields_=[("length",ctypes.c_ulong),("load",ctypes.c_ulong)]+[(x,ctypes.c_ulonglong) for x in ("total","available","pageTotal","pageAvailable","virtualTotal","virtualAvailable","extended")]
  mem=Memory();mem.length=ctypes.sizeof(mem);assert ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem))
  self.assertGreaterEqual(min(mem.available,mem.pageAvailable),2550136832)
  a=b=None;proofs=[];errors=[]
  env={k:os.environ[k] for k in ("SystemRoot","WINDIR","PATH","PATHEXT","TEMP","TMP") if k in os.environ};env.update(PYTHONDONTWRITEBYTECODE="1",PYTHONNOUSERSITE="1")
  actor="import sys,json;sys.stdin.buffer.readline(128);print(json.dumps({'state':'PASS'}),flush=True)"
  checker="""import ctypes,json,sys
from ctypes import wintypes as w
k=ctypes.WinDLL('kernel32',use_last_error=True)
k.GetCurrentProcess.restype=w.HANDLE
k.IsProcessInJob.argtypes=[w.HANDLE,w.HANDLE,ctypes.POINTER(w.BOOL)]
k.QueryInformationJobObject.argtypes=[w.HANDLE,ctypes.c_int,ctypes.c_void_p,w.DWORD,ctypes.POINTER(w.DWORD)]
k.GetHandleInformation.argtypes=[w.HANDLE,ctypes.POINTER(w.DWORD)]
k.CloseHandle.argtypes=[w.HANDLE]
row=json.loads(sys.stdin.buffer.readline(512));h=row['handle'];ok=False
try:
 inside=w.BOOL();assert k.IsProcessInJob(k.GetCurrentProcess(),h,ctypes.byref(inside)) and not inside.value
 flags=w.DWORD();assert k.GetHandleInformation(h,ctypes.byref(flags)) and not flags.value&1
 buf=ctypes.create_string_buffer(8+256*ctypes.sizeof(ctypes.c_size_t));used=w.DWORD()
 assert k.QueryInformationJobObject(h,3,buf,len(buf),ctypes.byref(used))
 count=ctypes.c_ulong.from_buffer(buf,4).value;assert 0<count<=256
 pids=(ctypes.c_size_t*count).from_buffer(buf,8);assert row['rootPID'] in pids
 ok=True
finally:
 assert k.CloseHandle(h)
print(json.dumps({'state':'PASS' if ok else 'FAILED','queryOnly':True,'notInSourceJob':True,'queryHandleClosed':True}),flush=True)
"""
  def capture(p,h,row):
   RESOURCE();self.assertTrue(p.api.in_job(h,p.job));self.assertEqual(p.api.snapshot(h)["creationFiletime"],row["creationFiletime"])
   return {"assignedBeforeResume":True,"heldIdentity":True}
  def wait(p):
   end=time.monotonic()+3
   while p.poll() is None:
    RESOURCE();self.assertLess(time.monotonic(),end);p.observe();time.sleep(.01)
   self.assertEqual(p.returncode,0)
   # These two fixtures cannot start descendants. Windows may signal the root
   # before the job's active accounting catches up. Wait only within the
   # existing test deadline and still require the independent finish proof.
   while True:
    RESOURCE();self.assertLess(time.monotonic(),end,"NATIVE_TEST_JOB_ACCOUNTING_DEADLINE")
    rows=p.observe();active=p.api.active_count(p.job)
    self.assertTrue(all(row["pid"]==p.initial["pid"] for row in rows),"NATIVE_TEST_UNEXPECTED_JOB_MEMBER")
    self.assertTrue(all(row["exited"] for row in rows),"NATIVE_TEST_POST_SIGNAL_LIVE_ROOT")
    self.assertIn(active,(0,1),"NATIVE_TEST_UNEXPECTED_JOB_COUNT")
    if not rows and active==0:break
    time.sleep(.01)
   proof=p.finish(False);self.assertEqual(proof["activeMembers"],0);self.assertTrue(proof["processTreeExitIndependentlyVerified"]);proofs.append(proof)
  try:
   a=cs.OwnedProcess();a.start([sys.executable,"-I","-B","-S","-c",actor],os.getcwd(),env,pipes=True,image_capture=capture)
   with self.assertRaisesRegex(AssertionError,"HANDOFF_QUERY_HANDLE_SELF_CYCLE"):n.share_job_query(a,a)
   b=cs.OwnedProcess();shared={}
   def bind(p,h,row):
    evidence=capture(p,h,row);shared.update(n.share_job_query(a,p));return evidence
   b.start([sys.executable,"-I","-B","-S","-c",checker],os.getcwd(),env,pipes=True,image_capture=bind)
   b.stdin.write((json.dumps({"handle":shared["handle"],"rootPID":a.initial["pid"]})+"\n").encode());b.stdin.flush();b.stdin.close();wait(b)
   result=json.loads(b.stdout.read(1025));self.assertTrue(result["queryHandleClosed"])
   a.stdin.write(b"finish\n");a.stdin.flush();a.stdin.close();wait(a);self.assertEqual(json.loads(a.stdout.read(1025))["state"],"PASS")
  finally:
   for p in (b,a):
    if p is None:continue
    try:
     if p.teardown is None and not p.stop_attempted:proofs.append(p.finish(True))
     self.assertTrue(p.teardown and p.teardown["activeMembers"]==0 and p.teardown["processTreeExitIndependentlyVerified"])
    except BaseException as error:errors.append(type(error).__name__)
    try:p.close()
    except BaseException as error:errors.append(type(error).__name__)
   self.assertEqual(errors,[])
  self.assertEqual(len(proofs),2);RESOURCE()

class Resolution(Supervision):
 def cargo_args(self,first="cargo"):
  return [first,"test","--locked","--profile","ci-test","--target","aarch64-linux-android"]
 def resolve(self,args,env,sample):
  EVENTS.append("resolve");self.assertIs(env,self.env);sample()
  return [r"C:\qualified\cargo.exe",*args[1:]],{"route":"QUALIFIED_RESOLVER_FIXTURE"}
 def test_bare_cargo_resolved_before_adapter(self):
  with patch.object(g,"qualified_executable",self.resolve),patch.object(self.adapter,"before_start",wraps=self.adapter.before_start) as before:
   self.obj.run(self.cargo_args(),configure_handoff=self.adapter)
  self.assertLess(EVENTS.index("resolve"),EVENTS.index("prepare"));self.assertEqual(before.call_args.args[0][0],r"C:\qualified\cargo.exe");self.assertEqual(self.obj.commands[0]["executableBinding"]["route"],"QUALIFIED_RESOLVER_FIXTURE")
 def test_absolute_cargo_resolved_before_adapter(self):
  with patch.object(g,"qualified_executable",self.resolve),patch.object(self.adapter,"before_start",wraps=self.adapter.before_start) as before:
   self.obj.run(self.cargo_args(r"C:\qualified\cargo.exe"),configure_handoff=self.adapter)
  self.assertEqual(EVENTS.count("resolve"),1);self.assertLess(EVENTS.index("resolve"),EVENTS.index("prepare"));self.assertEqual(before.call_args.args[0][0],r"C:\qualified\cargo.exe")
 def test_ambiguous_resolution_denied_before_prepare(self):
  def denied(args,env,sample):EVENTS.append("resolve");self.assertIs(env,self.env);raise AssertionError("MISSING_OR_AMBIGUOUS_PATH_EXECUTABLE")
  with patch.object(g,"qualified_executable",denied):
   with self.assertRaisesRegex(AssertionError,"MISSING_OR_AMBIGUOUS_PATH_EXECUTABLE"):self.obj.run(self.cargo_args(),configure_handoff=self.adapter)
  self.assertNotIn("prepare",EVENTS);self.assertNotIn("root_start",EVENTS)
 def test_missing_resolution_denied_before_prepare(self):
  def denied(args,env,sample):EVENTS.append("resolve");self.assertIs(env,self.env);raise AssertionError("MISSING_OR_AMBIGUOUS_PATH_EXECUTABLE")
  with patch.object(g,"qualified_executable",denied):
   with self.assertRaisesRegex(AssertionError,"MISSING_OR_AMBIGUOUS_PATH_EXECUTABLE"):self.obj.run(self.cargo_args(),configure_handoff=self.adapter)
  self.assertNotIn("prepare",EVENTS);self.assertNotIn("root_start",EVENTS);self.assertFalse(self.adapter.started)
 def test_wrong_resolved_role_stays_denied(self):
  with patch.object(g,"qualified_executable",lambda args,env,sample:([r"C:\qualified\rustc.exe",*args[1:]],{"route":"WRONG_ROLE_FIXTURE"})):
   with self.assertRaisesRegex(AssertionError,"HANDOFF_CARGO_COMMAND"):self.obj.run(self.cargo_args(),configure_handoff=self.adapter)
  self.assertNotIn("prepare",EVENTS);self.assertNotIn("root_start",EVENTS)
 def test_host_cargo_has_no_adapter_or_env_leak(self):
  self.env.clear();self.env["HOST_FIXTURE"]="1"
  with patch.object(g,"qualified_executable",self.resolve):self.obj.run(["cargo","test","--locked","--profile","ci-test"])
  self.assertIn("resolve",EVENTS);self.assertNotIn("prepare",EVENTS);self.assertIs(self.root.env,self.env);self.assertNotIn("configureHandoff",self.obj.commands[0]);self.assertFalse(any(k.startswith("VIBETRAM_CONFIGURE_HANDOFF_") for k in self.root.env))

def load_tests(loader,unused,pattern):
 return unittest.TestSuite([*(loader.loadTestsFromTestCase(c) for c in (Supervision,AdapterTests,QueryTests,RealSeparateJobs)),loader.loadTestsFromNames(['Resolution.test_bare_cargo_resolved_before_adapter', 'Resolution.test_absolute_cargo_resolved_before_adapter', 'Resolution.test_ambiguous_resolution_denied_before_prepare', 'Resolution.test_missing_resolution_denied_before_prepare', 'Resolution.test_wrong_resolved_role_stays_denied', 'Resolution.test_host_cargo_has_no_adapter_or_env_leak'],__import__(__name__))])
if __name__=="__main__":unittest.main()

import unittest,pathlib,hashlib,json,os
import cargo_configure_handoff as c
from openssl_direct_output import Stop,WinAPI
N="a"*32;W=r"D:\owned\ci-work";PREFIX=W+r"\target\aarch64-linux-android\ci-test\build\openssl-sys-ab12\out\openssl-build\install";SOURCE=str(pathlib.PureWindowsPath(PREFIX).parent/"build"/"src")
def recipe(target,src):return target+b": "+src+b"\n\t$(CC) $(LIB_CFLAGS) $(LIB_CPPFLAGS) -MMD -MF "+target[:-2]+b".d.tmp -c -o $@ "+src+b"\n"
DATA=recipe(b"crypto/libcrypto-lib-ctype.o",b"crypto/ctype.c")+recipe(b"crypto/bn/libcrypto-lib-bn_nist.o",b"crypto/bn/bn_nist.c")+b"a.o: a.S\n\t$(CC) $(LIB_CFLAGS) -c -o $@ a.S\n"
class Parent:
 def __init__(self):self.row={"pid":5,"creationFiletime":900};self.closed=False;self.fail=False
 def check(self):
  if self.fail:raise Stop("PARENT_CHANGED")
  if self.closed:raise Stop("PARENT_CLOSED")
 def close(self):self.closed=True
class Files:
 def __init__(self):
  self.data={str(pathlib.PureWindowsPath(SOURCE)/"Configure"):b"config",str(pathlib.PureWindowsPath(SOURCE)/"Configurations/unix-Makefile.tmpl"):b"template"}
  self.ids={};self.handles={};self.closed=[];self.mode=None;self.writes=0;self.pins={name:{"bytes":len(self.data[str(pathlib.PureWindowsPath(SOURCE).joinpath(*name.split("/")))]),"sha256":c.sha(self.data[str(pathlib.PureWindowsPath(SOURCE).joinpath(*name.split("/")))])} for name in ("Configure","Configurations/unix-Makefile.tmpl")}
 def open(self,path,role):
  path=str(path)
  if self.mode=="denial":raise PermissionError(13,"private text withheld")
  if role!="directory" and path not in self.data:raise FileNotFoundError(2,"controlled")
  if role=="output" and self.mode=="sharing":raise PermissionError(32,"controlled")
  self.ids.setdefault(path,len(self.ids)+1);h=len(self.handles)+1;self.handles[h]=(path,role);return h
 def info(self,h):
  path,role=self.handles[h];directory=role=="directory";r={"identity":[1,0,self.ids[path]],"created":10,"attributes":16 if directory else 32,"tag":0,"links":1,"bytes":123 if directory else len(self.data[path])}
  if self.mode=="reparse":r["tag"]=0xA000000C
  if self.mode=="hardlink" and not directory:r["links"]=2
  if self.mode=="changed":r["created"]+=1
  if self.mode=="dirgrowth" and directory:r["bytes"]+=len(self.handles)
  return r
 def read(self,h,limit,tick):tick();return self.data[self.handles[h][0]][:limit]
 def write(self,h,data,tick):tick();self.writes+=1;self.data[self.handles[h][0]]=data
 def close(self,h):self.closed.append(h);return self.mode!="close"
 def generate(self):self.data[str(pathlib.PureWindowsPath(SOURCE)/"Makefile")]=DATA
class Sessions(unittest.TestCase):
 def setUp(self):self.api=Files();self.parent=Parent();self.now=0;self.s=c.Session(W,N,self.parent,self.api,pins=self.api.pins,fixture=True,clock=lambda:self.now)
 def begin(self,**kw):
  row=dict(phase="BEGIN",seq=1,nonce=N,source=SOURCE,prefix=PREFIX,target="linux-aarch64");row.update(kw);return self.s.request(row)
 def end(self,status=0,**kw):
  row=dict(phase="END",seq=2,nonce=N,source=SOURCE,status=status);row.update(kw);return self.s.request(row)
 def test_success_before_make_and_close(self):
  self.assertEqual(self.begin()["state"],"NATIVE_INPUT_LEASE_READY");self.api.generate();out=self.end()
  self.assertEqual(out["state"],"COMMITTED");self.assertTrue(out["heldInputsClosed"]);self.assertEqual(out["result"]["cTargets"],2);self.assertTrue(self.parent.closed);self.assertEqual(len(self.api.closed),len(self.api.handles))
 def test_failed_parent_skips_writer(self):
  self.begin();self.api.generate();out=self.end(7);self.assertEqual(out["state"],"ABORTED");self.assertEqual(self.api.writes,0);self.assertTrue(out["heldInputsClosed"])
 def test_missing_output_fatal(self):
  self.begin()
  with self.assertRaises(FileNotFoundError):self.end()
  self.assertEqual(self.s.state,"FATAL");self.assertTrue(self.parent.closed)
 def test_wrong_nonce_closes(self):
  with self.assertRaisesRegex(Stop,"NONCE"):self.begin(nonce="b"*32)
  self.assertEqual(self.api.writes,0);self.assertTrue(self.parent.closed)
 def test_boolean_sequence_denied(self):
  with self.assertRaisesRegex(Stop,"SCHEMA"):self.begin(seq=True)
 def test_duplicate_begin_denied(self):
  self.begin()
  with self.assertRaisesRegex(Stop,"END_SCHEMA"):self.begin()
 def test_premature_end_denied(self):
  with self.assertRaisesRegex(Stop,"BEGIN_SCHEMA"):self.end()
 def test_replay_after_commit_denied(self):
  self.begin();self.api.generate();self.end()
  with self.assertRaisesRegex(Stop,"CLOSED"):self.end()
 def test_output_preexists_denied(self):
  self.api.generate()
  with self.assertRaisesRegex(Stop,"PREEXISTING"):self.begin()
 def test_wrong_input_hash_denied(self):
  self.api.pins["Configure"]["sha256"]="0"*64
  with self.assertRaisesRegex(Stop,"INPUT_HASH"):self.begin()
 def test_wrong_input_size_denied(self):
  self.api.pins["Configure"]["bytes"]+=1
  with self.assertRaisesRegex(Stop,"INPUT_SIZE"):self.begin()
 def test_reparse_fatal(self):
  self.api.mode="reparse"
  with self.assertRaisesRegex(Stop,"REPARSE"):self.begin()
 def test_hardlink_fatal(self):
  self.api.mode="hardlink"
  with self.assertRaisesRegex(Stop,"HARDLINK"):self.begin()
 def test_denial_fatal(self):
  self.api.mode="denial"
  with self.assertRaises(PermissionError):self.begin()
 def test_original_creation_change_fatal(self):
  self.begin();self.api.generate();self.api.mode="changed"
  with self.assertRaisesRegex(Stop,"INPUT_CHANGED"):self.end()
  self.assertEqual(self.api.writes,0)
 def test_directory_growth_allowed(self):
  self.api.mode="dirgrowth";self.begin();self.api.generate();self.assertEqual(self.end()["state"],"COMMITTED")
 def test_output_still_open_fatal(self):
  self.begin();self.api.generate();self.api.mode="sharing"
  with self.assertRaises(PermissionError):self.end()
  self.assertEqual(self.api.writes,0)
 def test_lease_deadline_fatal(self):
  self.begin();self.api.generate();self.now=120
  with self.assertRaisesRegex(Stop,"DEADLINE"):self.end()
  self.assertEqual(self.api.writes,0)
 def test_parent_change_before_commit(self):
  self.begin();self.api.generate();self.parent.fail=True
  with self.assertRaisesRegex(Stop,"PARENT_CHANGED"):self.end()
  self.assertEqual(self.api.writes,0)
 def test_close_failure_not_success(self):
  self.begin();self.api.generate();self.api.mode="close"
  with self.assertRaisesRegex(Stop,"CLOSE"):self.end()
 def test_end_cwd_change_fatal(self):
  self.begin();self.api.generate()
  with self.assertRaisesRegex(Stop,"END_SCHEMA"):self.end(source=SOURCE+"x")
 def test_environment_default_unchanged(self):
  env={"X":"Y"};self.assertEqual(c.candidate_environment(env),env);self.assertFalse(c.ACTIVE_IN_PRODUCTION)
 def test_production_mode_disabled(self):
  with self.assertRaisesRegex(Stop,"ACTIVATION_DISABLED"):c.candidate_environment({},mode="production")
 def test_host_environment_contamination_denied(self):
  with self.assertRaisesRegex(Stop,"UNREVIEWED_ENV"):c.candidate_environment({"VIBETRAM_CONFIGURE_HANDOFF_NONCE":N})
 def test_qualification_requires_bridge(self):
  with self.assertRaisesRegex(Stop,"BRIDGE_REQUIRED"):c.candidate_environment({},mode="qualification")
class ScopeAndWire(unittest.TestCase):
 def test_exact_cargo_source_scope(self):self.assertEqual(str(c.source_scope(W,SOURCE,PREFIX,"linux-aarch64")),SOURCE)
 def test_host_and_other_target_rejected(self):
  for target in ("VC-WIN64A","x86_64-linux-android"):
   with self.assertRaisesRegex(Stop,"TARGET_SCOPE"):c.source_scope(W,SOURCE,PREFIX,target)
 def test_wrong_source_and_prefix_rejected(self):
  with self.assertRaisesRegex(Stop,"CARGO_SOURCE"):c.source_scope(W,SOURCE+"x",PREFIX,"linux-aarch64")
  with self.assertRaisesRegex(Stop,"CARGO_PREFIX"):c.source_scope(W,SOURCE,W+r"\install","linux-aarch64")
 def test_path_aliases_rejected(self):
  for path in (r"\\server\root",r"D:\owned\..\ci-work",r"D:\owned\.\ci-work",r"D:\owned\NUL",r"D:\owned\name.",r"D:relative"):
   with self.assertRaises(Stop):c.canonical(path)
 def test_roundtrip(self):
  value=c.wire({"nonce":N,"phase":"BEGIN"},1);self.assertEqual(len(value),4096);self.assertEqual(c.decode(value[:128],value[128:],value[:128],1),{"nonce":N,"phase":"BEGIN"})
 def test_torn_or_unpublished_waits(self):
  value=c.wire({"n":1},1);self.assertIsNone(c.decode(value[:128],value[128:],b"0"*128,1));header=value[:84]+b"0"+value[85:128];self.assertIsNone(c.decode(header,value[128:],header,1))
 def test_hash_corruption_fatal(self):
  value=c.wire({"n":1},1)
  with self.assertRaisesRegex(Stop,"FRAME_HASH"):c.decode(value[:128],b"x"+value[129:],value[:128],1)
 def test_sequence_replay_fatal(self):
  value=c.wire({"n":1},1)
  with self.assertRaisesRegex(Stop,"FRAME_SEQUENCE"):c.decode(value[:128],value[128:],value[:128],2)
 def test_frame_bound_and_bad_sequence(self):
  for seq in (0,4,True):
   with self.assertRaises(Stop):c.wire({},seq)
  with self.assertRaisesRegex(Stop,"FRAME_BOUND"):c.wire({"x":"x"*4096},1)
class ParentBinding(unittest.TestCase):
 def api(self):
  class API:
   def __init__(self):self.opened=0;self.closed=0;self.row={"pid":4,"creationFiletime":50,"exited":False};self.member=True
   def members(self,job):return [4] if self.member else []
   def open_member(self,job,pid):self.opened+=1;return 1
   def snapshot(self,h):return dict(self.row)
   def in_job(self,h,job):return self.member
   def close(self,h):self.closed+=1
  return API()
 def verify(self,h,row):return {"observedWhileAlive":True,"processIdentity":(4,50),"ownerJob":7}
 def test_live_owned_creation_bound(self):
  a=self.api();p=c.ParentLease(a,7,4,50,self.verify);p.check();p.close();self.assertEqual(a.closed,1)
 def test_wrong_job_no_process_open(self):
  a=self.api();a.member=False
  with self.assertRaisesRegex(Stop,"NOT_OWNED"):c.ParentLease(a,7,4,50,self.verify)
  self.assertEqual(a.opened,0)
 def test_wrong_creation_rejected(self):
  a=self.api()
  with self.assertRaisesRegex(Stop,"IDENTITY"):c.ParentLease(a,7,4,51,self.verify)
  self.assertEqual(a.closed,1)
 def test_unverified_image_rejected(self):
  a=self.api()
  with self.assertRaisesRegex(Stop,"PARENT_IMAGE"):c.ParentLease(a,7,4,50,lambda h,r:{})
 def test_parent_exit_after_binding_fatal(self):
  a=self.api();p=c.ParentLease(a,7,4,50,self.verify);a.row["exited"]=True
  with self.assertRaisesRegex(Stop,"EXIT_OR_CHANGE"):p.check()
  p.close()

def native_enabled():
 return os.name=="nt" and os.environ.get("VIBETRAM_RUN_NATIVE_HANDOFF_TESTS")=="1"
def native_resource(*unused):
 import ctypes,shutil
 class Memory(ctypes.Structure):
  _fields_=[("length",ctypes.c_ulong),("load",ctypes.c_ulong)]+[(n,ctypes.c_ulonglong) for n in ("total","available","pageTotal","pageAvailable","virtualTotal","virtualAvailable","extended")]
 m=Memory();m.length=ctypes.sizeof(m);assert ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
 assert min(m.available,m.pageAvailable)>=2147483648,"NATIVE_TEST_RAM"
 base=os.environ.get("VIBETRAM_TEST_TMP");assert base and pathlib.Path(base).is_absolute(),"EXPLICIT_NATIVE_TEST_ROOT_REQUIRED"
 assert shutil.disk_usage(base).free>=40*1024**3,"NATIVE_TEST_FREE_FLOOR"
def native_root(tag):
 import uuid,stat
 native_resource();base=pathlib.Path(os.environ["VIBETRAM_TEST_TMP"])
 for part in (base,*base.parents):
  s=part.lstat();assert stat.S_ISDIR(s.st_mode) and not getattr(s,"st_file_attributes",0)&0x400 and not getattr(s,"st_reparse_tag",0),"NATIVE_TEST_ROOT_REPARSE"
 root=base/("handoff-"+tag+"-"+uuid.uuid4().hex);root.mkdir();return root
RESOURCE=native_resource

@unittest.skipUnless(native_enabled(),"explicit native handoff qualification")
class NativeFiles(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  global FIXTURES
  FIXTURES=native_root("core")
  root=FIXTURES/"ci-work/target/aarch64-linux-android/ci-test/build/openssl-sys-ab12/out/openssl-build/build/src"
  (root/"Configurations").mkdir(parents=True)
  (root/"Configure").write_bytes(b"config");(root/"Configurations/unix-Makefile.tmpl").write_bytes(b"template")
  (FIXTURES/"slot.bin").write_bytes(b"0"*4096)
 def test_held_inputs_and_write_barrier(self):
  work=FIXTURES/"ci-work";prefix=work/"target/aarch64-linux-android/ci-test/build/openssl-sys-ab12/out/openssl-build/install";root=prefix.parent/"build/src"
  cfg=(root/"Configure").read_bytes();template=(root/"Configurations/unix-Makefile.tmpl").read_bytes()
  pins={"Configure":{"bytes":len(cfg),"sha256":c.sha(cfg)},"Configurations/unix-Makefile.tmpl":{"bytes":len(template),"sha256":c.sha(template)}}
  s=c.Session(str(work),N,Parent(),WinAPI(),pins=pins,fixture=True,sample=RESOURCE)
  try:
   s.request(dict(phase="BEGIN",seq=1,nonce=N,source=str(root),prefix=str(prefix),target="linux-aarch64"))
   with self.assertRaises(OSError):
    fd=os.open(root/"Configure",os.O_WRONLY);os.close(fd)
   (root/"Makefile").write_bytes(DATA)
   out=s.request(dict(phase="END",seq=2,nonce=N,source=str(root),status=0))
   self.assertEqual(out["state"],"COMMITTED");self.assertEqual((root/"Makefile").read_bytes(),c.plan(DATA)[0])
   fd=os.open(root/"Configure",os.O_WRONLY);os.close(fd);self.assertEqual((root/"Configure").read_bytes(),cfg)
   self.assertTrue(out["heldInputsClosed"])
  finally:s.close()

 def test_real_slot_roundtrip_no_growth(self):
  from cargo_handoff_native import FixedSlot
  slot=FixedSlot(FIXTURES/"slot.bin",check=RESOURCE)
  try:
   slot.put({"nonce":N,"phase":"BEGIN"},1);self.assertEqual(slot.get(1)["phase"],"BEGIN");self.assertIsNone(slot.get(2))
   slot.put({"nonce":N,"phase":"END"},2);self.assertEqual(slot.get(2)["phase"],"END")
  finally:slot.close()
  self.assertEqual((FIXTURES/"slot.bin").stat().st_size,4096)

if __name__=="__main__":unittest.main()

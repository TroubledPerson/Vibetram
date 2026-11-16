import unittest,pathlib,types,hashlib
from cargo_handoff_install import ModuleLease,prepare_candidate,MODULE_SHA,BRIDGE_SHA,ModuleAPI
from openssl_direct_output import Stop,key
from cargo_handoff_install import MODULE_PROGRAM
from perl_overlay import cargo_prefix_bridge_program
from test_cargo_configure_handoff import native_enabled,native_resource,native_root
MODULE=MODULE_PROGRAM;BRIDGE=cargo_prefix_bridge_program().replace("\n","\r\n").encode("ascii");P=None;RESOURCE=native_resource;NATIVE_REPORT={}
W=r"D:\fixture\ci-work";SOURCE=r"D:\sources\ConfigureHandoffCandidate.pm"
def environment(work=W):
 return {"PERL5OPT":"-MVibetram::ConfigurePaths","PERL5LIB":"/fixture/ci-work/runtime-overlay/lib:/fixture/ci-work/perl-overlay/lib","MSYS2_ENV_CONV_EXCL":"PERL5LIB=","VIBETRAM_OPENSSL_WORK":str(work),"VIBETRAM_OPENSSL_CARGO_BRIDGE":"1","VIBETRAM_CONFIGURE_HANDOFF_MODE":"qualification","PERL":r"C:\pinned\perl.exe","VIBETRAM_PINNED_PERL_PATH":r"C:\pinned\perl.exe"}
class Files:
 def __init__(self):
  self.target=str(pathlib.PureWindowsPath(W)/"runtime-overlay/lib/Vibetram/ConfigureHandoffCandidate.pm");self.bridge=str(pathlib.PureWindowsPath(W)/"runtime-overlay/lib/Vibetram/ConfigurePaths.pm");self.data={SOURCE:MODULE,self.bridge:BRIDGE};self.handles={};self.ids={};self.closed=[];self.mode=None;self.creates=0
 def open(self,path,role):
  path=str(path)
  if role!="directory" and path not in self.data:raise FileNotFoundError(2,"controlled")
  self.ids.setdefault(path,len(self.ids)+1);h=len(self.handles)+1;self.handles[h]=(path,role);return h
 def create(self,path):
  path=str(path)
  if path in self.data:raise FileExistsError(17,"controlled")
  self.creates+=1;self.data[path]=b"";return self.open(path,"output")
 def info(self,h):
  path,role=self.handles[h];directory=role=="directory";row={"identity":[1,0,self.ids[path]],"created":10,"attributes":16 if directory else 32,"tag":0,"links":1,"bytes":100+len(self.handles) if directory else len(self.data[path])}
  if self.mode=="reparse":row["tag"]=0xA000000C
  if self.mode=="hardlink" and not directory:row["links"]=2
  return row
 def read(self,h,limit,tick):tick();return self.data[self.handles[h][0]][:limit]
 def write(self,h,data,tick):tick();self.data[self.handles[h][0]]=b"bad" if self.mode=="corrupt" else data
 def close(self,h):self.closed.append(h);return self.mode!="close"
class Service:
 fail=False
 def __init__(self,*args,**kwargs):self.prepared=False;self.finished=False
 def prepare(self,cwd,env):
  if self.fail:raise Stop("CONTROLLED_SERVICE_PREPARE")
  self.prepared=True;return dict(env,PERL5OPT=env["PERL5OPT"]+" -MVibetram::ConfigureHandoffCandidate")
 def bind_owned_command(self,p):pass
 def sample_nonblocking(self):pass
 def cancel_owned_job(self):pass
 def finish_owned_job(self,success):self.finished=True;return {"activeMembers":0,"processTreeExitIndependentlyVerified":True,"handlesClosed":True,"completedCallbacks":1 if success else 0}
class Install(unittest.TestCase):
 def setUp(self):self.api=Files();self.env=environment()
 def make(self):return ModuleLease(W,SOURCE,self.env,api=self.api)
 def test_default_mode_no_install(self):
  env=dict(self.env);env.pop("VIBETRAM_CONFIGURE_HANDOFF_MODE")
  result,adapter=prepare_candidate(env,W,SOURCE,{},api=self.api);self.assertEqual(result,env);self.assertIsNone(adapter);self.assertEqual(self.api.creates,0);self.assertEqual(self.api.handles,{})
 def test_production_mode_rejected(self):
  env=dict(self.env);env.pop("VIBETRAM_CONFIGURE_HANDOFF_MODE")
  with self.assertRaisesRegex(Stop,"HANDOFF_PRODUCTION_ACTIVATION_DISABLED"):prepare_candidate(env,W,SOURCE,{},mode="production",api=self.api)
 def test_existing_handoff_environment_rejected(self):
  with self.assertRaisesRegex(Stop,"HANDOFF_UNREVIEWED_ENV"):prepare_candidate(self.env,W,SOURCE,{},mode="qualification",api=self.api)
 def test_wrong_bridge_mode_rejected(self):
  self.env["VIBETRAM_OPENSSL_CARGO_BRIDGE"]="0"
  with self.assertRaisesRegex(Stop,"MODULE_DISABLED"):self.make()
  self.assertEqual(self.api.creates,0)
 def test_extra_perl_option_rejected(self):
  self.env["PERL5OPT"]+=" -MUnreviewed"
  with self.assertRaisesRegex(Stop,"MODULE_ENVIRONMENT"):self.make()
 def test_wrong_work_root_rejected(self):
  self.env["VIBETRAM_OPENSSL_WORK"]=r"D:\other\ci-work"
  with self.assertRaisesRegex(Stop,"MODULE_ENVIRONMENT"):self.make()
 def test_invalid_include_contract_rejected(self):
  self.env["PERL5LIB"]=r"D:\wrong"
  with self.assertRaises(AssertionError):self.make()
  self.assertEqual(self.api.creates,0)
 def test_wrong_source_hash_rejected(self):
  self.api.data[SOURCE]=b"x"+MODULE[1:]
  with self.assertRaisesRegex(Stop,"MODULE_INPUT_HASH"):self.make()
  self.assertEqual(self.api.creates,0)
 def test_reparse_rejected(self):
  self.api.mode="reparse"
  with self.assertRaisesRegex(Stop,"WRITER_REPARSE"):self.make()
 def test_hardlink_rejected(self):
  self.api.mode="hardlink"
  with self.assertRaisesRegex(Stop,"WRITER_HARDLINK"):self.make()
 def test_existing_target_never_overwritten(self):
  self.api.data[self.api.target]=b"preserved"
  with self.assertRaises(FileExistsError):self.make()
  self.assertEqual(self.api.data[self.api.target],b"preserved")
 def test_corrupt_readback_fatal(self):
  self.api.mode="corrupt"
  with self.assertRaisesRegex(Stop,"MODULE_READBACK"):self.make()
 def test_output_close_failure_fatal(self):
  self.api.mode="close"
  with self.assertRaisesRegex(Stop,"MODULE_OUTPUT_CLOSE"):self.make()
 def test_service_prepare_failure_releases_module(self):
  class Broken(Service):fail=True
  env=dict(self.env);env.pop("VIBETRAM_CONFIGURE_HANDOFF_MODE");prepared,adapter=prepare_candidate(env,W,SOURCE,{},mode="qualification",api=self.api,service_factory=Broken)
  with self.assertRaisesRegex(Stop,"CONTROLLED_SERVICE_PREPARE"):adapter.before_start([r"C:\qualified\cargo.exe","test","--locked","--profile","ci-test","--target","aarch64-linux-android"],W,prepared)
  self.assertTrue(adapter.service.lease.closed);self.assertTrue(adapter.service.finished)
@unittest.skipUnless(native_enabled(),"explicit native handoff qualification")
class Native(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  global P
  P=native_root("install")
  root=P/"fixtures-r44/ci-work/runtime-overlay/lib/Vibetram";root.mkdir(parents=True)
  (P/"ConfigureHandoffCandidate.pm").write_bytes(MODULE);(root/"ConfigurePaths.pm").write_bytes(BRIDGE)
 def test_real_copy_hold_release_without_perl(self):
  global NATIVE_REPORT
  RESOURCE(True);work=P/"fixtures-r44/ci-work";env=environment(work);api=ModuleAPI();lease=None;h=None;denied=False
  try:
   lease=ModuleLease(work,P/"ConfigureHandoffCandidate.pm",env,api=api,sample=lambda:RESOURCE());lease.verify()
   try:h=api.open(lease.target,"output")
   except OSError as error:self.assertEqual(error.winerror,32);denied=True
   finally:
    if h is not None:self.assertIsNot(api.close(h),False);h=None
   self.assertTrue(denied);target=lease.target;lease.close();h=api.open(target,"output");identity=key(api.info(h),False);data=api.read(h,16385,lambda:RESOURCE());self.assertEqual(data,MODULE);self.assertEqual(hashlib.sha256(data).hexdigest(),MODULE_SHA);self.assertIsNot(api.close(h),False);h=None
   NATIVE_REPORT={"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"deniedWhileHeld":True,"accessAfterClose":True,"targetIdentity":list(identity[0]),"noPerlExecuted":True,"leaseClosed":True}
  finally:
   if h is not None:self.assertIsNot(api.close(h),False)
   if lease is not None:lease.close()
  RESOURCE()

if __name__=="__main__":unittest.main()

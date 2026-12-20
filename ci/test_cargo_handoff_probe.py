"""Non-writing isolated probe/receipt contract tests; no tool execution."""
import unittest,json,pathlib,ast,types,io
from unittest.mock import patch
import cargo_handoff_probe as p
import cargo_handoff_service as s
GOOD={"state":"PASS_CONFIGURE_HANDOFF","makefileSHA256":"a"*64,"makefileBytes":400,"productionEnabled":False}
class Entry(unittest.TestCase):
 def test_diagnostic_branch_scope(self):
  ref="refs/heads/diagnostics/msvc-1452-cargo"; marker="[cargo-handoff-msvc-1452]"; repo="TroubledPerson/Vibetram"
  self.assertTrue(p.allowed_entry("push",repo,ref,marker))
  for args in (("push",repo,ref,p.MARKER),("push",repo,"refs/heads/main",marker),("pull_request",repo,ref,marker),("push","other/Vibetram",ref,marker),("push",repo,ref,marker+" [unsigned-trial-191]")):
   self.assertFalse(p.allowed_entry(*args))
 def test_exact_scope(self):self.assertTrue(p.allowed_entry("push","TroubledPerson/Vibetram","refs/heads/main",p.MARKER))
 def test_untrusted_contexts(self):
  for args in [("pull_request","TroubledPerson/Vibetram","refs/heads/main",p.MARKER),("push","other/Vibetram","refs/heads/main",p.MARKER),("push","TroubledPerson/Vibetram","refs/heads/other",p.MARKER),("push","TroubledPerson/Vibetram","refs/heads/main",None),("push","TroubledPerson/Vibetram","refs/heads/main","x"*16385+p.MARKER)]:
   with self.subTest(args=args):self.assertFalse(p.allowed_entry(*args))
 def test_mixed_scope_denied(self):
  for marker in (*p.FORBIDDEN,"[unrecognized-activation]","[qualified-vctip-cleanup-191]","[provision-rust195]"):
   with self.subTest(marker=marker):self.assertFalse(p.allowed_entry("push","TroubledPerson/Vibetram","refs/heads/main",p.MARKER+" "+marker))
 def test_out_scope_and_target(self):
  base=r"D:\owned\ci-work";valid=base+r"\target\aarch64-linux-android\ci-test\build\openssl-sys-ab12\out"
  self.assertEqual(p.safe_out(base,valid)[0],pathlib.Path(valid))
  for changed in (valid.replace("openssl-sys-","other-"),valid.replace("aarch64-linux-android","x86_64-pc-windows-msvc"),valid.replace("ci-test","debug"),valid.replace("ab12","ZZ"),valid.replace("owned","other")):
   with self.subTest(path=changed),self.assertRaises(AssertionError):p.safe_out(base,changed)
class Fixture(unittest.TestCase):
 def files(self):
  from openssl_probe import configure_args
  return p.fixture_files(configure_args("unused"))
 def test_exact_four_text_files(self):
  files=self.files();self.assertEqual(set(files),{"Cargo.toml","Cargo.lock","src/lib.rs","build.rs"});self.assertLess(sum(len(x) for x in files.values()),16384)
 def test_direct_perl_without_shell_or_make(self):
  body=self.files()["build.rs"]
  self.assertIn('Command::new(env::var("VIBETRAM_PINNED_PERL_PATH")',body);self.assertNotIn("shell",body);self.assertNotIn('"make"',body);self.assertIn('invoke("--stage-out",&out)',body);self.assertIn('invoke("--verify-out",&out)',body)
  self.assertLess(body.index('invoke("--stage-out"'),body.index('Command::new(env::var("VIBETRAM_PINNED_PERL_PATH")'));self.assertLess(body.index('if !status.success()'),body.index('invoke("--verify-out"'))
 def test_arguments_and_prefix_not_shell_encoded(self):
  body=self.files()["build.rs"];self.assertIn('out.replace',body);self.assertIn('"--target=aarch64-linux-android29"',body);self.assertEqual(body.count("--prefix="),1);self.assertIn('exit(status.code().unwrap_or(92))',body)
 def test_fixture_marks_each_failed_step_with_fixed_text(self):
  build=self.files()["build.rs"]
  for key in ("STAGE_OUT","VERIFY_OUT","PERL_SPAWN","CONFIGURE"):
   self.assertEqual(build.count("VIBETRAM_DIAG_"+key+"_FAILED"),1)
 def test_no_dependencies_or_production_activation(self):
  files=self.files();self.assertNotIn("[dependencies]",files["Cargo.toml"]);self.assertIn('publish=false',files["Cargo.toml"]);self.assertNotIn("cloud_build",files["build.rs"]);self.assertNotIn("-fno-temp-file",files["build.rs"])
 def test_invalid_arg_list_rejected(self):
  for args in ([],["other"],["./Configure"]*129):
   with self.subTest(args=args),self.assertRaises(AssertionError):p.fixture_files(args)
class Receipt(unittest.TestCase):
 def test_good_exact_receipt(self):self.assertEqual(p.validate_receipt(GOOD.copy()),GOOD)
 def test_missing_extra_and_sensitive_fields_denied(self):
  for value in ({},dict(GOOD,private=r"D:\PRIVATE"),{k:v for k,v in GOOD.items() if k!="makefileSHA256"}):
   with self.subTest(value=value),self.assertRaises(AssertionError):p.validate_receipt(value)
 def test_invalid_production_hash_and_size_denied(self):
  for change in ({"productionEnabled":True},{"state":"PASS"},{"makefileSHA256":r"D:\PRIVATE"},{"makefileSHA256":"a"*65},{"makefileBytes":True},{"makefileBytes":0},{"makefileBytes":8*1024**2+1}):
   with self.subTest(change=change),self.assertRaises(AssertionError):p.validate_receipt(dict(GOOD,**change))
class WorkerEvidence(unittest.TestCase):
 def report(self):return {"state":"FAILED","errorClass":"FileNotFoundError","errno":2,"winerror":2,"code":"HANDOFF_DESCRIPTOR_MISSING","productionEnabled":False,"cleanupErrors":[]}
 def encode(self,row):return json.dumps(row).encode()
 def test_numeric_failure_retained(self):self.assertEqual(s.bounded_worker_report(self.encode(self.report())),self.report())
 def test_raw_error_fields_denied(self):
  for change in ({"private":r"D:\SECRET"},{"errorClass":r"D:\SECRET"},{"winerror":"2"},{"errno":True},{"cleanupErrors":["PRIVATE"]}):
   with self.subTest(change=change),self.assertRaises((AssertionError,ValueError)):s.bounded_worker_report(self.encode(dict(self.report(),**change)))
 def test_unknown_text_redacted(self):
  for code in (r"D:\SECRET","SECRET","HANDOFF_"+("A"*80)):
   row=s.bounded_worker_report(self.encode(dict(self.report(),code=code)));self.assertIsNone(row["code"]);self.assertNotIn(code,json.dumps(row))
 def test_native_lease_checks_keep_only_reviewed_identity_codes(self):
  for code in ("IMAGE_ROOT_EXECUTABLE_BINDING","EXECUTABLE_ANCESTOR_LINK_OR_TYPE","WRITER_REPARSE"):
   kept=s.bounded_worker_report(self.encode(dict(self.report(),code=code)))
   self.assertEqual(kept["code"],code)
   self.assertEqual(p.sanitize_companion_failure({"receipt":"RETAINED","code":kept["code"]})["code"],code)
  rejected=s.bounded_worker_report(self.encode(dict(self.report(),code="IMAGE_PRIVATE_UNREVIEWED")))
  self.assertIsNone(rejected["code"])
  self.assertNotIn("code",p.sanitize_companion_failure({"receipt":"RETAINED","code":"WRITER_PRIVATE_UNREVIEWED"}))
 def test_native_worker_site_is_bounded_end_to_end(self):
  from cargo_handoff_worker import worker_failure_site
  path=str(p.ROOT/"ci"/"process_image.py")
  try:exec(compile('raise AssertionError("PRIVATE")',path,"exec"),{})
  except AssertionError as error:site=worker_failure_site(error)
  good={"module":"process_image","line":1}
  self.assertEqual(site,good)
  kept=s.bounded_worker_report(self.encode(dict(self.report(),site=site)))
  self.assertEqual(p.sanitize_companion_failure({"receipt":"RETAINED","site":kept["site"]})["site"],good)
  for bad in (dict(good,module="PRIVATE"),dict(good,line=True),dict(good,line=10001),dict(good,path="PRIVATE")):
   row=s.bounded_worker_report(self.encode(dict(self.report(),site=bad)))
   self.assertIsNone(row["site"])
   self.assertNotIn("site",p.sanitize_companion_failure({"receipt":"RETAINED","site":bad}))
 def test_worker_restores_only_canonical_android_identity_keys(self):
  from cargo_handoff_worker import worker_identity_environment
  import ndk_compilers as ndk
  canonical={"CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER":str(ndk.PATHS["clang.exe"]),"CC_aarch64_linux_android":str(ndk.PATHS["clang.exe"]),"CXX_aarch64_linux_android":str(ndk.PATHS["clang++.exe"]),"CFLAGS_aarch64_linux_android":"--target=aarch64-linux-android29","CXXFLAGS_aarch64_linux_android":"--target=aarch64-linux-android29","UNRELATED":"keep"}
  windows={key.upper():value for key,value in canonical.items()}
  self.assertEqual(worker_identity_environment(windows),canonical)
  self.assertEqual(worker_identity_environment(canonical),canonical)
  self.assertIn("CC_AARCH64_LINUX_ANDROID",windows)
  with patch.object(ndk.ndk,"environment"):
   ndk.environment(worker_identity_environment(windows))
   for key,label in (("CC_AARCH64_LINUX_ANDROID","NDK_COMPILER_TARGET_ROLE"),("CFLAGS_AARCH64_LINUX_ANDROID","NDK_COMPILER_TARGET_FLAGS")):
    with self.subTest(key=key),self.assertRaisesRegex(AssertionError,label):
     ndk.environment(worker_identity_environment(dict(windows,**{key:"WRONG"})))
  with self.assertRaisesRegex(AssertionError,"HANDOFF_ENV_KEY_CONFLICT"):worker_identity_environment(dict(windows,CC_aarch64_linux_android="wrong"))
 def test_bounds_duplicate_unknown_nonfinite(self):
  for value in (b"",b" "*4097,b'{"state":"FAILED","state":"PASS"}',b'{"x":NaN}',b'[]',b'null'):
   with self.subTest(value=value[:30]),self.assertRaises((AssertionError,ValueError,TypeError)):s.bounded_worker_report(value)
 def test_success_requires_closed_callback(self):
  row={"state":"PASS","completedCallbacks":1,"callbackState":"COMMITTED","heldInputsClosed":True,"productionEnabled":False,"cleanupErrors":[]}
  self.assertEqual(s.bounded_worker_report(self.encode(row)),row)
  for change in ({"heldInputsClosed":False},{"completedCallbacks":True},{"cleanupErrors":["SESSION_CLOSE"]}):
   with self.subTest(change=change),self.assertRaises(AssertionError):s.bounded_worker_report(self.encode(dict(row,**change)))
 def service(self,output,code=3):
  class Proc:
   closed=False;stop_attempted=False;returncode=code;stdout=io.BytesIO(output);job=3
   api=types.SimpleNamespace(active_count=lambda job:0)
   def poll(self):return self.returncode
   def finish(self,*a,**kw):self.stop_attempted=True;return {"activeMembers":0,"processTreeExitIndependentlyVerified":True}
   def close(self):self.closed=True
  service=s.Companion.__new__(s.Companion);service.proc=Proc();service.finished=False;service.bound=True;service.cancelled=False;service.slots={"request":types.SimpleNamespace(put=lambda *a:None,close=lambda:None)};service.code_pins=None;service.sample=lambda:None;service.nonce="a"*32
  return service
 def test_failure_receipt_preserved_and_handles_closed(self):
  service=self.service(self.encode(self.report()));proof=service.finish_owned_job(False)
  self.assertEqual(proof["workerReport"]["failureDiagnostic"],self.report());self.assertEqual(proof["activeMembers"],0);self.assertTrue(service.proc.closed);self.assertEqual(proof["workerReport"]["state"],"CANCELLED")
 def test_missing_or_invalid_receipt_never_becomes_success(self):
  for data,state in ((b"","UNAVAILABLE"),(b"private raw text","REJECTED")):
   service=self.service(data);proof=service.finish_owned_job(False)
   self.assertEqual(proof["workerReport"]["failureDiagnosticState"],state);self.assertNotIn(data.decode() or "PRIVATE",json.dumps(proof)) if data else None;self.assertTrue(service.proc.closed)
 def test_aborted_callback_cannot_qualify_root_success(self):
  row={"state":"PASS","completedCallbacks":1,"callbackState":"ABORTED","heldInputsClosed":True,"productionEnabled":False,"cleanupErrors":[]}
  service=self.service(self.encode(row),0)
  with self.assertRaisesRegex(AssertionError,"HANDOFF_WORKER_RESULT"):service.finish_owned_job(True)
  self.assertTrue(service.proc.closed)

class Privacy(unittest.TestCase):
 def test_entry_failure_withholds_raw_filename_and_text(self):
  output=io.StringIO()
  with patch.object(p.sys,"argv",["probe"]),patch.object(p,"main",side_effect=FileNotFoundError(2,"PRIVATE",r"D:\SECRET")),patch.object(p.sys,"stderr",output):
   self.assertEqual(p.entry(),3)
  value=output.getvalue();self.assertNotIn("SECRET",value);self.assertNotIn("PRIVATE",value);self.assertEqual(json.loads(value)["errno"],2)
 def test_entry_success(self):
  with patch.object(p.sys,"argv",["probe"]),patch.object(p,"main",return_value=None):self.assertEqual(p.entry(),0)
 def test_nested_private_fields_withheld(self):
  report={"state":"FAILED_CLOSED","stage":"SETUP","raw":r"D:\SECRET","toolchain":{"rust":"1.95.0","raw":r"D:\SECRET"}}
  monitor={"commands":[{"stage":1,"exit":0,"raw":r"D:\SECRET","ownedJobTeardown":{"activeMembers":0,"processTreeExitIndependentlyVerified":True,"raw":r"D:\SECRET"}}],"raw":r"D:\SECRET"}
  data=p.sanitized_summary(report,monitor);self.assertNotIn(b"SECRET",data);self.assertTrue(json.loads(data)["allRecordedJobsEmpty"])
 def test_perl_diagnostics_are_bounded_and_stage_scoped(self):
  for step in ("INPUTS","EXECUTABLE_HASH","RUNTIME_QUALIFICATION","SELECTION","PRIMITIVES"):
   data=json.loads(p.sanitized_summary({"stage":"PINNED_PERL_RUNTIME","perlStep":step,"perlExecutableSHA256":"a"*64},{}))
   self.assertEqual(data["perlStep"],step)
   self.assertEqual(data["perlExecutableSHA256"],"a"*64)
  for stage,step,digest in (("PINNED_PERL_RUNTIME","secret","secret"),("CARGO_CONFIGURE","INPUTS","a"*64)):
   data=json.loads(p.sanitized_summary({"stage":stage,"perlStep":step,"perlExecutableSHA256":digest},{}))
   self.assertNotIn("perlStep",data)
   self.assertNotIn("perlExecutableSHA256",data)
 def test_cargo_failure_site_only_exposes_known_module_and_line(self):
  paths=(str(p.ROOT/"ci"/"build_guard.py"),str(p.ROOT/"outside"/"build_guard.py"))
  for path,want in zip(paths,(("build_guard",2),None)):
   try:exec(compile('pass\nraise AssertionError("PRIVATE")',path,"exec"),{})
   except AssertionError as error:
    self.assertEqual(p.cargo_failure_site(error),want)
  base={"state":"FAILED_CLOSED","stage":"CARGO_CONFIGURE","configureStep":"CARGO_CHECK"}
  report=dict(base,cargoFailureSite=("build_guard",2))
  self.assertEqual(json.loads(p.sanitized_summary(report,{}))["cargoFailureSite"],{"module":"build_guard","line":2})
  for row in (dict(report,stage="SETUP"),dict(report,configureStep="RECEIPT"),dict(report,state="PASS_CARGO_CONFIGURE_HANDOFF"),dict(report,cargoFailureSite=("PRIVATE",2)),dict(report,cargoFailureSite=("build_guard",True)),dict(report,cargoFailureSite=("build_guard",10001))):
   self.assertNotIn("cargoFailureSite",json.loads(p.sanitized_summary(row,{})))
 def test_cargo_failure_site_survives_metadata_failure_wrapper(self):
  report={"state":"FAILED_CLOSED","stage":"CARGO_CONFIGURE","configureStep":"CARGO_CHECK"}
  def metadata_callback():
   try:
    with p.record_cargo_failure(report):
     exec(compile('raise AssertionError("PRIVATE")',str(p.ROOT/"ci"/"build_guard.py"),"exec"),{})
   except AssertionError as error:self.assertEqual(error.args,("PRIVATE",))
   raise AssertionError("SDK_MAPPING_OR_CALLBACK_FAILED")
  with self.assertRaisesRegex(AssertionError,"SDK_MAPPING_OR_CALLBACK_FAILED"):metadata_callback()
  data=p.sanitized_summary(report,{})
  self.assertEqual(json.loads(data)["cargoFailureSite"],{"module":"build_guard","line":1})
  self.assertNotIn(b"PRIVATE",data)
 def test_configure_only_environment_preserves_qualified_routes_and_capacity(self):
  from census_supervisor import production_environment
  required={"PATH":"paths","PERL5LIB":"qualified","CARGO_NET_OFFLINE":"true","GIT_TERMINAL_PROMPT":"0","CARGO_ENCODED_RUSTFLAGS":"flags","CC_aarch64_linux_android":"llvm"}
  env=dict(required,**{key.lower():"unused" for key in p.CARGO_FIXTURE_UNUSED_ENV},**{f"FIXTURE_{i}":"x" for i in range(92-len(required))})
  report={"stage":"CARGO_CONFIGURE","configureStep":"CARGO_ENVIRONMENT"}
  result=p.cargo_fixture_environment(env,report)
  self.assertEqual(len(result),92)
  self.assertEqual({key:result[key] for key in required},required)
  self.assertTrue(all(key.lower() in env and key.lower() not in result for key in p.CARGO_FIXTURE_UNUSED_ENV))
  full=dict(result,VIBETRAM_CONFIGURE_HANDOFF_MODE="qualification",VIBETRAM_CONFIGURE_HANDOFF_NONCE="n",VIBETRAM_CONFIGURE_HANDOFF_REQUEST="r",VIBETRAM_CONFIGURE_HANDOFF_REPLY="p")
  self.assertTrue(production_environment(full))
  self.assertEqual(json.loads(p.sanitized_summary(report,{}))["cargoEnvironmentCount"],{"before":len(env),"after":92})
  with self.assertRaisesRegex(AssertionError,"CARGO_FIXTURE_ENVIRONMENT_BUDGET"):p.cargo_fixture_environment(dict(env,EXTRA="x"),{})
  with self.assertRaisesRegex(AssertionError,"CARGO_FIXTURE_OFFLINE_REQUIRED"):p.cargo_fixture_environment(dict(env,CARGO_NET_OFFLINE="false"),{})
  with self.assertRaisesRegex(AssertionError,"OWNED_PROCESS_CREDENTIAL_ENV"):production_environment(p.cargo_fixture_environment(dict(required,API_TOKEN="private"),{}))
 def test_companion_failure_receipt_hides_unreviewed_worker_data(self):
  worker={"failureDiagnosticState":"RETAINED","failureDiagnostic":{"code":"HANDOFF_ROOT_EXITED_EARLY","winerror":5,"private":"PRIVATE"}}
  service=types.SimpleNamespace(proof={"workerReport":worker},error={"state":"WORKER_EXITED","exit":3})
  adapter=types.SimpleNamespace(service=types.SimpleNamespace(service=service))
  report={"stage":"CARGO_CONFIGURE","configureStep":"CARGO_CHECK","state":"FAILED_CLOSED"}
  with self.assertRaises(AssertionError):
   with p.record_cargo_failure(report,adapter):raise AssertionError("PRIVATE")
  data=p.sanitized_summary(report,{})
  self.assertEqual(json.loads(data)["cargoCompanionFailure"],{"receipt":"RETAINED","code":"HANDOFF_ROOT_EXITED_EARLY","exit":3,"winerror":5})
  self.assertNotIn(b"PRIVATE",data)
  worker["failureDiagnostic"]["code"]="HANDOFF_PRIVATE_VALUE"
  self.assertNotIn("code",p.cargo_companion_failure(adapter))
  self.assertEqual(p.sanitize_companion_failure({"receipt":"UNAVAILABLE","winerror":True}),{"receipt":"UNAVAILABLE"})
 def test_cargo_categories_require_verified_cargo_stage_and_omit_log_text(self):
  failure={"tool":"cargo.exe","failedStage":24,"processTreeExitIndependentlyVerified":True,"stderrTail":"error: failed to run custom build command for PRIVATE"}
  self.assertEqual(p.cargo_command_categories(failure,24),["BUILD_SCRIPT_FAILED"])
  self.assertEqual(p.cargo_command_categories(failure,25),[])
  self.assertEqual(p.cargo_command_categories(dict(failure,stderrTail="VIBETRAM_DIAG_PERL_SPAWN_FAILED"),24),["PERL_SPAWN_FAILED"])
  self.assertEqual(p.cargo_command_categories(dict(failure,processTreeExitIndependentlyVerified=False),24),[])
  self.assertEqual(p.cargo_command_categories(dict(failure,stderrTail="x"*16001),24),[])
  report={"state":"FAILED_CLOSED","stage":"CARGO_CONFIGURE","configureStep":"CARGO_CHECK","cargoCommandCategories":["BUILD_SCRIPT_FAILED","PRIVATE"]}
  data=p.sanitized_summary(report,{})
  self.assertEqual(json.loads(data)["cargoCommandCategories"],["BUILD_SCRIPT_FAILED"])
  self.assertNotIn(b"PRIVATE",data)
 def test_native_failure_identifies_only_known_test_modules(self):
  row={"tool":"python.exe","failedStage":1,"processTreeExitIndependentlyVerified":True,"stderrTail":"FAIL: test_owned (test_cargo_handoff_integration.RealSeparateJobs.test_owned)\nERROR: test_other (private_test.SomeTest.test_other)"}
  self.assertEqual(p.native_test_failures(row,1),["test_cargo_handoff_integration"])
  self.assertEqual(p.native_test_failures(row,2),[])
  self.assertEqual(p.native_test_failures(dict(row,processTreeExitIndependentlyVerified=False),1),[])
 def test_native_integration_evidence_keeps_only_known_case_and_line(self):
  target="test_sibling_query_handle_and_self_cycle"
  tail=f'FAIL: {target} (test_cargo_handoff_integration.RealSeparateJobs.{target})\n  File "C:/PRIVATE/test_cargo_handoff_integration.py", line 186, in wait\n  File "C:/PRIVATE/other.py", line 21, in other\nAssertionError: NATIVE_TEST_UNEXPECTED_JOB_MEMBER'
  evidence=p.native_test_evidence({"tool":"python.exe","failedStage":1,"processTreeExitIndependentlyVerified":True,"stderrTail":tail},1)
  self.assertEqual(evidence,{"modules":["test_cargo_handoff_integration"],"integrationCases":[target],"integrationLines":[186],"integrationChecks":["NATIVE_TEST_UNEXPECTED_JOB_MEMBER"]})
  raw=p.sanitized_summary({"stage":"SETUP","setupStep":"NATIVE_TESTS","nativeFailureEvidence":evidence},{})
  self.assertNotIn(b"PRIVATE",raw)
  self.assertEqual(json.loads(raw)["nativeIntegrationLines"],[186])
  self.assertEqual(json.loads(raw)["nativeIntegrationChecks"],["NATIVE_TEST_UNEXPECTED_JOB_MEMBER"])
 def test_staging_entry_reports_missing_context_without_echoing_variables(self):
  output=io.StringIO()
  with patch.object(p.sys,"argv",["probe","--stage-out","PRIVATE"]),patch.object(p,"stage_out",side_effect=KeyError("GITHUB_EVENT_PATH")),patch.object(p.sys,"stderr",output):
   self.assertEqual(p.entry(),3)
  value=output.getvalue()
  self.assertEqual(json.loads(value)["check"],"STAGING_ENTRY_CONTEXT_MISSING")
  self.assertNotIn("PRIVATE",value)
  self.assertNotIn("GITHUB_EVENT_PATH",value)
 def test_staging_admission_is_bound_to_guarded_paths_and_mode(self):
  work=p.ROOT/"ci-work";channels=work/"configure-handoff"
  env={p.STAGING_ADMISSION_ENV:"a"*64,"VIBETRAM_OPENSSL_WORK":str(work),"VIBETRAM_CONFIGURE_HANDOFF_MODE":"qualification","VIBETRAM_OPENSSL_CARGO_BRIDGE":"1","VIBETRAM_CONFIGURE_HANDOFF_NONCE":"b"*32,"VIBETRAM_CONFIGURE_HANDOFF_REQUEST":str(channels/"request.bin"),"VIBETRAM_CONFIGURE_HANDOFF_REPLY":str(channels/"reply.bin")}
  self.assertEqual(p.staging_admission_scope(work,env),(work/p.STAGING_ADMISSION_NAME,"a"*64))
  for key in env:
   with self.subTest(key=key),self.assertRaises(AssertionError):p.staging_admission_scope(work,{k:v for k,v in env.items() if k!=key})
  with self.assertRaises(AssertionError):p.staging_admission_scope(work,dict(env,VIBETRAM_CONFIGURE_HANDOFF_REPLY=str(work/"unowned.bin")))
  with self.assertRaises(AssertionError):p.staging_admission_scope(work.parent,env)
 def test_staging_admission_issuer_requires_validated_exact_branch(self):
  with patch.object(p,"require_entry",side_effect=AssertionError("DENIED")),self.assertRaisesRegex(AssertionError,"DENIED"):
   p.issue_stage_admission(p.ROOT/"ci-work")
  with patch.object(p,"require_entry"),patch.dict(p.os.environ,{"GITHUB_REF":"refs/heads/main"}),self.assertRaisesRegex(AssertionError,"STAGING_ADMISSION_BRANCH"):
   p.issue_stage_admission(p.ROOT/"ci-work")
 def test_perl_configure_diagnostics_are_fixed_categories(self):
  row={"tool":"cargo.exe","failedStage":24,"processTreeExitIndependentlyVerified":True,"stderrTail":"PRIVATE VIBETRAM_PINNED_OPENSSL_PREFIX_QUALIFIED\nHANDOFF_CHANNEL_OPEN at D:/PRIVATE"}
  kinds=p.cargo_command_categories(row,24)
  self.assertEqual(kinds,["PERL_PREFIX_BRIDGE_PASSED","HANDOFF_CHANNEL_OPEN"])
  report={"state":"FAILED_CLOSED","stage":"CARGO_CONFIGURE","configureStep":"CARGO_CHECK","cargoCommandCategories":kinds+["HANDOFF_PRIVATE"]}
  data=p.sanitized_summary(report,{})
  self.assertEqual(json.loads(data)["cargoCommandCategories"],kinds)
  self.assertNotIn(b"PRIVATE",data)
 def test_unknown_cleanup_not_claimed_empty(self):
  for monitor in ({},{"commands":[{"stage":1,"exit":1}]},{"commands":[{"ownedJobTeardown":{"activeMembers":1,"processTreeExitIndependentlyVerified":True}}]}):
   self.assertFalse(json.loads(p.sanitized_summary({},monitor))["allRecordedJobsEmpty"])
 def test_nested_hash_and_numeric_bounds(self):
  with self.assertRaises(AssertionError):p.sanitized_summary({"perl":{"sha256":r"D:\SECRET"}},{})
  with self.assertRaises(AssertionError):p.sanitized_summary({},{"commands":[{}]*513})
class Copier(unittest.TestCase):
 def setup_tree(self,mode=None):
  import stat
  data={"seed":None,"seed/a":b"abc","dest":None};outputs={};closed=[];opened={};counter=[0]
  class V:
   def __init__(self,value):self.value=value
   def __truediv__(self,name):return V(self.value+"/"+name)
   def __str__(self):return self.value
   def lstat(self):
    body=data[self.value]
    return types.SimpleNamespace(st_mode=stat.S_IFDIR if body is None else stat.S_IFREG,st_size=0 if body is None else len(body),st_file_attributes=0x400 if mode=="reparse" else 0,st_reparse_tag=0)
   def mkdir(self):outputs[self.value]=None
   def open(self,mode):
    self_outer=self
    class Out(io.BytesIO):
     def fileno(self):return 0
     def close(self):outputs[self_outer.value]=self.getvalue();super().close()
    assert mode=="xb";return Out()
  class API:
   def open(self,path,role):counter[0]+=1;opened[counter[0]]=(str(path),role);return counter[0]
   def info(self,h):
    name,role=opened[h];body=data[name]
    return {"identity":[1,0,h],"created":1,"attributes":16 if role=="directory" else 32,"tag":0,"links":1,"bytes":0 if body is None else len(body)}
   def read(self,h,limit,tick):
    tick()
    if mode=="denial":raise PermissionError(13,"private text")
    return data[opened[h][0]][:limit]
   def close(self,h):closed.append(h);return mode!="close"
  class Scan:
   def __init__(self,path):self.names=[name.rsplit("/",1)[1] for name in data if name.startswith(str(path)+"/") and "/" not in name[len(str(path))+1:]]
   def __enter__(self):return iter(types.SimpleNamespace(name=n) for n in self.names)
   def __exit__(self,*a):pass
  return V,API(),Scan,outputs,opened,closed
 def run_copy(self,mode=None,**limits):
  V,api,scan,outputs,opened,closed=self.setup_tree(mode)
  with patch.object(p.os,"scandir",scan),patch.object(p.os,"fsync",lambda fd:None):
   result=p.copy_entries(V("seed"),V("dest"),api,lambda:None,**limits)
  self.assertEqual(len(opened),len(closed));return result,outputs
 def test_held_regular_copy(self):
  result,outputs=self.run_copy();self.assertEqual(outputs,{"dest/a":b"abc"});self.assertEqual(result["bytes"],3);self.assertTrue(result["heldNoFollow"])
 def test_entry_limit(self):
  with self.assertRaisesRegex(AssertionError,"COPY_ENTRY_LIMIT"):self.run_copy(max_files=0)
 def test_byte_limit_before_write(self):
  with self.assertRaisesRegex(AssertionError,"COPY_TOTAL_LIMIT"):self.run_copy(max_bytes=2)
 def test_reparse_rejected(self):
  with self.assertRaisesRegex(AssertionError,"COPY_REPARSE"):self.run_copy("reparse")
 def test_denial_rejected(self):
  with self.assertRaises(PermissionError):self.run_copy("denial")
 def test_close_failure_rejected(self):
  with self.assertRaisesRegex(AssertionError,"COPY_.*CLOSE"):self.run_copy("close")


class ProvisioningContract(unittest.TestCase):
 VERSION="rustc 1.95.0 (59807616e 2026-04-14)\nbinary: rustc\nhost: x86_64-pc-windows-msvc\nrelease: 1.95.0\n"
 def environment(self):
  return {"RUSTUP_HOME":r"D:\owned\rustup","CARGO_HOME":r"D:\owned\cargo","RUSTUP_TOOLCHAIN":"1.95.0-x86_64-pc-windows-msvc","RUSTUP_AUTO_INSTALL":"0"}
 def test_same_controller_and_child_binding_and_restore(self):
  original={"RUSTUP_HOME":"old","UNRELATED":"retained"};current=original.copy();env=self.environment()
  with p.provisioned_context(env,self.VERSION,current) as child:
   for key in ("RUSTUP_HOME","CARGO_HOME","RUSTUP_TOOLCHAIN","RUSTUP_AUTO_INSTALL","VIBETRAM_PROVISIONED_RUST"):self.assertEqual(current[key],child[key])
   self.assertEqual(current["VIBETRAM_PROVISIONED_RUST"],"1");self.assertNotIn("VIBETRAM_PROVISIONED_RUST",env)
  self.assertEqual(current,original)
 def test_restore_on_failed_verification(self):
  current={"RUSTUP_HOME":"old","VIBETRAM_PROVISIONED_RUST":"old"}
  with self.assertRaisesRegex(AssertionError,"CONTROLLED"):
   with p.provisioned_context(self.environment(),self.VERSION,current):raise AssertionError("CONTROLLED")
  self.assertEqual(current,{"RUSTUP_HOME":"old","VIBETRAM_PROVISIONED_RUST":"old"})
 def test_wrong_release_host_commit_and_duplicate_rejected_without_changes(self):
  for version in (self.VERSION.replace("1.95.0","1.94.0"),self.VERSION.replace("59807616e","000000000"),self.VERSION.replace("host: x86_64-pc-windows-msvc","host: other"),self.VERSION+"release: 1.95.0\n","x"*8193):
   current={"UNRELATED":"retained"}
   with self.subTest(versionLength=len(version)),self.assertRaises(AssertionError):
    with p.provisioned_context(self.environment(),version,current):self.fail("Unexpected entry")
   self.assertEqual(current,{"UNRELATED":"retained"})
 def test_bad_homes_and_auto_install_rejected(self):
  for change in ({"RUSTUP_HOME":"relative"},{"CARGO_HOME":r"D:\owned\..\other"},{"RUSTUP_AUTO_INSTALL":"1"},{"RUSTUP_TOOLCHAIN":"nightly"}):
   current={}
   with self.subTest(change=tuple(change)),self.assertRaises(AssertionError):
    with p.provisioned_context(dict(self.environment(),**change),self.VERSION,current):self.fail("Unexpected entry")
   self.assertEqual(current,{})
 def test_lld_snapshot_is_after_matching_process_environment(self):
  import inspect
  source=inspect.getsource(p.main)
  self.assertLess(source.index('version=guard.run'),source.index('with provisioned_context(env,version)'))
  self.assertLess(source.index('with provisioned_context(env,version)'),source.index('large_lld_binding=pin'))
  self.assertNotIn("host_linker.configure(",source)

 def test_actual_large_linker_guard_accepts_only_matching_context(self):
  import build_guard,types
  current={};env=self.environment()
  path=pathlib.Path(env["RUSTUP_HOME"])/"toolchains/1.95.0-x86_64-pc-windows-msvc/lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe"
  before=types.SimpleNamespace(st_dev=1,st_ino=2,st_size=113349120)
  digest="3cf499fc8a03853722d19e3ae1c5cdd143ac7426f1405b9e6efacd7a94b7328a"
  pin={"path":str(path),"identity":[1,2],"bytes":113349120,"sha256":digest}
  with patch.object(build_guard.os,"environ",current):
   with self.assertRaisesRegex(AssertionError,"PROVISIONED_ROOT"):build_guard.pinned_large_lld(path,before,pin,current)
   with p.provisioned_context(env,self.VERSION) as child:
    self.assertEqual(build_guard.pinned_large_lld(path,before,pin,current),digest)
    self.assertEqual(child["RUSTUP_HOME"],current["RUSTUP_HOME"])
   with self.assertRaisesRegex(AssertionError,"PROVISIONED_ROOT"):build_guard.pinned_large_lld(path,before,pin,current)
  self.assertEqual(current,{})
 def test_fixture_is_independent_workspace_with_same_target_profile(self):
  import tomllib
  from openssl_probe import configure_args
  files=p.fixture_files(configure_args("unused"));manifest=tomllib.loads(files["Cargo.toml"])
  self.assertEqual(manifest["workspace"],{});self.assertEqual(manifest["package"]["name"],"openssl-sys");self.assertFalse(manifest["package"]["publish"])
  self.assertEqual(manifest["profile"]["ci-test"]["inherits"],"dev");self.assertNotIn("dependencies",manifest)

if __name__=="__main__":unittest.main()

"""Isolated Cargo/Perl Configure qualification. No production activation or OpenSSL/app compilation."""
import pathlib,os,sys,json,time,hashlib,shutil,re,stat,contextlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
MARKER="[cargo-handoff-only-191]"
FORBIDDEN=("[unsigned-trial-191]","[openssl-probe-191]","[configure-hook-only-191]",
 "[qualified-rust-vctip-cleanup-191]","[rust-cleanup-qualification-only-191]",
 "[metadata-image-only-191]","[tool-metadata-only-191]","[lock-diagnostic-191]",
 "[msvc-probe-191]","[ndk-metadata-191]","[perl-runtime-191]","[overlay-probe-191]",
 "[owned-job-probe-191]")
SECONDS=540
def allowed_entry(event,repo,ref,message):
 marker={"refs/heads/main":MARKER,"refs/heads/diagnostics/msvc-1452-cargo":"[cargo-handoff-msvc-1452]"}.get(ref)
 return event=="push" and repo=="TroubledPerson/Vibetram" and marker is not None and type(message) is str and 0<len(message)<=16384 and marker in message and all(tag==marker for tag in re.findall(r"\[[^\]\r\n]{1,128}\]",message)) and not any(x in message for x in FORBIDDEN)
def require_entry():
 assert os.name=="nt","WINDOWS_DIAGNOSTIC_ONLY"
 p=pathlib.Path(os.environ["GITHUB_EVENT_PATH"]);assert p.stat().st_size<=1048576,"EVENT_BOUND"
 event=json.loads(p.read_text(encoding="utf8"))
 assert allowed_entry(os.environ.get("GITHUB_EVENT_NAME"),os.environ.get("GITHUB_REPOSITORY"),os.environ.get("GITHUB_REF"),event.get("head_commit",{}).get("message")),"ISOLATED_HANDOFF_ENTRY_REQUIRED"
def safe_out(work,value):
 from cargo_configure_handoff import canonical,source_scope
 work=canonical(str(work));out=canonical(str(value))
 prefix=out/"openssl-build/install";source=out/"openssl-build/build/src"
 source_scope(str(work),str(source),str(prefix),"linux-aarch64")
 return pathlib.Path(str(out)),pathlib.Path(str(source))
def copy_entries(source,destination,api,tick,*,max_files=50000,max_bytes=256*1024**2):
 """Hold every enumerated directory/file without following reparses; never overwrite."""
 from openssl_direct_output import key
 total=files=0
 def visit(src,dst,depth):
  nonlocal total,files
  assert depth<=32,"COPY_DEPTH"
  tick();h=api.open(src,"directory");destination_handle=None
  try:
   before=key(api.info(h),True)
   destination_handle=api.open(dst,"directory");destination_identity=key(api.info(destination_handle),True)
   entries=[]
   with os.scandir(src) as scan:
    for entry in scan:
     tick();assert len(entries)<max_files-files,"COPY_ENTRY_LIMIT"
     entries.append(entry.name)
   assert len({x.casefold() for x in entries})==len(entries),"COPY_ALIAS"
   for name in sorted(entries):
    assert name not in (".","..") and "/" not in name and "\\" not in name and ":" not in name,"COPY_NAME"
    tick();path=src/name;meta=path.lstat()
    assert not getattr(meta,"st_file_attributes",0)&0x400 and not getattr(meta,"st_reparse_tag",0),"COPY_REPARSE"
    files+=1;assert files<=max_files,"COPY_ENTRY_LIMIT"
    if stat.S_ISDIR(meta.st_mode):
     (dst/name).mkdir();visit(path,dst/name,depth+1)
    else:
     assert stat.S_ISREG(meta.st_mode) and 0<=meta.st_size<=16*1024**2,"COPY_FILE_LIMIT"
     fh=api.open(path,"input")
     try:
      row=api.info(fh);identity=key(row,False)
      assert row["bytes"]==meta.st_size,"COPY_METADATA_CHANGED"
      assert total+row["bytes"]<=max_bytes,"COPY_TOTAL_LIMIT"
      body=api.read(fh,row["bytes"]+1,tick)
      assert len(body)==row["bytes"] and key(api.info(fh),False)==identity,"COPY_FILE_CHANGED"
      with (dst/name).open("xb") as output:
       assert output.write(body)==len(body),"COPY_SHORT_WRITE"
       output.flush();os.fsync(output.fileno())
      total+=len(body)
     finally:assert api.close(fh) is not False,"COPY_FILE_CLOSE"
    assert key(api.info(h),True)==before and key(api.info(destination_handle),True)==destination_identity,"COPY_DIRECTORY_CHANGED"
  finally:
   close_failed=False
   if destination_handle is not None:
    try:close_failed=api.close(destination_handle) is False
    except BaseException:close_failed=True
   try:close_failed=api.close(h) is False or close_failed
   except BaseException:close_failed=True
   assert not close_failed,"COPY_DIRECTORY_CLOSE"
 visit(source,destination,0)
 return {"entries":files,"bytes":total,"heldNoFollow":True}

STAGING_BRANCH="refs/heads/diagnostics/msvc-1452-cargo"
STAGING_ADMISSION_NAME="cargo-staging.admission"
STAGING_ADMISSION_ENV="VIBETRAM_STAGE_ADMISSION_SHA256"
def issue_stage_admission(work):
 # Only the top-level trusted CI process can admit this diagnostic branch.
 require_entry()
 assert os.environ.get("GITHUB_REF")==STAGING_BRANCH,"STAGING_ADMISSION_BRANCH"
 assert work==ROOT/"ci-work","STAGING_ADMISSION_WORK"
 import secrets
 body=("vibetram-cargo-qualification-v1:"+secrets.token_hex(16)).encode("ascii")
 path=work/STAGING_ADMISSION_NAME
 with path.open("xb") as stream:
  assert stream.write(body)==len(body),"STAGING_ADMISSION_WRITE"
 return path,hashlib.sha256(body).hexdigest()

def staging_admission_scope(work,env):
 digest=env.get(STAGING_ADMISSION_ENV,"")
 assert work==ROOT/"ci-work" and env.get("VIBETRAM_OPENSSL_WORK")==str(work),"STAGING_ADMISSION_SCOPE"
 assert env.get("VIBETRAM_CONFIGURE_HANDOFF_MODE")=="qualification" and env.get("VIBETRAM_OPENSSL_CARGO_BRIDGE")=="1","STAGING_ADMISSION_MODE"
 nonce=env.get("VIBETRAM_CONFIGURE_HANDOFF_NONCE","")
 assert type(nonce) is str and re.fullmatch("[a-f0-9]{32}",nonce),"STAGING_ADMISSION_NONCE"
 for code,name in (("REQUEST","request.bin"),("REPLY","reply.bin")):
  assert env.get("VIBETRAM_CONFIGURE_HANDOFF_"+code)==str(work/"configure-handoff"/name),"STAGING_ADMISSION_CHANNEL"
 assert type(digest) is str and re.fullmatch("[a-f0-9]{64}",digest),"STAGING_ADMISSION_DIGEST"
 return work/STAGING_ADMISSION_NAME,digest

@contextlib.contextmanager
def authorize_staging(work):
 if STAGING_ADMISSION_ENV not in os.environ:
  require_entry()
  assert os.environ.get("GITHUB_REF")=="refs/heads/main","STAGING_ADMISSION_REQUIRED"
  yield
  return
 assert os.name=="nt","WINDOWS_DIAGNOSTIC_ONLY"
 from cargo_handoff_service import ReadPins
 path,digest=staging_admission_scope(work,os.environ)
 lease=ReadPins({str(path):digest})
 try:
  h,_,_,size=lease.rows[-1]
  assert size==64,"STAGING_ADMISSION_SIZE"
  body=lease.api.read(h,size+1,lambda:None)
  assert re.fullmatch(b"vibetram-cargo-qualification-v1:[a-f0-9]{32}",body) and hashlib.sha256(body).hexdigest()==digest,"STAGING_ADMISSION_CONTENT"
  yield
  lease.verify()
 finally:lease.close()

def stage_out(value,verify=False):
 work=ROOT/"ci-work"
 with authorize_staging(work):return stage_qualified_out(work,value,verify)

def stage_qualified_out(work,value,verify):
 from cargo_configure_handoff import CONFIGURE_PIN,TEMPLATE_PIN
 from cargo_handoff_service import ReadPins
 from openssl_direct_output import WinAPI,plan,FLAG,key
 from openssl_probe import PREFIX
 out,src=safe_out(work,value)
 seed=work/"crate"/PREFIX/"openssl"
 expected={"Configure":CONFIGURE_PIN,"Configurations/unix-Makefile.tmpl":TEMPLATE_PIN}
 started=time.monotonic()
 def tick():
  assert time.monotonic()-started<60,"STAGE_COPY_DEADLINE"
  assert shutil.disk_usage(ROOT).free>=40*1024**3,"STAGE_FREE_FLOOR"
 if verify:
  # The handoff has already committed and released its exclusive writer lease.
  lease=ReadPins({str(src/k):v["sha256"] for k,v in expected.items()},tick)
  try:
   h=lease.api.open(src/"Makefile","input")
   try:
    row=lease.api.info(h);assert 0<row["bytes"]<=8*1024**2,"STAGE_MAKEFILE_BOUND"
    body=lease.api.read(h,row["bytes"]+1,tick)
    template=(src/"Configurations/unix-Makefile.tmpl").read_bytes()
    assert key(lease.api.info(h),False)==key(row,False) and lease.api.info(h)["bytes"]==len(body),"STAGE_MAKEFILE_CHANGED"
    original=body.replace(b" "+FLAG+b" -MMD -MF ",b" -MMD -MF ")
    planned,result=plan(original)
    assert planned==body and body.count(FLAG)==result["cTargets"],"STAGE_HANDOFF_NOT_COMMITTED"
    report={"state":"PASS_CONFIGURE_HANDOFF","makefileSHA256":hashlib.sha256(body).hexdigest(),"makefileBytes":len(body),"productionEnabled":False}
   finally:assert lease.api.close(h) is not False,"STAGE_MAKEFILE_CLOSE"
   target=out/"handoff-result.json"
   with target.open("x",encoding="ascii") as f:f.write(json.dumps(report,separators=(",",":")))
  finally:lease.close()
  return
 lease=ReadPins({str(seed/k):v["sha256"] for k,v in expected.items()},tick)
 try:
  # OUT_DIR is Cargo-owned. Its complete ancestor chain remains held while creating.
  api=WinAPI();handles=[];part=pathlib.Path(out.anchor)
  try:
   for name in out.parts[1:]:
    part=part/name;h=api.open(part,"directory");handles.append(h)
    from openssl_direct_output import key
    key(api.info(h),True)
   assert not (out/"openssl-build").exists(),"STAGE_FRESH_DESTINATION"
   src.mkdir(parents=True)
   copy_entries(seed,src,api,tick)
   for relative,pin in expected.items():
    body=(src/relative).read_bytes()
    assert len(body)==pin["bytes"] and hashlib.sha256(body).hexdigest()==pin["sha256"],"STAGE_PIN_CHANGED"
   lease.verify()
  finally:
   failed=False
   for h in reversed(handles):
    try:failed=api.close(h) is False or failed
    except BaseException:failed=True
   assert not failed,"STAGE_ANCESTOR_CLOSE"
 finally:lease.close()
def fixture_files(configure_arguments):
 assert 0<len(configure_arguments)<=128 and configure_arguments[0]=="./Configure","FIXTURE_CONFIGURE_ARGUMENTS"
 # JSON is also valid Rust string syntax for these ASCII fixed arguments.
 args=",".join(json.dumps(x) for x in configure_arguments[1:] if not x.startswith("--prefix="))
 build=r'''use std::{env,path::PathBuf,process::{Command,exit}};
fn invoke(mode:&str,out:&str){
 let failed=if mode=="--stage-out"{"VIBETRAM_DIAG_STAGE_OUT_FAILED"}else{"VIBETRAM_DIAG_VERIFY_OUT_FAILED"};
 let status=Command::new(env::var("VIBETRAM_HANDOFF_PYTHON").unwrap()).arg("-B").arg(env::var("VIBETRAM_HANDOFF_PROBE").unwrap()).arg(mode).arg(out).status().unwrap_or_else(|_|{eprintln!("{failed}");exit(101);});
 if !status.success(){eprintln!("{failed}");exit(status.code().unwrap_or(91));}
}
fn main(){
 let out=env::var("OUT_DIR").unwrap();invoke("--stage-out",&out);
 let source=PathBuf::from(&out).join("openssl-build").join("build").join("src");
 let prefix=format!("--prefix={}/openssl-build/install",out.replace('\\',"/"));
 let status=Command::new(env::var("VIBETRAM_PINNED_PERL_PATH").unwrap()).current_dir(source).arg("./Configure").arg(prefix).args([CONFIGURE_ARGS]).status().unwrap_or_else(|_|{eprintln!("VIBETRAM_DIAG_PERL_SPAWN_FAILED");exit(101);});
 if !status.success(){eprintln!("VIBETRAM_DIAG_CONFIGURE_FAILED");exit(status.code().unwrap_or(92));}
 invoke("--verify-out",&out);
}
'''.replace("CONFIGURE_ARGS",args)
 return {"Cargo.toml":'[package]\nname="openssl-sys"\nversion="0.0.0"\nedition="2024"\nbuild="build.rs"\npublish=false\n[workspace]\n[lib]\npath="src/lib.rs"\n[profile.ci-test]\ninherits="dev"\ndebug="limited"\n',
 "Cargo.lock":'version = 4\n\n[[package]]\nname = "openssl-sys"\nversion = "0.0.0"\n',
 "src/lib.rs":"pub fn configure_only_fixture() {}\n","build.rs":build}
def write_fixture(fixture,files):
 assert set(files)=={"Cargo.toml","Cargo.lock","src/lib.rs","build.rs"},"FIXTURE_SCOPE"
 assert sum(len(x.encode("utf8")) for x in files.values())<=16384,"FIXTURE_BOUND"
 fixture.mkdir();(fixture/"src").mkdir()
 for name,body in files.items():
  with (fixture/name).open("x",encoding="utf8",newline="\n") as f:f.write(body)
def validate_receipt(value):
 assert type(value) is dict and set(value)=={"state","makefileSHA256","makefileBytes","productionEnabled"},"CARGO_RECEIPT_SCHEMA"
 assert value["state"]=="PASS_CONFIGURE_HANDOFF" and value["productionEnabled"] is False,"CARGO_RECEIPT_STATE"
 assert type(value["makefileBytes"]) is int and 0<value["makefileBytes"]<=8*1024**2,"CARGO_RECEIPT_SIZE"
 assert type(value["makefileSHA256"]) is str and re.fullmatch("[a-f0-9]{64}",value["makefileSHA256"]),"CARGO_RECEIPT_HASH"
 return value
SETUP_STEPS=("NATIVE_TESTS","RUSTUP_DISCOVERY","RUST_TOOLCHAIN_INSTALL","RUST_VERSION","MSVC_SETUP","LLD_BINDING","LLD_RUNTIME")
SETUP_CHECKS=(
 "TINY_MSVC_QUALIFICATION_DEADLINE",
 "HOSTED_POWERSHELL_MISSING",
 "PREINSTALLED_VSWHERE_MISSING",
 "VS_INSTALLATION_DISCOVERY_EMPTY_WITH_PUBLIC_PROGRAMDATA",
 "AMBIGUOUS_VS_INSTALLATION",
 "UNSAFE_VS_INSTALLATION_PATH",
 "OFFICIAL_VSDEV_CMD_MISSING",
 "VC_TOOLS_OUTSIDE_DISCOVERED_INSTALLATION",
 "UNEXPECTED_MSVC_TOOLSET_IDENTITY",
 "UNEXPECTED_WINDOWS_SDK_IDENTITY",
 "X64_MSVC_EXECUTABLE_MISSING",
 "MSVC_OR_WINDOWS_SDK_INPUT_MISSING",
 "QUALIFIED_MSVC_PIN_MISMATCH:toolset",
 "QUALIFIED_MSVC_PIN_MISMATCH:sdkVersion",
 "QUALIFIED_MSVC_PIN_MISMATCH:setupSHA256",
 "QUALIFIED_MSVC_EXECUTABLE_IDENTITY_MISMATCH",
 "QUALIFIED_WINDOWS_SDK_INPUT_IDENTITY_MISMATCH",
 "PATH_STILL_RESOLVES_NON_MSVC_LINKER",
 "MSVC_OR_SDK_LIBRARY_PATH_MISSING",
 "PROVISIONED_VERSION_BOUND",
 "PROVISIONED_VERSION_PIN",
 "PROVISIONED_TOOLCHAIN_ENV",
 "PROVISIONED_HOME_SCOPE",
 "PREINSTALLED_RUSTUP_MISSING",
 "PINNED_LLD_VERSION",
 "HANDOFF_DIAGNOSTIC_DEADLINE",
)
def setup_check(error):
 if type(error) is AssertionError and len(error.args)==1:
  label=error.args[0]
  if type(label) is str and label in SETUP_CHECKS:return label
 return None

CARGO_FAILURE_MODULES=(
 "cargo_handoff_probe","build_guard","cargo_handoff_native","cargo_handoff_install",
 "cargo_handoff_service","cargo_configure_handoff","host_linker","process_image",
 "msvc_probe","census_supervisor","failure_lifecycle","openssl_direct_output",
 "openssl_probe","ndk_input_metadata","alias_accounting","scratch_snapshot",
)
def cargo_failure_site(error):
 # Publish a fixed module key and bounded line number, not traceback text or paths.
 paths={os.path.normcase(str(ROOT/"ci"/(name+".py"))):name for name in CARGO_FAILURE_MODULES}
 tb=error.__traceback__
 site=None
 while tb is not None:
  name=paths.get(os.path.normcase(tb.tb_frame.f_code.co_filename))
  helper=name=="cargo_configure_handoff" and tb.tb_frame.f_code.co_name=="need"
  if name is not None and 1<=tb.tb_lineno<=10000 and (site is None or not helper):site=(name,tb.tb_lineno)
  tb=tb.tb_next
 return site

# The dependency-free diagnostic fixture runs Cargo offline and invokes only
# Python and Perl Configure. These full-build or online-fetch knobs aren't used.
CARGO_FIXTURE_UNUSED_ENV=(
 "JAVA_HOME_17_X64","CMAKE_BUILD_PARALLEL_LEVEL","MAKEFLAGS","NUM_JOBS",
 "CARGO_NET_RETRY","CARGO_HTTP_TIMEOUT","CARGO_NET_GIT_FETCH_WITH_CLI",
)
def cargo_fixture_environment(env,report):
 assert env.get("CARGO_NET_OFFLINE")=="true","CARGO_FIXTURE_OFFLINE_REQUIRED"
 result={k:v for k,v in env.items() if k.upper() not in CARGO_FIXTURE_UNUSED_ENV}
 report["cargoEnvironmentCount"]={"before":len(env),"after":len(result)}
 # Mode is added by prepare_candidate; the companion adds three channel keys.
 # Keep the existing OwnedProcess bounds, format and credential validation.
 assert 0<len(result)<=92,"CARGO_FIXTURE_ENVIRONMENT_BUDGET"
 return result

COMPANION_FAILURE_CODES=(
 "HANDOFF_BEGIN_SCHEMA","HANDOFF_BRIDGE_REQUIRED","HANDOFF_CARGO_COMMAND",
 "HANDOFF_CARGO_PREFIX","HANDOFF_CARGO_SOURCE","HANDOFF_COMMAND_BINDING",
 "HANDOFF_COMPANION_CLEANUP","HANDOFF_DESCRIPTOR_MISSING","HANDOFF_DESCRIPTOR_SCHEMA",
 "HANDOFF_DESCRIPTOR_SCOPE","HANDOFF_DUP_IDENTITY","HANDOFF_DUP_IDENTITY_CHANGED",
 "HANDOFF_DUP_JOB","HANDOFF_DUP_OWNERSHIP","HANDOFF_END_SCHEMA",
 "HANDOFF_EXPECTED_SEQUENCE","HANDOFF_FAILURE_CLOSE","HANDOFF_FINAL_CLOSE",
 "HANDOFF_FIXED_PERL_PIN","HANDOFF_FIXTURE_DISABLED","HANDOFF_FRAME_BOUND",
 "HANDOFF_FRAME_HASH","HANDOFF_FRAME_OBJECT","HANDOFF_FRAME_SCOPE",
 "HANDOFF_FRAME_SEQUENCE","HANDOFF_HEADER","HANDOFF_HEADER_BOUND",
 "HANDOFF_HEADER_FORMAT","HANDOFF_HEADER_VALUES","HANDOFF_HELPER_IDENTITY",
 "HANDOFF_INPUT_CHANGED","HANDOFF_INPUT_CLOSE","HANDOFF_INPUT_CLOSED",
 "HANDOFF_INPUT_HASH","HANDOFF_INPUT_SIZE","HANDOFF_LATCHED_OR_CLOSED",
 "HANDOFF_LEASE_DEADLINE","HANDOFF_MAKEFILE_BOUND","HANDOFF_MAKEFILE_SIZE",
 "HANDOFF_MEMBER_CREATION","HANDOFF_MEMBER_NOT_OWNED","HANDOFF_NATIVE_BEGIN",
 "HANDOFF_NONCE","HANDOFF_NOT_EXERCISED","HANDOFF_NO_PRODUCTION_ENTRY",
 "HANDOFF_OUTPUT_ABSENCE_UNKNOWN","HANDOFF_OUTPUT_CHANGED","HANDOFF_OUTPUT_CLOSE",
 "HANDOFF_PARENT_CLOSE","HANDOFF_PARENT_CLOSED","HANDOFF_PARENT_EXIT_OR_CHANGE",
 "HANDOFF_PARENT_IDENTITY","HANDOFF_PARENT_IMAGE","HANDOFF_PARENT_IMAGE_PIN",
 "HANDOFF_PARENT_NOT_OWNED","HANDOFF_PARENT_TOKEN","HANDOFF_PATH_BOUND",
 "HANDOFF_PATH_CANONICAL","HANDOFF_PATH_COMPONENT","HANDOFF_PREEXISTING_MAKEFILE",
 "HANDOFF_PREPARE_CLEANUP","HANDOFF_PRODUCTION_ACTIVATION_DISABLED","HANDOFF_QUERY_HANDLE_SELF_CYCLE",
 "HANDOFF_READBACK","HANDOFF_REENTRY","HANDOFF_REQUEST_NONCE",
 "HANDOFF_ROOT_EXITED_EARLY","HANDOFF_ROOT_IDENTITY","HANDOFF_ROOT_JOB",
 "HANDOFF_SEPARATE_COMPANION_JOB","HANDOFF_SLOT_CLOSE","HANDOFF_SLOT_CLOSED",
 "HANDOFF_SLOT_REPLACED","HANDOFF_SLOT_SHORT_READ","HANDOFF_SLOT_SHORT_WRITE",
 "HANDOFF_SLOT_SIZE","HANDOFF_STOP_INCOMPLETE","HANDOFF_TARGET_SCOPE",
 "HANDOFF_TEST_PINS_DISABLED","HANDOFF_UNBOUND_COMMAND","HANDOFF_UNREVIEWED_ENV",
 "HANDOFF_WORKER_DEADLINE","HANDOFF_WRITE_BOUND",
)
def sanitize_companion_failure(data):
 if type(data) is not dict:return None
 state=data.get("receipt")
 if type(state) is not str or state not in ("RETAINED","REJECTED","UNAVAILABLE"):return None
 row={"receipt":state}
 label=data.get("code")
 from cargo_handoff_service import WORKER_NATIVE_CHECKS,bounded_worker_site
 site=bounded_worker_site(data.get("site"))
 if state=="RETAINED" and site is not None:row["site"]=site
 if state=="RETAINED" and type(label) is str and (label in COMPANION_FAILURE_CODES or label in WORKER_NATIVE_CHECKS):row["code"]=label
 kind=data.get("errorClass")
 if state=="RETAINED" and type(kind) is str and kind in ("AssertionError","FileNotFoundError","OSError","PermissionError","ValueError","KeyError","RuntimeError","TimeoutError","TypeError","ImportError","UnicodeDecodeError"):row["errorClass"]=kind
 for name in ("exit","errno","winerror"):
  value=data.get(name)
  if type(value) is int and -2147483648<=value<=4294967295:row[name]=value
 return row

def cargo_companion_failure(adapter):
 # Consume only the worker receipt already parsed by the existing supervisor.
 companion=getattr(getattr(adapter.service,"service",None),"proof",None)
 service=getattr(adapter.service,"service",None)
 error=getattr(service,"error",None)
 worker=companion.get("workerReport") if type(companion) is dict else None
 if type(worker) is not dict:worker={}
 diag=worker.get("failureDiagnostic")
 if type(diag) is not dict:diag={}
 return sanitize_companion_failure({
  "receipt":worker.get("failureDiagnosticState","UNAVAILABLE"),
  "exit":error.get("exit") if type(error) is dict and error.get("state")=="WORKER_EXITED" else None,
  "code":diag.get("code"),"errorClass":diag.get("errorClass"),"errno":diag.get("errno"),"winerror":diag.get("winerror"),"site":diag.get("site"),
 })

CARGO_ERROR_SIGNATURES=(
 ("MISSING_TARGET_STDLIB",r"can't find crate for .(?:std|core)."),
 ("MSVC_LINK_FAILED",r"linking with .[^\r\n]{0,250}(?:link|rust-lld)\.exe. failed"),
 ("BUILD_SCRIPT_FAILED",r"failed to run custom build command for"),
 ("MANIFEST_INVALID",r"failed to parse manifest"),
 ("LOCKFILE_INVALID",r"lock file needs to be updated|failed to parse lock file"),
 ("RUSTC_PROBE_FAILED",r"failed to run .?rustc.? to learn about target-specific information"),
 ("OFFLINE_DEPENDENCY_MISSING",r"no matching package named"),
 ("PERL_HANDOFF_FAILED",r"\bVIBETRAM_CONFIGURE_HANDOFF_FAILED\b"),
 ("STAGE_OUT_FAILED",r"\bVIBETRAM_DIAG_STAGE_OUT_FAILED\b"),
 ("STAGING_ENTRY_CONTEXT_MISSING",r"\bSTAGING_ENTRY_CONTEXT_MISSING\b"),
 ("VERIFY_OUT_FAILED",r"\bVIBETRAM_DIAG_VERIFY_OUT_FAILED\b"),
 ("PERL_SPAWN_FAILED",r"\bVIBETRAM_DIAG_PERL_SPAWN_FAILED\b"),
 ("CONFIGURE_FAILED",r"\bVIBETRAM_DIAG_CONFIGURE_FAILED\b"),
 ("PERL_MODULE_NOT_FOUND",r"Can't locate [A-Za-z0-9_./]+\.pm in @INC"),
 ("PERL_MODULE_STARTUP_ABORT",r"BEGIN failed--compilation aborted"),
 ("PERL_FILE_OPEN_ERROR",r"Can't open perl script"),
 ("PERL_PREFIX_BRIDGE_PASSED",r"\bVIBETRAM_PINNED_OPENSSL_PREFIX_QUALIFIED\b"),
 ("PERL_CONFIGURE_TOOL_MISMATCH",r"unexpected Configure tool command|Configure target tool mismatch"),
 ("PERL_CONFIGURE_PREFIX_REJECTED",r"Configure prefix count|unsafe prefix characters|prefix traversal|prefix outside owned work|unexpected OpenSSL install scope"),
 ("PERL_CONFIGURE_IDENTITY_REJECTED",r"pinned Configure unavailable|Configure identity changed|Configure outside owned work|missing qualified build root"),
 ("PERL_OPENSSL_NDK_REJECTED",r"ANDROID_NDK_HOME is not defined|no NDK|no suitable Android NDK|no Android NDK"),
 ("PERL_OPENSSL_MAKE_REJECTED",r"[Cc]an't locate (?:make|gmake)|make is not available"),
 ("PERL_OPENSSL_SYNTAX_ERROR",r"[Ss]yntax error at [^\r\n]{0,256}Configure"),
)+tuple((code,r"\b"+code+r"\b") for code in (
 "HANDOFF_ACTIVATION_DISABLED",
 "HANDOFF_BRIDGE_REQUIRED",
 "HANDOFF_CHANNEL",
 "HANDOFF_CHANNEL_CHANGED",
 "HANDOFF_CHANNEL_ENV",
 "HANDOFF_CHANNEL_OPEN",
 "HANDOFF_CHANNEL_SCOPE",
 "HANDOFF_CWD_CHANGED",
 "HANDOFF_CWD_SCOPE",
 "HANDOFF_END_REJECTED",
 "HANDOFF_FRAME_BOUND",
 "HANDOFF_FRAME_HASH",
 "HANDOFF_HEADER",
 "HANDOFF_INTEGER_WIDTH",
 "HANDOFF_LEASE_NOT_READY",
 "HANDOFF_NATIVE_PID",
 "HANDOFF_NONCE",
 "HANDOFF_PREFIX",
 "HANDOFF_SEEK",
 "HANDOFF_SEQUENCE",
 "HANDOFF_SHORT_READ",
 "HANDOFF_SHORT_WRITE",
 "HANDOFF_TARGET",
 "HANDOFF_TIMEOUT",
))
def cargo_command_categories(failure,stage):
 # Keep only fixed strings from the guard's bounded, already-collected tails.
 if type(failure) is not dict or failure.get("tool")!="cargo.exe" or failure.get("failedStage")!=stage:return []
 if failure.get("processTreeExitIndependentlyVerified") is not True:return []
 tails=[failure.get(k,"") for k in ("stdoutTail","stderrTail")]
 if any(type(value) is not str or len(value)>16000 for value in tails):return []
 joined="\n".join(tails)
 return [key for key,pattern in CARGO_ERROR_SIGNATURES if re.search(pattern,joined,re.IGNORECASE)]

def guarded_failure_receipt(guard,stage):
 if guard.count!=stage:return {}
 try:
  path=guard.work/"failure-summary.json"
  st=path.lstat()
  if not stat.S_ISREG(st.st_mode) or getattr(st,"st_file_attributes",0)&0x400 or not 0<st.st_size<=524288:return {}
  with path.open("rb") as stream:raw=stream.read(524289)
  if len(raw)!=st.st_size:return {}
  row=json.loads(raw)
  return row if type(row) is dict else {}
 except (OSError,ValueError):
  return {}

def cargo_command_failure(guard,stage):
 return cargo_command_categories(guarded_failure_receipt(guard,stage),stage)

NATIVE_TEST_MODULES=("test_cargo_configure_handoff","test_cargo_handoff_integration","test_cargo_handoff_install","test_cargo_handoff_probe")
NATIVE_INTEGRATION_CASES=(
 "test_absolute_cargo_resolved_before_adapter","test_activation_missing_fails_before_start","test_ambiguous_resolution_denied_before_prepare",
 "test_bare_cargo_resolved_before_adapter","test_bind_failure_cleans_both","test_changed_creation_denied",
 "test_cleanup_failure_preserves_primary","test_closed_ownership_denied","test_cycle_rejected_before_duplicate",
 "test_default_has_no_handoff_or_environment_change","test_host_cargo_has_no_adapter_or_env_leak","test_missing_callback_rejected",
 "test_missing_identity_fatal","test_missing_resolution_denied_before_prepare","test_no_tick_before_bind",
 "test_nonzero_root_skips_success","test_poll_failure_cancels_before_root_teardown","test_prepare_failure_never_starts_root",
 "test_prepared_environment_used_for_root","test_query_only_noninheritable","test_reentry_fatal",
 "test_returns_prepared_copy","test_sibling_query_handle_and_self_cycle","test_success_order_and_closed_companion",
 "test_success_without_binding_denied","test_wrong_adapter_rejected","test_wrong_job_fatal",
 "test_wrong_resolved_role_stays_denied","test_wrong_target_denied","test_zero_proof_rejected",
)
NATIVE_INTEGRATION_CHECKS=("NATIVE_TEST_UNEXPECTED_JOB_MEMBER","NATIVE_TEST_POST_SIGNAL_LIVE_ROOT","NATIVE_TEST_UNEXPECTED_JOB_COUNT","NATIVE_TEST_JOB_ACCOUNTING_DEADLINE")

def native_test_evidence(row,stage):
 if row.get("failedStage")!=stage or row.get("tool")!="python.exe":return {}
 if row.get("processTreeExitIndependentlyVerified") is not True:return {}
 tail=row.get("stderrTail","")
 if type(tail) is not str or len(tail)>16000:return {}
 headings=re.findall(r"^(?:FAIL|ERROR): ([A-Za-z0-9_]+) \(([A-Za-z0-9_]+)\.[A-Za-z0-9_.]+\)\s*$",tail,re.MULTILINE)
 lines=set()
 if any(module=="test_cargo_handoff_integration" for _,module in headings):
  for raw in re.findall(r'^\s*File "[^"\r\n]*[/\\]test_cargo_handoff_integration\.py", line ([0-9]{1,4}), in ',tail,re.MULTILINE):
   value=int(raw)
   if 1<=value<=512:lines.add(value)
 return {"modules":[module for module in NATIVE_TEST_MODULES if any(seen==module for _,seen in headings)],
  "integrationCases":[case for case in NATIVE_INTEGRATION_CASES if (case,"test_cargo_handoff_integration") in headings],
  "integrationLines":sorted(lines)[:16],
  "integrationChecks":[x for x in NATIVE_INTEGRATION_CHECKS if re.search(r"\b"+x+r"\b",tail)]}

def native_test_failures(row,stage):
 return native_test_evidence(row,stage).get("modules",[])

@contextlib.contextmanager
def record_cargo_failure(report,adapter=None,guard=None):
 stage=None if guard is None else guard.count+1
 # The NDK metadata lease summarizes callback failures. Keep the original
 # location before that wrapper substitutes its own failure.
 try:yield
 except Exception as error:
  report["cargoFailureSite"]=cargo_failure_site(error)
  if adapter is not None:report["cargoCompanionFailure"]=cargo_companion_failure(adapter)
  if guard is not None:report["cargoCommandCategories"]=cargo_command_failure(guard,stage)
  raise

def sanitized_summary(report,monitor):
 # Copy only typed structural fields; nested environment/path/exception text is never copied.
 result={"state":report.get("state") if report.get("state") in ("FAILED_CLOSED","PASS_CARGO_CONFIGURE_HANDOFF") else "FAILED_CLOSED",
 "stage":report.get("stage") if report.get("stage") in ("SETUP","RUST_HOST_CONTRACT","PINNED_PERL_RUNTIME","CARGO_CONFIGURE","COMPLETE") else "UNKNOWN",
 "productionEnabled":False,"opensslObjectsCompiled":0,"apkBuilt":False}
 step=report.get("configureStep")
 if step in ("FIXTURE","PHYSICAL_INPUTS","CARGO_ENVIRONMENT","ADAPTER","CARGO_CHECK","RECEIPT","SOURCE_RECHECK"):
  result["configureStep"]=step
 if result["stage"]=="CARGO_CONFIGURE":
  counts=report.get("cargoEnvironmentCount")
  if type(counts) is dict and all(type(counts.get(k)) is int for k in ("before","after")) and 0<counts["after"]<=counts["before"]<=512:
   result["cargoEnvironmentCount"]={k:counts[k] for k in ("before","after")}
 if result["stage"]=="CARGO_CONFIGURE" and step=="CARGO_CHECK" and result["state"]=="FAILED_CLOSED":
  worker=sanitize_companion_failure(report.get("cargoCompanionFailure"))
  if worker is not None:result["cargoCompanionFailure"]=worker
  categories=report.get("cargoCommandCategories")
  if type(categories) is list and len(categories)<=len(CARGO_ERROR_SIGNATURES):
   result["cargoCommandCategories"]=[key for key,_ in CARGO_ERROR_SIGNATURES if key in categories]
  site=report.get("cargoFailureSite")
  if type(site) is tuple and len(site)==2 and type(site[0]) is str and site[0] in CARGO_FAILURE_MODULES and type(site[1]) is int and 1<=site[1]<=10000:
   result["cargoFailureSite"]={"module":site[0],"line":site[1]}
 if result["stage"]=="SETUP":
  step=report.get("setupStep")
  check=report.get("setupCheck")
  if step in SETUP_STEPS:result["setupStep"]=step
  if check in SETUP_CHECKS:result["setupCheck"]=check
  if step=="NATIVE_TESTS":
   site=report.get("nativeTestFailureSite")
   if type(site) is tuple and len(site)==2 and site[0] in CARGO_FAILURE_MODULES and type(site[1]) is int and 1<=site[1]<=10000:
    result["nativeTestFailureSite"]={"module":site[0],"line":site[1]}
   native=report.get("nativeFailureEvidence")
   if type(native) is dict:
    for key,allow in (("modules",NATIVE_TEST_MODULES),("integrationCases",NATIVE_INTEGRATION_CASES),("integrationChecks",NATIVE_INTEGRATION_CHECKS)):
     values=native.get(key)
     if type(values) is list and len(values)<=len(allow):result["native"+key[0].upper()+key[1:]]=[x for x in allow if x in values]
    lines=native.get("integrationLines")
    if type(lines) is list and len(lines)<=16:result["nativeIntegrationLines"]=[x for x in lines if type(x) is int and 1<=x<=512]
 if result["stage"]=="PINNED_PERL_RUNTIME":
  step=report.get("perlStep")
  if step in ("INPUTS","EXECUTABLE_HASH","RUNTIME_QUALIFICATION","SELECTION","PRIMITIVES"):result["perlStep"]=step
  digest=report.get("perlExecutableSHA256")
  if type(digest) is str and re.fullmatch("[a-f0-9]{64}",digest):result["perlExecutableSHA256"]=digest
 def typed(source,keys):
  out={}
  for name,kind in keys.items():
   if name not in source:continue
   value=source[name]
   if kind=="hash":assert type(value) is str and re.fullmatch("[a-f0-9]{64}",value),"SUMMARY_HASH"
   elif kind=="version":assert type(value) is str and re.fullmatch("[0-9.]{1,32}",value),"SUMMARY_VERSION"
   else:assert type(value) is kind,"SUMMARY_TYPE"
   out[name]=value
  return out
 error=report.get("errorClass")
 if type(error) is str and re.fullmatch("[A-Za-z][A-Za-z0-9_]{0,79}",error):result["errorClass"]=error
 for name in ("errno","winerror"):
  value=report.get(name)
  if value is None or type(value) is int and -2147483648<=value<=2147483647:result[name]=value
 schemas={
 "rustHostContract":{"bytes":int,"sha256":"hash","stackReserve":int,"staticCRTImportsVerified":bool,"nxAndAslr":bool,"pdbBytes":int,"pdbSHA256":"hash","pdbGuidAgeBinding":bool,"pdbBasenameOnly":bool},
 "perl":{"version":"version","sha256":"hash","primitivesVerified":bool},
 "toolchain":{"rust":"version","lldSHA256":"hash","lldBytes":int},
 "msvcInventory":{"pinnedToolset":"version","selectedToolset":"version","pinnedDirectoryPresent":bool,"pinnedHostToolsPresent":bool},
 "msvcSetup":{"qualifiedToolPinsVerified":bool,"compiledTinyFixtures":int,"toolset":"version","sdkVersion":"version"}}
 for name,schema in schemas.items():
  if type(report.get(name)) is dict:result[name]=typed(report[name],schema)
 if type(report.get("cargoConfigure")) is dict:
  item=report["cargoConfigure"];receipt=validate_receipt({k:item[k] for k in ("state","makefileSHA256","makefileBytes","productionEnabled") if k in item})
  result["cargoConfigure"]={**receipt,**typed(item,{"hostBuildScriptFlagsInherited":bool,"cargoExit":int})}
 commands=monitor.get("commands",[]);assert type(commands) is list and len(commands)<=512,"SUMMARY_COMMAND_BOUND"
 cleanup=[]
 for command in commands:
  proof=command.get("ownedJobTeardown") or command.get("teardownDiagnostic") or {}
  entry={}
  for key,value in (("stage",command.get("stage")),("exit",command.get("exit")),("activeMembers",proof.get("activeMembers"))):
   entry[key]=value if value is None or type(value) is int else None
  entry["verified"]=proof.get("processTreeExitIndependentlyVerified") is True;cleanup.append(entry)
 result["cleanup"]=cleanup
 result["censusCleanupFailures"]=len(monitor.get("censusCleanupFailures",[]))
 result["allRecordedJobsEmpty"]=bool(cleanup) and all(x["activeMembers"]==0 and x["verified"] for x in cleanup) and result["censusCleanupFailures"]==0
 result["forcedRustCleanupEnabled"]=False
 data=json.dumps(result,separators=(",",":")).encode("ascii")
 assert len(data)<=32768,"SANITIZED_REPORT_BOUND"
 return data
class Discard:
 def write(self,value):return len(value)
 def flush(self):pass

from msvc_env import discovery_env,parse_exports,optional_setup_environment,required_inputs,apply_exports,compiler_optout_requested,compiler_telemetry_environment,library_directories,EXPORTS
from msvc_pins import read_pins,tool_pins
def qualify_setup(base,work,guard,report):
 assert os.name=='nt';begin=time.monotonic();out={'state':'MSVC_QUALIFICATION_PENDING','compiledTinyFixtures':0,'executedFixture':False};result=work/'msvc-qualification.json'
 def run(args,env=base,timeout=60):
  assert time.monotonic()-begin<180,'TINY_MSVC_QUALIFICATION_DEADLINE'
  return guard.run(args,cwd=work,env=env,capture=True,timeout=timeout)
 def identities(files):
  script=work/('msvc-identity-'+str(len(list(work.glob('msvc-identity-*.ps1'))))+'.ps1')
  values=','.join("'"+str(p).replace("'","''")+"'" for p in files)
  script.write_text("$ErrorActionPreference='Stop'; $rows=@(); foreach($p in @("+values+")){$s=Get-AuthenticodeSignature -LiteralPath $p; $v=(Get-Item -LiteralPath $p).VersionInfo; if($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'CN=Microsoft Corporation(?:,|$)' -or $v.CompanyName.Trim() -ne 'Microsoft Corporation'){throw 'MICROSOFT_EXECUTABLE_PROVENANCE_FAILED'}; $rows+=@{name=[IO.Path]::GetFileName($p); fileVersion=$v.FileVersion; company=$v.CompanyName; authenticode='Valid'; sha256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}}; ConvertTo-Json -InputObject @($rows) -Depth 4 -Compress",encoding='utf-8')
  pwsh=shutil.which('pwsh',path=base['PATH']);assert pwsh,'HOSTED_POWERSHELL_MISSING'
  return json.loads(run([pwsh,'-NoLogo','-NoProfile','-NonInteractive','-File',script],timeout=30).stdout)
 try:
  original=shutil.which('link.exe',path=base['PATH']);out['previousPathResolvedLink']=original
  vswhere=pathlib.Path(base.get('PROGRAMFILES(X86)',os.environ.get('ProgramFiles(x86)',r'C:\Program Files (x86)')))/'Microsoft Visual Studio/Installer/vswhere.exe'
  assert vswhere.is_file(),'PREINSTALLED_VSWHERE_MISSING';out['vswhereIdentity']=identities([vswhere])
  args=[vswhere,'-latest','-products','*','-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-property','installationPath']
  raw=run(args,timeout=30).stdout.strip();out['sanitizedBaselineInstallationCount']=len(raw.splitlines()) if raw else 0
  discovery=discovery_env(base,os.environ)
  raw=run(args,env=discovery,timeout=30).stdout.strip();out['publicProgramDataInstallationCount']=len(raw.splitlines()) if raw else 0
  assert raw,'VS_INSTALLATION_DISCOVERY_EMPTY_WITH_PUBLIC_PROGRAMDATA'
  assert len(raw.splitlines())==1,'AMBIGUOUS_VS_INSTALLATION'
  assert not any(c in raw for c in '\r\n"&|<>^%!'),'UNSAFE_VS_INSTALLATION_PATH'
  install=pathlib.Path(raw);setup=install/'Common7/Tools/VsDevCmd.bat';assert setup.is_file(),'OFFICIAL_VSDEV_CMD_MISSING'
  batch=work/'msvc-setup.cmd';batch.write_text('@echo off\r\ncall "'+str(setup)+'" -no_logo -arch=x64 -host_arch=x64 >nul\r\nif errorlevel 1 exit /b 1\r\n'+'\r\n'.join('set '+k for k in EXPORTS)+'\r\nexit /b 0\r\n',encoding='utf-8')
  cmd=pathlib.Path(base['SystemRoot'])/'System32/cmd.exe'
  setup_env,setup_policy=optional_setup_environment(discovery,setup)
  out['setupBackgroundPolicy']=setup_policy
  exported=parse_exports(run([cmd,'/d','/c',str(batch)],env=setup_env,timeout=60).stdout)
  tools=pathlib.Path(exported['VCToolsInstallDir']);sdk=pathlib.Path(exported['WindowsSdkDir']);sdkversion=exported['WindowsSDKVersion'].rstrip('\\/')
  assert tools.resolve().is_relative_to((install/'VC/Tools/MSVC').resolve()),'VC_TOOLS_OUTSIDE_DISCOVERED_INSTALLATION'
  assert re.fullmatch(r'14\.\d+\.\d+',exported['VCToolsVersion']) and tools.name==exported['VCToolsVersion'],'UNEXPECTED_MSVC_TOOLSET_IDENTITY'
  assert re.fullmatch(r'10\.0\.\d+\.0',sdkversion),'UNEXPECTED_WINDOWS_SDK_IDENTITY'
  bin=tools/'bin/Hostx64/x64';cl=bin/'cl.exe';link=bin/'link.exe';lib=bin/'lib.exe'
  assert all(p.is_file() for p in (cl,link,lib)),'X64_MSVC_EXECUTABLE_MISSING';out['toolIdentities']=identities([cl,link,lib])
  required=required_inputs(tools,sdk,sdkversion)
  out.update(installation=raw,toolset=exported['VCToolsVersion'],sdkVersion=sdkversion,explicitLinker=str(link),requiredInputs=[{'relative':str(p.relative_to(tools if p.is_relative_to(tools) else sdk)),'present':p.is_file()} for p in required])
  assert all(p.is_file() for p in required),'MSVC_OR_WINDOWS_SDK_INPUT_MISSING'
  pins=read_pins();out.update(setupSHA256=hashlib.sha256(setup.read_bytes()).hexdigest(),libraryInputs=[{'relative':str(p.relative_to(tools if p.is_relative_to(tools) else sdk)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in required])
  # Presence is advisory only. The existing checks below still decide trust.
  pinned=pins["toolset"]
  if re.fullmatch(r"14\.\d{1,3}\.\d{1,8}",pinned):
   home=install/"VC/Tools/MSVC"/pinned
   probe=home/"bin/Hostx64/x64"
   report["msvcInventory"]={"pinnedToolset":pinned,"selectedToolset":out["toolset"],
    "pinnedDirectoryPresent":home.is_dir(),
    "pinnedHostToolsPresent":all((probe/name).is_file() for name in ("cl.exe","link.exe","lib.exe"))}
  tool_pins(pins,out);out['qualifiedToolPinsVerified']=True
  env=apply_exports(base,exported,link,cl,lib)
  if compiler_optout_requested():env,out['compilerTelemetryPolicy']=compiler_telemetry_environment(env,pins,out)
  if compiler_optout_requested():
   event=json.loads(pathlib.Path(os.environ['GITHUB_EVENT_PATH']).read_text(encoding='utf-8'))
   if '[compiler-cleanup-191]' in event['head_commit']['message'] or '[qualified-vctip-cleanup-191]' in event['head_commit']['message']:
    from msvc_probe import VCTIP_SHA256
    helper=identities([bin/'vctip.exe']);assert len(helper)==1,'COMPILER_HELPER_SIGNATURE_COUNT'
    assert helper[0]['name'].lower()=='vctip.exe' and helper[0]['authenticode']=='Valid' and helper[0]['company']=='Microsoft Corporation' and helper[0]['sha256']==VCTIP_SHA256,'COMPILER_HELPER_SIGNATURE_OR_PIN'
    out['optionalCompilerHelperIdentity']=helper[0];env['VIBETRAM_VERIFIED_VCTIP']=VCTIP_SHA256
    if '[qualified-rust-vctip-cleanup-191]' in event['head_commit']['message']:env['VIBETRAM_QUALIFIED_RUST_VCTIP']='1'
  assert pathlib.Path(shutil.which('link.exe',path=env['PATH']) or '').resolve()==link.resolve(),'PATH_STILL_RESOLVES_NON_MSVC_LINKER'
  libraries=library_directories(env['LIB']);out['libraryDirectories']=[str(p) for p in libraries]
  assert pathlib.PureWindowsPath(tools/'lib/x64') in libraries and pathlib.PureWindowsPath(sdk/'Lib'/sdkversion/'um/x64') in libraries,'MSVC_OR_SDK_LIBRARY_PATH_MISSING'
  return env,{"qualifiedToolPinsVerified":True,"compiledTinyFixtures":0,"toolset":out["toolset"],"sdkVersion":out["sdkVersion"]}
 finally:
  pass


@contextlib.contextmanager
def provisioned_context(env,version,current=None):
 """Mirror successful pinned provisioning only for this diagnostic controller/children."""
 assert type(version) is str and 0<len(version)<=8192,"PROVISIONED_VERSION_BOUND"
 lines=version.splitlines()
 assert lines[0]=="rustc 1.95.0 (59807616e 2026-04-14)" and lines.count("release: 1.95.0")==1 and lines.count("host: x86_64-pc-windows-msvc")==1,"PROVISIONED_VERSION_PIN"
 assert env.get("RUSTUP_TOOLCHAIN")=="1.95.0-x86_64-pc-windows-msvc" and env.get("RUSTUP_AUTO_INSTALL")=="0","PROVISIONED_TOOLCHAIN_ENV"
 for name in ("RUSTUP_HOME","CARGO_HOME"):
  path=pathlib.Path(env.get(name,""))
  assert path.is_absolute() and ".." not in path.parts,"PROVISIONED_HOME_SCOPE"
 result=env.copy();result["VIBETRAM_PROVISIONED_RUST"]="1"
 keys=("RUSTUP_HOME","CARGO_HOME","RUSTUP_TOOLCHAIN","RUSTUP_AUTO_INSTALL","VIBETRAM_PROVISIONED_RUST")
 current=os.environ if current is None else current
 absent=object();before={key:current.get(key,absent) for key in keys};primary=None
 try:
  current.update({key:result[key] for key in keys})
  yield result
 except BaseException as error:primary=error;raise
 finally:
  failures=[]
  for key,value in before.items():
   try:
    if value is absent:current.pop(key,None)
    else:current[key]=value
   except BaseException:failures.append(key)
  if failures:
   if primary is not None:primary.add_note("PROVISIONED_ENV_RESTORE")
   else:raise AssertionError("PROVISIONED_ENV_RESTORE")

def main():
 require_entry()
 from check_source import source_check
 from build_guard import Guard,clean_env,MIN_FREE,MAX_OUTPUT,executable_snapshot
 from provision_rust import child_environment,install_args
 import host_linker,perl_overlay,perl_prerequisites
 from openssl_probe import materialize,PREFIX,probe_environment,PHYSICAL_SDK,configure_args,with_physical_ndk_inputs
 from cargo_handoff_install import MODULE_PROGRAM,MODULE_SHA,prepare_candidate
 from lld_probe import pe_debug
 source_check(ROOT)
 work=ROOT/"ci-work";out=ROOT/"dist";cargo=ROOT/"cargo-handoff-cargo";rustup=ROOT/"cargo-handoff-rustup"
 assert all(not p.exists() for p in (work,out,cargo,rustup)),"PRESERVE_EXISTING_OUTPUTS"
 assert shutil.disk_usage(ROOT).free>=MIN_FREE+MAX_OUTPUT,"INITIAL_104_GIB"
 for path in (work,out,cargo,rustup):path.mkdir()
 for name in ("tmp","home","profile/AppData/Local","profile/AppData/Roaming"):(work/name).mkdir(parents=True,exist_ok=True)
 (out/"cargo-handoff").mkdir()
 deadline=time.monotonic()+SECONDS
 class DiagnosticGuard(Guard):
  def _resource_sample(self):
   assert time.monotonic()<deadline,"HANDOFF_DIAGNOSTIC_DEADLINE"
   return super()._resource_sample()
 guard=DiagnosticGuard(ROOT,work,out,probe_environment(work,cargo,rustup))
 report={"state":"FAILED_CLOSED","stage":"SETUP","productionEnabled":False,"opensslObjectsCompiled":0,"apkBuilt":False}
 try:
  with contextlib.redirect_stdout(Discard()):
   env=guard.env
   report["stage"]="SETUP"
   native_root=work/"native-tests";native_root.mkdir()
   native_env=env.copy();native_env.update(VIBETRAM_RUN_NATIVE_HANDOFF_TESTS="1",VIBETRAM_TEST_TMP=str(native_root),PYTHONDONTWRITEBYTECODE="1",PYTHONNOUSERSITE="1")
   report["setupStep"]="NATIVE_TESTS"
   native_stage=guard.count+1
   try:guard.run([sys.executable,"-B","-m","unittest",*NATIVE_TEST_MODULES],cwd=ROOT/"ci",env=native_env,timeout=60)
   except Exception as error:
    report["nativeTestFailureSite"]=cargo_failure_site(error)
    report["nativeFailureEvidence"]=native_test_evidence(guarded_failure_receipt(guard,native_stage),native_stage)
    raise
   # Existing rustup executable only; no ambient toolchain installation is modified.
   report["setupStep"]="RUSTUP_DISCOVERY"
   rustup_exe=pathlib.Path(shutil.which("rustup.exe",path=env["PATH"]) or "")
   assert rustup_exe.is_absolute(),"PREINSTALLED_RUSTUP_MISSING"
   executable_snapshot(rustup_exe,guard._resource_sample)
   isolated=child_environment(os.environ,work/"toolchain-bootstrap")
   isolated.update(RUSTUP_HOME=str(rustup),CARGO_HOME=str(cargo),TEMP=str(work/"tmp"),TMP=str(work/"tmp"))
   report["setupStep"]="RUST_TOOLCHAIN_INSTALL"
   guard.run(install_args(rustup_exe),env=isolated,timeout=240)
   toolbin=rustup/"toolchains/1.95.0-x86_64-pc-windows-msvc/bin"
   env.update(PATH=str(toolbin)+os.pathsep+env["PATH"],RUSTUP_TOOLCHAIN="1.95.0-x86_64-pc-windows-msvc",RUSTUP_AUTO_INSTALL="0")
   report["setupStep"]="RUST_VERSION"
   version=guard.run([toolbin/"rustc.exe","--version","--verbose"],env=env,capture=True,timeout=15).stdout
   with provisioned_context(env,version) as env:
    report["setupStep"]="MSVC_SETUP"
    env,setup=qualify_setup(env,work,guard,report);report["msvcSetup"]=setup
    report["setupStep"]="LLD_BINDING"
    lld=rustup/"toolchains/1.95.0-x86_64-pc-windows-msvc/lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe"
    initial=lld.lstat();pin={"path":str(lld),"identity":[initial.st_dev,initial.st_ino],"bytes":host_linker.SIZE,"sha256":host_linker.SHA}
    executable_snapshot(lld,guard._resource_sample,large_lld_binding=pin)
    env.update(VIBETRAM_LLD_BINDING=json.dumps(pin,separators=(",",":")),VIBETRAM_DIRECT_MSVC_LINKER=env["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"],CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=str(lld),CARGO_PROFILE_CI_TEST_DEBUG="1")
    report["setupStep"]="LLD_RUNTIME"
    host_linker.verify_runtime(env,guard._resource_sample);guard.env=env
    lld_version=guard.run([lld,"-flavor","link","--version"],env=env,capture=True,timeout=15).stdout
    assert lld_version.startswith("LLD 22.1.2 "),"PINNED_LLD_VERSION"
    report["toolchain"]={"rust":"1.95.0","lldSHA256":host_linker.SHA,"lldBytes":host_linker.SIZE}
    report["stage"]="RUST_HOST_CONTRACT"
    rust=work/"host-contract.rs";rust.write_text("fn main() {}\n",encoding="ascii")
    exe=work/"host-contract.exe";arguments=host_linker.tiny_rust_arguments(rust,exe,env);arguments[0]=str(toolbin/"rustc.exe")
    guard.run(arguments,env=env,timeout=60);report["rustHostContract"]=pe_debug(exe)
    report["stage"]="PINNED_PERL_RUNTIME";report["perlStep"]="INPUTS"
    guard.run([sys.executable,"-B",ROOT/"ci/openssl_probe.py","--materialize",work],env=env,timeout=90)
    source=work/"crate"/PREFIX/"openssl"
    if os.environ.get("GITHUB_REF")=="refs/heads/diagnostics/msvc-1452-cargo":
     temp=pathlib.Path(os.environ["RUNNER_TEMP"])
     assert temp.is_absolute() and ".." not in temp.parts,"PORTABLE_PERL_TEMP_SCOPE"
     base=temp.resolve(strict=True)
     perl=base/"vibetram-perl-5423"/"git"/"usr"/"bin"/"perl.exe"
     assert perl.resolve(strict=True)==perl,"PORTABLE_PERL_RESOLUTION"
     for entry in (perl,*tuple(perl.parents)[:4]):
      info=entry.lstat()
      assert not getattr(info,"st_file_attributes",0)&0x400 and not getattr(info,"st_reparse_tag",0),"PORTABLE_PERL_REPARSE"
    else:
     perl=pathlib.Path(r"C:\Program Files\Git\usr\bin\perl.exe")
    report["perlStep"]="EXECUTABLE_HASH"
    row=executable_snapshot(perl,guard._resource_sample);report["perlExecutableSHA256"]=row["sha256"]
    assert row["sha256"]==perl_overlay.GIT_PERL_SHA,"PINNED_PERL_CHANGED"
    report["perlStep"]="RUNTIME_QUALIFICATION"
    env.update(VIBETRAM_OPENSSL_CARGO_BRIDGE="1")
    previous=perl_prerequisites.CANDIDATES
    try:
     perl_prerequisites.CANDIDATES=(("Git for Windows",perl),)
     selected,env,_=perl_overlay.qualify_prepared_runtime(guard,env,work,out,source,configure=False,cargo_commands=True)
    finally:perl_prerequisites.CANDIDATES=previous
    report["perlStep"]="SELECTION"
    assert pathlib.Path(selected["path"])==perl and selected["sha256"]==perl_overlay.GIT_PERL_SHA,"PINNED_PERL_SELECTION"
    report["perlStep"]="PRIMITIVES"
    prerequisite='use Config;use JSON::PP;use Fcntl qw(O_NOFOLLOW);use Time::HiRes ();die "WIDTH" unless $Config{ivsize}==8;die "PID" unless Cygwin::pid_to_winpid($$)>0;print JSON::PP->new->encode({state=>"PASS",version=>sprintf("%vd",$^V),nofollow=>0+O_NOFOLLOW});'
    metadata=json.loads(guard.run([perl,"-e",prerequisite],env=env,capture=True,timeout=15).stdout)
    assert metadata=={"state":"PASS","version":"5.42.3","nofollow":metadata.get("nofollow")} and type(metadata["nofollow"]) is int and metadata["nofollow"]>0,"PINNED_PERL_PRIMITIVES"
    report["perl"]={"version":"5.42.3","sha256":selected["sha256"],"primitivesVerified":True}
    report["stage"]="CARGO_CONFIGURE"
    report["configureStep"]="FIXTURE"
    fixture=work/"cargo-fixture";write_fixture(fixture,fixture_files(configure_args("unused")))
    # The Cargo-generated host build script uses normal stable Cargo semantics.
    # Target rustflags do not establish static CRT/stack for cross-build host scripts.
    def actual(ndk,tools):
     nonlocal env
     report["configureStep"]="CARGO_ENVIRONMENT"
     env=perl_overlay.cargo_command_environment(guard,env,ndk,tools,perl)
     env.update(VIBETRAM_PINNED_PERL_PATH=str(perl),VIBETRAM_HANDOFF_PYTHON=sys.executable,VIBETRAM_HANDOFF_PROBE=str(pathlib.Path(__file__).resolve()),CARGO_NET_OFFLINE="true")
     admission=None
     if os.environ.get("GITHUB_REF")==STAGING_BRANCH:
      admission,digest=issue_stage_admission(work)
      env[STAGING_ADMISSION_ENV]=digest
     env=cargo_fixture_environment(env,report)
     report["configureStep"]="ADAPTER"
     module=work/"ConfigureHandoffCandidate.pm"
     assert hashlib.sha256(MODULE_PROGRAM).hexdigest()==MODULE_SHA,"EMBEDDED_MODULE_CHANGED"
     with module.open("xb") as f:f.write(MODULE_PROGRAM)
     files=[pathlib.Path(__file__).with_name(x) for x in ("cargo_handoff_worker.py","cargo_handoff_native.py","cargo_handoff_service.py","cargo_configure_handoff.py","openssl_direct_output.py","process_image.py","census_supervisor.py")]
     scripts={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
     if admission is not None:scripts[str(admission)]=digest
     qualified,adapter=prepare_candidate(env,work,module,scripts,mode="qualification",sample=guard._resource_sample)
     guard.env=qualified
     report["configureStep"]="CARGO_CHECK"
     with record_cargo_failure(report,adapter,guard):
      result=guard.run([toolbin/"cargo.exe","check","--offline","--locked","--jobs","2","--profile","ci-test","--target","aarch64-linux-android","--message-format=json-render-diagnostics"],cwd=fixture,env=qualified,capture=True,timeout=120,configure_handoff=adapter)
     report["configureStep"]="RECEIPT"
     receipts=list((work/"target/aarch64-linux-android/ci-test/build").glob("openssl-sys-*/out/handoff-result.json"))
     assert len(receipts)==1 and receipts[0].stat().st_size<=2048,"CARGO_RECEIPT_SCOPE"
     receipt=validate_receipt(json.loads(receipts[0].read_text()))
     report["cargoConfigure"]={**receipt,"hostBuildScriptFlagsInherited":False,"cargoExit":result.returncode}
    report["configureStep"]="PHYSICAL_INPUTS"
    with_physical_ndk_inputs(guard,env,out,actual)
    report["configureStep"]="SOURCE_RECHECK"
    source_check(ROOT);report["state"]="PASS_CARGO_CONFIGURE_HANDOFF";report["stage"]="COMPLETE"
 except BaseException as error:
  if report["stage"]=="SETUP":report["setupCheck"]=setup_check(error)
  if report["stage"]=="CARGO_CONFIGURE" and report.get("configureStep")=="CARGO_CHECK" and "cargoFailureSite" not in report:report["cargoFailureSite"]=cargo_failure_site(error)
  report.update(errorClass=type(error).__name__,errno=getattr(error,"errno",None),winerror=getattr(error,"winerror",None))
  raise
 finally:
  data=sanitized_summary(report,guard.report())
  # Independent final diagnostic: no arbitrary nested report, raw log or path upload.
  target=out/"cargo-handoff/summary.json"
  with target.open("xb") as f:f.write(data)
  print("CARGO_HANDOFF_QUALIFICATION "+data.decode("ascii"),flush=True)
def entry():
 try:
  if len(sys.argv)==3 and sys.argv[1] in ("--stage-out","--verify-out"):stage_out(sys.argv[2],sys.argv[1]=="--verify-out")
  else:
   assert len(sys.argv)==1,"DIAGNOSTIC_ARGUMENTS"
   main()
  return 0
 except BaseException as error:
  # Public logs must not expose an arbitrary exception's filename or message.
  row={"state":"FAILED_CLOSED","errorClass":type(error).__name__}
  if len(sys.argv)==3 and sys.argv[1] in ("--stage-out","--verify-out") and type(error) is KeyError and error.args==("GITHUB_EVENT_PATH",):
   row["check"]="STAGING_ENTRY_CONTEXT_MISSING"
  for name in ("errno","winerror"):
   value=getattr(error,name,None)
   row[name]=value if value is None or type(value) is int and -2147483648<=value<=2147483647 else None
  print(json.dumps(row,separators=(",",":")),file=sys.stderr,flush=True)
  return 3
if __name__=="__main__":sys.exit(entry())

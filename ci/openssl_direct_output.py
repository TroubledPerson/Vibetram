"""Native primitives for a disabled Cargo handoff candidate."""
import hashlib,io,json,re
FLAG=b"-fno-temp-file"
TEMPLATE_SHA256="cc02bca6ac2c5a32c89661d391bc1c610116fa2c98f7a202a41056c05a25f8b8"
TEMPLATE_BYTES=85121
MAX_BYTES=8*1024**2
MAX_LINES=100000
MAX_TARGETS=8192
REQUIRED=(b"crypto/libcrypto-lib-ctype.o",b"crypto/bn/libcrypto-lib-bn_nist.o")
RULE=re.compile(rb"([A-Za-z0-9_./+-]+\.o):[ \t]*([^;\r\n]*)")
C_LINE=re.compile(rb"\t\$\(CC\)(?P<prefix>.*?) -MMD -MF (?P<dep>[A-Za-z0-9_./+-]+\.d)\.tmp -c -o \$@ (?P<src>[A-Za-z0-9_./+-]+\.c)")
PREFIX=re.compile(rb"(?:[ \tA-Za-z0-9_./+=,:\\'\"-]|\$\((?:LIB|DSO|BIN)_(?:CFLAGS|CPPFLAGS)\))*")
def relative(value):
 return bool(value) and not value.startswith((b"/",b"\\")) and all(x not in (b"",b".",b"..") for x in value.split(b"/"))
def plan(data):
 assert isinstance(data,bytes) and 0<len(data)<=MAX_BYTES,"DIRECT_PLAN_INPUT_BOUND"
 assert b"\0" not in data and FLAG not in data,"DIRECT_PLAN_REPLAY_OR_NUL"
 out=[];changed=[];seen=set();rule=None;assembly=0;lines=0
 for line in io.BytesIO(data):
  lines+=1;assert lines<=MAX_LINES and len(line)<=65536,"DIRECT_PLAN_LINE_BOUND"
  eol=b"\r\n" if line.endswith(b"\r\n") else (b"\n" if line.endswith(b"\n") else b"")
  body=line[:-len(eol)] if eol else line
  assert b"\r" not in body,"DIRECT_PLAN_NEWLINE"
  if body and not body.startswith((b"\t",b"#")):
   m=RULE.fullmatch(body);rule=(m[1],m[2].split()) if m else None
  if body.startswith(b"\t$(CC)") and b" -c -o " in body:
   assert body.startswith(b"\t$(CC) ") and rule is not None,"DIRECT_PLAN_OBJECT_RULE"
   target,deps=rule;assert relative(target),"DIRECT_PLAN_TARGET_PATH"
   source=body.rsplit(b" ",1)[-1]
   assert relative(source) and source in deps,"DIRECT_PLAN_SOURCE_BINDING"
   if source.endswith((b".s",b".S")):
    assembly+=1
   else:
    assert source.endswith(b".c"),"DIRECT_PLAN_COMPILER_ROLE"
    m=C_LINE.fullmatch(body);assert m is not None,"DIRECT_PLAN_C_RECIPE"
    prefix=m["prefix"]
    assert PREFIX.fullmatch(prefix) and any(x in prefix for x in (b"$(LIB_CFLAGS)",b"$(DSO_CFLAGS)",b"$(BIN_CFLAGS)")),"DIRECT_PLAN_PREFIX"
    assert body.count(b" -MMD ")==body.count(b" -MF ")==body.count(b" -c ")==body.count(b" -o ")==1,"DIRECT_PLAN_OPERATION"
    assert m["dep"]==target[:-2]+b".d" and m["src"]==source,"DIRECT_PLAN_DEPENDENCY"
    assert target not in seen and len(changed)<MAX_TARGETS,"DIRECT_PLAN_TARGET_BOUND"
    seen.add(target);changed.append(target)
    body=body.replace(b" -MMD -MF ",b" "+FLAG+b" -MMD -MF ",1)
  out.append(body+eol)
 assert all(x in seen for x in REQUIRED),"DIRECT_PLAN_REQUIRED_TARGETS"
 result=b"".join(out)
 assert result.count(FLAG)==len(changed) and len(result)==len(data)+(len(FLAG)+1)*len(changed),"DIRECT_PLAN_EXACT_DIFF"
 targets=b"\n".join(sorted(changed))+b"\n"
 return result,{"state":"REFERENCE_PLAN_ONLY_DISABLED","sourceSHA256":hashlib.sha256(data).hexdigest(),"proposedSHA256":hashlib.sha256(result).hexdigest(),"templateSHA256":TEMPLATE_SHA256,"templateBytes":TEMPLATE_BYTES,"cTargets":len(changed),"targetSetSHA256":hashlib.sha256(targets).hexdigest(),"assemblyRecipesUnchanged":assembly,"requiredTargets":[x.decode() for x in REQUIRED],"globalCFLAGSChanged":False,"fileWritten":False,"productionEnabled":False}

"""Disabled generated-Makefile writer prototype. Never imported by production."""
import pathlib,hashlib,time,ctypes,re
MAX=MAX_BYTES
class Stop(AssertionError):
 def __init__(self,code,cleanup=()):
  assert re.fullmatch("[A-Z_0-9]{1,80}",code)
  self.code=code;self.cleanup=tuple(cleanup);super().__init__(code)
def need(ok,code):
 if not ok:raise Stop(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def key(row,directory):
 need(row["tag"]==0 and not row["attributes"]&0x400,"WRITER_REPARSE")
 need(bool(row["attributes"]&0x10)==directory,"WRITER_INPUT_TYPE")
 if not directory:need(row["links"]==1,"WRITER_HARDLINK")
 return (tuple(row["identity"]),row["created"],row["attributes"]&~0x20,row["tag"],row["links"] if not directory else None)
class WinAPI:
 def __init__(self):
  from ndk_input_metadata import API
  self.m=API();self.k=self.m.k;self.w=self.m.w
  w=self.w;c=ctypes
  self.k.ReadFile.argtypes=[w.HANDLE,c.c_void_p,w.DWORD,c.POINTER(w.DWORD),c.c_void_p];self.k.ReadFile.restype=w.BOOL
  self.k.WriteFile.argtypes=self.k.ReadFile.argtypes;self.k.WriteFile.restype=w.BOOL
  self.k.SetFilePointerEx.argtypes=[w.HANDLE,c.c_longlong,c.POINTER(c.c_longlong),w.DWORD];self.k.SetFilePointerEx.restype=w.BOOL
  self.k.SetEndOfFile.argtypes=[w.HANDLE];self.k.SetEndOfFile.restype=w.BOOL
  self.k.FlushFileBuffers.argtypes=[w.HANDLE];self.k.FlushFileBuffers.restype=w.BOOL
 def check(self,ok):
  if not ok:raise ctypes.WinError(ctypes.get_last_error())
 def open(self,path,role):
  access=0 if role=="directory" else 0x80000000|(0x40000000 if role=="output" else 0)
  h=self.k.CreateFileW(str(path),access,0 if role=="output" else 1,None,3,0x02200000,None)
  if h==ctypes.c_void_p(-1).value:raise ctypes.WinError(ctypes.get_last_error())
  return h
 def info(self,h):
  r=self.m.INFO();self.check(self.k.GetFileInformationByHandle(h,ctypes.byref(r)))
  out=self.m.info(h);out.update(created=(r.created.high<<32)|r.created.low,links=r.links)
  return out
 def seek(self,h):self.check(self.k.SetFilePointerEx(h,0,None,0))
 def read(self,h,limit,tick):
  self.seek(h);out=[];total=0
  while total<limit:
   tick();b=ctypes.create_string_buffer(min(65536,limit-total));n=self.w.DWORD()
   self.check(self.k.ReadFile(h,b,len(b),ctypes.byref(n),None))
   if not n.value:break
   total+=n.value;out.append(b.raw[:n.value])
  return b"".join(out)
 def write(self,h,data,tick):
  self.seek(h);done=0
  while done<len(data):
   tick();part=data[done:done+65536];n=self.w.DWORD();b=ctypes.create_string_buffer(part)
   self.check(self.k.WriteFile(h,b,len(part),ctypes.byref(n),None))
   need(n.value==len(part),"WRITER_SHORT_WRITE");done+=n.value
  tick();self.check(self.k.SetEndOfFile(h));self.check(self.k.FlushFileBuffers(h))
 def close(self,h):return bool(self.k.CloseHandle(h))
def transaction(api,root,manifest,*,apply=False,fixture=False,resource=lambda:None,clock=time.monotonic):
 # No production caller exists. Fixture admission is mandatory even for apply.
 need(fixture is True,"WRITER_PRODUCTION_DISABLED")
 need(type(apply) is bool,"WRITER_APPLY_TYPE")
 raw=str(root);root=pathlib.PureWindowsPath(raw)
 need(str(root)==raw and re.fullmatch(r"[A-Za-z]:\\",root.anchor) is not None and root.is_absolute() and not str(root).startswith("\\\\") and len(root.parts)<=20 and all(x not in (".","..") for x in root.parts),"WRITER_ROOT_SCOPE")
 need(set(manifest)=={"Makefile","Configure","Configurations/unix-Makefile.tmpl"},"WRITER_MANIFEST_SCOPE")
 for pin in manifest.values():
  need(type(pin) is dict and set(pin)=={"bytes","sha256"} and type(pin["bytes"]) is int and 0<pin["bytes"]<=MAX and isinstance(pin["sha256"],str) and re.fullmatch("[a-f0-9]{64}",pin["sha256"]),"WRITER_PIN")
 started=clock();held=[];rows=[];cache={};failure=None;report=None;changed=False
 def tick():
  resource();need(clock()-started<5,"WRITER_DEADLINE")
 def acquire(path,directory,role):
  tick();token=str(path).lower()
  if token in cache:return cache[token]
  h=api.open(path,role);held.append(h);row=api.info(h);k=key(row,directory);rows.append((h,k,directory,row["bytes"]));cache[token]=(h,row);return h,row
 def verify(after=False):
  for h,k,directory,size in rows:
   tick();row=api.info(h);need(key(row,directory)==k,"WRITER_IDENTITY_CHANGED")
   if not directory and not (after and h==output):need(row["bytes"]==size,"WRITER_INPUT_SIZE_CHANGED")
 def read_pin(name,role):
  path=root.joinpath(*name.split("/"));parent=pathlib.PureWindowsPath(path.anchor)
  for component in path.parts[1:-1]:
   parent=parent/component;acquire(parent,True,"directory")
  h,row=acquire(path,False,role);pin=manifest[name]
  need(row["bytes"]==pin["bytes"],"WRITER_PIN_SIZE")
  b=api.read(h,pin["bytes"]+1,tick)
  need(len(b)==pin["bytes"] and sha(b)==pin["sha256"],"WRITER_PIN_HASH")
  return h,b
 try:
  # Holding every ancestor denies replacement/delete throughout the transaction.
  acquire(pathlib.PureWindowsPath(root.anchor),True,"directory")
  _,template=read_pin("Configurations/unix-Makefile.tmpl","input")
  _,configure=read_pin("Configure","input")
  output,before=read_pin("Makefile","output")
  proposed,plan_report=plan(before);need(len(proposed)<=MAX,"WRITER_OUTPUT_BOUND")
  verify()
  report={"state":"DISABLED_WRITE_PLAN","inputSHA256":sha(before),"outputSHA256":sha(proposed),"bytes":len(proposed),"cTargets":plan_report["cTargets"],"productionEnabled":False,"fileWritten":False}
  if apply:
   changed=True;api.write(output,proposed,tick);verify(True)
   need(api.info(output)["bytes"]==len(proposed),"WRITER_OUTPUT_SIZE")
   actual=api.read(output,len(proposed)+1,tick)
   need(actual==proposed,"WRITER_READBACK")
   verify(True);report.update(state="FIXTURE_WRITE_VERIFIED",fileWritten=True)
 except BaseException as e:
  failure=e
 finally:
  cleanup=[]
  for h in reversed(held):
   try:
    if not api.close(h):cleanup.append("HANDLE_CLOSE_FAILED")
   except BaseException:cleanup.append("HANDLE_CLOSE_EXCEPTION")
  if cleanup:
   code=failure.code if isinstance(failure,Stop) else "WRITER_PRIMARY_OS_ERROR" if isinstance(failure,OSError) else "WRITER_FAILURE" if failure else "WRITER_CLEANUP_FAILED"
   raise Stop(code,cleanup) from None
 if failure:raise failure
 return report


import re

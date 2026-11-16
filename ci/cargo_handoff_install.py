"""Disabled job-local handoff module installer. Qualification only."""
import pathlib,ctypes
from cargo_configure_handoff import canonical,need,candidate_environment
from openssl_direct_output import WinAPI,key,sha
from cargo_handoff_native import DisabledGuardAdapter
from cargo_handoff_service import Companion
from perl_overlay import preserve_cargo_perl_paths
MODULE_SHA="919e59b8bc6a68481005fbbf9915f09b45856f9d914960934a6422205516fe46"
MODULE_BYTES=4975
MODULE_PROGRAM = r"""package Vibetram::ConfigureHandoffCandidate;
use strict;use warnings;use Cwd ();use Config ();use JSON::PP ();use Digest::SHA ();use Fcntl qw(O_RDWR O_NOFOLLOW SEEK_SET);use Time::HiRes ();
my ($armed,$request,$reply,$source,$nonce,$reply_header);
sub clock_now { return Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()); }
sub checked_open {
 my ($path)=@_;my @before=lstat($path);die "HANDOFF_CHANNEL" unless @before && -f _ && !-l _ && $before[7]==4096;
 sysopen(my $f,$path,O_RDWR|O_NOFOLLOW) or die "HANDOFF_CHANNEL_OPEN";binmode($f);
 my @opened=stat($f);die "HANDOFF_CHANNEL_CHANGED" unless @opened && join(":",@before[0,1,2,7]) eq join(":",@opened[0,1,2,7]);return $f;
}
sub at_write {
 my ($f,$offset,$data)=@_;die "HANDOFF_SEEK" unless defined(sysseek($f,$offset,SEEK_SET));
 my $n=syswrite($f,$data);die "HANDOFF_SHORT_WRITE" unless defined($n) && $n==length($data);
}
sub at_read {
 my ($f,$offset,$length)=@_;die "HANDOFF_SEEK" unless defined(sysseek($f,$offset,SEEK_SET));
 my $n=sysread($f,my $value,$length);die "HANDOFF_SHORT_READ" unless defined($n) && $n==$length;return $value;
}
sub publish {
 my ($row,$seq)=@_;my $body=JSON::PP->new->ascii->canonical->encode($row);die "HANDOFF_FRAME_BOUND" unless length($body)>0 && length($body)<=3968;
 my $header=sprintf("VH01%08x%08x%s0\n",$seq,length($body),Digest::SHA::sha256_hex($body));die "HANDOFF_HEADER" unless length($header)==86;
 at_write($request,84,"0");at_write($request,128,$body.(" "x(3968-length($body))));at_write($request,0,$header.(" "x42));at_write($request,84,"1");
}
sub await_reply {
 my ($seq,$deadline)=@_;
 while (clock_now()<$deadline) {
  my $a=at_read($reply,0,128);my $body=at_read($reply,128,3968);my $b=at_read($reply,0,128);
  if ($a eq $b && substr($a,84,1) eq "1") {
   die "HANDOFF_HEADER" unless substr($a,0,4) eq "VH01" && substr($a,4,16)=~/^[a-f0-9]{16}$/ && substr($a,20,64)=~/^[a-f0-9]{64}$/;
   my $got=hex(substr($a,4,8));my $size=hex(substr($a,12,8));die "HANDOFF_FRAME_BOUND" unless $size>0 && $size<=3968;
   my $value=substr($body,0,$size);die "HANDOFF_FRAME_HASH" unless Digest::SHA::sha256_hex($value) eq substr($a,20,64);
   if (!defined($reply_header) || $a ne $reply_header) {
    die "HANDOFF_SEQUENCE" unless $got==$seq;
    my $row=JSON::PP::decode_json($value);die "HANDOFF_NONCE" unless ref($row) eq "HASH" && ($row->{nonce}//"") eq $nonce && $row->{seq}==$seq;
    $reply_header=$a;return $row;
   }
  }
  select(undef,undef,undef,0.02);
 }
 die "HANDOFF_TIMEOUT";
}
sub winpath {
 my ($value)=@_;my $native=Cygwin::posix_to_win_path($value,1);$native=~s{/}{\\}g;return $native;
}
sub import {
 return unless $0=~m{(?:^|[/\\])Configure$};
 my $mode=$ENV{VIBETRAM_CONFIGURE_HANDOFF_MODE}//"";return if $mode eq "";
 die "HANDOFF_ACTIVATION_DISABLED" unless $mode eq "qualification";
 die "HANDOFF_BRIDGE_REQUIRED" unless ($ENV{VIBETRAM_OPENSSL_CARGO_BRIDGE}//"") eq "1";
 die "HANDOFF_INTEGER_WIDTH" unless $Config::Config{ivsize}==8;
 die "HANDOFF_TARGET" unless scalar(grep {$_ eq "linux-aarch64"} @ARGV)==1 && @ARGV<=128;
 my @prefix=grep {/^--prefix=/} @ARGV;die "HANDOFF_PREFIX" unless @prefix==1;
 my $root=$ENV{VIBETRAM_OPENSSL_WORK};$nonce=$ENV{VIBETRAM_CONFIGURE_HANDOFF_NONCE};
 die "HANDOFF_NONCE" unless defined($root) && defined($nonce) && $nonce=~/^[a-f0-9]{32}$/;
 $root=Cygwin::win_to_posix_path($root,1);$root=~s{/$}{};
 my $cwd=Cwd::getcwd();die "HANDOFF_CWD_SCOPE" unless index(lc($cwd),lc($root)."/")==0;
 my $in=$ENV{VIBETRAM_CONFIGURE_HANDOFF_REQUEST};my $out=$ENV{VIBETRAM_CONFIGURE_HANDOFF_REPLY};
 die "HANDOFF_CHANNEL_ENV" unless defined($in) && defined($out);
 $in=Cygwin::win_to_posix_path($in,1);$out=Cygwin::win_to_posix_path($out,1);
 die "HANDOFF_CHANNEL_SCOPE" unless lc($in) eq lc($root."/configure-handoff/request.bin") && lc($out) eq lc($root."/configure-handoff/reply.bin");
 $request=checked_open($in);$reply=checked_open($out);$source=winpath($cwd);
 my $pid=Cygwin::pid_to_winpid($$);die "HANDOFF_NATIVE_PID" unless defined($pid) && $pid>0;
 publish({phase=>"BEGIN",seq=>1,nonce=>$nonce,source=>$source,prefix=>winpath(substr($prefix[0],9)),target=>"linux-aarch64",nativePID=>$pid},1);
 my $ack=await_reply(1,clock_now()+120);die "HANDOFF_LEASE_NOT_READY" unless ($ack->{state}//"") eq "NATIVE_INPUT_LEASE_READY" && $ack->{parentPID}==$pid;
 $armed=1;
}
END {
 my $saved=$?;
 if ($armed) {
  my $ok=eval {
   die "HANDOFF_CWD_CHANGED" unless winpath(Cwd::getcwd()) eq $source;
   publish({phase=>"END",seq=>2,nonce=>$nonce,source=>$source,status=>$saved},2);
   my $ack=await_reply(2,clock_now()+120);
   die "HANDOFF_END_REJECTED" unless ($ack->{state}//"") eq ($saved==0?"COMMITTED":"ABORTED") && $ack->{status}==$saved && $ack->{heldInputsClosed};
   1;
  };
  if (!$ok) {print STDERR "VIBETRAM_CONFIGURE_HANDOFF_FAILED\n";$saved=90 if $saved==0;}
 }
 if (defined($request) && !close($request)) {$saved=90 if $saved==0;}
 if (defined($reply) && !close($reply)) {$saved=90 if $saved==0;}
 $?=$saved;
}
1;
""".encode("ascii")

BRIDGE_SHA="840d195ce9af0520e67c2f6f744011d836e57504f242905d7dd97317422f9fd6"
class ModuleAPI(WinAPI):
 def create(self,path):
  h=self.k.CreateFileW(str(path),0xC0000000,0,None,1,0x02200000,None)
  if h==ctypes.c_void_p(-1).value:raise ctypes.WinError(ctypes.get_last_error())
  return h
class ModuleLease:
 def __init__(self,work,source,env,api=None,sample=lambda:None):
  self.api=api or ModuleAPI();self.sample=sample;self.rows=[];self.handles=[];self.paths={};self.closed=False;new=None
  try:
   work=canonical(str(work));source=canonical(str(source));need(work.name=="ci-work" and source.name=="ConfigureHandoffCandidate.pm","MODULE_SCOPE")
   need(env.get("VIBETRAM_CONFIGURE_HANDOFF_MODE")=="qualification" and env.get("VIBETRAM_OPENSSL_CARGO_BRIDGE")=="1","MODULE_DISABLED")
   need(env.get("PERL5OPT")=="-MVibetram::ConfigurePaths" and env.get("VIBETRAM_OPENSSL_WORK")==str(work),"MODULE_ENVIRONMENT")
   need(preserve_cargo_perl_paths(env)==env,"MODULE_EXISTING_PERL_PATH_CONTRACT")
   target=work/"runtime-overlay/lib/Vibetram/ConfigureHandoffCandidate.pm";bridge=target.parent/"ConfigurePaths.pm"
   data=self.hold_file(source,MODULE_SHA,MODULE_BYTES)
   self.hold_file(bridge,BRIDGE_SHA,None)
   self.target=target;self.verify();self.sample();new=self.api.create(target);initial=key(self.api.info(new),False);need(self.api.info(new)["bytes"]==0,"MODULE_NEW_FILE")
   self.api.write(new,data,self.sample);need(key(self.api.info(new),False)==initial and self.api.info(new)["bytes"]==MODULE_BYTES and self.api.read(new,MODULE_BYTES+1,self.sample)==data,"MODULE_READBACK")
   closing=new;new=None;need(self.api.close(closing) is not False,"MODULE_OUTPUT_CLOSE")
   self.hold_file(target,MODULE_SHA,MODULE_BYTES);need(key(self.api.info(self.paths[str(target).lower()]),False)==initial,"MODULE_REOPEN_IDENTITY");self.verify()
  except BaseException as primary:
   if new is not None:
    try:need(self.api.close(new) is not False,"MODULE_OUTPUT_CLOSE")
    except BaseException:primary.add_note("MODULE_OUTPUT_CLOSE")
   try:self.close()
   except BaseException:primary.add_note("MODULE_FAILURE_CLOSE")
   raise
 def hold_file(self,path,digest,size):
  part=pathlib.PureWindowsPath(path.anchor);result=None
  for i,name in enumerate(path.parts):
   if i:part=part/name
   token=str(part).lower()
   if token in self.paths:continue
   directory=i<len(path.parts)-1;self.sample();h=self.api.open(part,"directory" if directory else "input");self.handles.append(h);self.paths[token]=h
   row=self.api.info(h);identity=key(row,directory);self.rows.append((h,identity,directory,row["bytes"]))
   if not directory:
    need(0<row["bytes"]<=16384 and (size is None or row["bytes"]==size),"MODULE_INPUT_SIZE")
    result=self.api.read(h,row["bytes"]+1,self.sample);need(len(result)==row["bytes"] and sha(result)==digest,"MODULE_INPUT_HASH")
  return result
 def verify(self):
  need(not self.closed,"MODULE_CLOSED")
  for h,identity,directory,size in self.rows:
   self.sample();row=self.api.info(h);need(key(row,directory)==identity and (directory or row["bytes"]==size),"MODULE_IDENTITY_CHANGED")
 def close(self):
  if self.closed:return
  self.closed=True;bad=False
  for h in reversed(self.handles):
   try:bad=self.api.close(h) is False or bad
   except BaseException:bad=True
  self.handles=[];need(not bad,"MODULE_CLOSE")
class LeasedService:
 def __init__(self,work,source,scripts,*,api=None,sample=lambda:None,service_factory=Companion):
  self.work=work;self.source=source;self.scripts=scripts;self.api=api;self.sample=sample;self.factory=service_factory;self.lease=None;self.service=None;self.finished=False
 def prepare(self,cwd,env):
  need(self.lease is None and not self.finished,"MODULE_REENTRY")
  self.lease=ModuleLease(self.work,self.source,env,self.api,self.sample)
  scripts=dict(self.scripts);scripts[str(self.lease.target)]=MODULE_SHA
  self.service=self.factory(self.work,env["VIBETRAM_PINNED_PERL_PATH"],"c0e2fb0e8be3962cdc7aa1391f104df6502191029ec15977a37623afb32c7b36",scripts,sample=self.sample)
  return self.service.prepare(cwd,env)
 def bind_owned_command(self,p):self.lease.verify();self.service.bind_owned_command(p)
 def sample_nonblocking(self):self.lease.verify();self.service.sample_nonblocking()
 def cancel_owned_job(self):
  if self.service is not None:self.service.cancel_owned_job()
 def finish_owned_job(self,success):
  need(not self.finished,"MODULE_FINISH_REPLAY");self.finished=True;primary=None;proof=None
  try:
   if self.service is None:proof={"activeMembers":0,"processTreeExitIndependentlyVerified":True,"handlesClosed":True,"completedCallbacks":0}
   else:proof=self.service.finish_owned_job(success)
  except BaseException as error:primary=error;raise
  finally:
   if self.lease is not None:
    try:self.lease.close()
    except BaseException:
     if primary is not None:primary.add_note("MODULE_FINAL_CLOSE")
     else:raise
  return dict(proof,moduleLeaseClosed=True)
def prepare_candidate(env,work,source,scripts,*,mode=None,api=None,sample=lambda:None,service_factory=Companion):
 prepared=candidate_environment(env,mode)
 if mode is None:return prepared,None
 need(prepared.get("VIBETRAM_PINNED_PERL_PATH"),"MODULE_PINNED_PERL_PATH")
 need(str(canonical(prepared["VIBETRAM_PINNED_PERL_PATH"]))==prepared.get("OPENSSL_SRC_PERL",prepared.get("PERL")),"MODULE_PERL_SELECTION")
 return prepared,DisabledGuardAdapter(LeasedService(work,source,scripts,api=api,sample=sample,service_factory=service_factory))

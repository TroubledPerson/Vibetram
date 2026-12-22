"""Branch-only, installed alternate-compiler fixture. No production qualification."""
import hashlib
import json
import os
import pathlib
import re
import shutil
from build_guard import Guard, clean_env, executable_snapshot, MIN_FREE, MAX_OUTPUT
from check_source import source_check
from msvc_env import required_inputs
from msvc_pins import read_pins
from msvc_probe import closed_compiler_outputs, natural_setup_exit, owned_image
from census_supervisor import OwnedProcess
from unittest.mock import patch
from branch_unsigned_entry import BRANCH

ROOT = pathlib.Path(__file__).resolve().parents[1]
MESSAGE = "Measure Vibetram alternate MSVC helper for 15 seconds [alternate-compiler-only-191]"
TOOLSET = "14.44.35207"
EXPECTED = {
    "cl.exe": "e87e78b3ef6580b75aebda843f8a22e874612d9f766344046551399f898eb226",
    "link.exe": "49a5df25c3182a22684375b1d62a025016deffccea247894fe5ca2c85610c6a6",
    "lib.exe": "69317eda3d44fd723b959c87d5a3b0617e3b7be70b02ff3f51ec45288ec559d2",
    "vctip.exe": "c344a9dba77c62d271abb0a982486cfc9ae26b1f96dda6f5ec02703ff55526e6",
}

def main():
    assert os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ.get("GITHUB_REPOSITORY") == "TroubledPerson/Vibetram"
    assert os.environ.get("GITHUB_EVENT_NAME") == "push" and os.environ.get("GITHUB_REF") == BRANCH
    event_path = pathlib.Path(os.environ["GITHUB_EVENT_PATH"])
    assert 0 < event_path.stat().st_size <= 1048576
    event = json.loads(event_path.read_text(encoding="utf-8"))
    commit = os.environ["GITHUB_SHA"]
    assert re.fullmatch("[0-9a-f]{40}", commit) and event.get("after") == commit
    assert event.get("ref") == BRANCH and event.get("deleted") is False
    assert (event.get("head_commit") or {}).get("message") == MESSAGE
    source_check(ROOT)
    tools = pathlib.Path(os.environ["ALT_MSVC_ROOT"])
    allowed = [pathlib.Path(os.environ[key]) / "Microsoft Visual Studio/2022/Enterprise/VC/Tools/MSVC" / TOOLSET
               for key in ("ProgramFiles", "ProgramFiles(x86)")]
    assert tools in allowed
    bin = tools / "bin/Hostx64/x64"
    identities = {name: executable_snapshot(bin / name) for name in EXPECTED}
    assert all(identities[name]["sha256"] == digest for name, digest in EXPECTED.items()), "ALT_COMPILER_PIN_MISMATCH"

    pins = read_pins()
    assert pins["toolset"] == "14.52.37025", "PRODUCTION_PIN_CHANGED"
    sdk = pathlib.Path(os.environ["ProgramFiles(x86)"]) / "Windows Kits/10"
    version = pins["sdkVersion"]
    assert version == "10.0.26100.0"
    sdk_inc = sdk / "Include" / version
    sdk_lib = sdk / "Lib" / version
    sdk_bin = sdk / "bin" / version / "x64"
    includes = [tools / "include", sdk_inc / "ucrt", sdk_inc / "shared", sdk_inc / "um"]
    libraries = [tools / "lib/x64", sdk_lib / "ucrt/x64", sdk_lib / "um/x64"]
    required = required_inputs(tools, sdk, version)
    assert all(p.is_dir() for p in [*includes, *libraries, sdk_bin]), "ALT_SDK_DIRECTORY_MISSING"
    assert all(p.is_file() for p in required), "ALT_SDK_INPUT_MISSING"
    rows = [{"relative": str(p.relative_to(tools if p.is_relative_to(tools) else sdk)),
             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in required]
    expected_sdk = {r["relative"].lower(): r["sha256"] for r in pins["libraryInputs"] if version in r["relative"]}
    actual_sdk = {r["relative"].lower(): r["sha256"] for r in rows if version in r["relative"]}
    assert expected_sdk == actual_sdk and len(actual_sdk) == 4, "ALT_SDK_PIN_MISMATCH"
    print("ALT_COMPILER_INPUTS " + json.dumps({"toolset": TOOLSET, "sdk": version,
          "tools": identities, "libraryInputs": rows, "existingSdkPinsMatched": True}), flush=True)

    work, out = ROOT / "msvc-probe-work", ROOT / "msvc-probe-output"
    assert not work.exists() and not out.exists()
    assert shutil.disk_usage(ROOT).free >= MIN_FREE + MAX_OUTPUT, "INSUFFICIENT_INITIAL_TRIAL_RESERVATION"
    work.mkdir()
    out.mkdir()
    for name in ("tmp", "home", "profile/AppData/Local", "profile/AppData/Roaming"):
        (work / name).mkdir(parents=True, exist_ok=True)
    env = clean_env(os.environ, work)
    system = pathlib.Path(env["SystemRoot"])
    env.update(PATH=os.pathsep.join(map(str, [bin, sdk_bin, system / "System32", system])),
               INCLUDE=os.pathsep.join(map(str, includes)), LIB=os.pathsep.join(map(str, libraries)),
               LIBPATH=os.pathsep.join(map(str, libraries)), VCToolsInstallDir=str(tools)+os.sep,
               VCToolsVersion=TOOLSET, WindowsSdkDir=str(sdk)+os.sep, WindowsSDKVersion=version+os.sep,
               VSCMD_ARG_HOST_ARCH="x64", VSCMD_ARG_TGT_ARCH="x64")
    assert pathlib.Path(shutil.which("link.exe", path=env["PATH"])) == bin / "link.exe"
    assert not any(k.startswith("VIBETRAM_") for k in env)
    guard = Guard(ROOT, work, out, env)
    source = work / "tiny-sdk.c"
    source.write_text("#include <windows.h>\nint main(void) { return GetCurrentProcessId() == 0; }\n", encoding="utf-8")
    report = {"state": "STARTED_ALTERNATE_C_ONLY", "toolset": TOOLSET, "sdk": version,
              "executedFixture": False, "productionPinsChanged": False, "guardChanged": False,
              "environment": "EXPLICIT_X64_SDK_PATHS_NO_VSDEVCMD"}
    args = [bin / "cl.exe", "/nologo", "/WX", "/W4", "/MT", str(source),
            "/Fo"+str(work/"tiny-sdk.obj"), "/Fe"+str(work/"tiny-sdk.exe")]
    observation = {"phase": "compiler", "state": "NOT_STARTED", "boundSeconds": 15}
    report["observation"] = observation

    class ObservedCompiler(OwnedProcess):
        def start(self, launch_args, cwd, launch_env, **kw):
            assert [str(x) for x in launch_args] == [str(x) for x in args], "ALT_OBSERVATION_EXACT_FIXTURE"
            assert pathlib.Path(cwd) == work and launch_env == env, "ALT_OBSERVATION_EXACT_ENV"
            return super().start(launch_args, cwd, launch_env, **kw)

        def finish(self, terminate=False, sampler=None, seconds=3):
            # Only observe the exact successful tiny C parent; cleanup stays unchanged.
            if not terminate and self.teardown is None and self.poll() == 0:
                natural_setup_exit(self, sampler, lambda job, row: owned_image(job, row, sampler),
                                   observation, 15, extended_compiler_only=True)
            return super().finish(terminate, sampler, seconds)

    try:
        assert all(executable_snapshot(bin/name) == identities[name] for name in EXPECTED)
        with patch("build_guard.OwnedProcess", ObservedCompiler):
            guard.run(args, cwd=work, env=env, capture=True, timeout=60)
        assert observation["state"] == "NATURAL_ZERO_ACTIVE_MEMBERS", "ALT_OBSERVATION_NATURAL_EXIT_REQUIRED"
        proof = guard.commands[-1]["ownedJobTeardown"]
        assert not proof["directJobTermination"], "ALT_COMPILER_NATURAL_EXIT_REQUIRED"
        outputs = closed_compiler_outputs(work, proof)
        source_check(ROOT)
        report.update(state="PASS_ALTERNATE_C_ONLY_NATURAL_EXIT", outputs=outputs,
                      ownedJobTeardown=proof)
    except BaseException as error:
        report.update(state="FAILED_CLOSED_ALTERNATE_C_ONLY", failureClass=type(error).__name__,
                      category=str(error)[:200])
        failure = work / "failure-summary.json"
        if failure.is_file():
            data = json.loads(failure.read_text(encoding="utf-8"))
            report.update(knownParentExitCode=data.get("knownParentExitCode"),
                          ownedFailureImages=data.get("ownedFailureImages"),
                          teardownDiagnostic=data.get("teardownDiagnostic"))
        raise
    finally:
        line = json.dumps(report, separators=(",", ":"))
        assert len(line.encode()) <= 65536
        (work / "alternate-compiler-report.json").write_text(line, encoding="utf-8")
        print("ALT_COMPILER_LIFECYCLE " + line, flush=True)

if __name__ == "__main__":
    main()

"""Check the built wheel and sdist against the git tree before they are published.

Usage: python .github/release/check_dist.py <dist-dir> <version>

Run it from the repository root, at the release tag. It fails when:
- dist/ holds anything other than the one wheel (py3-none-any) and the one sdist of <version>;
- the wheel holds a file outside lumoauth_fastmcp/ and its .dist-info, or a .pth, sitecustomize or
  usercustomize file (Python runs those at start-up, even if lumoauth_fastmcp is never imported);
- a file in lumoauth_fastmcp/ is not the file that git has at src/lumoauth_fastmcp/ for this
  commit, byte for byte;
- the sdist holds a file that git does not track, or a tracked file with other content
  (PKG-INFO is the one file that the build writes).

So nothing reaches PyPI that is not in the tagged source tree.
"""

import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

PACKAGE = "lumoauth_fastmcp"
SOURCE_ROOT = "src/"


def git_blob(path: str) -> bytes | None:
    result = subprocess.run(["git", "show", f"HEAD:{path}"], capture_output=True)
    return result.stdout if result.returncode == 0 else None


def main() -> int:
    dist, version = Path(sys.argv[1]), sys.argv[2]
    wheel_name = f"{PACKAGE}-{version}-py3-none-any.whl"
    sdist_name = f"{PACKAGE}-{version}.tar.gz"
    found = sorted(p.name for p in dist.iterdir())
    if found != sorted([wheel_name, sdist_name]):
        print(f"::error::{dist} should hold {wheel_name} and {sdist_name}, found: {found}")
        return 1

    problems: list[str] = []
    dist_info = f"{PACKAGE}-{version}.dist-info/"
    with zipfile.ZipFile(dist / wheel_name) as wheel:
        names = [n for n in wheel.namelist() if not n.endswith("/")]
        for name in names:
            leaf = name.rsplit("/", 1)[-1]
            if leaf.endswith(".pth") or leaf.startswith(("sitecustomize", "usercustomize")):
                problems.append(f"wheel: {name} runs at Python start-up")
            if name.startswith(dist_info):
                continue
            if not name.startswith(f"{PACKAGE}/"):
                problems.append(f"wheel: {name} is outside {PACKAGE}/")
                continue
            blob = git_blob(SOURCE_ROOT + name)
            if blob is None:
                problems.append(f"wheel: {name} is not tracked in git at {SOURCE_ROOT}{name}")
            elif blob != wheel.read(name):
                problems.append(f"wheel: {name} differs from {SOURCE_ROOT}{name} in git")
        package_files = sum(1 for n in names if n.startswith(f"{PACKAGE}/"))
        if package_files == 0:
            problems.append(f"wheel: no files under {PACKAGE}/")

    top = f"{PACKAGE}-{version}/"
    with tarfile.open(dist / sdist_name) as sdist:
        members = [m for m in sdist.getmembers() if not m.isdir()]
        for member in members:
            if not member.name.startswith(top):
                problems.append(f"sdist: {member.name} is outside {top}")
                continue
            path = member.name[len(top):]
            if path == "PKG-INFO":
                continue
            if not member.isfile():
                problems.append(f"sdist: {member.name} is not a regular file")
                continue
            blob = git_blob(path)
            if blob is None:
                problems.append(f"sdist: {path} is not tracked in git")
            elif blob != sdist.extractfile(member).read():
                problems.append(f"sdist: {path} differs from git")

    if problems:
        for problem in problems:
            print(f"::error::{problem}")
        return 1
    print(f"{wheel_name}: {package_files} files under {PACKAGE}/, each the same as in git")
    print(f"{sdist_name}: {len(members) - 1} files, each the same as in git, plus PKG-INFO")
    return 0


if __name__ == "__main__":
    sys.exit(main())

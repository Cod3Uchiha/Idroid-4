# SPDX-License-Identifier: GPL-3.0-or-later

"""Exercise the guards that keep the route duplicate out of the guest's reach.

The surrounding IPC/network/path services are stubs. This is not a firmware,
full guest exec, or Android lifecycle test; the production guard and action
bodies are extracted unchanged rather than reimplemented in the fixture.
"""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


def function(text, signature):
    start = text.index(signature)
    brace = text.index("{", start)
    end, depth = brace + 1, 1
    while depth:
        depth += (text[end] == "{") - (text[end] == "}")
        end += 1
    return text[start:end]


@unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux pidfds")
class NetPrivateFdTest(unittest.TestCase):
    def test_private_duplicate_is_out_of_reach(self):
        compiler = shutil.which("c++")
        if not compiler:
            self.skipTest("requires a host C++ compiler")
        gpu = (ROOT / "kernel/gpu.cpp").read_text()
        bsd = (ROOT / "kernel/bsd.cpp").read_text()
        info = (ROOT / "kernel/bsd_proc.cpp").read_text()
        proc = (ROOT / "kernel/proc.cpp").read_text()
        setup = gpu[gpu.index("    const int pfd = pidfd::open(peer.pid);"):]
        setup = setup[:setup.index("\n  }\n  ::close(fd);")]
        start = proc.index("  // File actions (")
        spawn = proc[start:proc.index("  if (wait_setup) {", start)]
        helpers = "\n".join(function(proc, "static int " + name + "(") for name in
                            ("resolve_spawn_fileports", "spawn_dup2", "spawn_fileport_dup2"))
        start = bsd.index("Sys bsd(Ctx& c,")
        front = bsd[start:bsd.index("  switch (n) {", start)]
        front = front.replace("Sys bsd(Ctx& c,", "Sys bsd_front(Ctx& c,", 1) + "  return Sys::ok();\n}\n"
        source = r'''
#include <cassert>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>
#include "kernel/lock.h"
#include "kernel/fileport.h"
#include "kernel/fsevents.h"
#include "kernel/pidfd.h"
#include "kernel/darwin.h"
#include "kernel/gen/trap_names.inc"
using namespace idroid::gen;
namespace idroid {
uint32_t g_log_mask = 0;
void logf(const char*, ...) {}
namespace gpu {
bool g_present = true;
std::string g_host = "@pidfd-fixture";
int g_host_pidfd = -1;
pid_t g_host_pid = -1;
''' + function(gpu, "bool is_host_pidfd(") + "\n" + function(gpu, "bool has_host(") + r'''
void adopt_peer(pid_t pid) { ucred peer{}; peer.pid = g_host_pid = pid;
''' + setup + r'''
}
}
namespace fileport { bool is_endpoint(int) { return false; } bool is_internal_fd(int) { return false; } }
namespace kevent { bool is_internal_fd(int) { return false; } void fd_gone(int) {} void fd_duplicated(int, int) {} }
namespace mig { enum class Kobj { kFileport }; }
namespace ipc { mig::Kobj kobject_of(uint32_t, uint64_t* key) { *key = 1; return mig::Kobj::kFileport; } }
namespace fileport { int copy(uint64_t, bool*, int) { return open("/dev/null", O_RDONLY | O_CLOEXEC); } }
namespace fsevents { void fd_received(int) {} }
namespace darwin { int err(int error) { return error; } }
namespace wifi { bool is_internal_fd(int) { return false; } }
namespace path {
constexpr size_t kMax = 4096;
int resolutions = 0;
int resolve(const char*, bool, char*) { ++resolutions; return -1; }
bool has_nofollow_prefix(const char*) { return false; }
int chdir(const char* p) { return ::chdir(p); }
const char* process_cwd() { return "."; }
}
namespace darwin { int open_flags_to_linux(int flags, const char*) { return flags; } }
namespace proc { namespace d = idroid::darwin; bool is_image_fd(int) { return false; } void set_cwd(const char*) {} }
namespace trap {
namespace d = idroid::darwin;
struct Ctx {};
struct Sys { int err; static Sys ok() { return {0}; } static Sys fail(int e) { return {e}; } };
bool is_open_receiver(int) { return false; }
bool net_is_internal_fd(int) { return false; }
int g_private_fd = -1;
static bool private_fd_named(int fd) { return fd >= 0 && fd == g_private_fd; }
bool (*net_route_is_private_fd)(int) = private_fd_named;
bool is_internal_exec_fd(int fd) {
  return proc::is_image_fd(fd) || fileport::is_internal_fd(fd) ||
         kevent::is_internal_fd(fd) || wifi::is_internal_fd(fd) || gpu::is_host_pidfd(fd) ||
         is_open_receiver(fd) || net_is_internal_fd(fd);
}
void net_fd_closed(int) {}
void net_route_fd_closed(int) {}
void net_fd_received(int) {}
void necp_duplicated(int, int) {}
void note_exec_pipe(int) {}
uint64_t exec_fd_gen(int) { return 0; }
void forget_exec_fd(int, uint64_t) {}
int spawn_open(const char*, int, unsigned) { std::abort(); }
Lock g_open_lock, g_pipe_exec_lock, fd_slots[256];
std::vector<int> g_pending_opens, g_pending_pipe_dups;
int g_collector_fd = -1;
''' + function(bsd, "struct FdWatch {") + ";\nFdWatch* fd_watches[std::size(fd_slots)];\n" + function(bsd, "FdWatch*& fd_watch_list(") + "\n" + function(bsd, "void fd_replaced(") + "\n" + function(bsd, "Lock& fd_slot(int fd) {") + "\ntemplate<class F>\n" + function(bsd, "int change_fd(") + "\n" + function(bsd, "int close_guest_slot(") + "\n" + function(bsd, "int replace_guest_slot(") + "\n" + function(bsd, "static bool takes_fd(") + "\n" + front + "\n" + function(info, "bool is_hidden_fd(") + r'''
}
namespace proc {
''' + helpers + r'''
void file_actions(uint64_t fa, bool setexec, unsigned flags) {
  // The fixture supplies valid copied actions; production validates these before fork.
  std::vector<uint8_t> fa_actions;
  if (fa) {
    const auto* bytes = reinterpret_cast<const uint8_t*>(fa);
    int count; std::memcpy(&count, bytes + 4, sizeof count);
    assert(count >= 0 && count <= 256);
    fa_actions.assign(bytes + 8, bytes + 8 + static_cast<size_t>(count) * 1040);
  }
  auto fail_setup = [](int error) { throw error; };
''' + spawn + r'''
}
}
}
using namespace idroid;
static bool check(bool good, const char* message) {
  if (!good) std::fprintf(stderr, "FAIL %s\n", message);
  return good;
}
static bool rejected(int result) { return result == -1 && errno == EBADF; }
static void action(int type, int fd, int destination, bool setexec = false) {
  alignas(8) unsigned char fa[1048]{};
  int one = 1;
  std::memcpy(fa + 4, &one, 4);
  std::memcpy(fa + 8, &type, 4);
  std::memcpy(fa + 12, &fd, 4);
  std::memcpy(fa + 16, &destination, 4);
  proc::file_actions(reinterpret_cast<uint64_t>(fa), setexec, 0);
}
struct Host {
  pid_t pid;
  int stop;
  ~Host() { ::close(stop); int status; while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {} }
};
int main() {
  alarm(15);
  rlimit limit{};
  assert(getrlimit(RLIMIT_NOFILE, &limit) == 0);
  const rlim_t want = limit.rlim_max < 4096 ? limit.rlim_max : 4096;
  if (limit.rlim_cur < want) {
    limit.rlim_cur = want;
    if (setrlimit(RLIMIT_NOFILE, &limit) < 0 && errno != EPERM && errno != EACCES) {
      std::perror("setrlimit capability probe");
      return 1;
    }
    assert(getrlimit(RLIMIT_NOFILE, &limit) == 0);
  }
  if (limit.rlim_cur <= static_cast<rlim_t>(fileport::kPrivate + 1)) {
    puts("SKIP route duplicate: descriptor limit leaves no room for a private duplicate");
    return 77;
  }
  // The duplicate is what bsd_if.cpp makes: the guest's socket, copied at kPrivate or above.
  int guest[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, guest) == 0);
  const int mine = fcntl(guest[0], F_DUPFD_CLOEXEC, fileport::kPrivate);
  assert(mine >= fileport::kPrivate);
  trap::g_private_fd = mine;
  struct stat before;
  assert(fstat(mine, &before) == 0);
  auto alive = [&] {
    struct stat now;
    return fstat(mine, &now) == 0 && now.st_dev == before.st_dev && now.st_ino == before.st_ino;
  };
  trap::Ctx context{};
  // Every call the guest can make that names the number: the trap entry must refuse it.
  for (int op : {B_close, B_close_nocancel, B_guarded_close_np, B_dup, B_dup2, B_dup3, B_fcntl,
                 B_fcntl_nocancel, B_ioctl, B_fileport_makeport}) {
    uint64_t args[8] = {static_cast<uint64_t>(mine), static_cast<uint64_t>(mine)};
    if (!check(trap::bsd_front(context, op, args).err == darwin::EBADF_,
               "trap entry refuses the private duplicate")) return 1;
    if (!check(alive(), "the duplicate survives a refused call")) return 1;
  }
  if (!check(rejected(trap::close_guest_slot(mine)) && alive(),
             "guest close cannot take the duplicate")) return 1;
  const int normal = open("/dev/null", O_RDWR | O_CLOEXEC);
  assert(normal >= 0);
  if (!check(rejected(trap::replace_guest_slot(normal, mine, 0)) && alive(),
             "a dup2 destination cannot take the duplicate")) return 1;
  if (!check(rejected(trap::replace_guest_slot(normal, mine, O_CLOEXEC)) && alive(),
             "a dup3 destination cannot take the duplicate")) return 1;
  if (!check(rejected(trap::replace_guest_slot(mine, normal, 0)) && alive(),
             "the duplicate cannot become a guest dup source")) return 1;
  // The spawn file actions reach replace_guest_slot without the trap entry: a PSFA_DUP2 onto the
  // duplicate must fail the same way, from the same guard.
  action(2, normal, mine);
  if (!check(alive(), "a spawn DUP2 cannot take the duplicate")) return 1;
  // An ordinary descriptor keeps ordinary behavior, or the guard is wider than the duplicate.
  const int ordinary = fcntl(normal, F_DUPFD_CLOEXEC, 50);
  assert(ordinary >= 0 && ordinary < fileport::kPrivate);
  uint64_t ordinary_args[8] = {static_cast<uint64_t>(ordinary)};
  if (!check(trap::bsd_front(context, B_close, ordinary_args).err == 0,
             "an ordinary descriptor still reaches the close body")) return 1;
  if (!check(trap::close_guest_slot(ordinary) == 0 && fcntl(ordinary, F_GETFD) == -1,
             "an ordinary descriptor still closes")) return 1;
  if (!check(alive(), "the duplicate is untouched by ordinary traffic")) return 1;
  const int high = fcntl(normal, F_DUPFD_CLOEXEC, fileport::kPrivate + 1);
  assert(high >= 0);
  if (!check(trap::replace_guest_slot(normal, high, 0) == high,
             "an unrelated high descriptor still takes a guest dup2")) return 1;
  action(2, normal, high);
  if (!check(fcntl(high, F_GETFD) == 0, "a spawn DUP2 still lands on an unrelated high descriptor"))
    return 1;
  if (!check(alive(), "the duplicate is untouched by a spawn DUP2 elsewhere")) return 1;
  if (!check(trap::close_guest_slot(high) == 0, "an unrelated high descriptor still closes")) return 1;
  if (!check(alive(), "the duplicate is untouched by other high descriptors")) return 1;
  puts("route duplicate: trap entry, close, dup2 and dup3 refuse it; ordinary descriptors unaffected");
  return 0;
}

'''
        with tempfile.TemporaryDirectory(prefix="idroid-host-pidfd-") as tmp:
            cpp, binary = Path(tmp) / "test.cpp", Path(tmp) / "test"
            cpp.write_text(source)
            build = subprocess.run([compiler, "-std=gnu++20", "-O2", "-pthread", "-Wall", "-Wextra",
                                    "-Werror", "-Wno-unused-parameter", "-Wno-unused-function", "-I", str(ROOT),
                                    str(cpp), "-o", str(binary)], capture_output=True, text=True, timeout=60)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=25)
            with self.subTest(capability="private route duplicate"):
                if run.returncode == 77:
                    self.assertIn("SKIP route duplicate:", run.stdout)
                    self.skipTest(run.stdout.strip())
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertIn("route duplicate: trap entry, close, dup2 and dup3 refuse it", run.stdout)


if __name__ == "__main__":
    unittest.main()

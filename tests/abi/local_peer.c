// SPDX-License-Identifier: GPL-3.0-or-later

// AF_UNIX SOL_LOCAL (level 0) peer identity socket options: LOCAL_PEERCRED (1),
// LOCAL_PEERPID (2), LOCAL_PEEREPID (3), and LOCAL_PEERTOKEN (6), plus getpeereid(3).
// Records return values, errnos, output lengths, and self-consistent identity relations
// on connected/unconnected SOCK_STREAM and SOCK_DGRAM sockets.
#include "abi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <mach/mach.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/ucred.h>
#include <sys/un.h>
#include <sys/wait.h>

static void rec_err(const char* key, int r) {
  REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);
}

static void rec_err_len(const char* key, int r, socklen_t len) {
  REC(key, "r=%d errno=%d len=%u", r, r < 0 ? errno : 0, (unsigned)len);
}

static int get_opt(int fd, int opt, void* val, socklen_t* len) {
  errno = 0;
  return getsockopt(fd, SOL_LOCAL, opt, val, len);
}

static int set_opt(int fd, int opt, const void* val, socklen_t len) {
  errno = 0;
  return setsockopt(fd, SOL_LOCAL, opt, val, len);
}

static int write_exact(int fd, const void* buf, size_t n) {
  size_t off = 0;
  while (off < n) {
    ssize_t w = write(fd, (const char*)buf + off, n - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return -1;
    off += (size_t)w;
  }
  return 0;
}

static int read_exact(int fd, void* buf, size_t n) {
  size_t off = 0;
  while (off < n) {
    ssize_t r = read(fd, (char*)buf + off, n - off);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return -1;
    off += (size_t)r;
  }
  return 0;
}

static void rec_xucred(const char* key, int fd, uid_t expect_uid, gid_t expect_egid,
                       const gid_t* expect_groups, int expect_ng) {
  unsigned char raw[sizeof(struct xucred)];
  memset(raw, 0xaa, sizeof raw);
  socklen_t len = sizeof raw;
  int r = get_opt(fd, LOCAL_PEERCRED, raw, &len);
  if (r != 0 || len != sizeof(struct xucred)) {
    rec_err_len(key, r, len);
    return;
  }
  struct xucred cr;
  memcpy(&cr, raw, sizeof cr);
  uint16_t pad = 0;
  memcpy(&pad, raw + 10, sizeof pad);
  if (cr.cr_ngroups < 0 || cr.cr_ngroups > NGROUPS) {
    REC(key, "r=%d len=%u ver=%u bad_ng=%d", r, (unsigned)len, cr.cr_version, (int)cr.cr_ngroups);
    return;
  }
  int trail_zero = 1;
  for (int i = cr.cr_ngroups; i < NGROUPS; ++i)
    if (cr.cr_groups[i] != 0) trail_zero = 0;
  int groups_match = (cr.cr_ngroups == expect_ng &&
                      memcmp(cr.cr_groups, expect_groups, (size_t)expect_ng * sizeof(gid_t)) == 0);
  REC(key, "r=%d len=%u ver=%u uid=%d egid=%d ng=%d groups=%d pad0=%d trail0=%d",
      r, (unsigned)len, cr.cr_version, cr.cr_uid == expect_uid,
      cr.cr_ngroups > 0 && cr.cr_groups[0] == expect_egid, cr.cr_ngroups == expect_ng,
      groups_match, pad == 0, trail_zero);
}

int main(void) {
  if (geteuid() == 0 && (setgid(501) != 0 || setuid(501) != 0)) return 1;

  audit_token_t self_tok;
  memset(&self_tok, 0, sizeof self_tok);
  mach_msg_type_number_t tok_cnt = TASK_AUDIT_TOKEN_COUNT;
  if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self_tok, &tok_cnt) != 0)
    return 2;

  gid_t self_groups[64];
  int ng = getgroups(64, self_groups);
  if (ng < 1) return 3;
  int expect_ng = ng > NGROUPS ? NGROUPS : ng;

  int sp[2] = {-1, -1};
  int dp[2] = {-1, -1};
  int unconn_s = socket(AF_UNIX, SOCK_STREAM, 0);
  int unconn_d = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0 ||
      socketpair(AF_UNIX, SOCK_DGRAM, 0, dp) != 0 ||
      unconn_s < 0 || unconn_d < 0)
    return 4;

  // 1. Connected SOCK_STREAM (socketpair).
  {
    rec_xucred("stream cred", sp[0], geteuid(), getegid(), self_groups, expect_ng);

    pid_t pid = -1;
    socklen_t len = sizeof pid;
    int r = get_opt(sp[0], LOCAL_PEERPID, &pid, &len);
    REC("stream pid", "r=%d len=%u match=%d", r, (unsigned)len, pid == getpid());

    pid = -1;
    len = sizeof pid;
    r = get_opt(sp[0], LOCAL_PEEREPID, &pid, &len);
    REC("stream epid", "r=%d len=%u match=%d", r, (unsigned)len, pid == getpid());

    audit_token_t tok;
    memset(&tok, 0xaa, sizeof tok);
    len = sizeof tok;
    r = get_opt(sp[0], LOCAL_PEERTOKEN, &tok, &len);
    REC("stream token", "r=%d len=%u match=%d", r, (unsigned)len,
        memcmp(&tok, &self_tok, sizeof tok) == 0);

    uid_t peuid = (uid_t)-1;
    gid_t pegid = (gid_t)-1;
    errno = 0;
    r = getpeereid(sp[0], &peuid, &pegid);
    REC("stream getpeereid", "r=%d errno=%d uid=%d gid=%d",
        r, r < 0 ? errno : 0, peuid == geteuid(), pegid == getegid());
  }

  // 2. Connected SOCK_DGRAM (socketpair).
  {
    struct xucred cr;
    socklen_t len = sizeof cr;
    int r = get_opt(dp[0], LOCAL_PEERCRED, &cr, &len);
    rec_err_len("dgram pair cred", r, len);

    pid_t pid = -1;
    len = sizeof pid;
    r = get_opt(dp[0], LOCAL_PEERPID, &pid, &len);
    REC("dgram pair pid", "r=%d len=%u match=%d", r, (unsigned)len, pid == getpid());

    pid = -1;
    len = sizeof pid;
    r = get_opt(dp[0], LOCAL_PEEREPID, &pid, &len);
    REC("dgram pair epid", "r=%d len=%u match=%d", r, (unsigned)len, pid == getpid());

    audit_token_t tok;
    memset(&tok, 0xaa, sizeof tok);
    len = sizeof tok;
    r = get_opt(dp[0], LOCAL_PEERTOKEN, &tok, &len);
    REC("dgram pair token", "r=%d len=%u match=%d", r, (unsigned)len,
        memcmp(&tok, &self_tok, sizeof tok) == 0);

    uid_t peuid = (uid_t)-1;
    gid_t pegid = (gid_t)-1;
    errno = 0;
    r = getpeereid(dp[0], &peuid, &pegid);
    rec_err("dgram pair getpeereid", r);
  }

  // 3. Unconnected SOCK_STREAM and SOCK_DGRAM.
  {
    unsigned char buf[128];
    socklen_t len = sizeof(struct xucred);
    rec_err_len("unconn stream cred", get_opt(unconn_s, LOCAL_PEERCRED, buf, &len), len);
    len = sizeof(pid_t);
    rec_err_len("unconn stream pid", get_opt(unconn_s, LOCAL_PEERPID, buf, &len), len);
    len = sizeof(pid_t);
    rec_err_len("unconn stream epid", get_opt(unconn_s, LOCAL_PEEREPID, buf, &len), len);
    len = sizeof(audit_token_t);
    rec_err_len("unconn stream token", get_opt(unconn_s, LOCAL_PEERTOKEN, buf, &len), len);
    uid_t u = 0;
    gid_t g = 0;
    errno = 0;
    rec_err("unconn stream getpeereid", getpeereid(unconn_s, &u, &g));

    len = sizeof(struct xucred);
    rec_err_len("unconn dgram cred", get_opt(unconn_d, LOCAL_PEERCRED, buf, &len), len);
    len = sizeof(pid_t);
    rec_err_len("unconn dgram pid", get_opt(unconn_d, LOCAL_PEERPID, buf, &len), len);
    len = sizeof(pid_t);
    rec_err_len("unconn dgram epid", get_opt(unconn_d, LOCAL_PEEREPID, buf, &len), len);
    len = sizeof(audit_token_t);
    rec_err_len("unconn dgram token", get_opt(unconn_d, LOCAL_PEERTOKEN, buf, &len), len);
    errno = 0;
    rec_err("unconn dgram getpeereid", getpeereid(unconn_d, &u, &g));
  }

  // 4. Buffer sizing, truncation, NULL pointers, and setsockopt on all four options.
  {
    const struct {
      int opt;
      const char* name;
      socklen_t sz;
    } cases[] = {
        {LOCAL_PEERCRED, "cred", sizeof(struct xucred)},
        {LOCAL_PEERPID, "pid", sizeof(pid_t)},
        {LOCAL_PEEREPID, "epid", sizeof(pid_t)},
        {LOCAL_PEERTOKEN, "token", sizeof(audit_token_t)},
    };
    unsigned char buf[128];
    char key[64];
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
      int opt = cases[i].opt;
      socklen_t sz = cases[i].sz;
      const char* nm = cases[i].name;
      socklen_t len;

      len = sz + 16;
      snprintf(key, sizeof key, "%s larger", nm);
      rec_err_len(key, get_opt(sp[0], opt, buf, &len), len);

      len = sz - 1;
      snprintf(key, sizeof key, "%s smaller", nm);
      rec_err_len(key, get_opt(sp[0], opt, buf, &len), len);

      len = 0;
      snprintf(key, sizeof key, "%s zero", nm);
      rec_err_len(key, get_opt(sp[0], opt, buf, &len), len);

      len = (socklen_t)-1;
      snprintf(key, sizeof key, "%s neg len", nm);
      rec_err_len(key, get_opt(sp[0], opt, buf, &len), len);

      len = sz;
      snprintf(key, sizeof key, "%s null val", nm);
      rec_err_len(key, get_opt(sp[0], opt, NULL, &len), len);

      snprintf(key, sizeof key, "%s null len", nm);
      rec_err(key, get_opt(sp[0], opt, buf, NULL));

      snprintf(key, sizeof key, "%s null both conn", nm);
      rec_err(key, get_opt(sp[0], opt, NULL, NULL));

      snprintf(key, sizeof key, "%s null both unconn", nm);
      rec_err(key, get_opt(unconn_s, opt, NULL, NULL));

      snprintf(key, sizeof key, "%s set conn", nm);
      rec_err(key, set_opt(sp[0], opt, buf, sz));

      snprintf(key, sizeof key, "%s set unconn", nm);
      rec_err(key, set_opt(unconn_s, opt, buf, sz));

      snprintf(key, sizeof key, "%s set null", nm);
      rec_err(key, set_opt(sp[0], opt, NULL, 0));

      snprintf(key, sizeof key, "%s set null nonzero", nm);
      rec_err(key, set_opt(sp[0], opt, NULL, sz));
    }
  }

  // 5. Fault handling and error precedence on PROT_READ / PROT_NONE pages.
  {
    size_t pg = (size_t)getpagesize();
    void* ro = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    void* na = mmap(NULL, pg, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (ro == MAP_FAILED || na == MAP_FAILED) return 5;
    socklen_t seed = sizeof(struct xucred);
    memcpy(ro, &seed, sizeof seed);
    if (mprotect(ro, pg, PROT_READ) != 0) return 6;

    unsigned char buf[128];
    socklen_t len = sizeof(struct xucred);
    rec_err_len("cred conn val ro", get_opt(sp[0], LOCAL_PEERCRED, ro, &len), len);
    rec_err("cred conn len ro", get_opt(sp[0], LOCAL_PEERCRED, buf, (socklen_t*)ro));
    rec_err("cred conn len na", get_opt(sp[0], LOCAL_PEERCRED, buf, (socklen_t*)na));
    rec_err("cred conn val null len ro", get_opt(sp[0], LOCAL_PEERCRED, NULL, (socklen_t*)ro));

    len = sizeof(struct xucred);
    rec_err_len("cred unconn val ro", get_opt(unconn_s, LOCAL_PEERCRED, ro, &len), len);
    rec_err("cred unconn len ro", get_opt(unconn_s, LOCAL_PEERCRED, buf, (socklen_t*)ro));
    rec_err("cred unconn len na", get_opt(unconn_s, LOCAL_PEERCRED, buf, (socklen_t*)na));

    rec_err("cred dgram len null", get_opt(unconn_d, LOCAL_PEERCRED, buf, NULL));
    rec_err("cred dgram null both", get_opt(unconn_d, LOCAL_PEERCRED, NULL, NULL));
    len = sizeof(struct xucred);
    rec_err_len("cred dgram val ro", get_opt(unconn_d, LOCAL_PEERCRED, ro, &len), len);
    rec_err("cred dgram len ro", get_opt(unconn_d, LOCAL_PEERCRED, buf, (socklen_t*)ro));
    rec_err("cred dgram len na", get_opt(unconn_d, LOCAL_PEERCRED, buf, (socklen_t*)na));

    munmap(ro, pg);
    munmap(na, pg);
  }

  // 6. Peer socket close on connected socketpairs (peer process still alive).
  {
    close(sp[1]);
    sp[1] = -1;
    rec_xucred("stream peer close cred", sp[0], geteuid(), getegid(), self_groups, expect_ng);
    uid_t u = (uid_t)-1;
    gid_t g = (gid_t)-1;
    errno = 0;
    int r = getpeereid(sp[0], &u, &g);
    REC("stream peer close getpeereid", "r=%d errno=%d uid=%d gid=%d",
        r, r < 0 ? errno : 0, u == geteuid(), g == getegid());
    pid_t pid = -1;
    socklen_t len = sizeof pid;
    rec_err_len("stream peer close pid", get_opt(sp[0], LOCAL_PEERPID, &pid, &len), len);
    len = sizeof pid;
    rec_err_len("stream peer close epid", get_opt(sp[0], LOCAL_PEEREPID, &pid, &len), len);
    audit_token_t tok;
    len = sizeof tok;
    rec_err_len("stream peer close token", get_opt(sp[0], LOCAL_PEERTOKEN, &tok, &len), len);

    // Local shutdown(SHUT_RDWR) and peer shutdown(SHUT_RDWR) keep unp_conn valid until close().
    int sp_loc[2] = {-1, -1}, sp_peer[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp_loc) != 0 ||
        socketpair(AF_UNIX, SOCK_STREAM, 0, sp_peer) != 0)
      return 26;
    if (shutdown(sp_loc[0], SHUT_RDWR) != 0 || shutdown(sp_peer[1], SHUT_RDWR) != 0) return 27;
    len = sizeof pid;
    r = get_opt(sp_loc[0], LOCAL_PEERPID, &pid, &len);
    REC("stream local shut_rdwr pid", "r=%d len=%u match=%d", r, (unsigned)len, pid == getpid());
    close(sp_loc[1]);
    len = sizeof pid;
    rec_err_len("stream local shut_rdwr peer close pid",
                get_opt(sp_loc[0], LOCAL_PEERPID, &pid, &len), len);
    rec_xucred("stream local shut_rdwr peer close cred", sp_loc[0], geteuid(), getegid(),
               self_groups, expect_ng);
    close(sp_loc[0]);

    len = sizeof pid;
    r = get_opt(sp_peer[0], LOCAL_PEERPID, &pid, &len);
    REC("stream peer shut_rdwr pid", "r=%d len=%u match=%d", r, (unsigned)len, pid == getpid());
    close(sp_peer[1]);
    len = sizeof pid;
    rec_err_len("stream peer shut_rdwr close pid",
                get_opt(sp_peer[0], LOCAL_PEERPID, &pid, &len), len);
    rec_xucred("stream peer shut_rdwr close cred", sp_peer[0], geteuid(), getegid(),
               self_groups, expect_ng);
    close(sp_peer[0]);

    close(dp[1]);
    dp[1] = -1;
    struct xucred dcr;
    len = sizeof dcr;
    rec_err_len("dgram pair close cred", get_opt(dp[0], LOCAL_PEERCRED, &dcr, &len), len);
    len = sizeof pid;
    rec_err_len("dgram pair close pid", get_opt(dp[0], LOCAL_PEERPID, &pid, &len), len);
    len = sizeof pid;
    rec_err_len("dgram pair close epid", get_opt(dp[0], LOCAL_PEEREPID, &pid, &len), len);
    len = sizeof tok;
    rec_err_len("dgram pair close token", get_opt(dp[0], LOCAL_PEERTOKEN, &tok, &len), len);
  }

  // 7. Listening stream socket, unreaped/reaped peer exit, and accept-after-reap.
  {
    char spath[96];
    snprintf(spath, sizeof spath, "/tmp/abi_lp_s_%d.sock", (int)getpid());
    unlink(spath);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) return 7;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof sun);
    sun.sun_family = AF_UNIX;
    strlcpy(sun.sun_path, spath, sizeof sun.sun_path);
    if (bind(srv, (struct sockaddr*)&sun, sizeof sun) != 0 || listen(srv, 4) != 0) {
      close(srv);
      unlink(spath);
      return 8;
    }

    unsigned char buf[128];
    socklen_t len = sizeof(struct xucred);
    rec_err_len("listen cred", get_opt(srv, LOCAL_PEERCRED, buf, &len), len);
    len = sizeof(pid_t);
    rec_err_len("listen pid", get_opt(srv, LOCAL_PEERPID, buf, &len), len);
    len = sizeof(pid_t);
    rec_err_len("listen epid", get_opt(srv, LOCAL_PEEREPID, buf, &len), len);
    len = sizeof(audit_token_t);
    rec_err_len("listen token", get_opt(srv, LOCAL_PEERTOKEN, buf, &len), len);
    uid_t lu = 0;
    gid_t lg = 0;
    errno = 0;
    rec_err("listen getpeereid", getpeereid(srv, &lu, &lg));

    // Child connects, stays alive for live check, then exits (observed unreaped, then reaped).
    int p2c[2] = {-1, -1}, c2p[2] = {-1, -1};
    if (pipe(p2c) != 0 || pipe(c2p) != 0) return 9;
    pid_t child = fork();
    if (child < 0) return 10;
    if (child == 0) {
      close(srv);
      close(p2c[1]);
      close(c2p[0]);
      int c = socket(AF_UNIX, SOCK_STREAM, 0);
      if (c < 0 || connect(c, (struct sockaddr*)&sun, sizeof sun) != 0) _exit(2);
      char go = '1';
      if (write_exact(c2p[1], &go, 1) != 0) _exit(3);
      if (read_exact(p2c[0], &go, 1) != 0) _exit(4);
      close(c);
      _exit(0);
    }
    close(p2c[0]);
    close(c2p[1]);
    int acc = accept(srv, NULL, NULL);
    if (acc < 0) return 11;
    char ch = 0;
    if (read_exact(c2p[0], &ch, 1) != 0) return 12;

    pid_t ppid = -1;
    len = sizeof ppid;
    int r = get_opt(acc, LOCAL_PEERPID, &ppid, &len);
    REC("child live pid", "r=%d len=%u match=%d", r, (unsigned)len, ppid == child);

    // Tell child to close & exit; observe exit BEFORE reaping with waitid(WNOWAIT).
    if (write_exact(p2c[1], "x", 1) != 0) return 13;
    siginfo_t si;
    memset(&si, 0, sizeof si);
    while (waitid(P_PID, (id_t)child, &si, WEXITED | WNOWAIT) < 0 && errno == EINTR) {}

    rec_xucred("child unreaped cred", acc, geteuid(), getegid(), self_groups, expect_ng);
    len = sizeof ppid;
    rec_err_len("child unreaped pid", get_opt(acc, LOCAL_PEERPID, &ppid, &len), len);
    len = sizeof ppid;
    rec_err_len("child unreaped epid", get_opt(acc, LOCAL_PEEREPID, &ppid, &len), len);
    audit_token_t tok;
    len = sizeof tok;
    rec_err_len("child unreaped token", get_opt(acc, LOCAL_PEERTOKEN, &tok, &len), len);

    int st = 0;
    while (waitpid(child, &st, 0) < 0 && errno == EINTR) {}

    rec_xucred("child reaped cred", acc, geteuid(), getegid(), self_groups, expect_ng);
    len = sizeof ppid;
    rec_err_len("child reaped pid", get_opt(acc, LOCAL_PEERPID, &ppid, &len), len);
    len = sizeof ppid;
    rec_err_len("child reaped epid", get_opt(acc, LOCAL_PEEREPID, &ppid, &len), len);
    len = sizeof tok;
    rec_err_len("child reaped token", get_opt(acc, LOCAL_PEERTOKEN, &tok, &len), len);

    close(acc);
    close(p2c[1]);
    close(c2p[0]);

    // connect -> shutdown(SHUT_RDWR) -> accept -> query -> close.
    {
      int sc = socket(AF_UNIX, SOCK_STREAM, 0);
      if (sc < 0 || connect(sc, (struct sockaddr*)&sun, sizeof sun) != 0) return 26;
      if (shutdown(sc, SHUT_RDWR) != 0) return 27;
      int sa = accept(srv, NULL, NULL);
      if (sa < 0) return 29;
      ppid = -1;
      len = sizeof ppid;
      r = get_opt(sa, LOCAL_PEERPID, &ppid, &len);
      REC("stream shut before accept pid", "r=%d len=%u match=%d", r, (unsigned)len,
          ppid == getpid());
      close(sc);
      len = sizeof ppid;
      rec_err_len("stream shut before accept close pid", get_opt(sa, LOCAL_PEERPID, &ppid, &len),
                  len);
      rec_xucred("stream shut before accept close cred", sa, geteuid(), getegid(), self_groups,
                 expect_ng);
      close(sa);
    }

    // Child connects, closes, exits, and is reaped BEFORE server calls accept().
    pid_t child2 = fork();
    if (child2 < 0) return 14;
    if (child2 == 0) {
      close(srv);
      int c = socket(AF_UNIX, SOCK_STREAM, 0);
      if (c < 0 || connect(c, (struct sockaddr*)&sun, sizeof sun) != 0) _exit(2);
      close(c);
      _exit(0);
    }
    while (waitpid(child2, &st, 0) < 0 && errno == EINTR) {}
    int acc2 = accept(srv, NULL, NULL);
    if (acc2 < 0) return 15;
    rec_xucred("accept after reap cred", acc2, geteuid(), getegid(), self_groups, expect_ng);
    len = sizeof ppid;
    rec_err_len("accept after reap pid", get_opt(acc2, LOCAL_PEERPID, &ppid, &len), len);
    len = sizeof ppid;
    rec_err_len("accept after reap epid", get_opt(acc2, LOCAL_PEEREPID, &ppid, &len), len);
    len = sizeof tok;
    rec_err_len("accept after reap token", get_opt(acc2, LOCAL_PEERTOKEN, &tok, &len), len);
    close(acc2);
    close(srv);
    unlink(spath);
  }

  // 8. Connected pathname SOCK_DGRAM (bind + connect, reconnect, disconnect, server close/exit).
  {
    char dpath1[96], dpath2[96];
    snprintf(dpath1, sizeof dpath1, "/tmp/abi_lp_d1_%d.sock", (int)getpid());
    snprintf(dpath2, sizeof dpath2, "/tmp/abi_lp_d2_%d.sock", (int)getpid());
    unlink(dpath1);
    unlink(dpath2);

    int p2c[2] = {-1, -1}, c2p[2] = {-1, -1};
    if (pipe(p2c) != 0 || pipe(c2p) != 0) return 16;
    pid_t dsrv = fork();
    if (dsrv < 0) return 17;
    if (dsrv == 0) {
      close(p2c[1]);
      close(c2p[0]);
      int ds = socket(AF_UNIX, SOCK_DGRAM, 0);
      struct sockaddr_un dsun;
      memset(&dsun, 0, sizeof dsun);
      dsun.sun_family = AF_UNIX;
      strlcpy(dsun.sun_path, dpath1, sizeof dsun.sun_path);
      if (ds < 0 || bind(ds, (struct sockaddr*)&dsun, sizeof dsun) != 0) _exit(2);
      audit_token_t child_tok;
      memset(&child_tok, 0, sizeof child_tok);
      mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
      if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&child_tok, &cnt) != 0)
        _exit(3);
      if (write_exact(c2p[1], &child_tok, sizeof child_tok) != 0) _exit(4);
      char cmd = 0;
      if (read_exact(p2c[0], &cmd, 1) != 0) _exit(5);
      close(ds);
      if (write_exact(c2p[1], "c", 1) != 0) _exit(6);
      if (read_exact(p2c[0], &cmd, 1) != 0) _exit(7);
      _exit(0);
    }
    close(p2c[0]);
    close(c2p[1]);
    audit_token_t dsrv_tok;
    if (read_exact(c2p[0], &dsrv_tok, sizeof dsrv_tok) != 0) return 18;

    int ds2 = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct sockaddr_un dsun1, dsun2;
    memset(&dsun1, 0, sizeof dsun1);
    memset(&dsun2, 0, sizeof dsun2);
    dsun1.sun_family = AF_UNIX;
    dsun2.sun_family = AF_UNIX;
    strlcpy(dsun1.sun_path, dpath1, sizeof dsun1.sun_path);
    strlcpy(dsun2.sun_path, dpath2, sizeof dsun2.sun_path);
    if (ds2 < 0 || bind(ds2, (struct sockaddr*)&dsun2, sizeof dsun2) != 0) return 19;

    int dc = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (dc < 0 || connect(dc, (struct sockaddr*)&dsun1, sizeof dsun1) != 0) return 20;

    struct xucred cr;
    socklen_t len = sizeof cr;
    rec_err_len("dgram path cred", get_opt(dc, LOCAL_PEERCRED, &cr, &len), len);
    uid_t u = 0;
    gid_t g = 0;
    errno = 0;
    rec_err("dgram path getpeereid", getpeereid(dc, &u, &g));

    pid_t pid = -1;
    len = sizeof pid;
    int r = get_opt(dc, LOCAL_PEERPID, &pid, &len);
    REC("dgram path pid", "r=%d len=%u match=%d", r, (unsigned)len, pid == dsrv);
    pid = -1;
    len = sizeof pid;
    r = get_opt(dc, LOCAL_PEEREPID, &pid, &len);
    REC("dgram path epid", "r=%d len=%u match=%d", r, (unsigned)len, pid == dsrv);
    audit_token_t tok;
    memset(&tok, 0xaa, sizeof tok);
    len = sizeof tok;
    r = get_opt(dc, LOCAL_PEERTOKEN, &tok, &len);
    REC("dgram path token", "r=%d len=%u match=%d", r, (unsigned)len,
        memcmp(&tok, &dsrv_tok, sizeof tok) == 0);

    // Reconnect to self-bound dgram socket.
    if (connect(dc, (struct sockaddr*)&dsun2, sizeof dsun2) != 0) return 21;
    pid = -1;
    len = sizeof pid;
    r = get_opt(dc, LOCAL_PEERPID, &pid, &len);
    REC("dgram path reconn pid", "r=%d len=%u match=%d", r, (unsigned)len, pid == getpid());
    memset(&tok, 0xaa, sizeof tok);
    len = sizeof tok;
    r = get_opt(dc, LOCAL_PEERTOKEN, &tok, &len);
    REC("dgram path reconn token", "r=%d len=%u match=%d", r, (unsigned)len,
        memcmp(&tok, &self_tok, sizeof tok) == 0);

    // connect(len=1) fails with EINVAL without disconnecting; connect(AF_INET) fails with
    // EAFNOSUPPORT and disconnects (XNU unp_connect calls unp_disconnect after addrlen >= 2).
    {
      struct sockaddr short_sa;
      memset(&short_sa, 0, sizeof short_sa);
      errno = 0;
      rec_err("dgram path connect len1", connect(dc, &short_sa, 1));
      pid = -1;
      len = sizeof pid;
      r = get_opt(dc, LOCAL_PEERPID, &pid, &len);
      REC("dgram path after len1 pid", "r=%d len=%u match=%d", r, (unsigned)len, pid == getpid());

      struct sockaddr_in sin;
      memset(&sin, 0, sizeof sin);
      sin.sin_len = sizeof sin;
      sin.sin_family = AF_INET;
      sin.sin_port = htons(12345);
      sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      errno = 0;
      rec_err("dgram path connect inet", connect(dc, (struct sockaddr*)&sin, sizeof sin));
      len = sizeof pid;
      rec_err_len("dgram path after inet pid", get_opt(dc, LOCAL_PEERPID, &pid, &len), len);
    }

    // Reconnect to self, then disconnect via AF_UNSPEC.
    if (connect(dc, (struct sockaddr*)&dsun2, sizeof dsun2) != 0) return 28;
    struct sockaddr unspec;
    memset(&unspec, 0, sizeof unspec);
    unspec.sa_len = sizeof unspec;
    unspec.sa_family = AF_UNSPEC;
    errno = 0;
    rec_err("dgram path disconnect", connect(dc, &unspec, sizeof unspec));
    len = sizeof pid;
    rec_err_len("dgram path disconn pid", get_opt(dc, LOCAL_PEERPID, &pid, &len), len);
    len = sizeof pid;
    rec_err_len("dgram path disconn epid", get_opt(dc, LOCAL_PEEREPID, &pid, &len), len);
    len = sizeof tok;
    rec_err_len("dgram path disconn token", get_opt(dc, LOCAL_PEERTOKEN, &tok, &len), len);

    // Reconnect to dsrv, then dsrv closes its bound socket while still alive.
    if (connect(dc, (struct sockaddr*)&dsun1, sizeof dsun1) != 0) return 22;
    if (write_exact(p2c[1], "x", 1) != 0) return 23;
    char ack = 0;
    if (read_exact(c2p[0], &ack, 1) != 0) return 24;
    len = sizeof pid;
    rec_err_len("dgram path srv close pid", get_opt(dc, LOCAL_PEERPID, &pid, &len), len);
    len = sizeof pid;
    rec_err_len("dgram path srv close epid", get_opt(dc, LOCAL_PEEREPID, &pid, &len), len);
    len = sizeof tok;
    rec_err_len("dgram path srv close token", get_opt(dc, LOCAL_PEERTOKEN, &tok, &len), len);

    // Let dsrv exit (observe unreaped, then reap).
    if (write_exact(p2c[1], "x", 1) != 0) return 25;
    siginfo_t si;
    memset(&si, 0, sizeof si);
    while (waitid(P_PID, (id_t)dsrv, &si, WEXITED | WNOWAIT) < 0 && errno == EINTR) {}
    len = sizeof pid;
    rec_err_len("dgram path unreaped pid", get_opt(dc, LOCAL_PEERPID, &pid, &len), len);
    int st = 0;
    while (waitpid(dsrv, &st, 0) < 0 && errno == EINTR) {}

    close(dc);
    close(ds2);
    close(p2c[1]);
    close(c2p[0]);
    unlink(dpath1);
    unlink(dpath2);
  }

  // 9. Pathname SOCK_DGRAM server exits without explicitly closing its bound descriptor.
  {
    char dpath3[96];
    snprintf(dpath3, sizeof dpath3, "/tmp/abi_lp_d3_%d.sock", (int)getpid());
    unlink(dpath3);
    int p2c[2] = {-1, -1}, c2p[2] = {-1, -1};
    if (pipe(p2c) != 0 || pipe(c2p) != 0) return 30;
    pid_t dsrv = fork();
    if (dsrv < 0) return 31;
    if (dsrv == 0) {
      close(p2c[1]);
      close(c2p[0]);
      int ds = socket(AF_UNIX, SOCK_DGRAM, 0);
      struct sockaddr_un dsun;
      memset(&dsun, 0, sizeof dsun);
      dsun.sun_family = AF_UNIX;
      strlcpy(dsun.sun_path, dpath3, sizeof dsun.sun_path);
      if (ds < 0 || bind(ds, (struct sockaddr*)&dsun, sizeof dsun) != 0) _exit(2);
      if (write_exact(c2p[1], "r", 1) != 0) _exit(3);
      char cmd = 0;
      if (read_exact(p2c[0], &cmd, 1) != 0) _exit(4);
      _exit(0);  // exit without close(ds)
    }
    close(p2c[0]);
    close(c2p[1]);
    char ready = 0;
    if (read_exact(c2p[0], &ready, 1) != 0) return 32;
    struct sockaddr_un dsun3;
    memset(&dsun3, 0, sizeof dsun3);
    dsun3.sun_family = AF_UNIX;
    strlcpy(dsun3.sun_path, dpath3, sizeof dsun3.sun_path);
    int dc = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (dc < 0 || connect(dc, (struct sockaddr*)&dsun3, sizeof dsun3) != 0) return 33;
    pid_t pid = -1;
    socklen_t len = sizeof pid;
    int r = get_opt(dc, LOCAL_PEERPID, &pid, &len);
    REC("dgram path noclose live pid", "r=%d len=%u match=%d", r, (unsigned)len, pid == dsrv);
    if (write_exact(p2c[1], "x", 1) != 0) return 34;
    siginfo_t si;
    memset(&si, 0, sizeof si);
    while (waitid(P_PID, (id_t)dsrv, &si, WEXITED | WNOWAIT) < 0 && errno == EINTR) {}
    len = sizeof pid;
    rec_err_len("dgram path noclose unreaped pid", get_opt(dc, LOCAL_PEERPID, &pid, &len), len);
    int st = 0;
    while (waitpid(dsrv, &st, 0) < 0 && errno == EINTR) {}
    len = sizeof pid;
    rec_err_len("dgram path noclose reaped pid", get_opt(dc, LOCAL_PEERPID, &pid, &len), len);
    close(dc);
    close(p2c[1]);
    close(c2p[0]);
    unlink(dpath3);
  }

  close(sp[0]);
  close(dp[0]);
  close(unconn_s);
  close(unconn_d);
  ABI_END();
  return 0;
}

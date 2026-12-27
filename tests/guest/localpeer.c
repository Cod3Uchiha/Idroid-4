// SPDX-License-Identifier: GPL-3.0-or-later

// AF_UNIX SOL_LOCAL peer identity guest test:
// verifies LOCAL_PEERCRED (xucred), LOCAL_PEERPID, LOCAL_PEEREPID, LOCAL_PEERTOKEN
// (audit_token_t), and getpeereid() both within a single process and across processes
// where a root server accepts connections from dropped-privilege UID 501 / GID 20 +
// supplementary groups children spawned via posix_spawnattr_set_{uid,gid,groups}_np.
#include <assert.h>
#include <errno.h>
#include <mach/mach.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/ucred.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;
extern int posix_spawnattr_set_uid_np(posix_spawnattr_t* attr, uid_t uid);
extern int posix_spawnattr_set_gid_np(posix_spawnattr_t* attr, gid_t gid);
extern int posix_spawnattr_set_groups_np(posix_spawnattr_t* attr, int ngroups, gid_t* groups,
                                         uid_t gmuid);

static int write_all(int fd, const void* buf, size_t n) {
  size_t off = 0;
  while (off < n) {
    ssize_t w = write(fd, (const char*)buf + off, n - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return -1;
    off += (size_t)w;
  }
  return 0;
}

static int read_all(int fd, void* buf, size_t n) {
  size_t off = 0;
  while (off < n) {
    ssize_t r = read(fd, (char*)buf + off, n - off);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return -1;
    off += (size_t)r;
  }
  return 0;
}

struct client_report {
  audit_token_t self_tok;
  uid_t srv_euid;
  gid_t srv_egid;
  pid_t srv_pid;
  pid_t srv_epid;
  struct xucred srv_cred;
  audit_token_t srv_tok;
};

static int run_client(const char* sock_path) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return 10;

  struct sockaddr_un sun;
  memset(&sun, 0, sizeof sun);
  sun.sun_family = AF_UNIX;
  strlcpy(sun.sun_path, sock_path, sizeof sun.sun_path);
  if (connect(fd, (struct sockaddr*)&sun, sizeof sun) != 0) return 11;

  struct client_report rep;
  memset(&rep, 0, sizeof rep);
  mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
  if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&rep.self_tok, &cnt) != 0)
    return 12;

  if (getpeereid(fd, &rep.srv_euid, &rep.srv_egid) != 0) return 13;

  socklen_t len = sizeof rep.srv_pid;
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &rep.srv_pid, &len) != 0 || len != sizeof rep.srv_pid)
    return 14;

  len = sizeof rep.srv_epid;
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEEREPID, &rep.srv_epid, &len) != 0 ||
      len != sizeof rep.srv_epid)
    return 15;

  len = sizeof rep.srv_cred;
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &rep.srv_cred, &len) != 0 ||
      len != sizeof rep.srv_cred)
    return 16;

  len = sizeof rep.srv_tok;
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &rep.srv_tok, &len) != 0 ||
      len != sizeof rep.srv_tok)
    return 17;

  if (write_all(fd, &rep, sizeof rep) != 0) return 18;

  // Stay alive until server finishes querying our peer identity.
  char ack = 0;
  if (read_all(fd, &ack, 1) != 0 || ack != 'k') return 19;

  close(fd);
  return 0;
}

static void verify_cross_process(const char* self_path, const char* sock_path, int srv,
                                 uid_t want_uid, gid_t want_rgid, const gid_t* groups, int ngroups) {
  posix_spawnattr_t attr;
  assert(posix_spawnattr_init(&attr) == 0);
  assert(posix_spawnattr_set_uid_np(&attr, want_uid) == 0);
  assert(posix_spawnattr_set_gid_np(&attr, want_rgid) == 0);
  gid_t gcopy[16];
  assert(ngroups > 0 && ngroups <= 16);
  memcpy(gcopy, groups, (size_t)ngroups * sizeof(gid_t));
  assert(posix_spawnattr_set_groups_np(&attr, ngroups, gcopy, want_uid) == 0);

  pid_t child = -1;
  char* args[] = {(char*)self_path, (char*)"--client", (char*)sock_path, NULL};
  int serr = posix_spawn(&child, self_path, NULL, &attr, args, environ);
  posix_spawnattr_destroy(&attr);
  assert(serr == 0 && child > 0);

  int acc = accept(srv, NULL, NULL);
  assert(acc >= 0);

  struct client_report rep;
  assert(read_all(acc, &rep, sizeof rep) == 0);

  // Verify server sees child's lowered credentials, groups, PID, and exact audit token.
  const gid_t want_egid = groups[0];
  uid_t peuid = 0;
  gid_t pegid = 0;
  assert(getpeereid(acc, &peuid, &pegid) == 0);
  assert(peuid == want_uid);
  assert(pegid == want_egid);

  unsigned char raw[sizeof(struct xucred)];
  memset(raw, 0xaa, sizeof raw);
  socklen_t len = sizeof raw;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERCRED, raw, &len) == 0);
  assert(len == sizeof(struct xucred));
  struct xucred cr;
  memcpy(&cr, raw, sizeof cr);
  uint16_t pad = 0;
  memcpy(&pad, raw + 10, sizeof pad);
  assert(cr.cr_version == XUCRED_VERSION);
  assert(cr.cr_uid == want_uid);
  assert(cr.cr_ngroups == ngroups);
  assert(pad == 0);
  for (int i = 0; i < ngroups; ++i) assert(cr.cr_groups[i] == groups[i]);
  for (int i = ngroups; i < NGROUPS; ++i) assert(cr.cr_groups[i] == 0);

  pid_t ppid = -1, pepid = -1;
  len = sizeof ppid;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == 0);
  assert(len == sizeof ppid && ppid == child);

  len = sizeof pepid;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEEREPID, &pepid, &len) == 0);
  assert(len == sizeof pepid && pepid == child);

  audit_token_t ptok;
  memset(&ptok, 0xaa, sizeof ptok);
  len = sizeof ptok;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERTOKEN, &ptok, &len) == 0);
  assert(len == sizeof ptok);
  assert(memcmp(&ptok, &rep.self_tok, sizeof ptok) == 0);
  assert(ptok.val[1] == want_uid);   // euid
  assert(ptok.val[2] == want_egid);  // egid
  assert(ptok.val[3] == want_uid);   // ruid
  assert(ptok.val[4] == want_rgid);  // rgid
  assert(ptok.val[5] == (uint32_t)child);

  // Verify child saw root server's credentials, PID, and audit token.
  audit_token_t self_tok;
  mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
  assert(task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self_tok, &cnt) == 0);
  assert(rep.srv_euid == 0 && rep.srv_egid == 0);
  assert(rep.srv_pid == getpid() && rep.srv_epid == getpid());
  assert(rep.srv_cred.cr_version == XUCRED_VERSION);
  assert(rep.srv_cred.cr_uid == 0 && rep.srv_cred.cr_ngroups >= 1 && rep.srv_cred.cr_groups[0] == 0);
  assert(memcmp(&rep.srv_tok, &self_tok, sizeof self_tok) == 0);

  // Let child exit, observe exit BEFORE reaping via waitid(WNOWAIT), then reap it.
  // PID/EPID/TOKEN must return ENOTCONN immediately on exit (even before waitpid),
  // while LOCAL_PEERCRED and getpeereid() must retain the connection-time credentials.
  char ack = 'k';
  assert(write_all(acc, &ack, 1) == 0);
  siginfo_t si;
  memset(&si, 0, sizeof si);
  while (waitid(P_PID, (id_t)child, &si, WEXITED | WNOWAIT) < 0 && errno == EINTR) {}

  for (int phase = 0; phase < 2; ++phase) {
    pid_t dead_pid = -1;
    len = sizeof dead_pid;
    errno = 0;
    assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERPID, &dead_pid, &len) == -1 && errno == ENOTCONN);
    len = sizeof dead_pid;
    errno = 0;
    assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEEREPID, &dead_pid, &len) == -1 && errno == ENOTCONN);
    audit_token_t dead_tok;
    len = sizeof dead_tok;
    errno = 0;
    assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERTOKEN, &dead_tok, &len) == -1 && errno == ENOTCONN);

    struct xucred dead_cr;
    memset(&dead_cr, 0xaa, sizeof dead_cr);
    len = sizeof dead_cr;
    assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERCRED, &dead_cr, &len) == 0 &&
           len == sizeof dead_cr);
    assert(dead_cr.cr_version == XUCRED_VERSION && dead_cr.cr_uid == want_uid &&
           dead_cr.cr_ngroups == ngroups);
    for (int i = 0; i < ngroups; ++i) assert(dead_cr.cr_groups[i] == groups[i]);
    uid_t du = 0;
    gid_t dg = 0;
    assert(getpeereid(acc, &du, &dg) == 0 && du == want_uid && dg == want_egid);

    if (phase == 0) {
      int st = 0;
      assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
  }

  close(acc);
}

static void verify_post_connect_privdrop(const char* sock_path, int srv) {
  int c2p[2] = {-1, -1}, p2c[2] = {-1, -1};
  assert(pipe(c2p) == 0 && pipe(p2c) == 0);
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    close(srv);
    close(c2p[0]);
    close(p2c[1]);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof sun);
    sun.sun_family = AF_UNIX;
    strlcpy(sun.sun_path, sock_path, sizeof sun.sun_path);
    assert(connect(fd, (struct sockaddr*)&sun, sizeof sun) == 0);
    // Drop privileges AFTER connecting, before the server queries LOCAL_PEERCRED.
    const gid_t drop_groups[] = {80, 12};
    assert(setgroups(2, drop_groups) == 0);
    assert(setgid(20) == 0);
    assert(setuid(501) == 0);
    audit_token_t dropped_tok;
    memset(&dropped_tok, 0, sizeof dropped_tok);
    mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
    assert(task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&dropped_tok, &cnt) == 0);
    assert(write_all(c2p[1], &dropped_tok, sizeof dropped_tok) == 0);
    char done = 0;
    assert(read_all(p2c[0], &done, 1) == 0);
    close(fd);
    _exit(0);
  }
  close(c2p[1]);
  close(p2c[0]);
  int acc = accept(srv, NULL, NULL);
  assert(acc >= 0);
  audit_token_t dropped_tok;
  assert(read_all(c2p[0], &dropped_tok, sizeof dropped_tok) == 0);

  // LOCAL_PEERCRED and getpeereid() must report the connection-time root credentials (UID 0),
  // NOT the post-connect dropped UID 501.
  struct xucred cr;
  socklen_t len = sizeof cr;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERCRED, &cr, &len) == 0 && len == sizeof cr);
  assert(cr.cr_version == XUCRED_VERSION && cr.cr_uid == 0 && cr.cr_ngroups >= 1 &&
         cr.cr_groups[0] == 0);
  uid_t peuid = 999;
  gid_t pegid = 999;
  assert(getpeereid(acc, &peuid, &pegid) == 0 && peuid == 0 && pegid == 0);

  // Live peer PID and audit token reflect the live child process.
  pid_t ppid = -1;
  len = sizeof ppid;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == 0 && ppid == child);
  audit_token_t ptok;
  len = sizeof ptok;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERTOKEN, &ptok, &len) == 0 && len == sizeof ptok);
  assert(dropped_tok.val[1] == 501 && memcmp(&ptok, &dropped_tok, sizeof ptok) == 0);

  assert(write_all(p2c[1], "k", 1) == 0);
  int st = 0;
  assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  close(acc);
  close(c2p[0]);
  close(p2c[1]);
}

static int run_dgram_server(const char* dgram_path, int close_before_exit) {
  int ds = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (ds < 0) return 20;
  struct sockaddr_un sun;
  memset(&sun, 0, sizeof sun);
  sun.sun_family = AF_UNIX;
  strlcpy(sun.sun_path, dgram_path, sizeof sun.sun_path);
  if (bind(ds, (struct sockaddr*)&sun, sizeof sun) != 0) return 21;
  if (chmod(dgram_path, 0666) != 0) return 22;

  audit_token_t self_tok;
  memset(&self_tok, 0, sizeof self_tok);
  mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
  if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self_tok, &cnt) != 0) return 23;
  if (write_all(STDOUT_FILENO, &self_tok, sizeof self_tok) != 0) return 24;

  char cmd = 0;
  if (read_all(STDIN_FILENO, &cmd, 1) != 0) return 25;
  if (close_before_exit) close(ds);
  _exit(0);
}

static void verify_shutdown_before_accept(const char* sock_path, int srv) {
  int cli = socket(AF_UNIX, SOCK_STREAM, 0);
  assert(cli >= 0);
  struct sockaddr_un sun;
  memset(&sun, 0, sizeof sun);
  sun.sun_family = AF_UNIX;
  strlcpy(sun.sun_path, sock_path, sizeof sun.sun_path);
  assert(connect(cli, (struct sockaddr*)&sun, sizeof sun) == 0);
  assert(shutdown(cli, SHUT_RDWR) == 0);

  int acc = accept(srv, NULL, NULL);
  assert(acc >= 0);
  pid_t ppid = -1;
  socklen_t len = sizeof ppid;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == 0 && ppid == getpid());
  len = sizeof ppid;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEEREPID, &ppid, &len) == 0 && ppid == getpid());
  audit_token_t tok;
  len = sizeof tok;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERTOKEN, &tok, &len) == 0 && len == sizeof tok &&
         tok.val[5] == (uint32_t)getpid());
  struct xucred cr;
  len = sizeof cr;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERCRED, &cr, &len) == 0 && len == sizeof cr &&
         cr.cr_uid == 0);

  close(cli);
  len = sizeof ppid;
  errno = 0;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == -1 && errno == ENOTCONN);
  len = sizeof cr;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERCRED, &cr, &len) == 0 && len == sizeof cr &&
         cr.cr_uid == 0);
  close(acc);
}

static void verify_scm_rights_peer_lifetime(void) {
  int sp[2] = {-1, -1}, carrier[2] = {-1, -1};
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, carrier) == 0);

  char byte = 'm';
  struct iovec iov = {&byte, 1};
  char cbuf[CMSG_SPACE(sizeof(int))];
  memset(cbuf, 0, sizeof cbuf);
  struct msghdr msg;
  memset(&msg, 0, sizeof msg);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf;
  msg.msg_controllen = sizeof cbuf;
  struct cmsghdr* cm = CMSG_FIRSTHDR(&msg);
  cm->cmsg_len = CMSG_LEN(sizeof(int));
  cm->cmsg_level = SOL_SOCKET;
  cm->cmsg_type = SCM_RIGHTS;
  memcpy(CMSG_DATA(cm), &sp[1], sizeof(int));
  assert(sendmsg(carrier[0], &msg, 0) == 1);

  // Closing the sender's copy must NOT invalidate sp[0] while sp[1] is in flight.
  close(sp[1]);
  pid_t ppid = -1;
  socklen_t len = sizeof ppid;
  assert(getsockopt(sp[0], SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == 0 && ppid == getpid());

  int p2c[2] = {-1, -1}, c2p[2] = {-1, -1};
  assert(pipe(p2c) == 0 && pipe(c2p) == 0);
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    close(sp[0]);
    close(carrier[0]);
    close(p2c[1]);
    close(c2p[0]);
    char rb = 0;
    struct iovec riov = {&rb, 1};
    char rcbuf[CMSG_SPACE(sizeof(int))];
    memset(rcbuf, 0, sizeof rcbuf);
    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof rmsg);
    rmsg.msg_iov = &riov;
    rmsg.msg_iovlen = 1;
    rmsg.msg_control = rcbuf;
    rmsg.msg_controllen = sizeof rcbuf;
    assert(recvmsg(carrier[1], &rmsg, 0) == 1 && rb == 'm');
    struct cmsghdr* rcm = CMSG_FIRSTHDR(&rmsg);
    assert(rcm && rcm->cmsg_level == SOL_SOCKET && rcm->cmsg_type == SCM_RIGHTS);
    int rfd = -1;
    memcpy(&rfd, CMSG_DATA(rcm), sizeof rfd);
    assert(rfd >= 0);

    // Verify peer query and bidirectional data exchange on the transferred socket.
    pid_t rpid = -1;
    socklen_t rlen = sizeof rpid;
    assert(getsockopt(rfd, SOL_LOCAL, LOCAL_PEERPID, &rpid, &rlen) == 0 && rpid == getppid());
    assert(write_all(rfd, "pong", 4) == 0);
    char ping[4] = {};
    assert(read_all(rfd, ping, 4) == 0 && memcmp(ping, "ping", 4) == 0);
    assert(write_all(c2p[1], "r", 1) == 0);
    char go = 0;
    assert(read_all(p2c[0], &go, 1) == 0);
    close(rfd);
    assert(write_all(c2p[1], "c", 1) == 0);
    _exit(0);
  }
  close(carrier[1]);
  close(p2c[0]);
  close(c2p[1]);

  char pong[4] = {};
  assert(read_all(sp[0], pong, 4) == 0 && memcmp(pong, "pong", 4) == 0);
  assert(write_all(sp[0], "ping", 4) == 0);
  char status = 0;
  assert(read_all(c2p[0], &status, 1) == 0 && status == 'r');

  // Still live while child holds rfd.
  len = sizeof ppid;
  assert(getsockopt(sp[0], SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == 0 && ppid == getpid());

  assert(write_all(p2c[1], "k", 1) == 0);
  assert(read_all(c2p[0], &status, 1) == 0 && status == 'c');

  // After receiver closes rfd, sp[0] must report ENOTCONN while keeping LOCAL_PEERCRED.
  len = sizeof ppid;
  errno = 0;
  assert(getsockopt(sp[0], SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == -1 && errno == ENOTCONN);
  struct xucred cr;
  len = sizeof cr;
  assert(getsockopt(sp[0], SOL_LOCAL, LOCAL_PEERCRED, &cr, &len) == 0 && len == sizeof cr &&
         cr.cr_uid == 0);

  int st = 0;
  assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  close(sp[0]);
  close(carrier[0]);
  close(p2c[1]);
  close(c2p[0]);
}

static void verify_cross_process_dgram(const char* self_path) {
  char dpath1[96], dpath2[96];
  snprintf(dpath1, sizeof dpath1, "/tmp/localpeer_d1_%d.sock", (int)getpid());
  snprintf(dpath2, sizeof dpath2, "/tmp/localpeer_d2_%d.sock", (int)getpid());
  unlink(dpath1);
  unlink(dpath2);

  int p2c[2] = {-1, -1}, c2p[2] = {-1, -1};
  assert(pipe(p2c) == 0 && pipe(c2p) == 0);

  posix_spawn_file_actions_t fa;
  assert(posix_spawn_file_actions_init(&fa) == 0);
  assert(posix_spawn_file_actions_adddup2(&fa, p2c[0], STDIN_FILENO) == 0);
  assert(posix_spawn_file_actions_adddup2(&fa, c2p[1], STDOUT_FILENO) == 0);
  assert(posix_spawn_file_actions_addclose(&fa, p2c[0]) == 0);
  assert(posix_spawn_file_actions_addclose(&fa, p2c[1]) == 0);
  assert(posix_spawn_file_actions_addclose(&fa, c2p[0]) == 0);
  assert(posix_spawn_file_actions_addclose(&fa, c2p[1]) == 0);

  posix_spawnattr_t attr;
  assert(posix_spawnattr_init(&attr) == 0);
  assert(posix_spawnattr_set_uid_np(&attr, 501) == 0);
  assert(posix_spawnattr_set_gid_np(&attr, 20) == 0);
  gid_t dgroups[] = {80, 12};
  assert(posix_spawnattr_set_groups_np(&attr, 2, dgroups, 501) == 0);

  pid_t child = -1;
  char* args[] = {(char*)self_path, (char*)"--dgram-server", dpath1, NULL};
  int serr = posix_spawn(&child, self_path, &fa, &attr, args, environ);
  posix_spawn_file_actions_destroy(&fa);
  posix_spawnattr_destroy(&attr);
  assert(serr == 0 && child > 0);
  close(p2c[0]);
  close(c2p[1]);

  audit_token_t child_tok;
  assert(read_all(c2p[0], &child_tok, sizeof child_tok) == 0);

  int ds2 = socket(AF_UNIX, SOCK_DGRAM, 0);
  assert(ds2 >= 0);
  struct sockaddr_un sun1, sun2;
  memset(&sun1, 0, sizeof sun1);
  memset(&sun2, 0, sizeof sun2);
  sun1.sun_family = AF_UNIX;
  sun2.sun_family = AF_UNIX;
  strlcpy(sun1.sun_path, dpath1, sizeof sun1.sun_path);
  strlcpy(sun2.sun_path, dpath2, sizeof sun2.sun_path);
  assert(bind(ds2, (struct sockaddr*)&sun2, sizeof sun2) == 0);

  int dc = socket(AF_UNIX, SOCK_DGRAM, 0);
  assert(dc >= 0);
  assert(connect(dc, (struct sockaddr*)&sun1, sizeof sun1) == 0);

  struct xucred cr;
  socklen_t len = sizeof cr;
  errno = 0;
  assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERCRED, &cr, &len) == -1 && errno == EINVAL);

  pid_t ppid = -1, pepid = -1;
  len = sizeof ppid;
  assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == 0 && ppid == child);
  len = sizeof pepid;
  assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEEREPID, &pepid, &len) == 0 && pepid == child);
  audit_token_t ptok;
  len = sizeof ptok;
  assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERTOKEN, &ptok, &len) == 0 && len == sizeof ptok);
  assert(memcmp(&ptok, &child_tok, sizeof ptok) == 0);
  assert(ptok.val[1] == 501 && ptok.val[2] == 80 && ptok.val[4] == 20 &&
         ptok.val[5] == (uint32_t)child);

  // Reconnect to self-bound dgram server.
  audit_token_t self_tok;
  mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
  assert(task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self_tok, &cnt) == 0);
  assert(connect(dc, (struct sockaddr*)&sun2, sizeof sun2) == 0);
  len = sizeof ppid;
  assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == 0 && ppid == getpid());
  len = sizeof ptok;
  assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERTOKEN, &ptok, &len) == 0 &&
         memcmp(&ptok, &self_tok, sizeof ptok) == 0);

  // Disconnect via AF_UNSPEC -> ENOTCONN.
  struct sockaddr unspec;
  memset(&unspec, 0, sizeof unspec);
  unspec.sa_len = sizeof unspec;
  unspec.sa_family = AF_UNSPEC;
  errno = 0;
  assert(connect(dc, &unspec, sizeof unspec) == -1 && errno == ENOENT);
  len = sizeof ppid;
  errno = 0;
  assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == -1 && errno == ENOTCONN);

  // Reconnect to child server, let child exit, verify ENOTCONN before and after reaping.
  assert(connect(dc, (struct sockaddr*)&sun1, sizeof sun1) == 0);
  assert(write_all(p2c[1], "x", 1) == 0);
  siginfo_t si;
  memset(&si, 0, sizeof si);
  while (waitid(P_PID, (id_t)child, &si, WEXITED | WNOWAIT) < 0 && errno == EINTR) {}
  len = sizeof ppid;
  errno = 0;
  assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == -1 && errno == ENOTCONN);
  len = sizeof ptok;
  errno = 0;
  assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERTOKEN, &ptok, &len) == -1 && errno == ENOTCONN);
  int st = 0;
  assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  len = sizeof ppid;
  errno = 0;
  assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == -1 && errno == ENOTCONN);

  close(dc);
  close(ds2);
  close(p2c[1]);
  close(c2p[0]);
  unlink(dpath1);
  unlink(dpath2);
}

static void verify_dgram_server_exit_without_close(const char* self_path) {
  char dpath[96];
  snprintf(dpath, sizeof dpath, "/tmp/localpeer_dnoclose_%d.sock", (int)getpid());
  unlink(dpath);

  int p2c[2] = {-1, -1}, c2p[2] = {-1, -1};
  assert(pipe(p2c) == 0 && pipe(c2p) == 0);

  posix_spawn_file_actions_t fa;
  assert(posix_spawn_file_actions_init(&fa) == 0);
  assert(posix_spawn_file_actions_adddup2(&fa, p2c[0], STDIN_FILENO) == 0);
  assert(posix_spawn_file_actions_adddup2(&fa, c2p[1], STDOUT_FILENO) == 0);
  assert(posix_spawn_file_actions_addclose(&fa, p2c[0]) == 0);
  assert(posix_spawn_file_actions_addclose(&fa, p2c[1]) == 0);
  assert(posix_spawn_file_actions_addclose(&fa, c2p[0]) == 0);
  assert(posix_spawn_file_actions_addclose(&fa, c2p[1]) == 0);

  posix_spawnattr_t attr;
  assert(posix_spawnattr_init(&attr) == 0);
  assert(posix_spawnattr_set_uid_np(&attr, 501) == 0);
  assert(posix_spawnattr_set_gid_np(&attr, 20) == 0);
  gid_t dgroups[] = {80, 12};
  assert(posix_spawnattr_set_groups_np(&attr, 2, dgroups, 501) == 0);

  pid_t child = -1;
  char* args[] = {(char*)self_path, (char*)"--dgram-server-noclose", dpath, NULL};
  int serr = posix_spawn(&child, self_path, &fa, &attr, args, environ);
  posix_spawn_file_actions_destroy(&fa);
  posix_spawnattr_destroy(&attr);
  assert(serr == 0 && child > 0);
  close(p2c[0]);
  close(c2p[1]);

  audit_token_t child_tok;
  assert(read_all(c2p[0], &child_tok, sizeof child_tok) == 0);

  int dc = socket(AF_UNIX, SOCK_DGRAM, 0);
  assert(dc >= 0);
  struct sockaddr_un sun;
  memset(&sun, 0, sizeof sun);
  sun.sun_family = AF_UNIX;
  strlcpy(sun.sun_path, dpath, sizeof sun.sun_path);
  assert(connect(dc, (struct sockaddr*)&sun, sizeof sun) == 0);

  pid_t ppid = -1;
  socklen_t len = sizeof ppid;
  assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == 0 && ppid == child);
  audit_token_t ptok;
  len = sizeof ptok;
  assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERTOKEN, &ptok, &len) == 0 &&
         memcmp(&ptok, &child_tok, sizeof ptok) == 0);

  // Server exits immediately without closing its bound SOCK_DGRAM descriptor.
  assert(write_all(p2c[1], "x", 1) == 0);
  siginfo_t si;
  memset(&si, 0, sizeof si);
  while (waitid(P_PID, (id_t)child, &si, WEXITED | WNOWAIT) < 0 && errno == EINTR) {}

  // Immediately after WNOWAIT returns (before async reaper or waitpid), queries must fail.
  for (int phase = 0; phase < 2; ++phase) {
    len = sizeof ppid;
    errno = 0;
    assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == -1 && errno == ENOTCONN);
    len = sizeof ppid;
    errno = 0;
    assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEEREPID, &ppid, &len) == -1 && errno == ENOTCONN);
    len = sizeof ptok;
    errno = 0;
    assert(getsockopt(dc, SOL_LOCAL, LOCAL_PEERTOKEN, &ptok, &len) == -1 && errno == ENOTCONN);
    if (phase == 0) {
      int st = 0;
      assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
  }

  close(dc);
  close(p2c[1]);
  close(c2p[0]);
  unlink(dpath);
}

int main(int argc, char** argv) {
  if (argc >= 3 && strcmp(argv[1], "--client") == 0) return run_client(argv[2]);
  if (argc >= 3 && strcmp(argv[1], "--dgram-server") == 0) return run_dgram_server(argv[2], 1);
  if (argc >= 3 && strcmp(argv[1], "--dgram-server-noclose") == 0)
    return run_dgram_server(argv[2], 0);

  assert(geteuid() == 0);

  // Quick same-process sanity checks (stream/dgram socketpairs, unconnected, setsockopt).
  {
    int sp[2] = {-1, -1}, dp[2] = {-1, -1};
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, dp) == 0);
    int unconn = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(unconn >= 0);

    struct xucred cr;
    socklen_t len = sizeof cr;
    assert(getsockopt(sp[0], SOL_LOCAL, LOCAL_PEERCRED, &cr, &len) == 0 && len == sizeof cr);
    assert(cr.cr_version == 0 && cr.cr_uid == 0 && cr.cr_ngroups >= 1 && cr.cr_groups[0] == 0);

    len = sizeof cr;
    errno = 0;
    assert(getsockopt(dp[0], SOL_LOCAL, LOCAL_PEERCRED, &cr, &len) == -1 && errno == EINVAL);

    pid_t pid = -1;
    len = sizeof pid;
    assert(getsockopt(dp[0], SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == 0 && pid == getpid());
    len = sizeof pid;
    assert(getsockopt(dp[0], SOL_LOCAL, LOCAL_PEEREPID, &pid, &len) == 0 && pid == getpid());

    len = sizeof pid;
    errno = 0;
    assert(getsockopt(unconn, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == -1 && errno == ENOTCONN);

    errno = 0;
    assert(setsockopt(sp[0], SOL_LOCAL, LOCAL_PEERCRED, &cr, sizeof cr) == -1 &&
           errno == EOPNOTSUPP);
    errno = 0;
    assert(setsockopt(sp[0], SOL_LOCAL, LOCAL_PEERCRED, NULL, sizeof cr) == -1 &&
           errno == EFAULT);

    close(sp[0]);
    close(sp[1]);
    close(dp[0]);
    close(dp[1]);
    close(unconn);
  }

  // Cross-process root server + dropped-privilege UID 501 / GID 20 + groups children.
  char sock_path[96];
  snprintf(sock_path, sizeof sock_path, "/tmp/localpeer_%d.sock", (int)getpid());
  unlink(sock_path);

  int srv = socket(AF_UNIX, SOCK_STREAM, 0);
  assert(srv >= 0);
  struct sockaddr_un sun;
  memset(&sun, 0, sizeof sun);
  sun.sun_family = AF_UNIX;
  strlcpy(sun.sun_path, sock_path, sizeof sun.sun_path);
  assert(bind(srv, (struct sockaddr*)&sun, sizeof sun) == 0);
  assert(chmod(sock_path, 0666) == 0);
  assert(listen(srv, 4) == 0);

  // Listening socket must report ENOTCONN on all peer identity queries (and getpeereid).
  {
    struct xucred lcr;
    socklen_t llen = sizeof lcr;
    errno = 0;
    assert(getsockopt(srv, SOL_LOCAL, LOCAL_PEERCRED, &lcr, &llen) == -1 && errno == ENOTCONN);
    pid_t lpid = -1;
    llen = sizeof lpid;
    errno = 0;
    assert(getsockopt(srv, SOL_LOCAL, LOCAL_PEERPID, &lpid, &llen) == -1 && errno == ENOTCONN);
    llen = sizeof lpid;
    errno = 0;
    assert(getsockopt(srv, SOL_LOCAL, LOCAL_PEEREPID, &lpid, &llen) == -1 && errno == ENOTCONN);
    audit_token_t ltok;
    llen = sizeof ltok;
    errno = 0;
    assert(getsockopt(srv, SOL_LOCAL, LOCAL_PEERTOKEN, &ltok, &llen) == -1 && errno == ENOTCONN);
    uid_t lu = 0;
    gid_t lg = 0;
    errno = 0;
    assert(getpeereid(srv, &lu, &lg) == -1 && errno == ENOTCONN);
  }

  // Case 1: UID 501, GID 20, groups {20, 12, 80}.
  const gid_t groups1[] = {20, 12, 80};
  verify_cross_process(argv[0], sock_path, srv, 501, 20, groups1, 3);

  // Case 2: UID 501, rgid 20, groups {80, 12} -> egid becomes 80 while rgid stays 20.
  const gid_t groups2[] = {80, 12};
  verify_cross_process(argv[0], sock_path, srv, 501, 20, groups2, 2);

  // Case 3: Client connects as root, then drops privileges before server queries LOCAL_PEERCRED.
  verify_post_connect_privdrop(sock_path, srv);

  // Case 3b: Client calls connect -> shutdown(SHUT_RDWR) before accept -> query -> close.
  verify_shutdown_before_accept(sock_path, srv);

  close(srv);
  unlink(sock_path);

  // Case 3c: Transferring a connected socket via SCM_RIGHTS preserves peer identity and I/O.
  verify_scm_rights_peer_lifetime();

  // Case 4: Cross-process pathname AF_UNIX SOCK_DGRAM (bind + connect, reconnect, disconnect, exit).
  verify_cross_process_dgram(argv[0]);

  // Case 5: Pathname AF_UNIX SOCK_DGRAM server exits without explicitly closing its socket.
  verify_dgram_server_exit_without_close(argv[0]);

  puts("done");
  return 0;
}

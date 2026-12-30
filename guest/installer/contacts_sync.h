// SPDX-License-Identifier: GPL-3.0-or-later

// Differential one-way Android -> iOS contacts sync over the private daemon socket
// /dev/idroid-contacts. Ownership state (container.id, map.json, applied.stamp) lives on
// host-backed durable storage inside the Android app's private device directory, updated with real
// host file sync, atomic rename, and parent-directory fsync (avoiding ikernel's no-op guest fsync).
// Uses non-unified CNContactFetchRequest lookups, writes only to a local CNContainer, streams in
// lock-step 25-contact batches with pre-commit consent checks before every save, fails closed on
// corrupt or unreadable ownership entries, invalidates applied.stamp before the first mutation,
// probes /dev/idroid-contacts before spawning on boot, and emits progress heartbeats for large books.
#pragma once

#import <Contacts/Contacts.h>
#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static const char kContactsHelper[] = "--sync-contacts";
static const char kContactsDevice[] = "/dev/idroid-contacts";
static const uint32_t kContactsMaxFrame = 4u * 1024u * 1024u;
static NSString *const kContactsPendingHash = @"pending";

static void csHeartbeat(void) {
  static const char dot = '.';
  (void)write(STDOUT_FILENO, &dot, 1);
}

static NSString *csStr(NSDictionary *dict, NSString *key) {
  id v = dict[key];
  return [v isKindOfClass:[NSString class]] ? (NSString *)v : @"";
}

static NSString *csPhoneLabel(NSString *type) {
  if ([type isEqualToString:@"mobile"]) return CNLabelPhoneNumberMobile;
  if ([type isEqualToString:@"home"]) return CNLabelHome;
  if ([type isEqualToString:@"work"]) return CNLabelWork;
  return CNLabelPhoneNumberMain;
}

static NSString *csGenericLabel(NSString *type) {
  if ([type isEqualToString:@"home"]) return CNLabelHome;
  if ([type isEqualToString:@"work"]) return CNLabelWork;
  return CNLabelOther;
}

static BOOL csIsLeapYear(NSInteger y) {
  return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

static NSInteger csDaysInMonth(NSInteger y, NSInteger m) {
  switch (m) {
    case 1: case 3: case 5: case 7: case 8: case 10: case 12: return 31;
    case 4: case 6: case 9: case 11: return 30;
    case 2: return csIsLeapYear(y) ? 29 : 28;
    default: return 0;
  }
}

static NSDateComponents *csParseBirthday(NSString *bday) {
  if (bday.length == 0) return nil;
  NSDateComponents *dc = [[NSDateComponents alloc] init];
  if ([bday hasPrefix:@"--"]) {
    NSArray<NSString *> *parts = [[bday substringFromIndex:2] componentsSeparatedByString:@"-"];
    if (parts.count != 2) return nil;
    NSInteger m = parts[0].integerValue;
    NSInteger d = parts[1].integerValue;
    NSInteger max = csDaysInMonth(2000, m);
    if (max == 0 || d < 1 || d > max) return nil;
    dc.month = m;
    dc.day = d;
    return dc;
  }
  NSArray<NSString *> *parts = [bday componentsSeparatedByString:@"-"];
  if (parts.count != 3) return nil;
  NSInteger y = parts[0].integerValue;
  NSInteger m = parts[1].integerValue;
  NSInteger d = parts[2].integerValue;
  if (y < 1900 || y > 9999) return nil;
  NSInteger max = csDaysInMonth(y, m);
  if (max == 0 || d < 1 || d > max) return nil;
  dc.year = y;
  dc.month = m;
  dc.day = d;
  return dc;
}

static void populateContact(CNMutableContact *mc, NSDictionary *item) {
  NSString *given = csStr(item, @"given");
  NSString *family = csStr(item, @"family");
  NSString *org = csStr(item, @"org");
  NSString *fn = csStr(item, @"fn");
  if (given.length == 0 && family.length == 0 && org.length == 0 && fn.length > 0) {
    given = fn;
  }

  mc.givenName = given;
  mc.familyName = family;
  mc.middleName = csStr(item, @"middle");
  mc.namePrefix = csStr(item, @"prefix");
  mc.nameSuffix = csStr(item, @"suffix");
  mc.nickname = csStr(item, @"nickname");
  mc.organizationName = org;
  mc.jobTitle = csStr(item, @"title");
  mc.note = csStr(item, @"note");
  mc.birthday = csParseBirthday(csStr(item, @"bday"));

  NSString *imgB64 = csStr(item, @"img");
  if (imgB64.length > 0) {
    NSData *imgData = [[NSData alloc] initWithBase64EncodedString:imgB64 options:0];
    mc.imageData = imgData.length > 0 ? imgData : nil;
  } else {
    mc.imageData = nil;
  }

  NSMutableArray<CNLabeledValue<CNPhoneNumber *> *> *phones = [NSMutableArray array];
  NSArray *rawPhones = item[@"phones"];
  if ([rawPhones isKindOfClass:[NSArray class]]) {
    for (id entry in rawPhones) {
      if (![entry isKindOfClass:[NSDictionary class]]) continue;
      NSString *val = csStr(entry, @"value");
      if (val.length == 0) continue;
      CNPhoneNumber *pn = [CNPhoneNumber phoneNumberWithStringValue:val];
      if (!pn) continue;
      [phones addObject:[CNLabeledValue labeledValueWithLabel:csPhoneLabel(csStr(entry, @"type")) value:pn]];
    }
  }
  mc.phoneNumbers = phones;

  NSMutableArray<CNLabeledValue<NSString *> *> *emails = [NSMutableArray array];
  NSArray *rawEmails = item[@"emails"];
  if ([rawEmails isKindOfClass:[NSArray class]]) {
    for (id entry in rawEmails) {
      if (![entry isKindOfClass:[NSDictionary class]]) continue;
      NSString *val = csStr(entry, @"value");
      if (val.length == 0) continue;
      [emails addObject:[CNLabeledValue labeledValueWithLabel:csGenericLabel(csStr(entry, @"type")) value:val]];
    }
  }
  mc.emailAddresses = emails;

  NSMutableArray<CNLabeledValue<NSString *> *> *urls = [NSMutableArray array];
  NSArray *rawUrls = item[@"urls"];
  if ([rawUrls isKindOfClass:[NSArray class]]) {
    for (id entry in rawUrls) {
      if (![entry isKindOfClass:[NSString class]] || [(NSString *)entry length] == 0) continue;
      [urls addObject:[CNLabeledValue labeledValueWithLabel:CNLabelURLAddressHomePage value:(NSString *)entry]];
    }
  }
  mc.urlAddresses = urls;

  NSMutableArray<CNLabeledValue<CNPostalAddress *> *> *addrs = [NSMutableArray array];
  NSArray *rawAddrs = item[@"addrs"];
  if ([rawAddrs isKindOfClass:[NSArray class]]) {
    for (id entry in rawAddrs) {
      if (![entry isKindOfClass:[NSDictionary class]]) continue;
      CNMutablePostalAddress *pa = [[CNMutablePostalAddress alloc] init];
      pa.street = csStr(entry, @"street");
      pa.city = csStr(entry, @"city");
      pa.state = csStr(entry, @"state");
      pa.postalCode = csStr(entry, @"zip");
      pa.country = csStr(entry, @"country");
      [addrs addObject:[CNLabeledValue labeledValueWithLabel:csGenericLabel(csStr(entry, @"type")) value:pa]];
    }
  }
  mc.postalAddresses = addrs;
}

static BOOL csIsValidAndroidId(NSString *aid) {
  if (![aid isKindOfClass:[NSString class]] || aid.length == 0 || aid.length > 20) return NO;
  for (NSUInteger i = 0; i < aid.length; i++) {
    unichar ch = [aid characterAtIndex:i];
    if (ch < '0' || ch > '9') return NO;
  }
  return YES;
}

static BOOL csIsValidContactHash(NSString *hash) {
  if (![hash isKindOfClass:[NSString class]] || hash.length != 64) return NO;
  for (NSUInteger i = 0; i < hash.length; i++) {
    unichar ch = [hash characterAtIndex:i];
    if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return NO;
  }
  return YES;
}

static BOOL csIsValidOwnershipEntry(id aidObj, id entryObj, NSString **cnIdOut, NSString **hashOut) {
  if (![aidObj isKindOfClass:[NSString class]] || ![entryObj isKindOfClass:[NSDictionary class]]) {
    return NO;
  }
  NSString *aid = (NSString *)aidObj;
  NSDictionary *entry = (NSDictionary *)entryObj;
  id cnObj = entry[@"cnId"];
  id hashObj = entry[@"hash"];
  if (![cnObj isKindOfClass:[NSString class]] || ![hashObj isKindOfClass:[NSString class]]) {
    return NO;
  }
  NSString *cnId = (NSString *)cnObj;
  NSString *hash = (NSString *)hashObj;
  if (!csIsValidAndroidId(aid) || cnId.length == 0) return NO;
  if (![hash isEqualToString:kContactsPendingHash] && !csIsValidContactHash(hash)) return NO;
  if (cnIdOut) *cnIdOut = cnId;
  if (hashOut) *hashOut = hash;
  return YES;
}

static BOOL csWriteAll(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  while (len > 0) {
    ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) continue;
      return NO;
    }
    if (n == 0) return NO;
    p += n;
    len -= (size_t)n;
  }
  return YES;
}

static BOOL csReadAll(int fd, void *buf, size_t len) {
  uint8_t *p = (uint8_t *)buf;
  while (len > 0) {
    ssize_t n = recv(fd, p, len, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return NO;
    }
    if (n == 0) return NO;
    p += n;
    len -= (size_t)n;
  }
  return YES;
}

static BOOL csWriteJsonFrame(int fd, NSDictionary *obj) {
  NSError *err = nil;
  NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:0 error:&err];
  if (!data || err || data.length > kContactsMaxFrame) return NO;
  uint32_t beLen = htonl((uint32_t)data.length);
  return csWriteAll(fd, &beLen, sizeof(beLen)) && csWriteAll(fd, data.bytes, data.length);
}

static NSDictionary *csReadJsonFrame(int fd) {
  uint32_t beLen = 0;
  if (!csReadAll(fd, &beLen, sizeof(beLen))) return nil;
  uint32_t len = ntohl(beLen);
  if (len == 0 || len > kContactsMaxFrame) return nil;
  NSMutableData *data = [NSMutableData dataWithLength:len];
  if (!csReadAll(fd, data.mutableBytes, len)) return nil;
  NSError *err = nil;
  id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:&err];
  return (!err && [parsed isKindOfClass:[NSDictionary class]]) ? (NSDictionary *)parsed : nil;
}

// Returns 1 on "ok", 0 on "disabled", -1 on corrupt map/fatal validation error, 2 on error.
static int csSendControl(int sock, NSDictionary *frame) {
  if (!csWriteJsonFrame(sock, frame)) return 2;
  NSDictionary *reply = csReadJsonFrame(sock);
  if (!reply) return 2;
  NSString *type = csStr(reply, @"type");
  if ([type isEqualToString:@"ok"]) return 1;
  if ([type isEqualToString:@"disabled"]) return 0;
  if ([type isEqualToString:@"error"]) {
    NSString *reason = csStr(reply, @"reason");
    NSLog(@"contacts-sync: host control error: %@", reason);
    if ([reason isEqualToString:@"corrupt_ownership_map"]) return -1;
  }
  return 2;
}

static CNContact *fetchNonUnifiedContact(CNContactStore *store,
                                         NSString *cnId,
                                         NSArray<id<CNKeyDescriptor>> *keys,
                                         NSError **errorOut) {
  if (errorOut) *errorOut = nil;
  CNContactFetchRequest *req = [[CNContactFetchRequest alloc] initWithKeysToFetch:keys];
  req.unifyResults = NO;
  req.predicate = [CNContact predicateForContactsWithIdentifiers:@[cnId]];
  __block CNContact *found = nil;
  NSError *err = nil;
  BOOL ok = [store enumerateContactsWithFetchRequest:req error:&err usingBlock:^(CNContact *contact, BOOL *stop) {
    if ([contact.identifier isEqualToString:cnId]) {
      found = contact;
      *stop = YES;
    }
  }];
  if (!ok) {
    if (errorOut) *errorOut = err ?: [NSError errorWithDomain:@"idroid.contacts" code:2 userInfo:nil];
    return nil;
  }
  return found;
}

// Returns 0 on success/no-op/disabled, 2 on transient error (retry later), 1 on fatal error.
static int contactsSyncHelper(void) {
  // Open the daemon-only bridge BEFORE dropping privileges; avoid creating guest state directories.
  int sock = open(kContactsDevice, O_RDWR | O_CLOEXEC);
  if (sock < 0) {
    if (errno == ENOENT || errno == ECONNREFUSED || errno == EACCES) return 0;
    return 2;
  }

  struct timeval tv;
  tv.tv_sec = 30;
  tv.tv_usec = 0;
  setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  if (getuid() == 0) {
    if (setgid(501) != 0 || setuid(501) != 0) {
      close(sock);
      NSLog(@"contacts-sync: failed to drop privileges to mobile (501)");
      return 1;
    }
    setenv("HOME", "/private/var/mobile", 1);
  }

  // Use a local on-device container only: never fall back to iCloud/CardDAV accounts.
  CNContactStore *store = [[CNContactStore alloc] init];
  NSError *err = nil;
  NSArray<CNContainer *> *containers = [store containersMatchingPredicate:nil error:&err];
  if (err || containers.count == 0) {
    NSLog(@"contacts-sync: contactsd not ready: %@", err.localizedDescription ?: @"no containers");
    close(sock);
    return 2;
  }
  NSString *containerId = nil;
  for (CNContainer *c in containers) {
    if (c.type == CNContainerTypeLocal && c.identifier.length > 0) {
      containerId = c.identifier;
      break;
    }
  }
  if (!containerId) {
    NSLog(@"contacts-sync: no local Contacts container available");
    close(sock);
    return 2;
  }

  if (!csWriteJsonFrame(sock, @{@"op": @"sync", @"container_id": containerId})) {
    close(sock);
    return 2;
  }

  NSDictionary *first = csReadJsonFrame(sock);
  if (!first) {
    close(sock);
    return 2;
  }
  NSString *firstType = csStr(first, @"type");
  if ([firstType isEqualToString:@"disabled"] || [firstType isEqualToString:@"unchanged"]) {
    close(sock);
    return 0;
  }
  if ([firstType isEqualToString:@"error"]) {
    NSString *reason = csStr(first, @"reason");
    NSLog(@"contacts-sync: host error: %@", reason);
    close(sock);
    return [reason isEqualToString:@"corrupt_ownership_map"] ? 1 : 2;
  }
  if (![firstType isEqualToString:@"begin"]) {
    close(sock);
    return 2;
  }
  NSString *stamp = csStr(first, @"stamp");
  if (stamp.length == 0) {
    close(sock);
    return 2;
  }

  // Receive and strictly validate the host-backed ownership map before modifying Contacts.
  NSMutableDictionary<NSString *, NSDictionary *> *map = [NSMutableDictionary dictionary];
  NSUInteger mapCount = 0;
  BOOL mapComplete = NO;
  while (YES) {
    @autoreleasepool {
      NSDictionary *msg = csReadJsonFrame(sock);
      if (!msg) {
        NSLog(@"contacts-sync: stream truncated during ownership map transfer");
        close(sock);
        return 2;
      }
      NSString *type = csStr(msg, @"type");
      if ([type isEqualToString:@"disabled"]) {
        close(sock);
        return 0;
      }
      if ([type isEqualToString:@"error"]) {
        NSString *reason = csStr(msg, @"reason");
        NSLog(@"contacts-sync: host map error: %@", reason);
        close(sock);
        return [reason isEqualToString:@"corrupt_ownership_map"] ? 1 : 2;
      }
      if ([type isEqualToString:@"map_end"]) {
        NSNumber *expected = [msg[@"count"] isKindOfClass:[NSNumber class]] ? msg[@"count"] : nil;
        if (expected && expected.unsignedIntegerValue == mapCount) {
          mapComplete = YES;
        }
        break;
      }
      if (![type isEqualToString:@"map_batch"]) {
        NSLog(@"contacts-sync: unexpected frame during map transfer: %@", type);
        close(sock);
        return 2;
      }
      id rawEntries = msg[@"entries"];
      if (![rawEntries isKindOfClass:[NSDictionary class]]) {
        NSLog(@"contacts-sync: invalid map_batch payload");
        close(sock);
        return 1;
      }
      NSDictionary *entries = (NSDictionary *)rawEntries;
      for (id aidObj in entries) {
        NSString *cnId = nil;
        NSString *hash = nil;
        if (!csIsValidOwnershipEntry(aidObj, entries[aidObj], &cnId, &hash)) {
          NSLog(@"contacts-sync: malformed ownership map entry");
          close(sock);
          return 1;
        }
        map[(NSString *)aidObj] = @{@"cnId": cnId, @"hash": hash};
        mapCount++;
      }
    }
  }
  if (!mapComplete) {
    NSLog(@"contacts-sync: incomplete ownership map transfer");
    close(sock);
    return 2;
  }

  NSArray<id<CNKeyDescriptor>> *keys = @[
    CNContactIdentifierKey,
    CNContactGivenNameKey,
    CNContactFamilyNameKey,
    CNContactMiddleNameKey,
    CNContactNamePrefixKey,
    CNContactNameSuffixKey,
    CNContactNicknameKey,
    CNContactOrganizationNameKey,
    CNContactJobTitleKey,
    CNContactNoteKey,
    CNContactBirthdayKey,
    CNContactPhoneNumbersKey,
    CNContactEmailAddressesKey,
    CNContactUrlAddressesKey,
    CNContactPostalAddressesKey,
    CNContactImageDataKey
  ];

  NSMutableSet<NSString *> *seenIds = [NSMutableSet set];
  __block NSUInteger added = 0, updated = 0;
  NSUInteger deleted = 0, received = 0;

  __block CNSaveRequest *req = [[CNSaveRequest alloc] init];
  NSMutableDictionary<NSString *, NSDictionary *> *stagedFinal = [NSMutableDictionary dictionary];
  NSMutableDictionary<NSString *, NSDictionary *> *stagedPending = [NSMutableDictionary dictionary];
  __block NSUInteger batchAdd = 0, batchUpd = 0;

  // Always verifies live consent, invalidates applied.stamp before the first mutation, and
  // durably checkpoints pending ownership on the host BEFORE every executeSaveRequest call.
  // Returns 0 on success, 1 if cancelled/disabled, 2 on error.
  int (^flushBatch)(void) = ^int(void) {
    if (batchAdd == 0 && batchUpd == 0) return 0;
    int prep = csSendControl(sock, @{@"op": @"prepare_commit", @"pending": stagedPending});
    if (prep != 1) return prep == 0 ? 1 : 2;
    NSError *saveErr = nil;
    if (![store executeSaveRequest:req error:&saveErr]) {
      NSLog(@"contacts-sync: save batch failed: %@", saveErr.localizedDescription);
      return 2;
    }
    int committed = csSendControl(sock, @{@"op": @"commit", @"put": stagedFinal, @"remove": @[]});
    if (committed != 1) {
      NSLog(@"contacts-sync: post-commit checkpoint failed");
      return 2;
    }
    [map addEntriesFromDictionary:stagedFinal];
    added += batchAdd;
    updated += batchUpd;
    [stagedFinal removeAllObjects];
    [stagedPending removeAllObjects];
    batchAdd = 0;
    batchUpd = 0;
    csHeartbeat();
    return 0;
  };

  BOOL streamComplete = NO;
  NSString *endStamp = @"";

  while (YES) {
    @autoreleasepool {
      NSDictionary *msg = csReadJsonFrame(sock);
      if (!msg) {
        NSLog(@"contacts-sync: stream truncated before end frame");
        close(sock);
        return 2;
      }
      NSString *type = csStr(msg, @"type");
      if ([type isEqualToString:@"disabled"]) {
        close(sock);
        return 0;
      }
      if ([type isEqualToString:@"error"]) {
        NSLog(@"contacts-sync: host stream error: %@", csStr(msg, @"reason"));
        close(sock);
        return 2;
      }
      if ([type isEqualToString:@"batch_end"]) {
        int rc = flushBatch();
        if (rc != 0) {
          close(sock);
          return rc == 1 ? 0 : 2;
        }
        req = [[CNSaveRequest alloc] init];
        if (!csWriteJsonFrame(sock, @{@"op": @"next"})) {
          close(sock);
          return 2;
        }
        continue;
      }
      if ([type isEqualToString:@"end"]) {
        BOOL complete = [msg[@"complete"] boolValue];
        NSNumber *countNum = [msg[@"count"] isKindOfClass:[NSNumber class]] ? msg[@"count"] : nil;
        endStamp = csStr(msg, @"stamp");
        if (complete && countNum && countNum.unsignedIntegerValue == received && [endStamp isEqualToString:stamp]) {
          streamComplete = YES;
        }
        break;
      }
      if (![type isEqualToString:@"contact"]) continue;
      NSDictionary *item = [msg[@"contact"] isKindOfClass:[NSDictionary class]] ? msg[@"contact"] : nil;
      if (!item) continue;
      received++;
      if ((received % 10) == 0) csHeartbeat();

      NSString *aid = csStr(item, @"id");
      NSString *hash = csStr(item, @"hash");
      if (!csIsValidAndroidId(aid) || !csIsValidContactHash(hash)) continue;
      [seenIds addObject:aid];

      NSDictionary *existing = map[aid];
      if ([existing isKindOfClass:[NSDictionary class]] && [csStr(existing, @"hash") isEqualToString:hash]) {
        continue;
      }

      NSString *cnId = [existing isKindOfClass:[NSDictionary class]] ? csStr(existing, @"cnId") : @"";
      if (cnId.length > 0) {
        NSError *lookupErr = nil;
        CNContact *found = fetchNonUnifiedContact(store, cnId, keys, &lookupErr);
        if (lookupErr) {
          NSLog(@"contacts-sync: lookup failed during update: %@", lookupErr.localizedDescription);
          close(sock);
          return 2;
        }
        if (found) {
          CNMutableContact *mc = [found mutableCopy];
          populateContact(mc, item);
          [req updateContact:mc];
          // Mark updates pending before executeSaveRequest so an interrupted update followed by
          // reverting the Android contact to its previous content is never skipped as unchanged.
          stagedPending[aid] = @{@"cnId": cnId, @"hash": kContactsPendingHash};
          stagedFinal[aid] = @{@"cnId": cnId, @"hash": hash};
          batchUpd++;
        } else {
          CNMutableContact *mc = [[CNMutableContact alloc] init];
          populateContact(mc, item);
          [req addContact:mc toContainerWithIdentifier:containerId];
          stagedPending[aid] = @{@"cnId": mc.identifier, @"hash": kContactsPendingHash};
          stagedFinal[aid] = @{@"cnId": mc.identifier, @"hash": hash};
          batchAdd++;
        }
      } else {
        CNMutableContact *mc = [[CNMutableContact alloc] init];
        populateContact(mc, item);
        [req addContact:mc toContainerWithIdentifier:containerId];
        stagedPending[aid] = @{@"cnId": mc.identifier, @"hash": kContactsPendingHash};
        stagedFinal[aid] = @{@"cnId": mc.identifier, @"hash": hash};
        batchAdd++;
      }
    }
  }

  if (!streamComplete) {
    NSLog(@"contacts-sync: incomplete stream; skipping deletions");
    close(sock);
    return 2;
  }

  int finalFlush = flushBatch();
  if (finalFlush != 0) {
    close(sock);
    return finalFlush == 1 ? 0 : 2;
  }

  NSMutableArray<NSString *> *toDelete = [NSMutableArray array];
  for (NSString *aid in map) {
    if (![seenIds containsObject:aid]) [toDelete addObject:aid];
  }
  if (toDelete.count > 0) {
    CNSaveRequest *delReq = [[CNSaveRequest alloc] init];
    NSMutableArray<NSString *> *delAids = [NSMutableArray array];
    NSUInteger delBatch = 0;
    for (NSUInteger i = 0; i < toDelete.count; i++) {
      NSString *aid = toDelete[i];
      NSDictionary *entry = map[aid];
      NSString *cnId = [entry isKindOfClass:[NSDictionary class]] ? csStr(entry, @"cnId") : @"";
      if (cnId.length > 0) {
        NSError *lookupErr = nil;
        CNContact *found = fetchNonUnifiedContact(store, cnId, keys, &lookupErr);
        if (lookupErr) {
          NSLog(@"contacts-sync: lookup failed during delete: %@", lookupErr.localizedDescription);
          close(sock);
          return 2;
        }
        if (found) {
          [delReq deleteContact:[found mutableCopy]];
          delBatch++;
        }
      }
      [delAids addObject:aid];
      if (delBatch >= 25 || i + 1 == toDelete.count) {
        int prep = csSendControl(sock, @{@"op": @"prepare_commit", @"pending": @{}});
        if (prep != 1) {
          close(sock);
          return prep == 0 ? 0 : 2;
        }
        if (delBatch > 0) {
          NSError *delErr = nil;
          if (![store executeSaveRequest:delReq error:&delErr]) {
            NSLog(@"contacts-sync: delete batch failed: %@", delErr.localizedDescription);
            close(sock);
            return 2;
          }
          deleted += delBatch;
          delBatch = 0;
          delReq = [[CNSaveRequest alloc] init];
        }
        int committed = csSendControl(sock, @{@"op": @"commit", @"put": @{}, @"remove": delAids});
        if (committed != 1) {
          NSLog(@"contacts-sync: delete checkpoint failed");
          close(sock);
          return 2;
        }
        [map removeObjectsForKeys:delAids];
        [delAids removeAllObjects];
        csHeartbeat();
      }
    }
  }

  int finished = csSendControl(sock, @{@"op": @"finish", @"stamp": stamp});
  close(sock);
  if (finished == 0) return 0;
  if (finished != 1) {
    NSLog(@"contacts-sync: final applied stamp write failed");
    return 2;
  }
  NSLog(@"contacts-sync: +%lu ~%lu -%lu (total %lu)",
        (unsigned long)added, (unsigned long)updated, (unsigned long)deleted, (unsigned long)map.count);
  return 0;
}

static dispatch_queue_t contactsSyncQueue(void) {
  static dispatch_queue_t q;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    q = dispatch_queue_create("dev.idroid.contacts-sync", DISPATCH_QUEUE_SERIAL);
  });
  return q;
}

static int runContactsHelperProcess(void) {
  int hb[2] = {-1, -1};
  BOOL havePipe = (pipe(hb) == 0);
  if (havePipe) {
    fcntl(hb[0], F_SETFL, fcntl(hb[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(hb[0], F_SETFD, FD_CLOEXEC);
  }
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  if (havePipe) {
    posix_spawn_file_actions_adddup2(&actions, hb[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, hb[0]);
    posix_spawn_file_actions_addclose(&actions, hb[1]);
  }
  char *argv[] = {(char *)kSelf, (char *)kContactsHelper, NULL};
  pid_t pid;
  int err = posix_spawn(&pid, kSelf, havePipe ? &actions : NULL, NULL, argv, *_NSGetEnviron());
  posix_spawn_file_actions_destroy(&actions);
  if (havePipe) close(hb[1]);
  if (err != 0) {
    if (havePipe) close(hb[0]);
    NSLog(@"contacts-sync spawn failed: %s", strerror(err));
    return 2;
  }
  int status = 0;
  int idleMs = 0, totalMs = 0;
  char drain[128];
  for (;; idleMs += 50, totalMs += 50) {
    if (havePipe) {
      ssize_t n;
      while ((n = read(hb[0], drain, sizeof(drain))) > 0) {
        idleMs = 0;
      }
    }
    pid_t r = waitpid(pid, &status, WNOHANG);
    if (r == pid) break;
    if (r < 0 && errno != EINTR) {
      if (havePipe) close(hb[0]);
      return 2;
    }
    if (idleMs >= 60000 || totalMs >= 900000) {
      kill(pid, SIGKILL);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
      if (havePipe) close(hb[0]);
      NSLog(@"contacts-sync helper timed out (idle=%dms total=%dms)", idleMs, totalMs);
      return 2;
    }
    usleep(50000);
  }
  if (havePipe) close(hb[0]);
  return WIFEXITED(status) ? WEXITSTATUS(status) : 2;
}

static void triggerContactsSync(void) {
  dispatch_async(contactsSyncQueue(), ^{
    @autoreleasepool {
      for (int attempt = 0; attempt < 3; attempt++) {
        int rc = runContactsHelperProcess();
        if (rc != 2) break;
        sleep(5);
      }
    }
  });
}

static BOOL csBridgeAvailable(void) {
  int fd = open(kContactsDevice, O_RDWR | O_CLOEXEC);
  if (fd < 0) return NO;
  close(fd);
  return YES;
}

static void watchContactsSync(void) {
  dispatch_async(contactsSyncQueue(), ^{
    @autoreleasepool {
      sleep(8);
      if (!csBridgeAvailable()) return;
      for (int attempt = 0; attempt < 6; attempt++) {
        int rc = runContactsHelperProcess();
        if (rc != 2) break;
        sleep(8);
      }
    }
  });
}

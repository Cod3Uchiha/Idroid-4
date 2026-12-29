// SPDX-License-Identifier: GPL-3.0-or-later

// Differential one-way Android -> iOS contacts sync using Apple's Contacts.framework.
// Reads the staged JSON written by Android's ContactsSync.java and applies only added,
// changed, or removed Android-originated contacts via CNSaveRequest, leaving contacts
// created directly on iOS untouched. Logs counts only — never personal contact data.
#pragma once

#import <Contacts/Contacts.h>
#import <Foundation/Foundation.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

static const char kContactsHelper[] = "--sync-contacts";
static NSString *const kContactsJson = @"/private/var/mobile/Library/Caches/idroid-contacts.json";
static NSString *const kContactsAppliedSha = @"/private/var/mobile/Library/Caches/idroid-contacts.applied.sha256";
static NSString *const kContactsMap = @"/private/var/mobile/Library/Caches/idroid-contacts-map.json";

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

static NSDateComponents *csParseBirthday(NSString *bday) {
  if (bday.length == 0) return nil;
  NSDateComponents *dc = [[NSDateComponents alloc] init];
  if ([bday hasPrefix:@"--"]) {
    NSArray<NSString *> *parts = [[bday substringFromIndex:2] componentsSeparatedByString:@"-"];
    if (parts.count != 2) return nil;
    NSInteger m = parts[0].integerValue;
    NSInteger d = parts[1].integerValue;
    if (m < 1 || m > 12 || d < 1 || d > 31) return nil;
    dc.month = m;
    dc.day = d;
    return dc;
  }
  NSArray<NSString *> *parts = [bday componentsSeparatedByString:@"-"];
  if (parts.count != 3) return nil;
  NSInteger y = parts[0].integerValue;
  NSInteger m = parts[1].integerValue;
  NSInteger d = parts[2].integerValue;
  if (y < 1900 || m < 1 || m > 12 || d < 1 || d > 31) return nil;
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

static BOOL writeJsonAtomic(id obj, NSString *path) {
  NSError *err = nil;
  NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:0 error:&err];
  if (!data || err) return NO;
  return [data writeToFile:path options:NSDataWritingAtomic error:&err];
}

// Returns 0 on success/no-op, 2 on transient error (retry later), 1 on fatal error.
static int contactsSyncHelper(void) {
  if (getuid() == 0) {
    if (setgid(501) != 0 || setuid(501) != 0) {
      NSLog(@"contacts-sync: failed to drop privileges to mobile (501)");
      return 1;
    }
    setenv("HOME", "/private/var/mobile", 1);
  }

  NSData *jsonData = [NSData dataWithContentsOfFile:kContactsJson];
  if (!jsonData) return 0;

  NSError *err = nil;
  id parsed = [NSJSONSerialization JSONObjectWithData:jsonData options:0 error:&err];
  if (![parsed isKindOfClass:[NSDictionary class]] || err) {
    NSLog(@"contacts-sync: invalid JSON: %@", err.localizedDescription);
    return 1;
  }
  NSDictionary *doc = (NSDictionary *)parsed;
  NSString *sha = csStr(doc, @"sha256");
  NSArray *contacts = [doc[@"contacts"] isKindOfClass:[NSArray class]] ? doc[@"contacts"] : @[];
  if (sha.length == 0) return 1;

  NSString *appliedSha = [[NSString stringWithContentsOfFile:kContactsAppliedSha
                                                    encoding:NSUTF8StringEncoding
                                                       error:nil]
      stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
  if ([sha isEqualToString:appliedSha]) return 0;

  NSMutableDictionary<NSString *, NSDictionary *> *map = [NSMutableDictionary dictionary];
  NSData *mapData = [NSData dataWithContentsOfFile:kContactsMap];
  if (mapData) {
    id mp = [NSJSONSerialization JSONObjectWithData:mapData options:0 error:nil];
    if ([mp isKindOfClass:[NSDictionary class]]) [map addEntriesFromDictionary:(NSDictionary *)mp];
  }

  CNContactStore *store = [[CNContactStore alloc] init];
  NSString *containerId = [store defaultContainerIdentifier];
  if (containerId.length == 0) {
    NSArray<CNContainer *> *containers = [store containersMatchingPredicate:nil error:&err];
    if (err || containers.count == 0) {
      NSLog(@"contacts-sync: contactsd not ready: %@", err.localizedDescription ?: @"no containers");
      return 2;
    }
    containerId = containers.firstObject.identifier;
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

  NSMutableSet<NSString *> *seenIds = [NSMutableSet setWithCapacity:contacts.count];
  __block NSUInteger added = 0, updated = 0;
  NSUInteger deleted = 0;

  __block CNSaveRequest *req = [[CNSaveRequest alloc] init];
  NSMutableDictionary<NSString *, NSDictionary *> *staged = [NSMutableDictionary dictionary];
  __block NSUInteger batchAdd = 0, batchUpd = 0;

  BOOL (^flushBatch)(void) = ^BOOL(void) {
    if (batchAdd == 0 && batchUpd == 0) return YES;
    NSError *saveErr = nil;
    if (![store executeSaveRequest:req error:&saveErr]) {
      NSLog(@"contacts-sync: save batch failed: %@", saveErr.localizedDescription);
      return NO;
    }
    [map addEntriesFromDictionary:staged];
    added += batchAdd;
    updated += batchUpd;
    [staged removeAllObjects];
    batchAdd = 0;
    batchUpd = 0;
    return YES;
  };

  for (id rawItem in contacts) {
    if (![rawItem isKindOfClass:[NSDictionary class]]) continue;
    NSDictionary *item = (NSDictionary *)rawItem;
    NSString *aid = csStr(item, @"id");
    NSString *hash = csStr(item, @"hash");
    if (aid.length == 0 || hash.length == 0) continue;
    [seenIds addObject:aid];

    NSDictionary *existing = map[aid];
    if ([existing isKindOfClass:[NSDictionary class]] && [csStr(existing, @"hash") isEqualToString:hash]) {
      continue;
    }

    NSString *cnId = [existing isKindOfClass:[NSDictionary class]] ? csStr(existing, @"cnId") : @"";
    if (cnId.length > 0) {
      CNContact *found = [store unifiedContactWithIdentifier:cnId keysToFetch:keys error:nil];
      if (found) {
        CNMutableContact *mc = [found mutableCopy];
        populateContact(mc, item);
        [req updateContact:mc];
        staged[aid] = @{@"cnId": cnId, @"hash": hash};
        batchUpd++;
      } else {
        CNMutableContact *mc = [[CNMutableContact alloc] init];
        populateContact(mc, item);
        [req addContact:mc toContainerWithIdentifier:containerId];
        staged[aid] = @{@"cnId": mc.identifier, @"hash": hash};
        batchAdd++;
      }
    } else {
      CNMutableContact *mc = [[CNMutableContact alloc] init];
      populateContact(mc, item);
      [req addContact:mc toContainerWithIdentifier:containerId];
      staged[aid] = @{@"cnId": mc.identifier, @"hash": hash};
      batchAdd++;
    }

    if (batchAdd + batchUpd >= 50) {
      if (!flushBatch()) {
        writeJsonAtomic(map, kContactsMap);
        return 2;
      }
      req = [[CNSaveRequest alloc] init];
    }
  }
  if (!flushBatch()) {
    writeJsonAtomic(map, kContactsMap);
    return 2;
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
        CNContact *found = [store unifiedContactWithIdentifier:cnId keysToFetch:keys error:nil];
        if (found) {
          [delReq deleteContact:[found mutableCopy]];
          delBatch++;
        }
      }
      [delAids addObject:aid];
      if (delBatch >= 50 || i + 1 == toDelete.count) {
        if (delBatch > 0) {
          NSError *delErr = nil;
          if (![store executeSaveRequest:delReq error:&delErr]) {
            NSLog(@"contacts-sync: delete batch failed: %@", delErr.localizedDescription);
            writeJsonAtomic(map, kContactsMap);
            return 2;
          }
          deleted += delBatch;
          delBatch = 0;
          delReq = [[CNSaveRequest alloc] init];
        }
        [map removeObjectsForKeys:delAids];
        [delAids removeAllObjects];
      }
    }
  }

  writeJsonAtomic(map, kContactsMap);
  [[sha stringByAppendingString:@"\n"] writeToFile:kContactsAppliedSha
                                         atomically:YES
                                           encoding:NSUTF8StringEncoding
                                              error:nil];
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
  char *argv[] = {(char *)kSelf, (char *)kContactsHelper, NULL};
  pid_t pid;
  int err = posix_spawn(&pid, kSelf, NULL, NULL, argv, *_NSGetEnviron());
  if (err != 0) {
    NSLog(@"contacts-sync spawn failed: %s", strerror(err));
    return 2;
  }
  int status = 0;
  for (int waited = 0;; waited += 50) {
    pid_t r = waitpid(pid, &status, WNOHANG);
    if (r == pid) break;
    if (r < 0 && errno != EINTR) return 2;
    if (waited >= 30000) {
      kill(pid, SIGKILL);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
      NSLog(@"contacts-sync helper timed out");
      return 2;
    }
    usleep(50000);
  }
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

static void watchContactsSync(void) {
  dispatch_async(contactsSyncQueue(), ^{
    @autoreleasepool {
      sleep(8);
      for (int attempt = 0; attempt < 6; attempt++) {
        int rc = runContactsHelperProcess();
        if (rc != 2) break;
        sleep(8);
      }
    }
  });
}

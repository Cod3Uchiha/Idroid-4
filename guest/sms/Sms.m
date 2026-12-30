// SPDX-License-Identifier: GPL-3.0-or-later

// Bridges SMS between iOS's Messages app and the Android phone's SIM card over ikernel's
// MobileSMS-only sysctl link (net.idroid.sms.*, kernel/sms.h). iOS has no baseband here, so
// Messages normally disables its send button and cannot hand an SMS to a carrier. This library
// is loaded into MobileSMS only (kernel/proc.cpp). When enabled in Android Settings
// (GuestSms.java), it enables the send button, sends single-recipient SMS without a confirmation
// dialog (ikernel verifies com.apple.MobileSMS as platform binary), clears the draft on sent, and
// best-effort inserts sent/incoming bubbles into IMChat.
//
// The ChatKit/IMCore classes and selectors named here are looked up dynamically; if a class or
// selector is absent on another build, that hook is skipped and Messages behaves normally.
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

static NSString *const kStringsFile = @"/private/var/mobile/Library/Caches/dev.idroid.sms/.strings";
static const NSInteger kMaxDigits = 20;
static const NSUInteger kMaxAddressBytes = 64;
static const NSUInteger kMaxBodyBytes = 2048;
static const double kDedupeWindowSec = 1.0;

static const uint32_t kFlagSendEnabled = 1u << 0;
static const uint32_t kFlagRecvEnabled = 1u << 1;

static const uint32_t kStatusNone = 0;
static const uint32_t kStatusDispatched = 1;
static const uint32_t kStatusSent = 2;
static const uint32_t kStatusFailed = 3;

@interface NSObject (iDroidSmsPrivate)
- (NSArray *)recipients;
- (NSString *)rawAddress;
- (NSString *)address;
- (id)chat;
- (id)conversation;
- (id)composeRecipientSelectionController;
- (id)recipientSelectionController;
- (id)entryView;
- (id)contentView;
- (id)textView;
- (id)composition;
- (void)setComposition:(id)composition;
- (void)setText:(NSString *)text;
- (UIButton *)sendButton;
- (UIButton *)glassSendButton;
- (void)setSendButtonEnabled:(BOOL)enabled;
- (BOOL)hasText;
- (void)sms_noop;
+ (id)sharedInstance;
- (id)existingChatWithChatIdentifier:(NSString *)ident;
- (id)activeSMSAccount;
- (id)__ck_defaultAccountForService:(id)service;
- (id)imHandleWithID:(NSString *)handleID alreadyCanonical:(BOOL)canonical;
- (id)chatForIMHandle:(id)handle;
- (id)messageItem;
@end

static BOOL (*gOrigCanSendToRecipients)(id, SEL, id, BOOL);
static BOOL (*gOrigCanSendComposition)(id, SEL, id, id *);
static BOOL (*gOrigCarrierDisabled)(id, SEL);
static void (*gOrigSendMessage)(id, SEL, id, BOOL);
static void (*gOrigSendMessageOnService)(id, SEL, id, id, BOOL);
static void (*gOrigChatSendHit)(id, SEL, id);
static void (*gOrigChatSendHitDisabled)(id, SEL, id);
static void (*gOrigNotifSendHit)(id, SEL, id);
static void (*gOrigNotifSendHitDisabled)(id, SEL, id);
static void (*gOrigEntryLayout)(id, SEL);
static void (*gOrigEntryTouchUp)(id, SEL, id);
static BOOL (*gOrigIsSendEnabled)(id, SEL);
static BOOL (*gOrigSendEnabled)(id, SEL);
static BOOL (*gOrigAllowDisabledSend)(id, SEL);

static pthread_mutex_t gStateLock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t gPendingRequestId;
static NSString *gLastKey;
static CFAbsoluteTime gLastTime;

static uint32_t smsStateFlags(void) {
  uint32_t flags = 0;
  size_t len = sizeof(flags);
  if (sysctlbyname("net.idroid.sms.state", &flags, &len, NULL, 0) != 0 || len != sizeof(flags)) {
    return 0;
  }
  return flags;
}

static BOOL smsEnabled(void) {
  return (smsStateFlags() & kFlagSendEnabled) != 0;
}

static BOOL smsRecvEnabled(void) {
  return (smsStateFlags() & kFlagRecvEnabled) != 0;
}

static NSDictionary<NSString *, NSString *> *loadStrings(void) {
  NSString *raw = [NSString stringWithContentsOfFile:kStringsFile
                                            encoding:NSUTF8StringEncoding
                                               error:nil];
  if (!raw.length) return @{};
  NSMutableDictionary<NSString *, NSString *> *out = [NSMutableDictionary dictionary];
  for (NSString *line in
       [raw componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
    NSRange eq = [line rangeOfString:@"="];
    if (eq.location == NSNotFound || eq.location == 0) continue;
    NSString *key = [line substringToIndex:eq.location];
    NSString *value = [line substringFromIndex:eq.location + 1];
    if (value.length) out[key] = value;
  }
  return out;
}

static NSString *localizedString(NSString *key, NSString *fallback) {
  NSString *value = loadStrings()[key];
  return value.length ? value : fallback;
}

static UIViewController *topViewController(void) {
  UIWindow *window = nil;
  for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
    if (![scene isKindOfClass:UIWindowScene.class]) continue;
    UIWindowScene *ws = (UIWindowScene *)scene;
    for (UIWindow *candidate in ws.windows) {
      if (candidate.isKeyWindow) {
        window = candidate;
        break;
      }
      if (!window) window = candidate;
    }
    if (window.isKeyWindow) break;
  }
  UIViewController *vc = window.rootViewController;
  while (vc.presentedViewController) vc = vc.presentedViewController;
  return vc;
}

static void showAlert(NSString *message) {
  dispatch_async(dispatch_get_main_queue(), ^{
    UIViewController *vc = topViewController();
    if (!vc || !message.length) return;
    NSString *title = localizedString(@"alert_title", @"SMS");
    NSString *ok = localizedString(@"ok", @"OK");
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:title
                                            message:message
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:ok
                                              style:UIAlertActionStyleDefault
                                            handler:nil]];
    [vc presentViewController:alert animated:YES completion:nil];
  });
}

static NSString *normalizeNumber(NSString *raw) {
  if (![raw isKindOfClass:NSString.class] || !raw.length) return nil;
  NSMutableString *out = [NSMutableString stringWithCapacity:raw.length];
  NSInteger digits = 0;
  for (NSUInteger i = 0; i < raw.length; i++) {
    unichar c = [raw characterAtIndex:i];
    if (c >= 0x0660 && c <= 0x0669) c = (unichar)('0' + (c - 0x0660));  // Arabic-Indic
    else if (c >= 0x06F0 && c <= 0x06F9) c = (unichar)('0' + (c - 0x06F0));  // Persian
    if (c == '+') {
      if (out.length > 0) return nil;
      [out appendString:@"+"];
    } else if (c >= '0' && c <= '9') {
      if (++digits > kMaxDigits) return nil;
      [out appendFormat:@"%C", c];
    } else if (c == ' ' || c == '\t' || c == '-' || c == '(' || c == ')' || c == '.' ||
               c == 0x00A0 || c == 0x200E || c == 0x200F) {
      continue;
    } else {
      return nil;
    }
  }
  return digits > 0 ? out : nil;
}

static NSArray<NSString *> *addressesFromArray(id maybeArray) {
  if (![maybeArray isKindOfClass:NSArray.class]) return @[];
  NSMutableArray<NSString *> *result = [NSMutableArray array];
  for (id item in (NSArray *)maybeArray) {
    NSString *raw = nil;
    if ([item respondsToSelector:@selector(rawAddress)]) raw = [item rawAddress];
    if (!raw.length && [item respondsToSelector:@selector(address)]) raw = [item address];
    if ([item isKindOfClass:NSString.class]) raw = (NSString *)item;
    if (raw.length) [result addObject:raw];
  }
  return result;
}

static NSArray<NSString *> *recipientsFromObject(id obj) {
  if (!obj) return @[];
  NSArray<NSString *> *found = nil;
  if ([obj respondsToSelector:@selector(recipients)]) {
    found = addressesFromArray([obj recipients]);
    if (found.count) return found;
  }
  if ([obj respondsToSelector:@selector(chat)]) {
    id chat = [obj chat];
    if (chat && [chat respondsToSelector:@selector(recipients)]) {
      found = addressesFromArray([chat recipients]);
      if (found.count) return found;
    }
  }
  if ([obj respondsToSelector:@selector(conversation)]) {
    id conv = [obj conversation];
    if (conv && conv != obj) {
      found = recipientsFromObject(conv);
      if (found.count) return found;
    }
  }
  if ([obj respondsToSelector:@selector(composeRecipientSelectionController)]) {
    id sel = [obj composeRecipientSelectionController];
    if (sel && [sel respondsToSelector:@selector(recipients)]) {
      found = addressesFromArray([sel recipients]);
      if (found.count) return found;
    }
  }
  if ([obj respondsToSelector:@selector(recipientSelectionController)]) {
    id sel = [obj recipientSelectionController];
    if (sel && [sel respondsToSelector:@selector(recipients)]) {
      found = addressesFromArray([sel recipients]);
      if (found.count) return found;
    }
  }
  return @[];
}

static NSString *textValue(id obj) {
  if (!obj) return nil;
  SEL sel = sel_registerName("text");
  if (![obj respondsToSelector:sel]) return nil;
  id t = ((id (*)(id, SEL))objc_msgSend)(obj, sel);
  if ([t isKindOfClass:NSAttributedString.class]) return [(NSAttributedString *)t string];
  if ([t isKindOfClass:NSString.class]) return (NSString *)t;
  return nil;
}

static NSString *textFromComposition(id composition) {
  return textValue(composition);
}

static NSString *textFromEntryView(id entry) {
  if (!entry) return nil;
  if ([entry respondsToSelector:@selector(composition)]) {
    NSString *t = textFromComposition([entry composition]);
    if (t.length) return t;
  }
  if ([entry respondsToSelector:@selector(contentView)]) {
    id content = [entry contentView];
    if (content && [content respondsToSelector:@selector(textView)]) {
      return textValue([content textView]);
    }
  }
  return nil;
}

static void clearEntryView(id entry) {
  if (!entry) return;
  if ([entry respondsToSelector:@selector(setComposition:)]) {
    @try {
      [entry setComposition:nil];
    } @catch (NSException *ignored) {
    }
  }
  if ([entry respondsToSelector:@selector(contentView)]) {
    id content = [entry contentView];
    if (content && [content respondsToSelector:@selector(textView)]) {
      id tv = [content textView];
      if (tv && [tv respondsToSelector:@selector(setText:)]) {
        @try {
          [tv setText:@""];
        } @catch (NSException *ignored) {
        }
      }
    }
  }
}

static void finishPendingRequest(uint64_t reqId, BOOL clearDedupe) {
  pthread_mutex_lock(&gStateLock);
  if (gPendingRequestId == reqId) {
    gPendingRequestId = 0;
  }
  if (clearDedupe) {
    gLastKey = nil;
    gLastTime = 0;
  }
  pthread_mutex_unlock(&gStateLock);
}

static void clearDraftIfUnchanged(id source, id entry, NSString *expectedNumber,
                                  NSString *expectedBody) {
  dispatch_async(dispatch_get_main_queue(), ^{
    if (!source || !entry) return;
    NSArray<NSString *> *currentRecipients = recipientsFromObject(source);
    if (currentRecipients.count != 1) return;
    NSString *currentNumber = normalizeNumber(currentRecipients.firstObject);
    if (!currentNumber || ![currentNumber isEqualToString:expectedNumber]) return;
    NSString *currentBody = textFromEntryView(entry);
    if (!currentBody || ![currentBody isEqualToString:expectedBody]) return;
    clearEntryView(entry);
  });
}

static id resolveIMChat(id source, NSString *address) {
  if (source) {
    if ([source respondsToSelector:@selector(chat)]) {
      id c = [source chat];
      if (c) return c;
    }
    if ([source respondsToSelector:@selector(conversation)]) {
      id conv = [source conversation];
      if (conv && [conv respondsToSelector:@selector(chat)]) {
        id c = [conv chat];
        if (c) return c;
      }
    }
  }
  Class regCls = NSClassFromString(@"IMChatRegistry");
  if (!regCls || ![regCls respondsToSelector:@selector(sharedInstance)]) return nil;
  id reg = [regCls sharedInstance];
  if (!reg) return nil;
  if (address.length && [reg respondsToSelector:@selector(existingChatWithChatIdentifier:)]) {
    id c = [reg existingChatWithChatIdentifier:address];
    if (c) return c;
  }
  Class acctCls = NSClassFromString(@"IMAccountController");
  id acct = nil;
  if (acctCls && [acctCls respondsToSelector:@selector(sharedInstance)]) {
    id ac = [acctCls sharedInstance];
    if (ac && [ac respondsToSelector:@selector(activeSMSAccount)]) {
      acct = [ac activeSMSAccount];
    }
  }
  if (acct && address.length && [acct respondsToSelector:@selector(imHandleWithID:alreadyCanonical:)] &&
      [reg respondsToSelector:@selector(chatForIMHandle:)]) {
    id handle = [acct imHandleWithID:address alreadyCanonical:NO];
    if (handle) {
      id c = [reg chatForIMHandle:handle];
      if (c) return c;
    }
  }
  return nil;
}

static id buildIMMessage(NSString *body, NSDate *date, BOOL fromMe, id chat) {
  Class msgCls = NSClassFromString(@"IMMessage");
  if (!msgCls) return nil;
  NSAttributedString *text = [[NSAttributedString alloc] initWithString:body];
  NSString *guid = [[NSUUID UUID] UUIDString];
  // IMMessageFlags: 0x01 finished, 0x04 fromMe, 0x1000 delivered, 0x8000 sent (standard IMCore bits).
  unsigned long long flags = fromMe ? (0x01ULL | 0x04ULL | 0x8000ULL) : (0x01ULL | 0x1000ULL);
  SEL initWithSender = sel_registerName("initWithSender:time:text:fileTransferGUIDs:flags:error:guid:subject:");
  if ([msgCls instancesRespondToSelector:initWithSender]) {
    id sender = nil;
    if (!fromMe && chat && [chat respondsToSelector:sel_registerName("recipient")]) {
      sender = ((id (*)(id, SEL))objc_msgSend)(chat, sel_registerName("recipient"));
    }
    @try {
      // init* consumes self (+1) and returns a retained (+1) object; bridge explicitly under ARC.
      void *rawSelf = (__bridge_retained void *)[msgCls alloc];
      void *rawMsg = ((void *(*)(void *, SEL, id, id, id, id, unsigned long long, id, id, id))objc_msgSend)(
          rawSelf, initWithSender, sender, date ?: [NSDate date], text, nil, flags, nil, guid, nil);
      return (__bridge_transfer id)rawMsg;
    } @catch (NSException *e) {
      NSLog(@"idroid-sms: IMMessage init exception: %@", e);
    }
  }
  return nil;
}

static void populateItemMetadata(id item, id chat, NSString *address, NSDate *date, BOOL fromMe) {
  if (!item) return;
  SEL setHandle = sel_registerName("setHandle:");
  SEL setService = sel_registerName("setService:");
  SEL setAccount = sel_registerName("setAccount:");
  SEL setAccountID = sel_registerName("setAccountID:");
  SEL setTimeDelivered = sel_registerName("setTimeDelivered:");
  SEL setTimeRead = sel_registerName("setTimeRead:");
  if (address.length && [item respondsToSelector:setHandle]) {
    ((void (*)(id, SEL, id))objc_msgSend)(item, setHandle, address);
  }
  if ([item respondsToSelector:setService]) {
    ((void (*)(id, SEL, id))objc_msgSend)(item, setService, @"SMS");
  }
  if (date && [item respondsToSelector:setTimeDelivered]) {
    ((void (*)(id, SEL, id))objc_msgSend)(item, setTimeDelivered, date);
  }
  if (fromMe && date && [item respondsToSelector:setTimeRead]) {
    ((void (*)(id, SEL, id))objc_msgSend)(item, setTimeRead, date);
  }
  if (chat && [chat respondsToSelector:sel_registerName("account")]) {
    id acct = ((id (*)(id, SEL))objc_msgSend)(chat, sel_registerName("account"));
    if (acct) {
      if ([acct respondsToSelector:sel_registerName("login")] &&
          [item respondsToSelector:setAccount]) {
        id login = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("login"));
        if (login) ((void (*)(id, SEL, id))objc_msgSend)(item, setAccount, login);
      }
      if ([acct respondsToSelector:sel_registerName("uniqueID")] &&
          [item respondsToSelector:setAccountID]) {
        id uid = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("uniqueID"));
        if (uid) ((void (*)(id, SEL, id))objc_msgSend)(item, setAccountID, uid);
      }
    }
  }
}

static void persistMessageItem(id item, id chat, NSString *address, BOOL fromMe) {
  if (!item) return;
  NSString *chatGUID = nil;
  if (chat && [chat respondsToSelector:sel_registerName("guid")]) {
    chatGUID = ((id (*)(id, SEL))objc_msgSend)(chat, sel_registerName("guid"));
  }
  NSMutableArray *targets = [NSMutableArray array];
  Class dcCls = NSClassFromString(@"IMDaemonController");
  if (dcCls && [dcCls respondsToSelector:@selector(sharedInstance)]) {
    id dc = [dcCls sharedInstance];
    if (dc) {
      [targets addObject:dc];
      SEL proxySel = sel_registerName("remoteObjectProxy");
      if ([dc respondsToSelector:proxySel]) {
        @try {
          id proxy = ((id (*)(id, SEL))objc_msgSend)(dc, proxySel);
          if (proxy) [targets addObject:proxy];
        } @catch (NSException *ignored) {
        }
      }
      SEL reqSel = sel_registerName("requestHandler");
      if ([dc respondsToSelector:reqSel]) {
        @try {
          id rh = ((id (*)(id, SEL))objc_msgSend)(dc, reqSel);
          if (rh) [targets addObject:rh];
        } @catch (NSException *ignored) {
        }
      }
    }
  }
  if (chat) [targets addObject:chat];

  SEL insertRecv = sel_registerName("insertReceivedMessage:forChat:style:serviceName:");
  SEL storeInGUID = sel_registerName("storeItem:inChatGUID:");
  SEL storeToChat = sel_registerName("storeItem:toChat:style:");
  SEL storeForce = sel_registerName("storeItem:forceReplace:");
  SEL updateMsg = sel_registerName("updateMessage:");

  for (id t in targets) {
    if (address.length && [t respondsToSelector:insertRecv]) {
      @try {
        ((void (*)(id, SEL, id, id, unsigned char, id))objc_msgSend)(
            t, insertRecv, item, address, 45, @"SMS");
        NSLog(@"idroid-sms: persisted via %@ insertReceivedMessage: (fromMe=%d)",
              NSStringFromClass([t class]), fromMe);
        return;
      } @catch (NSException *e) {
        NSLog(@"idroid-sms: insertReceivedMessage: failed on %@: %@",
              NSStringFromClass([t class]), e);
      }
    }
    if (chatGUID.length && [t respondsToSelector:storeInGUID]) {
      @try {
        ((void (*)(id, SEL, id, id))objc_msgSend)(t, storeInGUID, item, chatGUID);
        NSLog(@"idroid-sms: persisted via %@ storeItem:inChatGUID: (fromMe=%d)",
              NSStringFromClass([t class]), fromMe);
        return;
      } @catch (NSException *e) {
        NSLog(@"idroid-sms: storeItem:inChatGUID: failed on %@: %@",
              NSStringFromClass([t class]), e);
      }
    }
    if (address.length && [t respondsToSelector:storeToChat]) {
      @try {
        ((void (*)(id, SEL, id, id, unsigned char))objc_msgSend)(
            t, storeToChat, item, address, 45);
        NSLog(@"idroid-sms: persisted via %@ storeItem:toChat:style: (fromMe=%d)",
              NSStringFromClass([t class]), fromMe);
        return;
      } @catch (NSException *e) {
        NSLog(@"idroid-sms: storeItem:toChat:style: failed on %@: %@",
              NSStringFromClass([t class]), e);
      }
    }
    if ([t respondsToSelector:storeForce]) {
      @try {
        ((void (*)(id, SEL, id, BOOL))objc_msgSend)(t, storeForce, item, YES);
        NSLog(@"idroid-sms: persisted via %@ storeItem:forceReplace: (fromMe=%d)",
              NSStringFromClass([t class]), fromMe);
        return;
      } @catch (NSException *e) {
        NSLog(@"idroid-sms: storeItem:forceReplace: failed on %@: %@",
              NSStringFromClass([t class]), e);
      }
    }
    if ([t respondsToSelector:updateMsg]) {
      @try {
        ((void (*)(id, SEL, id))objc_msgSend)(t, updateMsg, item);
        NSLog(@"idroid-sms: persisted via %@ updateMessage: (fromMe=%d)",
              NSStringFromClass([t class]), fromMe);
        return;
      } @catch (NSException *e) {
        NSLog(@"idroid-sms: updateMessage: failed on %@: %@",
              NSStringFromClass([t class]), e);
      }
    }
  }
  NSLog(@"idroid-sms: no persist selector found (targets=%lu, fromMe=%d)",
        (unsigned long)targets.count, fromMe);
}

static id buildIMMessageItem(NSString *address, NSString *body, NSDate *date, BOOL fromMe,
                             id chat, id msg) {
  if (msg) {
    SEL toItem = sel_registerName("_imMessageItem");
    if ([msg respondsToSelector:toItem]) {
      @try {
        id item = ((id (*)(id, SEL))objc_msgSend)(msg, toItem);
        if (item) {
          populateItemMetadata(item, chat, address, date, fromMe);
          return item;
        }
      } @catch (NSException *e) {
        NSLog(@"idroid-sms: _imMessageItem exception: %@", e);
      }
    }
  }
  Class itemCls = NSClassFromString(@"IMMessageItem");
  if (!itemCls) return nil;
  NSAttributedString *text = [[NSAttributedString alloc] initWithString:body];
  NSString *guid = [[NSUUID UUID] UUIDString];
  unsigned long long flags = fromMe ? (0x01ULL | 0x04ULL | 0x8000ULL) : (0x01ULL | 0x1000ULL);
  SEL initItem = sel_registerName(
      "initWithSender:time:body:attributes:fileTransferGUIDs:flags:error:guid:threadIdentifier:");
  if ([itemCls instancesRespondToSelector:initItem]) {
    @try {
      void *rawSelf = (__bridge_retained void *)[itemCls alloc];
      void *rawItem = ((void *(*)(void *, SEL, id, id, id, id, id, unsigned long long, id, id, id))objc_msgSend)(
          rawSelf, initItem, fromMe ? nil : address, date ?: [NSDate date], text, nil, nil, flags, nil, guid, nil);
      id item = (__bridge_transfer id)rawItem;
      populateItemMetadata(item, chat, address, date, fromMe);
      return item;
    } @catch (NSException *e) {
      NSLog(@"idroid-sms: IMMessageItem init exception: %@", e);
    }
  }
  return nil;
}

static void insertChatBubble(id source, NSString *address, NSString *body, NSDate *date, BOOL fromMe) {
  if (!address.length || !body.length) return;
  __weak id weakSource = source;
  dispatch_async(dispatch_get_main_queue(), ^{
    id chat = resolveIMChat(weakSource, address);
    if (!chat) {
      NSLog(@"idroid-sms: no IMChat found for %@ (fromMe=%d)", address, fromMe);
      return;
    }
    id msg = buildIMMessage(body, date, fromMe, chat);
    id item = buildIMMessageItem(address, body, date, fromMe, chat, msg);
    if (!item && !msg) {
      NSLog(@"idroid-sms: could not build IMMessage or IMMessageItem (fromMe=%d)", fromMe);
      return;
    }

    SEL incomingItemSel = sel_registerName("_handleIncomingItem:");
    SEL incomingItemUpdSel = sel_registerName("_handleIncomingItem:updateRecipient:");
    SEL handleItemSel = sel_registerName("_handleItem:");
    SEL insertHistSel = sel_registerName("insertHistoricalMessages:queryID:isRefresh:isHistoryQuery:");

    if (item && [chat respondsToSelector:incomingItemSel]) {
      @try {
        ((void (*)(id, SEL, id))objc_msgSend)(chat, incomingItemSel, item);
        NSLog(@"idroid-sms: inserted via _handleIncomingItem: (fromMe=%d)", fromMe);
        persistMessageItem(item, chat, address, fromMe);
        return;
      } @catch (NSException *e) {
        NSLog(@"idroid-sms: _handleIncomingItem: failed: %@", e);
      }
    }
    if (item && [chat respondsToSelector:incomingItemUpdSel]) {
      @try {
        ((void (*)(id, SEL, id, BOOL))objc_msgSend)(chat, incomingItemUpdSel, item, NO);
        NSLog(@"idroid-sms: inserted via _handleIncomingItem:updateRecipient: (fromMe=%d)", fromMe);
        persistMessageItem(item, chat, address, fromMe);
        return;
      } @catch (NSException *e) {
        NSLog(@"idroid-sms: _handleIncomingItem:updateRecipient: failed: %@", e);
      }
    }
    if (item && [chat respondsToSelector:handleItemSel]) {
      @try {
        ((void (*)(id, SEL, id))objc_msgSend)(chat, handleItemSel, item);
        NSLog(@"idroid-sms: inserted via _handleItem: (fromMe=%d)", fromMe);
        persistMessageItem(item, chat, address, fromMe);
        return;
      } @catch (NSException *e) {
        NSLog(@"idroid-sms: _handleItem: failed: %@", e);
      }
    }
    if (msg && [chat respondsToSelector:insertHistSel]) {
      @try {
        ((void (*)(id, SEL, id, id, BOOL, BOOL))objc_msgSend)(
            chat, insertHistSel, @[ msg ], [[NSUUID UUID] UUIDString], YES, NO);
        NSLog(@"idroid-sms: inserted via insertHistoricalMessages: (fromMe=%d)", fromMe);
        return;
      } @catch (NSException *e) {
        NSLog(@"idroid-sms: insertHistoricalMessages: failed: %@", e);
      }
    }
    NSLog(@"idroid-sms: IMChat %@ lacks insert selector (item=%d inItem=%d inItemUpd=%d hItem=%d hist=%d)",
          NSStringFromClass([chat class]),
          item != nil,
          [chat respondsToSelector:incomingItemSel],
          [chat respondsToSelector:incomingItemUpdSel],
          [chat respondsToSelector:handleItemSel],
          [chat respondsToSelector:insertHistSel]);
  });
}

static void watchAnswer(uint64_t reqId, id source, id entry, NSString *expectedNumber,
                        NSString *expectedBody) {
  __weak id weakSource = source;
  __weak id weakEntry = entry;
  dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
  dispatch_async(q, ^{
    struct {
      uint64_t id;
      uint32_t seen;
    } req = {reqId, kStatusNone};
    for (int step = 0; step < 3; step++) {
      uint32_t st = kStatusNone;
      size_t outLen = sizeof(st);
      if (sysctlbyname("net.idroid.sms.status", &st, &outLen, &req, sizeof(req)) != 0) {
        if (req.seen >= kStatusDispatched) {
          finishPendingRequest(reqId, NO);
          showAlert(localizedString(
              @"status_unknown",
              @"SMS status is unknown. Check your Android Messages app before sending again."));
        } else {
          finishPendingRequest(reqId, YES);
          showAlert(localizedString(@"not_sent", @"Could not send SMS."));
        }
        return;
      }
      if (st == kStatusSent) {
        finishPendingRequest(reqId, NO);
        clearDraftIfUnchanged(weakSource, weakEntry, expectedNumber, expectedBody);
        insertChatBubble(weakSource, expectedNumber, expectedBody, [NSDate date], YES);
        return;
      }
      if (st == kStatusFailed) {
        finishPendingRequest(reqId, YES);
        showAlert(localizedString(@"not_sent", @"Could not send SMS."));
        return;
      }
      if (st == kStatusDispatched) {
        req.seen = kStatusDispatched;
      }
    }
    finishPendingRequest(reqId, NO);
    showAlert(localizedString(
        @"status_unknown",
        @"SMS status is unknown. Check your Android Messages app before sending again."));
  });
}

static void *inboundLoop(void *arg) {
  (void)arg;
  uint64_t seenSeq = 0;
  uint8_t buf[20 + kMaxAddressBytes + kMaxBodyBytes];
  for (;;) {
    @autoreleasepool {
      if (!smsRecvEnabled()) {
        sleep(2);
        continue;
      }
      size_t outLen = sizeof(buf);
      if (sysctlbyname("net.idroid.sms.recv", buf, &outLen, &seenSeq, sizeof(seenSeq)) != 0) {
        if (errno != EAGAIN && errno != EINTR) {
          sleep(2);
        }
        continue;
      }
      if (outLen < 20) continue;
      uint64_t seq = 0;
      int64_t dateMs = 0;
      uint16_t sLen = 0, bLen = 0;
      memcpy(&seq, buf + 0, 8);
      memcpy(&dateMs, buf + 8, 8);
      memcpy(&sLen, buf + 16, 2);
      memcpy(&bLen, buf + 18, 2);
      if (sLen == 0 || bLen == 0 || sLen > kMaxAddressBytes || bLen > kMaxBodyBytes ||
          20u + sLen + bLen > outLen) {
        seenSeq = seq;
        continue;
      }
      seenSeq = seq;
      NSString *sender = [[NSString alloc] initWithBytes:buf + 20
                                                  length:sLen
                                                encoding:NSUTF8StringEncoding];
      NSString *body = [[NSString alloc] initWithBytes:buf + 20 + sLen
                                                length:bLen
                                              encoding:NSUTF8StringEncoding];
      NSDate *date = dateMs > 0 ? [NSDate dateWithTimeIntervalSince1970:((double)dateMs / 1000.0)]
                                : [NSDate date];
      if (sender.length && body.length) {
        insertChatBubble(nil, sender, body, date, NO);
      }
    }
  }
  return NULL;
}

static BOOL queueMessage(id source, id composition, id entry) {
  pthread_mutex_lock(&gStateLock);
  BOOL alreadyPending = gPendingRequestId != 0;
  pthread_mutex_unlock(&gStateLock);
  if (alreadyPending) {
    return YES;
  }

  id targetEntry = entry;
  if (!targetEntry && [source respondsToSelector:@selector(entryView)]) {
    targetEntry = [source entryView];
  }
  NSString *body = textFromComposition(composition);
  if (!body.length && targetEntry) body = textFromEntryView(targetEntry);
  if (!body.length ||
      ![body stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].length) {
    return NO;
  }

  NSArray<NSString *> *rawRecipients = recipientsFromObject(source);
  if (rawRecipients.count != 1) {
    showAlert(localizedString(@"single_recipient",
                              @"SMS sending currently supports one phone number at a time."));
    return YES;
  }
  NSString *number = normalizeNumber(rawRecipients.firstObject);
  if (!number.length) {
    showAlert(localizedString(@"invalid_number", @"Enter a valid phone number to send an SMS."));
    return YES;
  }

  NSData *numData = [number dataUsingEncoding:NSUTF8StringEncoding];
  NSData *bodyData = [body dataUsingEncoding:NSUTF8StringEncoding];
  if (!numData.length || !bodyData.length || numData.length > kMaxAddressBytes ||
      bodyData.length > kMaxBodyBytes) {
    showAlert(localizedString(@"not_sent", @"Could not send SMS."));
    return YES;
  }

  NSString *dedupeKey = [NSString stringWithFormat:@"%@\n%@", number, body];
  CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
  pthread_mutex_lock(&gStateLock);
  if (gLastKey && [gLastKey isEqualToString:dedupeKey] && (now - gLastTime) < kDedupeWindowSec) {
    pthread_mutex_unlock(&gStateLock);
    return YES;
  }
  gLastKey = dedupeKey;
  gLastTime = now;
  pthread_mutex_unlock(&gStateLock);

  uint8_t reqBuf[4 + kMaxAddressBytes + kMaxBodyBytes];
  uint16_t rLen = (uint16_t)numData.length;
  uint16_t bLen = (uint16_t)bodyData.length;
  memcpy(reqBuf + 0, &rLen, 2);
  memcpy(reqBuf + 2, &bLen, 2);
  memcpy(reqBuf + 4, numData.bytes, rLen);
  memcpy(reqBuf + 4 + rLen, bodyData.bytes, bLen);

  uint64_t reqId = 0;
  size_t outLen = sizeof(reqId);
  if (sysctlbyname("net.idroid.sms.send", &reqId, &outLen, reqBuf, 4u + rLen + bLen) != 0 ||
      reqId == 0) {
    pthread_mutex_lock(&gStateLock);
    gLastKey = nil;
    gLastTime = 0;
    pthread_mutex_unlock(&gStateLock);
    showAlert(localizedString(@"not_sent", @"Could not send SMS."));
    return YES;
  }

  pthread_mutex_lock(&gStateLock);
  gPendingRequestId = reqId;
  pthread_mutex_unlock(&gStateLock);

  watchAnswer(reqId, source, targetEntry, [number copy], [body copy]);
  return YES;
}

static void enableButtonIfReady(id entryView) {
  if (!entryView || !smsEnabled()) return;
  UIButton *btn = nil;
  if ([entryView respondsToSelector:@selector(sendButton)]) {
    id candidate = [entryView sendButton];
    if ([candidate isKindOfClass:UIButton.class]) btn = (UIButton *)candidate;
  }
  if (btn && !btn.enabled) btn.enabled = YES;
  if ([entryView respondsToSelector:@selector(glassSendButton)]) {
    id candidate = [entryView glassSendButton];
    if ([candidate isKindOfClass:UIButton.class]) {
      UIButton *glass = (UIButton *)candidate;
      if (!glass.enabled) glass.enabled = YES;
    }
  }
}

// ---- ChatKit hooks ---------------------------------------------------------------------------

static BOOL hookCanSendToRecipients(id self, SEL _cmd, id recipients, BOOL alertIfUnable) {
  if (smsEnabled()) return YES;
  return gOrigCanSendToRecipients ? gOrigCanSendToRecipients(self, _cmd, recipients, alertIfUnable)
                                  : NO;
}

static BOOL hookCanSendComposition(id self, SEL _cmd, id composition, id *error) {
  if (smsEnabled()) return YES;
  return gOrigCanSendComposition ? gOrigCanSendComposition(self, _cmd, composition, error) : NO;
}

static BOOL hookCarrierDisabled(id self, SEL _cmd) {
  if (smsEnabled()) return NO;
  return gOrigCarrierDisabled ? gOrigCarrierDisabled(self, _cmd) : NO;
}

static void hookSendMessage(id self, SEL _cmd, id composition, BOOL isNew) {
  if (smsEnabled() && queueMessage(self, composition, nil)) return;
  if (gOrigSendMessage) gOrigSendMessage(self, _cmd, composition, isNew);
}

static void hookSendMessageOnService(id self, SEL _cmd, id composition, id service, BOOL isNew) {
  if (smsEnabled() && queueMessage(self, composition, nil)) return;
  if (gOrigSendMessageOnService) gOrigSendMessageOnService(self, _cmd, composition, service, isNew);
}

static void hookChatSendHit(id self, SEL _cmd, id sender) {
  if (smsEnabled()) {
    id entry = [self respondsToSelector:@selector(entryView)] ? [self entryView] : sender;
    if (queueMessage(self, nil, entry)) return;
  }
  if (gOrigChatSendHit) gOrigChatSendHit(self, _cmd, sender);
}

static void hookChatSendHitDisabled(id self, SEL _cmd, id sender) {
  if (smsEnabled()) {
    id entry = [self respondsToSelector:@selector(entryView)] ? [self entryView] : sender;
    if (queueMessage(self, nil, entry)) return;
  }
  if (gOrigChatSendHitDisabled) gOrigChatSendHitDisabled(self, _cmd, sender);
}

static void hookNotifSendHit(id self, SEL _cmd, id sender) {
  if (smsEnabled()) {
    id entry = [self respondsToSelector:@selector(entryView)] ? [self entryView] : sender;
    if (queueMessage(self, nil, entry)) return;
  }
  if (gOrigNotifSendHit) gOrigNotifSendHit(self, _cmd, sender);
}

static void hookNotifSendHitDisabled(id self, SEL _cmd, id sender) {
  if (smsEnabled()) {
    id entry = [self respondsToSelector:@selector(entryView)] ? [self entryView] : sender;
    if (queueMessage(self, nil, entry)) return;
  }
  if (gOrigNotifSendHitDisabled) gOrigNotifSendHitDisabled(self, _cmd, sender);
}

static void hookEntryLayout(id self, SEL _cmd) {
  if (gOrigEntryLayout) gOrigEntryLayout(self, _cmd);
  enableButtonIfReady(self);
}

static void hookEntryTouchUp(id self, SEL _cmd, id sender) {
  if (smsEnabled()) {
    id source = nil;
    UIView *v = [self isKindOfClass:UIView.class] ? (UIView *)self : nil;
    UIResponder *r = v.nextResponder;
    while (r) {
      if ([r isKindOfClass:UIViewController.class]) {
        source = r;
        break;
      }
      r = r.nextResponder;
    }
    if (source && queueMessage(source, nil, self)) return;
  }
  if (gOrigEntryTouchUp) gOrigEntryTouchUp(self, _cmd, sender);
}

static BOOL hookIsSendEnabled(id self, SEL _cmd) {
  if (smsEnabled()) return YES;
  return gOrigIsSendEnabled ? gOrigIsSendEnabled(self, _cmd) : NO;
}

static BOOL hookSendEnabled(id self, SEL _cmd) {
  if (smsEnabled()) return YES;
  return gOrigSendEnabled ? gOrigSendEnabled(self, _cmd) : NO;
}

static BOOL hookAllowDisabledSend(id self, SEL _cmd) {
  if (smsEnabled()) return YES;
  return gOrigAllowDisabledSend ? gOrigAllowDisabledSend(self, _cmd) : NO;
}

static IMP replaceMethod(Class cls, const char *name, IMP replacement) {
  if (!cls) return NULL;
  SEL sel = sel_registerName(name);
  Method m = class_getInstanceMethod(cls, sel);
  if (!m) return NULL;
  Class superCls = class_getSuperclass(cls);
  if (superCls && class_getInstanceMethod(superCls, sel) == m) return NULL;
  return method_setImplementation(m, replacement);
}

__attribute__((constructor)) static void start(void) {
  @autoreleasepool {
    dlopen("/System/Library/PrivateFrameworks/ChatKit.framework/ChatKit", RTLD_LAZY);

    Class conv = objc_getClass("CKConversation");
    gOrigCanSendToRecipients = (BOOL (*)(id, SEL, id, BOOL))replaceMethod(
        conv, "canSendToRecipients:alertIfUnable:", (IMP)hookCanSendToRecipients);
    gOrigCanSendComposition = (BOOL (*)(id, SEL, id, id *))replaceMethod(
        conv, "canSendComposition:error:", (IMP)hookCanSendComposition);
    gOrigCarrierDisabled = (BOOL (*)(id, SEL))replaceMethod(
        conv, "_isSendButtonDisabledForCarrierMessaging", (IMP)hookCarrierDisabled);
    gOrigSendMessage = (void (*)(id, SEL, id, BOOL))replaceMethod(
        conv, "sendMessage:newComposition:", (IMP)hookSendMessage);
    gOrigSendMessageOnService = (void (*)(id, SEL, id, id, BOOL))replaceMethod(
        conv, "sendMessage:onService:newComposition:", (IMP)hookSendMessageOnService);

    Class chat = objc_getClass("CKChatController");
    gOrigChatSendHit = (void (*)(id, SEL, id))replaceMethod(
        chat, "messageEntryViewSendButtonHit:", (IMP)hookChatSendHit);
    gOrigChatSendHitDisabled = (void (*)(id, SEL, id))replaceMethod(
        chat, "messageEntryViewSendButtonHitWhileDisabled:", (IMP)hookChatSendHitDisabled);

    Class notif = objc_getClass("CKNotificationChatController");
    if (notif && notif != chat) {
      gOrigNotifSendHit = (void (*)(id, SEL, id))replaceMethod(
          notif, "messageEntryViewSendButtonHit:", (IMP)hookNotifSendHit);
      gOrigNotifSendHitDisabled = (void (*)(id, SEL, id))replaceMethod(
          notif, "messageEntryViewSendButtonHitWhileDisabled:", (IMP)hookNotifSendHitDisabled);
    }

    Class entry = objc_getClass("CKMessageEntryView");
    gOrigEntryLayout = (void (*)(id, SEL))replaceMethod(
        entry, "layoutSubviews", (IMP)hookEntryLayout);
    gOrigEntryTouchUp = (void (*)(id, SEL, id))replaceMethod(
        entry, "touchUpInsideSendButton:", (IMP)hookEntryTouchUp);
    gOrigIsSendEnabled = (BOOL (*)(id, SEL))replaceMethod(
        entry, "isSendButtonEnabled", (IMP)hookIsSendEnabled);
    gOrigSendEnabled = (BOOL (*)(id, SEL))replaceMethod(
        entry, "sendButtonEnabled", (IMP)hookSendEnabled);
    gOrigAllowDisabledSend = (BOOL (*)(id, SEL))replaceMethod(
        entry, "shouldAllowSendWhenSendButtonDisabled", (IMP)hookAllowDisabledSend);

    pthread_t rt;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&rt, &attr, inboundLoop, NULL);
    pthread_attr_destroy(&attr);
  }
}

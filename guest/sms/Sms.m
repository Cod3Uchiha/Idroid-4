// SPDX-License-Identifier: GPL-3.0-or-later

// Sends SMS from iOS's Messages app through the Android phone's SIM card. iOS has no baseband
// here, so Messages normally disables its send button and cannot hand an SMS to a carrier. This
// library is loaded into MobileSMS only (kernel/proc.cpp). When Android's SMS bridge setting is
// enabled (GuestSms.java writes kEnabledFile), it enables the send button, queues single-recipient
// text messages atomically into kSmsDir as "<number>\n<utf8 body>", and surfaces send failures
// with localized messages read from kStringsFile. When kEnabledFile is absent, every hook passes
// straight through to stock Messages.
//
// The ChatKit classes and selectors named here were observed on iOS 27.2.1 (24B156); if a class
// or selector is absent on another build, that hook is skipped and Messages behaves normally.
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static NSString *const kSmsDir = @"/private/var/mobile/Library/Caches/dev.idroid.sms";
static NSString *const kEnabledFile = @"/private/var/mobile/Library/Caches/dev.idroid.sms/.enabled";
static NSString *const kStringsFile = @"/private/var/mobile/Library/Caches/dev.idroid.sms/.strings";
static const NSInteger kMaxDigits = 20;
static const NSUInteger kMaxFileBytes = 16 * 1024;
static const double kDedupeWindowSec = 1.0;
static const NSTimeInterval kPollIntervalSec = 0.25;
static const int kPollMaxTries = 240;  // 60 seconds, allows reviewing the Android confirmation prompt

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

static NSString *gLastKey;
static CFAbsoluteTime gLastTime;
static unsigned int gSequence;

static BOOL smsEnabled(void) {
  return access(kEnabledFile.fileSystemRepresentation, F_OK) == 0;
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

static void watchAnswer(NSString *name) {
  NSString *sentPath = [kSmsDir stringByAppendingPathComponent:[name stringByAppendingString:@".sent"]];
  NSString *cancelledPath =
      [kSmsDir stringByAppendingPathComponent:[name stringByAppendingString:@".cancelled"]];
  NSString *failedPath =
      [kSmsDir stringByAppendingPathComponent:[name stringByAppendingString:@".failed"]];
  dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
  dispatch_async(q, ^{
    for (int i = 0; i < kPollMaxTries; i++) {
      if (access(sentPath.fileSystemRepresentation, F_OK) == 0) {
        unlink(sentPath.fileSystemRepresentation);
        return;
      }
      if (access(cancelledPath.fileSystemRepresentation, F_OK) == 0) {
        unlink(cancelledPath.fileSystemRepresentation);
        return;
      }
      if (access(failedPath.fileSystemRepresentation, F_OK) == 0) {
        unlink(failedPath.fileSystemRepresentation);
        showAlert(localizedString(@"not_sent", @"Could not send SMS."));
        return;
      }
      [NSThread sleepForTimeInterval:kPollIntervalSec];
    }
    showAlert(localizedString(@"not_sent", @"Could not send SMS."));
  });
}

static BOOL queueMessage(id source, id composition, id entry) {
  NSString *body = textFromComposition(composition);
  if (!body.length && entry) body = textFromEntryView(entry);
  if (!body.length && [source respondsToSelector:@selector(entryView)]) {
    body = textFromEntryView([source entryView]);
  }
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

  NSString *dedupeKey = [NSString stringWithFormat:@"%@\n%@", number, body];
  CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
  if (gLastKey && [gLastKey isEqualToString:dedupeKey] && (now - gLastTime) < kDedupeWindowSec) {
    return YES;
  }
  gLastKey = dedupeKey;
  gLastTime = now;

  NSData *payload = [dedupeKey dataUsingEncoding:NSUTF8StringEncoding];
  if (!payload.length || payload.length > kMaxFileBytes) {
    showAlert(localizedString(@"not_sent", @"Could not send SMS."));
    return YES;
  }

  mkdir(kSmsDir.fileSystemRepresentation, 0700);
  NSString *name = [NSString stringWithFormat:@"send-%ld-%d-%u",
                                              (long)time(NULL), getpid(), ++gSequence];
  NSString *partPath = [kSmsDir stringByAppendingPathComponent:[name stringByAppendingString:@".part"]];
  NSString *donePath = [kSmsDir stringByAppendingPathComponent:name];

  int fd = open(partPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
  if (fd < 0) {
    showAlert(localizedString(@"not_sent", @"Could not send SMS."));
    return YES;
  }
  const uint8_t *bytes = (const uint8_t *)payload.bytes;
  size_t left = payload.length;
  BOOL ok = YES;
  while (left > 0) {
    ssize_t written = write(fd, bytes, left);
    if (written <= 0) {
      ok = NO;
      break;
    }
    bytes += written;
    left -= (size_t)written;
  }
  if (close(fd) != 0) ok = NO;
  if (!ok || rename(partPath.fileSystemRepresentation, donePath.fileSystemRepresentation) != 0) {
    unlink(partPath.fileSystemRepresentation);
    showAlert(localizedString(@"not_sent", @"Could not send SMS."));
    return YES;
  }

  if (entry) clearEntryView(entry);
  else if ([source respondsToSelector:@selector(entryView)]) clearEntryView([source entryView]);
  watchAnswer(name);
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
  }
}

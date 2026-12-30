// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.provider.Telephony;
import android.telephony.SmsMessage;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Forwards incoming Android SMS messages live to ikernel's MobileSMS-only SMS bridge when the
 * user has opted into Receive SMS in Messages and granted RECEIVE_SMS. Reassembles multipart
 * PDUs per sender before queuing them over --sms-socket.
 */
public final class SmsReceiveReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Telephony.Sms.Intents.SMS_RECEIVED_ACTION.equals(intent.getAction())) {
            return;
        }
        if (!GuestSms.recvActive(context)) return;
        SmsMessage[] parts = Telephony.Sms.Intents.getMessagesFromIntent(intent);
        if (parts == null || parts.length == 0) return;
        Map<String, StringBuilder> bodies = new LinkedHashMap<>();
        Map<String, Long> dates = new LinkedHashMap<>();
        for (SmsMessage m : parts) {
            if (m == null) continue;
            String sender = m.getDisplayOriginatingAddress();
            if (sender == null || sender.isEmpty()) sender = m.getOriginatingAddress();
            String body = m.getDisplayMessageBody();
            if (body == null) body = m.getMessageBody();
            if (sender == null || sender.isEmpty() || body == null) continue;
            StringBuilder sb = bodies.get(sender);
            if (sb == null) {
                sb = new StringBuilder();
                bodies.put(sender, sb);
                long ts = m.getTimestampMillis();
                dates.put(sender, ts > 0 ? ts : System.currentTimeMillis());
            }
            sb.append(body);
        }
        for (Map.Entry<String, StringBuilder> e : bodies.entrySet()) {
            String text = e.getValue().toString();
            if (!text.isEmpty()) {
                GuestSms.onIncomingSms(context, e.getKey(), dates.get(e.getKey()), text);
            }
        }
    }
}

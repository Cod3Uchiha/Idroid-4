// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorManager;
import android.net.LocalServerSocket;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Device test for MotionLink heading/headingError initialization, stop reset, and non-finite guards. */
public final class MotionLinkTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static SensorManager getSensorManager() throws Exception {
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getMethod("systemMain").invoke(null);
        Context ctx = (Context) at.getMethod("getSystemContext").invoke(thread);
        return (SensorManager) ctx.getSystemService(Context.SENSOR_SERVICE);
    }

    private static MotionLink newMotionLink(SensorManager sm) throws Exception {
        LocalServerSocket sock = new LocalServerSocket(
                "idroid.motion.test." + Process.myUid() + "." + System.nanoTime());
        Constructor<MotionLink> ctor = MotionLink.class.getDeclaredConstructor(
                SensorManager.class, LocalServerSocket.class);
        ctor.setAccessible(true);
        return ctor.newInstance(sm, sock);
    }

    private static SensorEvent makeEvent(Sensor sensor, long ts, int accuracy, float[] vals) throws Exception {
        Constructor<SensorEvent> ctor = SensorEvent.class.getDeclaredConstructor(int.class);
        ctor.setAccessible(true);
        SensorEvent ev = ctor.newInstance(vals.length);
        ev.sensor = sensor;
        ev.timestamp = ts;
        ev.accuracy = accuracy;
        System.arraycopy(vals, 0, ev.values, 0, vals.length);
        return ev;
    }

    private static void deliverOnWorker(MotionLink ml, Method onSensorChanged, SensorEvent ev) throws Exception {
        Field wf = MotionLink.class.getDeclaredField("worker");
        wf.setAccessible(true);
        Handler h = (Handler) wf.get(ml);
        CountDownLatch done = new CountDownLatch(1);
        final Throwable[] err = new Throwable[1];
        h.post(() -> {
            try {
                onSensorChanged.invoke(ml, ev);
            } catch (Throwable t) {
                err[0] = t;
            } finally {
                done.countDown();
            }
        });
        check(done.await(3, TimeUnit.SECONDS), "timed out waiting for worker sensor delivery");
        if (err[0] != null) throw new RuntimeException(err[0]);
    }

    private static ByteBuffer sampleOf(MotionLink ml, Method sample) throws Exception {
        synchronized (ml) {
            return ByteBuffer.wrap((byte[]) sample.invoke(ml)).order(ByteOrder.LITTLE_ENDIAN);
        }
    }

    @SuppressWarnings("deprecation")
    public static void main(String[] args) throws Exception {
        if (Looper.myLooper() == null) Looper.prepareMainLooper();
        SensorManager sm = getSensorManager();
        Sensor rot = sm.getDefaultSensor(Sensor.TYPE_ROTATION_VECTOR);
        check(rot != null, "device lacks hardware TYPE_ROTATION_VECTOR");

        MotionLink ml = newMotionLink(sm);
        Method sample = MotionLink.class.getDeclaredMethod("sample");
        sample.setAccessible(true);
        Method stop = MotionLink.class.getDeclaredMethod("stop");
        stop.setAccessible(true);
        Method onSensorChanged = MotionLink.class.getDeclaredMethod("onSensorChanged", SensorEvent.class);
        onSensorChanged.setAccessible(true);
        Field magF = MotionLink.class.getDeclaredField("magnetic");
        magF.setAccessible(true);
        Field errF = MotionLink.class.getDeclaredField("headingError");
        errF.setAccessible(true);

        // 1. Before any rotation-vector event arrives, north reference bit (6) is set while
        // heading and headingError must report -1 (unavailable), not 0.0.
        ByteBuffer initial = sampleOf(ml, sample);
        check((initial.getInt(0) & (1 << 6)) != 0, "expected north-reference bit 6 on initial sample");
        check(initial.getFloat(140) == -1f, "initial heading expected -1, got " + initial.getFloat(140));
        check(initial.getFloat(144) == -1f, "initial headingError expected -1, got " + initial.getFloat(144));

        // 2. Poll until a real hardware TYPE_ROTATION_VECTOR sample arrives (up to 3s).
        long deadline = SystemClock.uptimeMillis() + 3000L;
        ByteBuffer live;
        do {
            live = sampleOf(ml, sample);
            if ((live.getInt(0) & (1 << 5)) != 0) break;
            Thread.sleep(20);
        } while (SystemClock.uptimeMillis() < deadline);
        check((live.getInt(0) & (1 << 5)) != 0, "expected live rotation-vector bit 5 within 3000ms");
        System.out.println("LIVE_HW sensor=\"" + rot.getName() + "\" vendor=\"" + rot.getVendor()
                + "\" mask=0x" + Integer.toHexString(live.getInt(0))
                + " heading=" + live.getFloat(140)
                + " headingError=" + live.getFloat(144));

        // 3. Valid finite accuracy (0.35 rad) is forwarded in degrees.
        long baseTs = SystemClock.elapsedRealtimeNanos() + 1_000_000_000L;
        deliverOnWorker(ml, onSensorChanged,
                makeEvent(rot, baseTs, SensorManager.SENSOR_STATUS_ACCURACY_HIGH,
                        new float[]{0f, 0f, 0.5f, 0.8660254f, 0.35f}));
        ByteBuffer valid = sampleOf(ml, sample);
        float expectedDeg = (float) Math.toDegrees(0.35f);
        check(Math.abs(valid.getFloat(144) - expectedDeg) < 0.01f,
                "expected headingError=" + expectedDeg + ", got " + valid.getFloat(144));

        // 4. stop() clears magnetic and headingError; restart before a new sample reports -1.
        synchronized (ml) {
            stop.invoke(ml);
            check(!magF.getBoolean(ml), "magnetic should be false after stop()");
            check(errF.getFloat(ml) == -1f, "headingError should be -1 after stop(), got " + errF.getFloat(ml));
        }
        ByteBuffer restarted = sampleOf(ml, sample);
        check((restarted.getInt(0) & (1 << 6)) != 0, "expected north-reference bit 6 after restart");
        check(restarted.getFloat(140) == -1f, "restarted heading expected -1, got " + restarted.getFloat(140));
        check(restarted.getFloat(144) == -1f, "restarted headingError expected -1, got " + restarted.getFloat(144));

        // 5. Non-finite (+Infinity and NaN) accuracy estimates normalize to -1
        // while still processing the rotation event and preserving a valid heading.
        long infTs = baseTs + 1_000_000_000L;
        deliverOnWorker(ml, onSensorChanged,
                makeEvent(rot, infTs, SensorManager.SENSOR_STATUS_ACCURACY_HIGH,
                        new float[]{0f, 0f, 0.5f, 0.8660254f, Float.POSITIVE_INFINITY}));
        ByteBuffer infSample = sampleOf(ml, sample);
        check(infSample.getLong(56) == infTs,
                "+Infinity event was not processed: expected ts=" + infTs + ", got " + infSample.getLong(56));
        check(infSample.getFloat(140) >= 0f && infSample.getFloat(140) < 360f,
                "+Infinity heading should remain valid, got " + infSample.getFloat(140));
        check(infSample.getFloat(144) == -1f, "+Infinity headingError should normalize to -1");
        long nanTs = baseTs + 2_000_000_000L;
        deliverOnWorker(ml, onSensorChanged,
                makeEvent(rot, nanTs, SensorManager.SENSOR_STATUS_ACCURACY_HIGH,
                        new float[]{0f, 0f, 0.5f, 0.8660254f, Float.NaN}));
        ByteBuffer nanSample = sampleOf(ml, sample);
        check(nanSample.getLong(56) == nanTs,
                "NaN event was not processed: expected ts=" + nanTs + ", got " + nanSample.getLong(56));
        check(nanSample.getFloat(140) >= 0f && nanSample.getFloat(140) < 360f,
                "NaN heading should remain valid, got " + nanSample.getFloat(140));
        check(nanSample.getFloat(144) == -1f, "NaN headingError should normalize to -1");

        synchronized (ml) {
            stop.invoke(ml);
        }
        System.out.println("MotionLinkTest: PASS");
        System.exit(0);
    }
}

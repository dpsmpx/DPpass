package com.dpsmpx.dppass.engine.xray;

import com.dpsmpx.dppass.engine.SocketProtector;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;

public final class XrayJni {
    static native byte[] nativeSetAssetDir(byte[] dir);
    static native byte[] nativeStartVerifiedWorker(byte[] cfg, byte[] payload, byte[] exe, byte[] digest,
                                                   int fd, int mtu, SocketProtector protector);
    static native boolean nativeRunning();
    static native byte[] nativeStop();
    static native long[] nativeTraffic();
    static native byte[] nativeStart(byte[] cfg, int fd, int mtu, SocketProtector protector);

    static byte[] utf8(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    static void status(byte[] result, int expected) {
        if (result == null || result.length == 0 || result[0] != expected)
            throw new AssertionError("unexpected JNI status; expected " + expected +
                ", got " + (result == null || result.length == 0 ? -1 : result[0]));
    }
    static void check(boolean value) {
        if (!value) throw new AssertionError("JNI generation contract failed");
    }

    public static void main(String[] args) throws Exception {
        System.load(args[0]);
        byte[] exe = utf8(args[1]);
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(Path.of(args[1])));
        byte[] config = utf8("{\"log\":{\"loglevel\":\"none\"},\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"blackhole\"}],\"stats\":{},\"policy\":{\"system\":{\"statsOutboundUplink\":true,\"statsOutboundDownlink\":true}}}");
        byte[] payload = utf8("{\"address\":\"192.0.2.1\",\"port\":443,\"id\":\"00000000-0000-4000-8000-000000000001\",\"server_name\":\"example.test\",\"cipher\":\"aes-128-gcm\"}");
        SocketProtector protector = fd -> false; // no network should open on startup
        status(nativeSetAssetDir(utf8(args[2])), 0);
        try {
            status(nativeStartVerifiedWorker(config,payload,exe,digest,-1,0,null),4);
            status(nativeStartVerifiedWorker(config,payload,exe,digest,-1,0,protector),0);
            check(nativeRunning() && nativeTraffic() != null);
            status(nativeStartVerifiedWorker(config,payload,exe,digest,-1,0,protector),3);
            status(nativeStop(),0);
            check(!nativeRunning() && nativeTraffic() == null);
            byte[] wrong = digest.clone();
            wrong[0] ^= 1;
            check(nativeStartVerifiedWorker(config,payload,exe,wrong,-1,0,protector)[0] != 0);
            check(!nativeRunning());
            status(nativeStop(),0);
            check(nativeStartVerifiedWorker(config,utf8("{}"),exe,digest,-1,0,protector)[0] != 0);
            check(!nativeRunning());
            status(nativeStop(),0);
            status(nativeStartVerifiedWorker(config,payload,exe,digest,-1,0,protector),0);
            status(nativeStop(),0);
            status(nativeStart(config,-1,0,null),0);
            status(nativeStop(),0);
        } finally {
            nativeStop();
        }
        System.out.println("Verified V2Fly JNI lifecycle passed");
    }
}

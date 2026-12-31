package com.dpsmpx.dppass.engine.xray;

import com.dpsmpx.dppass.engine.SocketProtector;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;

public final class XrayJni {
    static native byte[] nativeVersion();
    static native byte[] nativeValidate(byte[] config);
    static native byte[] nativeSetAssetDir(byte[] dir);
    static native byte[] nativeStartVerifiedWorker(byte[] cfg, byte[] payload, byte[] exe, byte[] digest,
                                                   int fd, int mtu, SocketProtector protector);
    static native byte[] nativeStartVerifiedWorkerWithServiceAdmission(byte[] cfg, byte[] payload, byte[] exe, byte[] digest,
                                                   int fd, int mtu, SocketProtector protector, byte[] policy);
    static native boolean nativeRunning();
    static native byte[] nativeStop();
    static native long[] nativeTraffic();
    static native byte[] nativeStart(byte[] cfg, int fd, int mtu, SocketProtector protector);
    static native byte[] nativeStartWithServiceAdmission(byte[] cfg, int fd, int mtu, SocketProtector protector, byte[] policy);
    static native byte[] nativeSetServiceAdmission(byte[] policy);
    static native long nativeDnsGeneration();
    static native byte[] nativeSessionDns(long generation, byte[] target, int timeoutMillis);
    static native long nativeServiceProbeToken();
    static native byte[] nativeServiceProbe(long token, byte[] host, int maxBytes, int timeoutMillis);
    static native byte[] nativeServiceCandidateProbe(long token, int slot, byte[] host, int maxBytes, int timeoutMillis);
    static native byte[] nativeSetServiceRoute(long token, byte[] host, int slot, int ttlMillis);
    static native byte[] nativeClearServiceRoutes(long token);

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
            for (byte[] invalid : new byte[][]{null, new byte[0], new byte[2*1024*1024+1], utf8("v1\t0\t1\ttun")}) {
                status(nativeStartVerifiedWorkerWithServiceAdmission(config,payload,exe,digest,-1,0,protector,invalid),1);
                check(!nativeRunning() && nativeTraffic() == null);
            }
            status(nativeStartVerifiedWorker(config,payload,exe,digest,-1,0,protector),0);
            check(nativeSetServiceAdmission(utf8("v1\t0\t1\ttun"))[0] != 0);
            check(nativeRunning() && nativeTraffic() != null);
            long first = nativeDnsGeneration();
            check(first > 0);
            // The invalid scheme must be checked only by a matching live
            // generation. No socket is needed for either response.
            byte[] invalid = utf8("bad://invalid");
            status(nativeSessionDns(first, invalid, 1000), 6); // CONTRACT
            status(nativeStartVerifiedWorker(config,payload,exe,digest,-1,0,protector),3);
            status(nativeStart(config,-1,0,protector),3);
            check(nativeRunning() && nativeDnsGeneration() == first);
            status(nativeStop(),0);
            check(!nativeRunning() && nativeTraffic() == null);
            check(nativeDnsGeneration() == 0);
            status(nativeSessionDns(first, invalid, 1000), 5); // NOT_RUNNING
            byte[] wrong = digest.clone();
            wrong[0] ^= 1;
            check(nativeStartVerifiedWorker(config,payload,exe,wrong,-1,0,protector)[0] != 0);
            check(!nativeRunning());
            status(nativeStop(),0);
            check(nativeStartVerifiedWorker(config,utf8("{}"),exe,digest,-1,0,protector)[0] != 0);
            check(!nativeRunning());
            status(nativeStop(),0);
            status(nativeStartVerifiedWorker(config,payload,exe,digest,-1,0,protector),0);
            long second = nativeDnsGeneration();
            check(second > first);
            status(nativeSessionDns(first, invalid, 1000), 5);
            status(nativeSessionDns(second, invalid, 1000), 6);
            status(nativeStop(),0);
            // No inbound: even a syntactically valid local policy must fail.
            status(nativeStartWithServiceAdmission(config,-1,0,null,utf8("v1\t0\t1\tlocal")),1);
            status(nativeStartWithServiceAdmission(config,-1,0,null,new byte[0]),1);
            check(!nativeRunning() && nativeTraffic() == null);
            status(nativeStart(config,-1,0,null),0);
            long baseline = nativeDnsGeneration();
            check(baseline > second);
            status(nativeStartVerifiedWorker(config,payload,exe,digest,-1,0,protector),3);
            check(nativeRunning() && nativeDnsGeneration() == baseline);
            status(nativeSessionDns(second, invalid, 1000), 5);
            check(nativeServiceProbeToken() == 0);
            status(nativeStop(),0);

            int port;
            try (java.net.ServerSocket socket = new java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))) {
                port = socket.getLocalPort();
            }
            String local = new String(config, StandardCharsets.UTF_8);
            byte[] localConfig = utf8(local.substring(0, local.length()-1) +
                ",\"inbounds\":[{\"tag\":\"dppass:local\",\"listen\":\"127.0.0.1\",\"port\":" + port +
                ",\"protocol\":\"socks\",\"settings\":{\"auth\":\"password\",\"accounts\":[{\"user\":\"test\",\"pass\":\"test\"}],\"udp\":true}}]}");
            status(nativeStartVerifiedWorkerWithServiceAdmission(localConfig,payload,exe,digest,-1,0,protector,utf8("v1\t0\t1\tlocal")),1);
            check(!nativeRunning() && nativeTraffic() == null);
            status(nativeStartWithServiceAdmission(localConfig,-1,0,null,utf8("v1\t1\t2\tlocal")),1);
            status(nativeStartWithServiceAdmission(localConfig,-1,0,null,utf8("v1\t0\t1\tlocal")),0);
            check(nativeTraffic() != null);
            check(nativeSetServiceAdmission(utf8("v1\t0\t2\tlocal"))[0] != 0);
            long token = nativeServiceProbeToken();
            check(token > 0);
            status(nativeSetServiceAdmission(utf8("v1\t1\t2\tlocal\nf:example.invalid\t-\ttcp\t443")),0);
            byte[] denied = nativeServiceProbe(token, utf8("example.invalid"), 1024, 1000);
            status(denied,1);
            check(denied.length == 9 && java.nio.ByteBuffer.wrap(denied).getInt(5) == 0);
            status(nativeServiceProbe(token+1,utf8("example.invalid"),1024,1000),1);
            status(nativeServiceProbe(token,utf8("https://example.invalid"),1024,1000),1);
            // No alternative compiled in this fixture: absent, invalid and stale slots refuse.
            status(nativeServiceCandidateProbe(token,0,utf8("example.invalid"),1024,1000),1);
            status(nativeServiceCandidateProbe(token,4,utf8("example.invalid"),1024,1000),1);
            status(nativeServiceCandidateProbe(token+1,0,utf8("example.invalid"),1024,1000),1);
            check(nativeSetServiceRoute(token,utf8("example.invalid"),0,1000)[0] != 0);
            check(nativeSetServiceRoute(token+1,utf8("example.invalid"),-1,0)[0] != 0);
            status(nativeSetServiceRoute(token,utf8("example.invalid"),-1,0),0);
            status(nativeClearServiceRoutes(token),0);
            status(nativeStop(),0);
            check(nativeTraffic() == null && nativeServiceProbeToken() == 0);
            status(nativeStartWithServiceAdmission(localConfig,-1,0,null,utf8("v1\t0\t1\tlocal")),0);
            check(nativeServiceProbeToken() > token);
            status(nativeServiceProbe(token,utf8("example.invalid"),1024,1000),1);
            status(nativeStop(),0);
        } finally {
            nativeStop();
        }
        System.out.println("Verified V2Fly JNI lifecycle passed");
    }
}

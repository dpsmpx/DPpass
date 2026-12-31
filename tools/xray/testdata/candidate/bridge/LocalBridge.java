package com.dpsmpx.dppass.engine.xray;

import static com.dpsmpx.dppass.engine.xray.XrayJni.*;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

// Тот же класс JNI, что у стенда V2Fly. Здесь в процессе только Xray.
public final class LocalBridge {
    private static void connect(Socket client, int port) throws Exception {
        var out = new DataOutputStream(client.getOutputStream());
        var in = new DataInputStream(client.getInputStream());
        out.write(new byte[]{5, 1, 2});
        check(in.readUnsignedShort() == 0x0502);
        out.writeByte(1);
        for (int i = 0; i < 2; i++) {
            out.writeByte(4);
            out.writeBytes("test");
        }
        check(in.readUnsignedShort() == 0x0100);
        out.write(new byte[]{5, 1, 0, 1, 127, 0, 0, 1});
        out.writeShort(port);
        check(in.readUnsignedShort() == 0x0500 && in.readUnsignedByte() == 0);
        int family = in.readUnsignedByte();
        check(family == 1 || family == 4);
        in.skipNBytes(family == 1 ? 6 : 18);
    }

    private static void closed(Socket socket) throws Exception {
        try {
            check(socket.getInputStream().read() == -1);
        } catch (SocketException reset) {
            // RST допустим наравне с EOF. Таймаут остаётся ошибкой.
        }
    }

    public static void main(String[] args) throws Exception {
        System.load(args[0]);
        check(Arrays.equals(nativeVersion(), utf8(args[1])));
        status(nativeSetAssetDir(utf8(args[2])), 0);
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        int port;
        try (var reservation = new ServerSocket(0, 1, loopback)) {
            port = reservation.getLocalPort();
        }
        byte[] config = utf8(Files.readString(Path.of(args[3])).replace("10808", Integer.toString(port)));
        status(nativeValidate(config), 0);
        status(nativeStartWithServiceAdmission(config, -1, 0, null, utf8("v1\t0\t1\ttun")), 1);
        check(!nativeRunning() && nativeTraffic() == null && nativeServiceProbeToken() == 0);

        long previous = 0;
        var address = new InetSocketAddress(loopback, port);
        for (int round = 0; round < 2; round++) {
            var callbacks = new AtomicInteger();
            status(nativeStartWithServiceAdmission(config, -1, 0,
                    fd -> fd >= 0 && callbacks.incrementAndGet() > 0, utf8("v1\t0\t1\tlocal")), 0);
            try (var target = new ServerSocket(0, 1, loopback); var client = new Socket()) {
                check(nativeRunning() && nativeServiceProbeToken() > previous);
                previous = nativeServiceProbeToken();
                status(nativeValidate(config), 5);
                check(Arrays.equals(nativeTraffic(), new long[]{0, 0}));
                target.setSoTimeout(3000);
                client.connect(address, 3000);
                client.setSoTimeout(3000);
                connect(client, target.getLocalPort());
                client.getOutputStream().write(42);
                try (var peer = target.accept()) {
                    peer.setSoTimeout(3000);
                    check(peer.getInputStream().read() == 42);
                    peer.getOutputStream().write(73);
                    check(client.getInputStream().read() == 73);
                    check(callbacks.get() > 0);
                    if (round == 0) {
                        // Отзыв уже открытого потока без остановки ядра.
                        String policy = "v1\t1\t2\tlocal\n-\t127.0.0.1/32\ttcp\t" + target.getLocalPort();
                        status(nativeSetServiceAdmission(utf8(policy)), 0);
                        check(nativeRunning());
                    } else {
                        status(nativeStop(), 0);
                    }
                    closed(peer);
                    closed(client);
                    if (round == 0) {
                        // splice учитывает неполный блок после закрытия потока.
                        long deadline = System.nanoTime() + 2_000_000_000L;
                        while (!Arrays.equals(nativeTraffic(), new long[]{1, 1})) {
                            check(System.nanoTime() < deadline);
                            Thread.onSpinWait();
                        }
                    }
                }
            } finally {
                status(nativeStop(), 0);
            }
            check(!nativeRunning() && nativeTraffic() == null && nativeServiceProbeToken() == 0);
            try (var probe = new Socket()) {
                probe.connect(address, 1000);
                throw new AssertionError("После Stop остался слушатель SOCKS");
            } catch (ConnectException refused) {
                // На второй итерации тот же порт должен быть доступен для Start.
            }
        }
        System.out.println("JNI " + args[1] + " OK");
    }
}

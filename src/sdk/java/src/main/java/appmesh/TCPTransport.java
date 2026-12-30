package appmesh;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

public class TCPTransport implements AutoCloseable {
    private static final Logger LOGGER = Logger.getLogger(TCPTransport.class.getName());

    private final String host;
    private final int port;
    private final SSLSocketFactory socketFactory;
    private final boolean plainTransport;

    private Socket socket;
    private DataInputStream inputStream;
    private DataOutputStream outputStream;
    private final Object readLock = new Object();
    private final Object writeLock = new Object();

    // Wire framing constants; must match the daemon's TCP frame adaptor.
    public static final int TCP_MESSAGE_HEADER_LENGTH = 8;
    public static final int TCP_MESSAGE_MAGIC = 0x07C707F8;
    public static final int TCP_MAX_BLOCK_SIZE = 1024 * 1024 * 1024;

    public TCPTransport(String host, int port, SSLSocketFactory socketFactory) {
        this(host, port, socketFactory, false);
    }

    /**
     * Create a TCP transport, optionally dialing plaintext instead of TLS.
     *
     * @param host server host
     * @param port server port
     * @param socketFactory TLS socket factory (ignored when {@code plainTransport} is true)
     * @param plainTransport true to dial plaintext TCP (daemon {@code REST.SSL.SSLEnabled=false})
     */
    public TCPTransport(String host, int port, SSLSocketFactory socketFactory, boolean plainTransport) {
        this.host = host;
        this.port = port;
        this.socketFactory = socketFactory != null ? socketFactory : (SSLSocketFactory) SSLSocketFactory.getDefault();
        this.plainTransport = plainTransport;
    }

    public synchronized void connect() throws IOException {
        if (connected()) {
            return;
        }

        Socket rawSocket = null;
        try {
            rawSocket = new Socket();
            rawSocket.connect(new InetSocketAddress(host, port), 30000);

            if (plainTransport) {
                this.socket = rawSocket;
            } else {
                SSLSocket sslSocket = (SSLSocket) socketFactory.createSocket(
                        rawSocket,
                        host,
                        port,
                        true
                );
                this.socket = sslSocket;

                sslSocket.startHandshake();
            }

            this.socket.setTcpNoDelay(true);

            this.socket.setSoTimeout(30000);

            this.inputStream = new DataInputStream(new BufferedInputStream(this.socket.getInputStream()));
            this.outputStream = new DataOutputStream(new BufferedOutputStream(this.socket.getOutputStream()));

        } catch (IOException e) {
            if (rawSocket != null && !rawSocket.isClosed()) {
                try {
                    rawSocket.close();
                } catch (Exception ignored) {
                }
            }
            close();
            throw new IOException("Failed to connect to " + host + ":" + port + ": " + e.getMessage(), e);
        }
    }

    @Override
    public synchronized void close() {
        if (this.inputStream != null) {
            try {
                this.inputStream.close();
            } catch (Exception ignored) {
            }
            this.inputStream = null;
        }

        if (this.outputStream != null) {
            try {
                this.outputStream.close();
            } catch (Exception ignored) {
            }
            this.outputStream = null;
        }

        if (this.socket != null) {
            try {
                this.socket.close();
            } catch (Exception e) {
                LOGGER.log(Level.WARNING, "Error closing socket", e);
            }
            this.socket = null;
        }
    }

    public synchronized boolean connected() {
        return this.socket != null && !this.socket.isClosed() && this.socket.isConnected();
    }

    /**
     * Set the socket read timeout in milliseconds ({@code 0} = block indefinitely).
     * No-op when not connected.
     */
    public synchronized void setReadTimeout(int millis) throws IOException {
        if (this.socket != null) {
            this.socket.setSoTimeout(millis);
        }
    }

    /**
     * Sends a framed message.
     * 
     * @param data Byte array to send. Pass byte[0] or null for EOF/Empty message.
     */
    public void sendMessage(byte[] data) throws IOException {
        synchronized (writeLock) {
            if (!connected())
                throw new IOException("Not connected");

            try {
                int length = (data != null) ? data.length : 0;

                outputStream.writeInt(TCP_MESSAGE_MAGIC);
                outputStream.writeInt(length);

                if (length > 0) {
                    outputStream.write(data);
                }
                outputStream.flush();

            } catch (IOException e) {
                close();
                throw new IOException("Error sending message: " + e.getMessage(), e);
            }
        }
    }

    /**
     * Receives a framed message.
     *
     * @return body bytes, or an empty array for a zero-length frame (the file-transfer
     *         EOF signal)
     */
    public byte[] receiveMessage() throws IOException {
        synchronized (readLock) {
            if (!connected())
                throw new IOException("Not connected");

            try {
                int magic = inputStream.readInt();
                int length = inputStream.readInt();

                if (magic != TCP_MESSAGE_MAGIC) {
                    throw new IOException(String.format("Invalid magic number: 0x%X", magic));
                }

                if (length < 0 || length > TCP_MAX_BLOCK_SIZE) {
                    throw new IOException("Invalid message length: " + length);
                }

                if (length == 0) {
                    // Zero-length frame: the file-transfer EOF signal. Return an
                    // empty array so demuxer readers can skip it as a non-message
                    // instead of mistaking it for a closed socket.
                    return new byte[0];
                }

                byte[] buf = new byte[length];
                inputStream.readFully(buf);
                return buf;

            } catch (java.io.EOFException e) {
                close();
                throw new IOException("Connection closed by peer", e);
            } catch (IOException e) {
                close();
                throw e;
            }
        }
    }

    @Override
    public String toString() {
        return (plainTransport ? "tcp://" : "tcps://") + host + ":" + port;
    }
}

package appmesh;

/** {@link AppMeshWorker} backed by a TCP-transport client. */
public class AppMeshWorkerTCP extends AppMeshWorker {
    public AppMeshWorkerTCP(AppMeshClient tcpClient) {
        super(tcpClient);
    }

    public AppMeshWorkerTCP(String host, int port) {
        super(new AppMeshClientTCP(host, port));
    }

    public AppMeshWorkerTCP() {
        this("127.0.0.1", 6062);
    }
}

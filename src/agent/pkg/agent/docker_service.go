package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/registry"
	"github.com/docker/docker/client"
	"github.com/docker/docker/errdefs"
	"github.com/docker/docker/pkg/jsonmessage"
	"github.com/docker/docker/pkg/stdcopy"

	"github.com/laoshanxi/app-mesh/src/agent/pkg/cloud"
	"github.com/laoshanxi/app-mesh/src/agent/pkg/config"
	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

var (
	DockerSocketFilePath = "/var/run/docker.sock"
)

const (
	ContainerPathPrefix = "/appmesh/container"
	requestIDHeader     = "X-Request-ID"

	requestTimeout       = 30 * time.Second
	pullProgressMaxBytes = 64 * 1024
	defaultPullTimeout   = 300 * time.Second
	labelManaged         = "appmesh.managed"
	labelApp             = "appmesh.app"
	labelNode            = "appmesh.node"
)

func nodeIdentity() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "unknown-node"
	}
	return host
}

func ownedByUs(labels map[string]string, app string) bool {
	return labels[labelManaged] == "true" && labels[labelApp] == app && labels[labelNode] == nodeIdentity()
}

var (
	dockerClientMu sync.Mutex
	dockerClient   *client.Client
)

func engineClient() (*client.Client, error) {
	dockerClientMu.Lock()
	defer dockerClientMu.Unlock()
	if dockerClient == nil {
		cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
		if err != nil {
			return nil, err
		}
		dockerClient = cli
	}
	return dockerClient, nil
}

func dockerGateError() error {
	if !config.ConfigData.Docker.Enable {
		return fmt.Errorf("disabled by configuration (Docker.Enable: false)")
	}
	if os.Getenv("DOCKER_HOST") == "" && !appmesh.IsFileExist(DockerSocketFilePath) {
		return fmt.Errorf("docker endpoint not found: %s (set DOCKER_HOST to override)", DockerSocketFilePath)
	}
	return nil
}

// RegisterContainerRoutes mounts the container lifecycle service; the routes
// exist only when Docker is enabled and an endpoint is configured.
func RegisterContainerRoutes(router *http.ServeMux) error {
	if err := dockerGateError(); err != nil {
		return err
	}
	if _, err := engineClient(); err != nil {
		return fmt.Errorf("docker client: %w", err)
	}

	listenIPs := localListenIPs()
	guard := func(next http.HandlerFunc) http.Handler {
		return requirePSK(listenIPs, func(w http.ResponseWriter, r *http.Request) {
			if err := dockerGateError(); err != nil {
				http.Error(w, "container service disabled: "+err.Error(), http.StatusServiceUnavailable)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
			defer cancel()
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}

	router.Handle("GET "+ContainerPathPrefix+"/ping", guard(handleContainerPing))
	router.Handle("GET "+ContainerPathPrefix+"/image", guard(handleImageGet))
	router.Handle("GET "+ContainerPathPrefix+"/image/list", guard(handleImageList))
	router.Handle("GET "+ContainerPathPrefix+"/image/inspect", guard(handleImageInspect))
	router.Handle("DELETE "+ContainerPathPrefix+"/image", guard(handleImageRemove))
	router.Handle("POST "+ContainerPathPrefix+"/image/ensure", guard(handleImageEnsure))
	router.Handle("POST "+ContainerPathPrefix+"/run", guard(handleContainerRun))
	router.Handle("GET "+ContainerPathPrefix+"/list", guard(handleContainerList))
	router.Handle("GET "+ContainerPathPrefix+"/{id}", guard(handleContainerInspect))
	router.Handle("DELETE "+ContainerPathPrefix+"/{id}", guard(handleContainerDelete))
	router.Handle("GET "+ContainerPathPrefix+"/{id}/logs", guard(handleContainerLogs))
	router.Handle("POST "+ContainerPathPrefix+"/{id}/stop", guard(handleContainerStop))
	router.Handle("POST "+ContainerPathPrefix+"/{id}/kill", guard(handleContainerKill))
	router.Handle("POST "+ContainerPathPrefix+"/{id}/exec", guard(handleContainerExec))
	router.HandleFunc(ContainerPathPrefix+"/", http.NotFound)
	return nil
}

func localListenIPs() []net.IP {
	listen := config.ConfigData.REST.RESTListenAddress
	switch listen {
	case "", "0.0.0.0", "::":
		return nil
	}
	if ip := net.ParseIP(listen); ip != nil {
		return []net.IP{ip}
	}
	ips, err := net.LookupIP(listen)
	if err != nil {
		return nil
	}
	return ips
}

func isLocalDaemonPeer(remoteAddr string, listenIPs []net.IP) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, listenIP := range listenIPs {
		if ip.Equal(listenIP) {
			return true
		}
	}
	return false
}

func requirePSK(listenIPs []net.IP, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLocalDaemonPeer(r.RemoteAddr, listenIPs) {
			http.Error(w, "the container service is restricted to the local daemon", http.StatusForbidden)
			return
		}
		id := r.Header.Get(requestIDHeader)
		mac := r.Header.Get(cloud.HeaderHMAC)
		if cloud.AgentToCPPHMAC == nil || !cloud.AgentToCPPHMAC.VerifyHMAC(id, mac) {
			http.Error(w, "PSK authentication failed", http.StatusProxyAuthRequired)
			return
		}
		r.Header.Del(requestIDHeader)
		r.Header.Del(cloud.HeaderHMAC)
		next(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	payload, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	payload = append(payload, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func validImageRef(ref string) bool {
	if ref == "" || len(ref) > 512 || ref[0] == '/' || strings.Contains(ref, "\\") {
		return false
	}
	for _, segment := range strings.Split(ref, "/") {
		if segment == ".." {
			return false
		}
	}
	for i := 0; i < len(ref); i++ {
		if ref[i] <= 0x20 || ref[i] == 0x7f {
			return false
		}
	}
	return true
}

func engineError(w http.ResponseWriter, err error) {
	switch {
	case errdefs.IsNotFound(err):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errdefs.IsConflict(err):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, err.Error(), http.StatusBadGateway)
	}
}

func handleContainerPing(w http.ResponseWriter, r *http.Request) {
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	ping, err := cli.Ping(r.Context())
	if err != nil {
		engineError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "apiVersion": ping.APIVersion})
}

func handleImageGet(w http.ResponseWriter, r *http.Request) {
	ref := r.URL.Query().Get("ref")
	if !validImageRef(ref) {
		http.Error(w, "invalid ref", http.StatusBadRequest)
		return
	}
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if _, err := cli.ImageInspect(r.Context(), ref); err != nil {
		engineError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"present": true})
}

type registryAuth struct {
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func (a registryAuth) pullOptions() (image.PullOptions, error) {
	opts := image.PullOptions{}
	if a.Username == "" {
		return opts, nil
	}
	payload, err := json.Marshal(registry.AuthConfig{
		Username:      a.Username,
		Password:      a.Password,
		ServerAddress: a.Server,
	})
	if err != nil {
		return opts, err
	}
	opts.RegistryAuth = base64.URLEncoding.EncodeToString(payload)
	return opts, nil
}

type ensureCall struct {
	done   chan struct{}
	result ensureResult
}

type ensureResult struct {
	OK             bool   `json:"ok"`
	AlreadyPresent bool   `json:"alreadyPresent,omitempty"`
	Error          string `json:"error,omitempty"`
	Progress       string `json:"progress,omitempty"`
	// TimedOut is only set when this caller gave up waiting on someone else's
	// in-flight pull; a pull that failed on its own keeps it false.
	TimedOut bool `json:"timedOut,omitempty"`
}

// ensureKey dedups pulls by ref + registry identity; the password is excluded so
// same-credential callers share one pull while different credentials pull on their own.
type ensureKey struct {
	ref      string
	username string
	server   string
}

var (
	ensureMu    sync.Mutex
	ensureCalls = map[ensureKey]*ensureCall{}
)

func ensureImage(ctx context.Context, ref string, auth registryAuth) ensureResult {
	key := ensureKey{ref: ref, username: auth.Username, server: auth.Server}
	ensureMu.Lock()
	if call, ok := ensureCalls[key]; ok {
		ensureMu.Unlock()
		select {
		case <-call.done:
			return call.result
		case <-ctx.Done():
			return ensureResult{Error: fmt.Sprintf("timed out waiting for a concurrent pull of %s", ref), TimedOut: true}
		}
	}
	call := &ensureCall{done: make(chan struct{})}
	ensureCalls[key] = call
	ensureMu.Unlock()

	result := runImagePull(ctx, ref, auth)

	ensureMu.Lock()
	delete(ensureCalls, key)
	ensureMu.Unlock()
	call.result = result
	close(call.done)
	return result
}

func runImagePull(ctx context.Context, ref string, auth registryAuth) ensureResult {
	cli, err := engineClient()
	if err != nil {
		return ensureResult{Error: err.Error()}
	}
	if _, err := cli.ImageInspect(ctx, ref); err == nil {
		return ensureResult{OK: true, AlreadyPresent: true}
	} else if !errdefs.IsNotFound(err) {
		return ensureResult{Error: err.Error()}
	}

	opts, err := auth.pullOptions()
	if err != nil {
		return ensureResult{Error: err.Error()}
	}
	reader, err := cli.ImagePull(ctx, ref, opts)
	if err != nil {
		return ensureResult{Error: err.Error()}
	}
	defer reader.Close()

	var pullErr error
	var progress strings.Builder
	var previous string
	dec := json.NewDecoder(reader)
	for {
		var msg jsonmessage.JSONMessage
		if err := dec.Decode(&msg); err != nil {
			if !errors.Is(err, io.EOF) && pullErr == nil {
				pullErr = err
			}
			break
		}
		if msg.Error != nil {
			pullErr = errors.New(msg.Error.Message)
			break
		}
		if msg.ErrorMessage != "" {
			pullErr = errors.New(msg.ErrorMessage)
			break
		}
		line := msg.Status
		if msg.ProgressMessage != "" {
			line += " " + msg.ProgressMessage
		}
		if msg.ID != "" {
			line = msg.ID + ": " + line
		}
		if line != previous {
			progress.WriteString(line)
			progress.WriteByte('\n')
			previous = line
		}
	}
	dump := progress.String()
	if len(dump) > pullProgressMaxBytes {
		dump = "...\n" + dump[len(dump)-pullProgressMaxBytes:]
	}
	if pullErr != nil {
		return ensureResult{Error: "image pull failed: " + pullErr.Error(), Progress: dump}
	}
	return ensureResult{OK: true, Progress: dump}
}

func handleImageList(w http.ResponseWriter, r *http.Request) {
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	summaries, err := cli.ImageList(r.Context(), image.ListOptions{})
	if err != nil {
		engineError(w, err)
		return
	}
	type entry struct {
		ID       string   `json:"id"`
		RepoTags []string `json:"repoTags"`
		Size     int64    `json:"size"`
		Created  int64    `json:"created"`
	}
	list := make([]entry, 0, len(summaries))
	for _, item := range summaries {
		list = append(list, entry{
			ID:       item.ID,
			RepoTags: item.RepoTags,
			Size:     item.Size,
			Created:  item.Created,
		})
	}
	writeJSON(w, http.StatusOK, list)
}

func handleImageInspect(w http.ResponseWriter, r *http.Request) {
	ref := r.URL.Query().Get("ref")
	if !validImageRef(ref) {
		http.Error(w, "invalid ref", http.StatusBadRequest)
		return
	}
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	insp, err := cli.ImageInspect(r.Context(), ref)
	if err != nil {
		engineError(w, err)
		return
	}
	created := int64(0)
	if parsed, err := time.Parse(time.RFC3339Nano, insp.Created); err == nil {
		created = parsed.Unix()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":           insp.ID,
		"repoTags":     insp.RepoTags,
		"repoDigests":  insp.RepoDigests,
		"size":         insp.Size,
		"created":      created,
		"architecture": insp.Architecture,
		"os":           insp.Os,
	})
}

func handleImageRemove(w http.ResponseWriter, r *http.Request) {
	ref := r.URL.Query().Get("ref")
	if !validImageRef(ref) {
		http.Error(w, "invalid ref", http.StatusBadRequest)
		return
	}
	force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("force") == "true"
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	removed, err := cli.ImageRemove(r.Context(), ref, image.RemoveOptions{Force: force, PruneChildren: force})
	if err != nil {
		engineError(w, err)
		return
	}
	type entry struct {
		Untagged string `json:"untagged,omitempty"`
		Deleted  string `json:"deleted,omitempty"`
	}
	result := make([]entry, 0, len(removed))
	for _, item := range removed {
		result = append(result, entry{Untagged: item.Untagged, Deleted: item.Deleted})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": result})
}

func handleImageEnsure(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Ref            string       `json:"ref"`
		Auth           registryAuth `json:"auth"`
		TimeoutSeconds int          `json:"timeoutSeconds"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || !validImageRef(body.Ref) {
		http.Error(w, "body must carry a valid ref", http.StatusBadRequest)
		return
	}
	timeout := defaultPullTimeout
	if body.TimeoutSeconds > 0 {
		timeout = time.Duration(body.TimeoutSeconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), timeout)
	defer cancel()
	writeJSON(w, http.StatusOK, ensureImage(ctx, body.Ref, body.Auth))
}

type inspectState struct {
	ID        string            `json:"id"`
	Pid       int               `json:"pid"`
	Running   bool              `json:"running"`
	ExitCode  int               `json:"exitCode"`
	OOMKilled bool              `json:"OOMKilled"`
	Health    string            `json:"health,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
}

func projectInspect(insp container.InspectResponse) inspectState {
	state := inspectState{ID: insp.ID}
	if insp.State != nil {
		state.Pid = insp.State.Pid
		state.Running = insp.State.Running
		state.ExitCode = insp.State.ExitCode
		state.OOMKilled = insp.State.OOMKilled
		if insp.State.Health != nil {
			state.Health = string(insp.State.Health.Status)
		}
	}
	if insp.Config != nil {
		state.Labels = insp.Config.Labels
	}
	return state
}

func inspectContainer(ctx context.Context, cli *client.Client, idOrName string) (container.InspectResponse, error) {
	return cli.ContainerInspect(ctx, idOrName)
}

func handleContainerInspect(w http.ResponseWriter, r *http.Request) {
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	insp, err := inspectContainer(r.Context(), cli, r.PathValue("id"))
	if err != nil {
		engineError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, projectInspect(insp))
}

func handleContainerStop(w http.ResponseWriter, r *http.Request) {
	var body struct {
		GraceSeconds int `json:"graceSeconds"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body)
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	// The SIGKILL fallback fires at the grace deadline, so the stop deadline must exceed the
	// grace; the shared 30s route cap that already bounds r.Context() is not enough.
	ctx := r.Context()
	if body.GraceSeconds > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(r.Context()),
			time.Duration(body.GraceSeconds)*time.Second+requestTimeout)
		defer cancel()
	}
	timeout := body.GraceSeconds
	err = cli.ContainerStop(ctx, r.PathValue("id"), container.StopOptions{Timeout: &timeout})
	if err != nil && !errdefs.IsNotModified(err) {
		engineError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func handleContainerKill(w http.ResponseWriter, r *http.Request) {
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if err := cli.ContainerKill(r.Context(), r.PathValue("id"), "SIGKILL"); err != nil {
		engineError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func handleContainerDelete(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("force") == "true"
	removeVolumes := r.URL.Query().Get("volumes") == "1" || r.URL.Query().Get("volumes") == "true"
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	err = cli.ContainerRemove(r.Context(), r.PathValue("id"), container.RemoveOptions{Force: force, RemoveVolumes: removeVolumes})
	if err != nil {
		engineError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func handleContainerExec(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Cmd []string `json:"cmd"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || len(body.Cmd) == 0 {
		http.Error(w, "body must carry a cmd array", http.StatusBadRequest)
		return
	}
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	ctx := r.Context()
	created, err := cli.ContainerExecCreate(ctx, r.PathValue("id"), container.ExecOptions{
		Cmd:          body.Cmd,
		AttachStdout: false,
		AttachStderr: false,
	})
	if err != nil {
		engineError(w, err)
		return
	}
	if err := cli.ContainerExecStart(ctx, created.ID, container.ExecStartOptions{}); err != nil {
		engineError(w, err)
		return
	}
	for i := 0; i < 100; i++ {
		insp, err := cli.ContainerExecInspect(ctx, created.ID)
		if err != nil {
			engineError(w, err)
			return
		}
		if !insp.Running {
			writeJSON(w, http.StatusOK, map[string]any{"exitCode": insp.ExitCode})
			return
		}
		select {
		case <-ctx.Done():
			http.Error(w, "exec did not finish in time", http.StatusGatewayTimeout)
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	http.Error(w, "exec did not finish in time", http.StatusGatewayTimeout)
}

func handleContainerList(w http.ResponseWriter, r *http.Request) {
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	filter := filters.NewArgs(
		filters.Arg("label", labelManaged+"=true"),
		filters.Arg("label", labelNode+"="+nodeIdentity()),
	)
	summaries, err := cli.ContainerList(r.Context(), container.ListOptions{All: true, Filters: filter})
	if err != nil {
		engineError(w, err)
		return
	}
	type entry struct {
		ID      string            `json:"id"`
		Name    string            `json:"name,omitempty"`
		Running bool              `json:"running"`
		Labels  map[string]string `json:"labels,omitempty"`
	}
	list := make([]entry, 0, len(summaries))
	for _, s := range summaries {
		e := entry{ID: s.ID, Labels: s.Labels, Running: string(s.State) == "running"}
		if len(s.Names) > 0 {
			e.Name = strings.TrimPrefix(s.Names[0], "/")
		}
		list = append(list, e)
	}
	writeJSON(w, http.StatusOK, list)
}

type logLine struct {
	Ns   int64  `json:"ns"`
	Text string `json:"text"`
}

func handleContainerLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sinceNs, _ := strconv.ParseInt(r.URL.Query().Get("sinceNs"), 10, 64)
	tail := r.URL.Query().Get("tail")
	if tail == "" {
		tail = "all"
	}
	// bytesLimit caps how much of the docker log stream is consumed; absent or
	// empty reads unbounded for callers that want everything.
	limit := int64(-1)
	if raw := r.URL.Query().Get("bytesLimit"); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			http.Error(w, "invalid bytesLimit", http.StatusBadRequest)
			return
		}
		limit = parsed
	}
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	ctx := r.Context()
	insp, err := inspectContainer(ctx, cli, id)
	if err != nil {
		engineError(w, err)
		return
	}
	// docker's since filter is inclusive: since stays at the cursor and the caller skips the
	// lines stamped exactly at the cursor that it already handed out.
	since := "0"
	if sinceNs > 0 {
		since = fmt.Sprintf("%d.%09d", sinceNs/1e9, sinceNs%1e9)
	}
	reader, err := cli.ContainerLogs(ctx, id, container.LogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Timestamps: true,
		Since:      since,
		Tail:       tail,
	})
	if err != nil {
		engineError(w, err)
		return
	}
	defer reader.Close()

	var limited *limitedLogReader
	if limit >= 0 {
		limited = &limitedLogReader{ReadCloser: reader, remain: limit, cut: limit == 0}
		reader = limited
	}
	text, err := readLogStream(insp, reader)
	if err != nil {
		engineError(w, err)
		return
	}

	// The cap bounds raw stream bytes (stamps included), so a cut page can hold
	// far less payload than the limit; peek once to report whether more follows.
	more := false
	if limited != nil && limited.cut {
		var peek [1]byte
		if n, e := limited.ReadCloser.Read(peek[:]); n > 0 || e != io.EOF {
			more = true
		}
	}

	lines := make([]logLine, 0, 64)
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			continue
		}
		ns := int64(-1)
		if space := strings.IndexByte(line, ' '); space > 0 {
			if stamp, err := time.Parse(time.RFC3339Nano, line[:space]); err == nil {
				ns = stamp.UnixNano()
				line = line[space+1:]
			}
		}
		lines = append(lines, logLine{Ns: ns, Text: line})
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines, "more": more})
}

func deleteOwnedContainer(ctx context.Context, cli *client.Client, name, app string, graceSeconds int) (string, error) {
	insp, err := inspectContainer(ctx, cli, name)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return "", nil
		}
		return "", err
	}
	labels := map[string]string{}
	if insp.Config != nil {
		labels = insp.Config.Labels
	}
	labeledApp := labels[labelApp]
	if labeledApp == "" {
		return "", errdefs.Conflict(fmt.Errorf("container name <%s> is occupied by an unlabeled container; remove it manually", name))
	}
	if labeledApp != app {
		return "", errdefs.Conflict(fmt.Errorf("container name <%s> is owned by application <%s>", name, labeledApp))
	}
	if labels[labelNode] != nodeIdentity() {
		return "", errdefs.Conflict(fmt.Errorf("container name <%s> is owned by node <%s>, not this node <%s>",
			name, labels[labelNode], nodeIdentity()))
	}

	timeout := graceSeconds
	if err := cli.ContainerStop(ctx, name, container.StopOptions{Timeout: &timeout}); err != nil && !errdefs.IsNotModified(err) {
		return "", err
	}
	archived := ""
	if logs, err := fetchLogText(ctx, cli, insp.ID, "all"); err == nil {
		archived = logs
	}
	if err := cli.ContainerRemove(ctx, insp.ID, container.RemoveOptions{Force: true, RemoveVolumes: true}); err != nil && !errdefs.IsNotFound(err) {
		return "", err
	}
	return archived, nil
}

func adoptableOrphan(ctx context.Context, cli *client.Client, name, app, image string) (inspectState, bool, error) {
	insp, err := inspectContainer(ctx, cli, name)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return inspectState{}, false, nil
		}
		return inspectState{}, false, err
	}
	if insp.State == nil || !insp.State.Running || !ownedByUs(inspConfigLabels(insp), app) || !sameImage(insp.Config, image) {
		return inspectState{}, false, nil
	}
	return projectInspect(insp), true, nil
}

func inspConfigLabels(insp container.InspectResponse) map[string]string {
	if insp.Config == nil {
		return map[string]string{}
	}
	return insp.Config.Labels
}

func sameImage(config *container.Config, image string) bool {
	if image == "" {
		return true
	}
	return config != nil && config.Image == image
}

func fetchLogText(ctx context.Context, cli *client.Client, id, tail string) (string, error) {
	insp, err := inspectContainer(ctx, cli, id)
	if err != nil {
		return "", err
	}
	reader, err := cli.ContainerLogs(ctx, id, container.LogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Timestamps: true,
		Tail:       tail,
	})
	if err != nil {
		return "", err
	}
	defer reader.Close()
	return readLogStream(insp, reader)
}

func readLogStream(insp container.InspectResponse, reader io.ReadCloser) (string, error) {
	if insp.Config != nil && insp.Config.Tty {
		raw, err := io.ReadAll(reader)
		return string(raw), err
	}
	var buf strings.Builder
	_, err := stdcopy.StdCopy(&buf, &buf, reader)
	return buf.String(), err
}

// limitedLogReader cuts a log stream short: once remain bytes have been read,
// further reads report EOF, so the caller receives the aggregated prefix
// instead of draining an unbounded stream. cut records that the cap engaged;
// the caller peeks the underlying stream to tell a cut at EOF from more log.
type limitedLogReader struct {
	io.ReadCloser
	remain int64
	cut    bool
}

func (r *limitedLogReader) Read(p []byte) (int, error) {
	if r.remain <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remain {
		p = p[:r.remain]
	}
	n, err := r.ReadCloser.Read(p)
	r.remain -= int64(n)
	if r.remain <= 0 {
		r.cut = true
	}
	return n, err
}

func handleContainerRun(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name         string          `json:"name"`
		App          string          `json:"app"`
		LegacyName   string          `json:"legacyName"`
		AdoptRunning bool            `json:"adoptRunning"`
		GraceSeconds int             `json:"graceSeconds"`
		CreateBody   json.RawMessage `json:"createBody"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil ||
		body.Name == "" || body.App == "" || len(body.CreateBody) == 0 {
		http.Error(w, "body must carry name, app and createBody", http.StatusBadRequest)
		return
	}
	cli, err := engineClient()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	var cfg struct {
		container.Config
		HostConfig *container.HostConfig `json:"HostConfig,omitempty"`
	}
	if err := json.Unmarshal(body.CreateBody, &cfg); err != nil {
		http.Error(w, "createBody: "+err.Error(), http.StatusBadRequest)
		return
	}
	if cfg.Labels == nil {
		cfg.Labels = map[string]string{}
	}
	cfg.Labels[labelManaged] = "true"
	cfg.Labels[labelApp] = body.App
	cfg.Labels[labelNode] = nodeIdentity()
	hostConfig := cfg.HostConfig
	if hostConfig == nil {
		hostConfig = &container.HostConfig{}
	}

	ctx := r.Context()
	var replacedLogs strings.Builder
	var adopted *inspectState
	for _, name := range []string{body.Name, body.LegacyName} {
		if name == "" {
			continue
		}
		if name == body.Name && body.AdoptRunning {
			state, adoptable, err := adoptableOrphan(ctx, cli, name, body.App, cfg.Config.Image)
			if err != nil {
				engineError(w, err)
				return
			}
			if adoptable {
				adopted = &state
				break
			}
		}
		logs, err := deleteOwnedContainer(ctx, cli, name, body.App, body.GraceSeconds)
		if err != nil {
			engineError(w, err)
			return
		}
		replacedLogs.WriteString(logs)
	}
	if adopted != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"id":       adopted.ID,
			"pid":      adopted.Pid,
			"running":  adopted.Running,
			"exitCode": adopted.ExitCode,
			"adopted":  true,
		})
		return
	}

	created, err := cli.ContainerCreate(ctx, &cfg.Config, hostConfig, nil, nil, body.Name)
	if err != nil {
		engineError(w, fmt.Errorf("create failed: %w", err))
		return
	}
	if err := cli.ContainerStart(ctx, created.ID, container.StartOptions{}); err != nil {
		if rmErr := cli.ContainerRemove(context.WithoutCancel(ctx), created.ID, container.RemoveOptions{Force: true}); rmErr != nil {
			logger.Errorf("container run: cleanup after failed start of <%s> failed: %v", created.ID, rmErr)
		}
		engineError(w, fmt.Errorf("start failed: %w", err))
		return
	}
	insp, err := inspectContainer(ctx, cli, created.ID)
	if err != nil {
		engineError(w, fmt.Errorf("inspect failed: %w", err))
		return
	}
	state := projectInspect(insp)
	state.Labels = nil
	writeJSON(w, http.StatusOK, map[string]any{
		"id":           state.ID,
		"pid":          state.Pid,
		"running":      state.Running,
		"exitCode":     state.ExitCode,
		"replacedLogs": replacedLogs.String(),
	})
}

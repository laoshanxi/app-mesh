package appmesh


import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func liveTCPClient(t *testing.T) *AppMeshClientTCP {
	t.Helper()
	token := requireBearerToken(t)
	client, err := NewTCPClient(Option{InsecureSkipVerify: true})
	require.NoError(t, err)
	client.SetToken(token)
	return client
}

func TestLiveTCPWaitForRunStreams(t *testing.T) {
	client := liveTCPClient(t)
	defer client.CloseConnection()

	name := fmt.Sprintf("live-wait-%d", time.Now().UnixNano()%1e6)
	shell := true
	run, err := client.RunAppNowait(Application{
		Name:      name,
		Command:   strPtr("echo live-stdout-line-1; echo live-stdout-line-2"),
		ShellMode: &shell,
	}, 10, 0)
	require.NoError(t, err)

	var output strings.Builder
	code, err := client.WaitForRun(context.Background(), run, func(chunk string, pos int64) {
		output.WriteString(chunk)
	}, 20*time.Second)
	require.NoError(t, err)
	require.NotNil(t, code)
	assert.Equal(t, 0, *code)
	assert.Contains(t, output.String(), "live-stdout-line-1")
	assert.Contains(t, output.String(), "live-stdout-line-2")
}

func TestLiveTCPAtomicRegisterAppDeliversStartEvent(t *testing.T) {
	client := liveTCPClient(t)
	defer client.CloseConnection()

	events := make(chan AppEvent, 8)
	name := fmt.Sprintf("live-atomic-%d", time.Now().UnixNano()%1e6)
	shell := true
	added, err := client.RegisterApp(Application{
		Name:      name,
		Command:   strPtr("echo atomic-start-ok"),
		ShellMode: &shell,
	}, "START", "EXIT")
	require.NoError(t, err)
	require.NotEmpty(t, added.SubscriptionID)
	require.NoError(t, client.RegisterEventCallback(added.SubscriptionID, func(e AppEvent) {
		events <- e
	}))

	_, err = client.EnableApp(name)
	require.NoError(t, err)

	seen := map[string]bool{}
	timeout := time.After(15 * time.Second)
	for len(seen) < 2 {
		select {
		case e := <-events:
			seen[e.EventType] = true
		case <-timeout:
			t.Fatalf("timed out waiting for START+EXIT, got %v", seen)
		}
	}
	assert.True(t, seen["START"])
	assert.True(t, seen["EXIT"])

	_, _ = client.DeleteApp(name)
}

func TestLiveTCPFileTransferGuard(t *testing.T) {
	client := liveTCPClient(t)
	defer client.CloseConnection()

	sub, err := client.Subscribe(SubscribeOption{AppName: "*", Events: []string{"START"}}, func(AppEvent) {})
	require.NoError(t, err)

	require.NoError(t, client.UploadFile("/etc/hosts", "/opt/appmesh/work/share/guarded-seed", true))
	require.NoError(t, client.DownloadFile("/opt/appmesh/work/share/guarded-seed", t.TempDir()+"/while-sub", false))

	require.NoError(t, client.Unsubscribe(sub.SubscriptionID))
	require.NoError(t, client.DownloadFile("/opt/appmesh/work/share/guarded-seed", t.TempDir()+"/after-unsub", false))
}

func TestLiveWSSWaitForRun(t *testing.T) {
	bearer := requireBearerToken(t)
	client, err := NewWSSClient(Option{InsecureSkipVerify: true})
	require.NoError(t, err)
	defer client.Close()
	client.SetToken(bearer)

	shell := true
	run, err := client.RunAppNowait(Application{
		Name:      fmt.Sprintf("live-wss-wait-%d", time.Now().UnixNano()%1e6),
		Command:   strPtr("echo wss-stdout-line"),
		ShellMode: &shell,
	}, 10, 0)
	require.NoError(t, err)

	var output strings.Builder
	code, err := client.WaitForRun(context.Background(), run, func(chunk string, pos int64) {
		output.WriteString(chunk)
	}, 20*time.Second)
	require.NoError(t, err)
	require.NotNil(t, code)
	assert.Equal(t, 0, *code)
	assert.Contains(t, output.String(), "wss-stdout-line")
}

func TestLiveTCP401RefreshRetry(t *testing.T) {
	valid := requireBearerToken(t)
	client, err := NewTCPClient(Option{InsecureSkipVerify: true})
	require.NoError(t, err)
	defer client.CloseConnection()

	provider := &liveStaleThenFreshProvider{valid: valid}
	client.SetTokenProvider(provider)

	apps, err := client.ListApps()
	require.NoError(t, err, "the replay with the refreshed token must succeed")
	assert.NotEmpty(t, apps)
	assert.Equal(t, 1, provider.refreshCount, "exactly one refresh must happen")
}

type liveStaleThenFreshProvider struct {
	valid        string
	refreshCount int
}

func (p *liveStaleThenFreshProvider) AccessToken() (string, error) {
	if p.refreshCount == 0 {
		return "definitely-stale-token", nil
	}
	return p.valid, nil
}

func (p *liveStaleThenFreshProvider) RefreshAccessToken(string) (string, error) {
	p.refreshCount++
	return p.valid, nil
}

func (p *liveStaleThenFreshProvider) CanRefresh() bool { return true }

func (p *liveStaleThenFreshProvider) Clear() {}

var _ TokenProvider = (*liveStaleThenFreshProvider)(nil)

func strPtr(s string) *string { return &s }

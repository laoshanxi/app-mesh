package appmesh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type scriptedRequester struct {
	responses []scriptedResponse
	sent      []scriptedRequest
	ctxErrAt  int
}

type scriptedResponse struct {
	status int
	body   []byte
	header http.Header
}

type scriptedRequest struct {
	method  string
	path    string
	queries url.Values
}

func (s *scriptedRequester) SendContext(ctx context.Context, method string, apiPath string, queries url.Values,
	headers map[string]string, body io.Reader) (int, []byte, http.Header, error) {
	s.sent = append(s.sent, scriptedRequest{method: method, path: apiPath, queries: queries})
	if len(s.sent) > s.ctxErrAt {
		if err := ctx.Err(); err != nil {
			return 0, nil, http.Header{}, err
		}
	}
	if len(s.responses) == 0 {
		return http.StatusNotFound, []byte("no scripted response"), http.Header{}, nil
	}
	resp := s.responses[0]
	s.responses = s.responses[1:]
	return resp.status, resp.body, resp.header, nil
}

func (s *scriptedRequester) Send(method string, apiPath string, queries url.Values, headers map[string]string,
	body io.Reader) (int, []byte, http.Header, error) {
	return s.SendContext(context.Background(), method, apiPath, queries, headers, body)
}

func (s *scriptedRequester) Close()                          {}
func (s *scriptedRequester) handleTokenUpdate(string)        {}
func (s *scriptedRequester) setToken(string)                 {}
func (s *scriptedRequester) getAccessToken() string          { return "" }
func (s *scriptedRequester) setTokenProvider(TokenProvider)  {}
func (s *scriptedRequester) getTokenProvider() TokenProvider { return nil }
func (s *scriptedRequester) setForwardTo(string)             {}
func (s *scriptedRequester) getForwardTo() string            { return "" }
func (s *scriptedRequester) setRequestSigner(*requestSigner) {}

func (s *scriptedRequester) paths() []string {
	paths := make([]string, 0, len(s.sent))
	for _, req := range s.sent {
		paths = append(paths, req.method+" "+req.path)
	}
	return paths
}

func truncatedRunScript(firstPage, lastPage []byte, deleteStatus int) *scriptedRequester {
	return &scriptedRequester{responses: []scriptedResponse{
		{status: http.StatusOK, body: firstPage, header: http.Header{
			"X-Exit-Code":        []string{"7"},
			"X-Output-Truncated": []string{"1"},
			"X-Output-Position":  []string{fmt.Sprintf("%d", len(firstPage))},
			"X-App-Name":         []string{"run-abc"},
		}},
		{status: http.StatusOK, body: lastPage, header: http.Header{
			"X-Output-Position": []string{fmt.Sprintf("%d", len(firstPage)+len(lastPage))},
		}},
		// an empty final page is the end-of-output marker
		{status: http.StatusOK},
		{status: deleteStatus},
	}}
}

func repeat(b byte, n int) []byte {
	page := make([]byte, n)
	for i := range page {
		page[i] = b
	}
	return page
}

func TestRunAppUntruncatedPathUnchanged(t *testing.T) {
	for _, body := range []string{"out", "", "caf\xc3\xa9 \xff raw bytes"} {
		client := &AppMeshClient{req: &scriptedRequester{responses: []scriptedResponse{{status: http.StatusOK,
			body: []byte(body), header: http.Header{"X-Exit-Code": []string{"3"}}}}}}

		exit, out, err := client.RunApp(Application{Name: "app1"}, 10, 20)
		require.NoError(t, err)
		assert.Equal(t, 3, exit)
		assert.Equal(t, body, out)

		client = &AppMeshClient{req: &scriptedRequester{responses: []scriptedResponse{{status: http.StatusOK,
			body: []byte(body), header: http.Header{"X-Exit-Code": []string{"3"}}}}}}
		exit, out, ok, err := client.RunAppChecked(Application{Name: "app1"}, 10, 20)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, 3, exit)
		assert.Equal(t, body, out)
		assert.Equal(t, []string{"POST /appmesh/apps/run"}, client.req.(*scriptedRequester).paths())

		client = &AppMeshClient{req: &scriptedRequester{responses: []scriptedResponse{{status: http.StatusOK,
			body: []byte(body), header: http.Header{"X-Exit-Code": []string{"0"}, "X-App-Name": []string{"run-x"},
				"X-Output-Position": []string{"4"}}}}}}
		_, out, err = client.RunApp(Application{Name: "app1"}, 10, 20)
		require.NoError(t, err)
		assert.Equal(t, body, out)
		assert.Equal(t, []string{"POST /appmesh/apps/run"}, client.req.(*scriptedRequester).paths())
	}

	client, _ := newFakeClient(http.StatusInternalServerError, "boom")
	_, _, err := client.RunApp(Application{Name: "app1"}, 10, 20)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	assert.Equal(t, "sync run failed with status 500: boom", err.Error())
}

func TestRunAppUntruncatedEnforcesMaxOutputBytes(t *testing.T) {
	body := []byte("café")
	require.Len(t, body, 5)

	client := &AppMeshClient{req: &scriptedRequester{responses: []scriptedResponse{{status: http.StatusOK,
		body: body, header: http.Header{"X-Exit-Code": []string{"0"}}}}}}
	_, out, err := client.RunAppWithContext(context.Background(), Application{Name: "app1"}, 10, 20,
		SyncRunOptions{MaxOutputBytes: 4})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds MaxOutputBytes=4 (5 bytes)")
	assert.Empty(t, out)

	client = &AppMeshClient{req: &scriptedRequester{responses: []scriptedResponse{{status: http.StatusOK,
		body: body, header: http.Header{"X-Exit-Code": []string{"0"}}}}}}
	exit, out, err := client.RunAppWithContext(context.Background(), Application{Name: "app1"}, 10, 20,
		SyncRunOptions{MaxOutputBytes: 5})
	require.NoError(t, err)
	assert.Equal(t, 0, exit)
	assert.Equal(t, "café", out)
}

func TestRunAppTruncatedPagesConcatenatedAndPositionFollowsDaemonHeader(t *testing.T) {
	page0 := repeat('a', syncRunOutputPageBytes)
	page1 := repeat('b', syncRunOutputPageBytes)
	page2 := repeat('c', 1000)
	tail := []byte("tail")
	req := &scriptedRequester{responses: []scriptedResponse{
		{status: http.StatusOK, body: page0, header: http.Header{
			"X-Exit-Code":        []string{"0"},
			"X-Output-Truncated": []string{"1"},
			"X-Output-Position":  []string{strconv.Itoa(syncRunOutputPageBytes)},
			"X-App-Name":         []string{"run-abc"},
		}},
		{status: http.StatusOK, body: page1, header: http.Header{
			// docker apps may advance the cursor past the bytes just returned
			"X-Output-Position": []string{strconv.Itoa(2 * syncRunOutputPageBytes)},
		}},
		{status: http.StatusOK, body: page2, header: http.Header{
			"X-Output-Position": []string{strconv.Itoa(3 * syncRunOutputPageBytes)},
		}},
		// a short page is not the end: the daemon may still hold more output
		{status: http.StatusOK, body: tail, header: http.Header{
			"X-Output-Position": []string{strconv.Itoa(3*syncRunOutputPageBytes + len(tail))},
		}},
		{status: http.StatusOK, body: nil, header: http.Header{
			"X-Output-Position": []string{strconv.Itoa(3*syncRunOutputPageBytes + len(tail))},
		}},
		{status: http.StatusNoContent},
	}}
	client := &AppMeshClient{req: req}

	exit, out, ok, err := client.RunAppChecked(Application{Name: "app1"}, 10, 20)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, 0, exit)
	assert.Equal(t, string(page0)+string(page1)+string(page2)+string(tail), out)

	require.Len(t, req.sent, 6)
	assert.Equal(t, "POST", req.sent[0].method)
	assert.Equal(t, "/appmesh/apps/run", req.sent[0].path)
	assert.Equal(t, []string{"10"}, req.sent[0].queries["timeout"])
	assert.Equal(t, []string{"20"}, req.sent[0].queries["lifecycle"])
	assert.Equal(t, []string{"1"}, req.sent[0].queries["sync"], "the blocking run must request sync mode")
	last := strconv.Itoa(3*syncRunOutputPageBytes + len(tail))
	wantPositions := []string{strconv.Itoa(syncRunOutputPageBytes), strconv.Itoa(2 * syncRunOutputPageBytes),
		strconv.Itoa(3 * syncRunOutputPageBytes), last}
	for i, want := range wantPositions {
		assert.Equal(t, "GET", req.sent[i+1].method)
		assert.Equal(t, "/appmesh/apps/run-abc/output", req.sent[i+1].path)
		assert.Equal(t, []string{want}, req.sent[i+1].queries["stdout_position"], "page %d", i)
	}
	assert.Equal(t, "DELETE", req.sent[5].method)
	assert.Equal(t, "/appmesh/apps/run-abc", req.sent[5].path)
}

func TestRunAppTruncatedExactlyOnePage(t *testing.T) {
	page := repeat('x', syncRunOutputPageBytes)
	req := &scriptedRequester{responses: []scriptedResponse{
		{status: http.StatusOK, body: page, header: http.Header{
			"X-Exit-Code":        []string{"0"},
			"X-Output-Truncated": []string{"1"},
			"X-Output-Position":  []string{strconv.Itoa(syncRunOutputPageBytes)},
			"X-App-Name":         []string{"run-abc"},
		}},
		{status: http.StatusOK, body: nil},
		{status: http.StatusOK},
	}}
	client := &AppMeshClient{req: req}

	_, out, err := client.RunApp(Application{Name: "app1"}, 10, 20)
	require.NoError(t, err)
	assert.Equal(t, string(page), out)
	assert.Equal(t, []string{"POST /appmesh/apps/run", "GET /appmesh/apps/run-abc/output",
		"DELETE /appmesh/apps/run-abc"}, req.paths())
}

func TestRunAppTruncatedKeepsSplitMultiByteCharacter(t *testing.T) {
	page0 := append(repeat(' ', syncRunOutputPageBytes-1), 0xc3)
	page1 := append([]byte{0xa9}, repeat(' ', 10)...)
	req := truncatedRunScript(page0, page1, http.StatusOK)
	client := &AppMeshClient{req: req}

	_, out, err := client.RunApp(Application{Name: "app1"}, 10, 20)
	require.NoError(t, err)
	assert.Equal(t, string(append(append([]byte{}, page0...), page1...)), out)
	assert.Equal(t, "é", out[syncRunOutputPageBytes-1:syncRunOutputPageBytes+1])
	assert.True(t, strings.HasSuffix(out, strings.Repeat(" ", 10)))

	req = truncatedRunScript(page0, page1, http.StatusOK)
	client = &AppMeshClient{req: req}
	req.responses[0].header.Set("Content-Type", "text/plain; charset=utf-8")
	_, out, err = client.RunApp(Application{Name: "app1"}, 10, 20)
	require.NoError(t, err)
	assert.Equal(t, "é", out[syncRunOutputPageBytes-1:syncRunOutputPageBytes+1])

	req = truncatedRunScript(page0, page1, http.StatusOK)
	client = &AppMeshClient{req: req}
	req.responses[0].header.Set("Content-Type", "text/plain; charset=iso-8859-1")
	_, _, _, err = client.RunAppChecked(Application{Name: "app1"}, 10, 20)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "iso-8859-1")
}

func TestRunAppMaxOutputBytesExceededKeepsRun(t *testing.T) {
	page0 := repeat('a', syncRunOutputPageBytes)
	page1 := repeat('b', syncRunOutputPageBytes)
	req := &scriptedRequester{responses: []scriptedResponse{
		{status: http.StatusOK, body: page0, header: http.Header{
			"X-Exit-Code":        []string{"0"},
			"X-Output-Truncated": []string{"1"},
			"X-Output-Position":  []string{strconv.Itoa(syncRunOutputPageBytes)},
			"X-App-Name":         []string{"run-abc"},
		}},
		{status: http.StatusOK, body: page1},
	}}
	client := &AppMeshClient{req: req}

	exit, out, err := client.RunAppWithContext(context.Background(), Application{Name: "app1"}, 10, 20,
		SyncRunOptions{MaxOutputBytes: syncRunOutputPageBytes + 10})
	require.Error(t, err)
	assert.Contains(t, err.Error(), fmt.Sprintf("exceeds MaxOutputBytes=%d", syncRunOutputPageBytes+10))
	assert.Contains(t, err.Error(), "application 'run-abc' for 600 seconds")
	assert.Equal(t, 0, exit)
	assert.Empty(t, out)
	assert.Equal(t, []string{"POST /appmesh/apps/run", "GET /appmesh/apps/run-abc/output"}, req.paths())

	page2 := repeat('c', 10)
	req = &scriptedRequester{responses: []scriptedResponse{
		{status: http.StatusOK, body: page0, header: http.Header{
			"X-Exit-Code":        []string{"0"},
			"X-Output-Truncated": []string{"1"},
			"X-Output-Position":  []string{strconv.Itoa(syncRunOutputPageBytes)},
			"X-App-Name":         []string{"run-abc"},
		}},
		// a page without the position header falls back to byte arithmetic
		{status: http.StatusOK, body: page1},
		{status: http.StatusOK, body: page2, header: http.Header{
			"X-Output-Position": []string{strconv.Itoa(2*syncRunOutputPageBytes + 100)},
		}},
		{status: http.StatusOK},
	}}
	client = &AppMeshClient{req: req}
	_, out, err = client.RunAppWithContext(context.Background(), Application{Name: "app1"}, 10, 20,
		SyncRunOptions{MaxOutputBytes: int64(len(page0) + len(page1) + len(page2))})
	require.NoError(t, err)
	assert.Equal(t, string(page0)+string(page1)+string(page2), out)
	assert.Len(t, req.sent, 5, "two full pages, the short page, the empty final read, then the delete")
	assert.Equal(t, strconv.Itoa(2*syncRunOutputPageBytes+100), req.sent[3].queries["stdout_position"][0])
}

func TestRunAppMaxOutputBytesCeilingShapes(t *testing.T) {
	page := func(n int) []byte { return repeat('p', n) }
	full := page(syncRunOutputPageBytes)

	req := truncatedRunScript(full, nil, http.StatusOK)
	client := &AppMeshClient{req: req}
	_, out, err := client.RunAppWithContext(context.Background(), Application{Name: "app1"}, 10, 20,
		SyncRunOptions{MaxOutputBytes: syncRunOutputPageBytes - 1})
	require.Error(t, err)
	assert.Contains(t, err.Error(), fmt.Sprintf("exceeds MaxOutputBytes=%d", syncRunOutputPageBytes-1))
	assert.Contains(t, err.Error(), "application 'run-abc' for 600 seconds")
	assert.Empty(t, out)
	assert.Equal(t, []string{"POST /appmesh/apps/run"}, req.paths())

	for _, tail := range []int{10, 1200000} {
		req := truncatedRunScript(full, page(tail), http.StatusOK)
		client = &AppMeshClient{req: req}
		_, out, err = client.RunAppWithContext(context.Background(), Application{Name: "app1"}, 10, 20,
			SyncRunOptions{MaxOutputBytes: int64(syncRunOutputPageBytes + tail/2)})
		require.Error(t, err, "tail %d", tail)
		assert.Contains(t, err.Error(), "exceeds MaxOutputBytes=")
		assert.Empty(t, out)
		assert.Equal(t, []string{"POST /appmesh/apps/run", "GET /appmesh/apps/run-abc/output"}, req.paths())
	}

	req = truncatedRunScript(full, page(100), http.StatusOK)
	client = &AppMeshClient{req: req}
	_, _, err = client.RunAppWithContext(context.Background(), Application{Name: "app1"}, 10, 20,
		SyncRunOptions{MaxOutputBytes: syncRunOutputPageBytes + 10})
	require.Error(t, err)
	assert.Contains(t, err.Error(), fmt.Sprintf("exceeds MaxOutputBytes=%d", syncRunOutputPageBytes+10))
	assert.Equal(t, []string{"POST /appmesh/apps/run", "GET /appmesh/apps/run-abc/output"}, req.paths())

	req = truncatedRunScript(full, page(100), http.StatusOK)
	client = &AppMeshClient{req: req}
	_, out, err = client.RunAppWithContext(context.Background(), Application{Name: "app1"}, 10, 20,
		SyncRunOptions{MaxOutputBytes: syncRunOutputPageBytes + 100})
	require.NoError(t, err)
	assert.Equal(t, string(full)+string(page(100)), out)
	assert.Equal(t, []string{"POST /appmesh/apps/run", "GET /appmesh/apps/run-abc/output",
		"GET /appmesh/apps/run-abc/output", "DELETE /appmesh/apps/run-abc"}, req.paths(),
		"the short tail page is followed by the empty end-of-output read")

	req = truncatedRunScript(full, full, http.StatusOK)
	req.responses = append(req.responses[:2], scriptedResponse{status: http.StatusOK, body: nil},
		scriptedResponse{status: http.StatusOK})
	client = &AppMeshClient{req: req}
	_, out, err = client.RunAppWithContext(context.Background(), Application{Name: "app1"}, 10, 20,
		SyncRunOptions{MaxOutputBytes: 2 * syncRunOutputPageBytes})
	require.NoError(t, err)
	assert.Equal(t, string(full)+string(full), out)
	assert.Len(t, req.sent, 4, "two full pages, the empty final read, then the delete")
	assert.Equal(t, "DELETE", req.sent[3].method)
}

func TestRunAppTruncatedToleratesDeleteFailure(t *testing.T) {
	for _, deleteStatus := range []int{http.StatusInternalServerError, http.StatusForbidden} {
		req := truncatedRunScript(repeat('h', syncRunOutputPageBytes), []byte("tail"), deleteStatus)
		client := &AppMeshClient{req: req}

		exit, out, ok, err := client.RunAppChecked(Application{Name: "app1"}, 10, 20)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, 7, exit)
		assert.Equal(t, string(repeat('h', syncRunOutputPageBytes))+"tail", out)
	}
}

func TestRunAppTruncatedPageFailureKeepsRun(t *testing.T) {
	req := &scriptedRequester{responses: []scriptedResponse{
		{status: http.StatusOK, body: repeat('h', syncRunOutputPageBytes), header: http.Header{
			"X-Exit-Code":        []string{"0"},
			"X-Output-Truncated": []string{"1"},
			"X-Output-Position":  []string{strconv.Itoa(syncRunOutputPageBytes)},
			"X-App-Name":         []string{"run-abc"},
		}},
		{status: http.StatusNotFound, body: []byte("gone")},
	}}
	client := &AppMeshClient{req: req}

	_, _, err := client.RunApp(Application{Name: "app1"}, 10, 20)
	require.Error(t, err)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusNotFound, apiErr.StatusCode)
	assert.Equal(t, []string{"POST /appmesh/apps/run", "GET /appmesh/apps/run-abc/output"}, req.paths())

	req = &scriptedRequester{responses: []scriptedResponse{
		{status: http.StatusOK, body: repeat('h', syncRunOutputPageBytes), header: http.Header{
			"X-Output-Truncated": []string{"1"},
			"X-App-Name":         []string{"run-abc"},
		}},
	}}
	client = &AppMeshClient{req: req}
	_, _, err = client.RunApp(Application{Name: "app1"}, 10, 20)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "X-Output-Position")

	req = truncatedRunScript(repeat('h', syncRunOutputPageBytes), []byte("tail"), http.StatusOK)
	req.ctxErrAt = 1
	client = &AppMeshClient{req: req}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = client.RunAppWithContext(ctx, Application{Name: "app1"}, 10, 20, SyncRunOptions{})
	require.Error(t, err)
	assert.True(t, errors.Is(err, context.Canceled))
	assert.Equal(t, []string{"POST /appmesh/apps/run", "GET /appmesh/apps/run-abc/output"}, req.paths())
}

func TestRunAppTruncatedOverHTTPTransport(t *testing.T) {
	page := repeat('p', syncRunOutputPageBytes)
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		switch r.Method {
		case http.MethodPost:
			w.Header().Set("X-Exit-Code", "0")
			w.Header().Set("X-Output-Truncated", "1")
			w.Header().Set("X-Output-Position", fmt.Sprintf("%d", len(page)))
			w.Header().Set("X-App-Name", "run-abc")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write(page)
		case http.MethodGet:
			pos, _ := strconv.Atoi(r.URL.Query().Get("stdout_position"))
			if pos != len(page) && pos != len(page)+4 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("X-Output-Position", strconv.Itoa(len(page)+4))
			if pos == len(page) {
				_, _ = w.Write([]byte("tail"))
			}
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()

	client, err := NewHTTPClient(Option{AppMeshURI: server.URL})
	require.NoError(t, err)
	defer client.Close()

	_, out, err := client.RunApp(Application{Name: "app1"}, 10, 20)
	require.NoError(t, err)
	assert.Equal(t, string(page)+"tail", out)
	require.Len(t, calls, 4)
	assert.Equal(t, fmt.Sprintf("GET /appmesh/apps/run-abc/output?stdout_position=%d", len(page)), calls[1])
	assert.Equal(t, fmt.Sprintf("GET /appmesh/apps/run-abc/output?stdout_position=%d", len(page)+4), calls[2])
	assert.Equal(t, "DELETE /appmesh/apps/run-abc", calls[3])
}

// A zero lifecycle stays off the wire so the daemon applies its post-exit grace
// window; an explicit lifecycle is sent as-is.
func TestRunAppLifecycleQueryOmittedWhenZero(t *testing.T) {
	client, fake := newFakeClient(http.StatusOK, `{"name":"app-123","process_uuid":"proc-1"}`)
	_, err := client.RunAppNowait(Application{Name: "app1"}, 60, 0)
	require.NoError(t, err)
	require.Len(t, fake.sent, 1)
	assert.Equal(t, "60", fake.sent[0].queries["timeout"])
	_, present := fake.sent[0].queries["lifecycle"]
	assert.False(t, present, "a zero lifecycle must stay off the async run query")

	client, fake = newFakeClient(http.StatusOK, `{"name":"app-123","process_uuid":"proc-1"}`)
	_, err = client.RunAppNowait(Application{Name: "app1"}, 60, 300)
	require.NoError(t, err)
	require.Len(t, fake.sent, 1)
	assert.Equal(t, "300", fake.sent[0].queries["lifecycle"])

	client, fake = newFakeClient(http.StatusOK, `{"name":"app-123","process_uuid":"proc-1"}`)
	_, err = client.RunAppNowait(Application{Name: "app1"}, 60, -5)
	require.NoError(t, err)
	require.Len(t, fake.sent, 1)
	_, present = fake.sent[0].queries["lifecycle"]
	assert.False(t, present, "a negative lifecycle must stay off the async run query")

	client, fake = newFakeClient(http.StatusOK, "out")
	_, _, err = client.RunApp(Application{Name: "app1"}, 60, 0)
	require.NoError(t, err)
	require.Len(t, fake.sent, 1)
	assert.Equal(t, "1", fake.sent[0].queries["sync"])
	_, present = fake.sent[0].queries["lifecycle"]
	assert.False(t, present, "a zero lifecycle must stay off the sync run query")

	client, fake = newFakeClient(http.StatusOK, "out")
	_, _, _, err = client.RunAppChecked(Application{Name: "app1"}, 60, 300)
	require.NoError(t, err)
	require.Len(t, fake.sent, 1)
	assert.Equal(t, "300", fake.sent[0].queries["lifecycle"])
}

// A follow page without a usable X-Output-Position header advances the cursor by the
// page length; a header page still wins once it returns.
func TestRunAppTruncatedMissingPositionHeaderFallsBackToPageLength(t *testing.T) {
	page := repeat('a', syncRunOutputPageBytes)
	runReply := http.Header{
		"X-Exit-Code":        []string{"0"},
		"X-Output-Truncated": []string{"1"},
		"X-Output-Position":  []string{strconv.Itoa(syncRunOutputPageBytes)},
		"X-App-Name":         []string{"run-abc"},
	}
	req := &scriptedRequester{responses: []scriptedResponse{
		{status: http.StatusOK, body: page, header: runReply},
		// continuation page without X-Output-Position: the client falls back to byte arithmetic
		{status: http.StatusOK, body: []byte("tail")},
		{status: http.StatusOK, body: nil, header: http.Header{
			"X-Output-Position": []string{strconv.Itoa(syncRunOutputPageBytes + 4)},
		}},
		{status: http.StatusOK},
	}}
	client := &AppMeshClient{req: req}

	exit, out, err := client.RunApp(Application{Name: "app1"}, 10, 20)
	require.NoError(t, err)
	assert.Equal(t, 0, exit)
	assert.Len(t, out, syncRunOutputPageBytes+4)
	assert.True(t, strings.HasSuffix(out, "tail"))
	require.Len(t, req.sent, 4)
	assert.Equal(t, strconv.Itoa(syncRunOutputPageBytes), req.sent[1].queries["stdout_position"][0])
	assert.Equal(t, strconv.Itoa(syncRunOutputPageBytes+4), req.sent[2].queries["stdout_position"][0])
	assert.Equal(t, "DELETE", req.sent[3].method)

	// an unparsable header value falls back the same way
	req = &scriptedRequester{responses: []scriptedResponse{
		{status: http.StatusOK, body: page, header: runReply},
		{status: http.StatusOK, body: []byte("tail"), header: http.Header{
			"X-Output-Position": []string{"not-a-number"},
		}},
		{status: http.StatusOK, body: nil, header: http.Header{
			"X-Output-Position": []string{strconv.Itoa(syncRunOutputPageBytes + 4)},
		}},
		{status: http.StatusOK},
	}}
	client = &AppMeshClient{req: req}
	_, out, err = client.RunApp(Application{Name: "app1"}, 10, 20)
	require.NoError(t, err)
	assert.Len(t, out, syncRunOutputPageBytes+4)
	assert.Equal(t, strconv.Itoa(syncRunOutputPageBytes+4), req.sent[2].queries["stdout_position"][0])
}

// The polled wait ends only when an empty page follows the exit code; a short page
// keeps the wait alive and the empty end-of-output page is never fed to the handler.
func TestWaitContextDrainsOutputAfterExitBeforeDeleting(t *testing.T) {
	req := &scriptedRequester{responses: []scriptedResponse{
		{status: http.StatusOK, body: []byte(`{"name":"run-1","process_uuid":"proc-1"}`)},
		{status: http.StatusOK, body: []byte("partial output"), header: http.Header{
			"X-Output-Position": []string{"14"},
		}},
		// an exit code on a non-empty page does not end the wait: output is still pending
		{status: http.StatusOK, body: []byte("late chunk"), header: http.Header{
			"X-Output-Position": []string{"25"},
			"X-Exit-Code":       []string{"3"},
		}},
		{status: http.StatusOK, body: nil, header: http.Header{
			"X-Output-Position": []string{"25"},
			"X-Exit-Code":       []string{"3"},
		}},
		{status: http.StatusOK},
	}}
	client := &AppMeshClient{req: req}

	run, err := client.RunAppNowait(Application{Name: "app1"}, 60, 0)
	require.NoError(t, err)

	var chunks []string
	var positions []int64
	code, err := client.WaitContext(context.Background(), run, func(chunk string, pos int64) {
		chunks = append(chunks, chunk)
		positions = append(positions, pos)
	})
	require.NoError(t, err)
	assert.Equal(t, 3, code)
	assert.Equal(t, []string{"partial output", "late chunk"}, chunks, "the drained empty page must not reach the handler")
	assert.Equal(t, []int64{0, 14}, positions)

	require.Len(t, req.sent, 5)
	assert.Equal(t, "DELETE", req.sent[4].method, "the run app is deleted only after the drain")
	assert.Equal(t, []string{"0", "14", "25"}, []string{
		req.sent[1].queries["stdout_position"][0],
		req.sent[2].queries["stdout_position"][0],
		req.sent[3].queries["stdout_position"][0],
	})
}

// A failed output query surfaces the HTTP status and error body instead of feeding
// them to the stdout handler, and leaves the run app in place.
func TestWaitContextSurfacesOutputQueryError(t *testing.T) {
	req := &scriptedRequester{responses: []scriptedResponse{
		{status: http.StatusOK, body: []byte(`{"name":"run-1","process_uuid":"proc-1"}`)},
		{status: http.StatusServiceUnavailable, body: []byte("daemon exploded")},
	}}
	client := &AppMeshClient{req: req}

	run, err := client.RunAppNowait(Application{Name: "app1"}, 60, 0)
	require.NoError(t, err)

	handlerCalled := false
	code, err := client.WaitContext(context.Background(), run, func(chunk string, pos int64) {
		handlerCalled = true
	})
	require.Error(t, err)
	assert.Zero(t, code)
	assert.False(t, handlerCalled, "the error body must not reach the stdout handler")
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusServiceUnavailable, apiErr.StatusCode)
	assert.Equal(t, "daemon exploded", apiErr.Message)
	assert.Contains(t, err.Error(), "503")
	assert.Contains(t, err.Error(), "daemon exploded")
	require.Len(t, req.sent, 2)
	assert.Equal(t, "GET", req.sent[1].method, "a failed output query must not delete the run app")
}

func TestGetAppOutputExposesHTTPStatus(t *testing.T) {
	client, _ := newFakeClient(http.StatusNotFound, "gone")
	out := client.GetAppOutput("app1", 0, 0, 1024, "proc-1", 0)
	assert.False(t, out.HTTPSuccess)
	assert.Equal(t, http.StatusNotFound, out.HTTPStatus)
	assert.Equal(t, "gone", out.HTTPBody)
	var apiErr *APIError
	require.ErrorAs(t, out.Error, &apiErr)
	assert.Equal(t, http.StatusNotFound, apiErr.StatusCode)

	client, fake := newFakeClient(http.StatusOK, "chunk")
	fake.header = http.Header{"X-Output-Position": []string{"7"}, "X-Exit-Code": []string{"2"}}
	out = client.GetAppOutput("app1", 0, 0, 1024, "proc-1", 0)
	assert.True(t, out.HTTPSuccess)
	assert.Equal(t, http.StatusOK, out.HTTPStatus)
	require.NotNil(t, out.OutputPosition)
	assert.Equal(t, int64(7), *out.OutputPosition)
	require.NotNil(t, out.ExitCode)
	assert.Equal(t, 2, *out.ExitCode)
}

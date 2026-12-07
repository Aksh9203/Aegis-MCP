package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestMessageLosslessRoundTrip(t *testing.T) {
	raw := `{"jsonrpc":"2.0","id":"req-42","method":"tools/call","params":{"name":"query_db","arguments":{"sql":"SELECT 1"},"_meta":{"traceparent":"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},"unknownParam":123},"customTopLevel":{"nested":true}}`

	var msg Message
	if err := json.Unmarshal([]byte(raw), &msg); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !msg.IsRequest() {
		t.Fatalf("expected IsRequest() == true")
	}
	if msg.IsNotification() || msg.IsResponse() {
		t.Fatalf("expected IsNotification/IsResponse == false")
	}

	idKey, ok := msg.NormalizedID()
	if !ok || idKey != `"req-42"` {
		t.Fatalf("unexpected NormalizedID: %q, %v", idKey, ok)
	}

	if _, exists := msg.Extra["customTopLevel"]; !exists {
		t.Fatalf("expected unknown top-level field customTopLevel to be preserved")
	}

	params, err := msg.ParseToolCallParams()
	if err != nil {
		t.Fatalf("ParseToolCallParams failed: %v", err)
	}
	if params.Name != "query_db" {
		t.Fatalf("expected tool name query_db, got %q", params.Name)
	}
	if got := params.Traceparent(); got != "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" {
		t.Fatalf("unexpected traceparent: %q", got)
	}

	marshaled, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(marshaled, &decoded); err != nil {
		t.Fatalf("re-unmarshal failed: %v", err)
	}
	if _, ok := decoded["customTopLevel"]; !ok {
		t.Fatalf("customTopLevel lost after MarshalJSON")
	}
	pMap, ok := decoded["params"].(map[string]any)
	if !ok || pMap["unknownParam"] != float64(123) {
		t.Fatalf("unknownParam lost after MarshalJSON: %v", decoded["params"])
	}
}

func TestNormalizeIDDistinctTypes(t *testing.T) {
	strKey, ok := NormalizeID(json.RawMessage(`"1"`))
	if !ok {
		t.Fatalf("expected string ID to normalize")
	}
	numKey, ok := NormalizeID(json.RawMessage(` 1 `))
	if !ok {
		t.Fatalf("expected numeric ID to normalize")
	}
	if strKey == numKey {
		t.Fatalf("string ID %q and numeric ID %q must remain distinct", strKey, numKey)
	}
	if _, ok := NormalizeID(json.RawMessage(`null`)); ok {
		t.Fatalf("expected null ID to return ok=false")
	}
	if _, ok := NormalizeID(nil); ok {
		t.Fatalf("expected empty ID to return ok=false")
	}
}

func TestFirewallErrorConstructors(t *testing.T) {
	id := json.RawMessage(`7`)
	cases := []struct {
		name string
		msg  *Message
		code int
	}{
		{"policy denied", NewPolicyDeniedError(id, "blocked by rule", map[string]string{"rule": "no-drop"}), ErrPolicyDenied},
		{"approval timeout", NewApprovalTimeoutError(id, "", nil), ErrApprovalTimeout},
		{"tool poisoning", NewToolPoisoningError(id, "rug-pull detected", nil), ErrToolPoisoning},
		{"rate limited", NewRateLimitedError(id, "too many calls", nil), ErrRateLimited},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.msg.IsResponse() {
				t.Fatalf("expected error message to be a response")
			}
			if tc.msg.Error == nil || tc.msg.Error.Code != tc.code {
				t.Fatalf("expected code %d, got %+v", tc.code, tc.msg.Error)
			}
			if string(tc.msg.ID) != "7" {
				t.Fatalf("expected id 7, got %s", string(tc.msg.ID))
			}
		})
	}
}

func TestFrameReaderWriterLargePayload(t *testing.T) {
	// >200KB payload (far exceeding bufio.Scanner's 64KB default limit).
	largeText := strings.Repeat("X", 256*1024)
	orig, err := NewResultResponse(json.RawMessage(`99`), ToolCallResult{
		Content: []ContentBlock{{Type: "text", Text: largeText}},
	})
	if err != nil {
		t.Fatalf("NewResultResponse failed: %v", err)
	}

	var buf bytes.Buffer
	fw := NewFrameWriter(&buf, DefaultMaxFrameSize)
	if err := fw.WriteMessage(orig); err != nil {
		t.Fatalf("WriteMessage failed: %v", err)
	}
	if buf.Len() <= 200*1024 {
		t.Fatalf("expected wire frame > 200KB, got %d bytes", buf.Len())
	}

	fr := NewFrameReader(&buf, DefaultMaxFrameSize)
	got, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage failed on >200KB frame: %v", err)
	}
	if string(got.ID) != "99" {
		t.Fatalf("expected ID 99, got %s", string(got.ID))
	}

	var res ToolCallResult
	if err := json.Unmarshal(got.Result, &res); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if len(res.Content) != 1 || len(res.Content[0].Text) != len(largeText) {
		t.Fatalf("large payload corrupted or truncated: got len %d, want %d", len(res.Content[0].Text), len(largeText))
	}
}

func TestFrameReaderNotificationsAndCRLF(t *testing.T) {
	stream := "\r\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\r\n" +
		"\n" +
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`

	fr := NewFrameReader(strings.NewReader(stream), DefaultMaxFrameSize)

	msg1, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read msg1: %v", err)
	}
	if !msg1.IsNotification() {
		t.Fatalf("expected notification without ID, got %+v", msg1)
	}
	if msg1.Method != MethodInitialized {
		t.Fatalf("unexpected method: %q", msg1.Method)
	}
	if _, ok := msg1.AsNotification(); !ok {
		t.Fatalf("expected AsNotification() == true")
	}

	msg2, err := fr.ReadMessage()
	if err != nil {
		t.Fatalf("read msg2 (no trailing newline): %v", err)
	}
	if !msg2.IsRequest() || msg2.Method != MethodPing {
		t.Fatalf("unexpected msg2: %+v", msg2)
	}

	if _, err := fr.ReadMessage(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF, got %v", err)
	}
}

func TestFrameReaderMalformedJSONAndOversizedFrame(t *testing.T) {
	t.Run("malformed JSON", func(t *testing.T) {
		inputs := []string{
			"{not valid json}\n",
			"[]\n",
			"null\n",
			`{"jsonrpc":"1.0","id":1,"method":"ping"}` + "\n",
		}
		for _, in := range inputs {
			fr := NewFrameReader(strings.NewReader(in), DefaultMaxFrameSize)
			if _, err := fr.ReadMessage(); !errors.Is(err, ErrMalformedJSON) {
				t.Fatalf("input %q: expected ErrMalformedJSON, got %v", in, err)
			}
		}
	})

	t.Run("frame too large stays aligned", func(t *testing.T) {
		oversized := `{"jsonrpc":"2.0","id":1,"method":"` + strings.Repeat("a", 512) + `"}` + "\n"
		valid := `{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n"

		fr := NewFrameReader(strings.NewReader(oversized+valid), 128)
		if _, err := fr.ReadMessage(); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("expected ErrFrameTooLarge, got %v", err)
		}

		msg, err := fr.ReadMessage()
		if err != nil {
			t.Fatalf("expected stream to recover for next frame, got %v", err)
		}
		if msg.Method != MethodPing || string(msg.ID) != "2" {
			t.Fatalf("unexpected recovered message: %+v", msg)
		}
	})
}

func TestFrameWriterConcurrentWritesAndPurity(t *testing.T) {
	var buf bytes.Buffer
	fw := NewFrameWriter(&buf, DefaultMaxFrameSize)

	if err := fw.WriteRawFrame([]byte("{\"jsonrpc\":\"2.0\"}\n{\"extra\":1}")); !errors.Is(err, ErrEmbeddedNewline) {
		t.Fatalf("expected ErrEmbeddedNewline, got %v", err)
	}

	const workers = 16
	const perWorker = 25
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				msg := FromRequest(Request{
					ID:     json.RawMessage(fmt.Sprintf(`"%d-%d"`, id, i)),
					Method: MethodPing,
				})
				if err := fw.WriteMessage(msg); err != nil {
					t.Errorf("concurrent WriteMessage failed: %v", err)
				}
			}
		}(w)
	}
	wg.Wait()

	fr := NewFrameReader(&buf, DefaultMaxFrameSize)
	count := 0
	for {
		_, err := fr.ReadMessage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("corrupted frame after concurrent writes at #%d: %v", count, err)
		}
		count++
	}
	if count != workers*perWorker {
		t.Fatalf("expected %d frames, got %d", workers*perWorker, count)
	}
}

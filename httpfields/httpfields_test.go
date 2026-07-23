package httpfields_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/phil-fly/FireEye/httpfields"
)

func TestParseAndFromRequest(t *testing.T) {
	raw := "POST /login?next=%2Fadmin HTTP/1.1\r\n" +
		"Host: example.test\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Length: 21\r\n\r\n" +
		"user=alice&role=admin"
	event, err := httpfields.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if event["Method"] != "POST" || event["Path"] != "/login" || event["Form-user"] != "alice" {
		t.Fatalf("unexpected event: %#v", event)
	}

	req, err := http.NewRequest(http.MethodPost, "https://example.test/login", strings.NewReader("token=secret"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := httpfields.FromRequest(req); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(req.Body)
	if err != nil || string(body) != "token=secret" {
		t.Fatalf("request body was not restored: body=%q err=%v", body, err)
	}
}

func TestReadRejectsInvalidInput(t *testing.T) {
	if _, err := httpfields.Read(nil); err == nil {
		t.Fatal("expected nil-reader error")
	}
	if _, err := httpfields.Parse("not HTTP"); err == nil {
		t.Fatal("expected parse error")
	}
}

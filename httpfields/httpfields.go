// Package httpfields converts HTTP requests into FireEye event fields.
package httpfields

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

const multipartMemoryLimit = 1 << 20

// Parse parses one raw HTTP request string into event fields.
func Parse(raw string) (map[string]string, error) {
	return Read(strings.NewReader(raw))
}

// Read parses one HTTP request from reader into event fields.
func Read(reader io.Reader) (map[string]string, error) {
	if reader == nil {
		return nil, fmt.Errorf("HTTP request reader is nil")
	}
	req, err := http.ReadRequest(bufio.NewReader(reader))
	if err != nil {
		return nil, fmt.Errorf("read HTTP request: %w", err)
	}
	if req.Body != nil {
		defer req.Body.Close()
	}
	return FromRequest(req)
}

// FromRequest converts req into event fields without consuming its body.
func FromRequest(req *http.Request) (map[string]string, error) {
	if req == nil {
		return nil, fmt.Errorf("HTTP request is nil")
	}

	body, err := readAndRestoreBody(req)
	if err != nil {
		return nil, fmt.Errorf("read HTTP request body: %w", err)
	}

	event := make(map[string]string, len(req.Header)+6)
	event["Method"] = req.Method
	if req.URL != nil {
		event["URI"] = req.RequestURI
		if event["URI"] == "" {
			event["URI"] = req.URL.RequestURI()
		}
		event["Path"] = req.URL.Path
		if req.URL.RawQuery != "" {
			event["RawQuery"] = req.URL.RawQuery
		}
	}
	for name, values := range req.Header {
		event[name] = strings.Join(values, ", ")
	}
	if req.Host != "" {
		event["Host"] = req.Host
	}
	if len(body) > 0 {
		event["RequestBody"] = string(body)
	}

	form, err := parseForm(req, body)
	if err != nil {
		return nil, err
	}
	for name, values := range form {
		event["Form-"+name] = strings.Join(values, ", ")
	}
	return event, nil
}

func readAndRestoreBody(req *http.Request) ([]byte, error) {
	if req.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

func parseForm(req *http.Request, body []byte) (url.Values, error) {
	mediaType, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil && req.Header.Get("Content-Type") != "" {
		return nil, fmt.Errorf("parse HTTP content type: %w", err)
	}

	switch mediaType {
	case "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, fmt.Errorf("parse URL-encoded form: %w", err)
		}
		return values, nil
	case "multipart/form-data":
		if params["boundary"] == "" {
			return nil, fmt.Errorf("parse multipart form: boundary is required")
		}
		clone := &http.Request{
			Method: req.Method,
			Header: req.Header.Clone(),
			Body:   io.NopCloser(bytes.NewReader(body)),
			URL:    &url.URL{},
		}
		if err := clone.ParseMultipartForm(multipartMemoryLimit); err != nil {
			return nil, fmt.Errorf("parse multipart form: %w", err)
		}
		if clone.MultipartForm != nil {
			defer clone.MultipartForm.RemoveAll()
		}
		return clone.PostForm, nil
	default:
		return nil, nil
	}
}

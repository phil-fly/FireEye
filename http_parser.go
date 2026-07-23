package fireeye

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/PuerkitoBio/goquery"
	log "github.com/sirupsen/logrus"
)

// RequestParser stores parsed HTTP request fields.
type RequestParser struct {
	Method   string      `json:"Method"`
	URI      string      `json:"URI"`
	Path     string      `json:"Path"`
	RawQuery string      `json:"RawQuery"`
	Header   http.Header `json:"Header"`
	PostForm url.Values
	Body     []byte `json:"Body"`
}

// RawHTTPToMap parses a raw HTTP request string into a field map.
func RawHTTPToMap(rawHttp string) (map[string]string, error) {
	log.Debugf("parsing HTTP request: %s", rawHttp)
	rp := &RequestParser{}
	err := rp.ContentParse(rawHttp)
	if err != nil {
		return nil, err
	}

	return rp.Map(), nil
}

// Map converts parsed request fields into engine metadata.
func (rp *RequestParser) Map() map[string]string {
	m := make(map[string]string)
	m["Method"] = rp.Method
	m["URI"] = rp.URI
	m["Path"] = rp.Path
	if rp.RawQuery != "" {
		m["RawQuery"] = rp.RawQuery
	}

	for k := range rp.Header {
		m[k] = rp.Header.Get(k)
	}

	if string(rp.Body[:]) != "" {
		m["RequestBody"] = string(rp.Body[:])
	}

	if rp.Method == "POST" {
		if rp.PostForm != nil {
			for k := range rp.PostForm {
				m[fmt.Sprintf("Form-%s", k)] = rp.PostForm.Get(k)
			}
		}
	}

	return m
}

func (rp *RequestParser) read(req *http.Request) error {
	rp.Method = req.Method
	rp.URI = req.RequestURI
	u, err := url.Parse(req.RequestURI)
	if err != nil {
		return fmt.Errorf("parse request URI failed: %w", err)
	}
	rp.Path = u.Path
	rp.RawQuery = u.RawQuery
	rp.Header = req.Header
	rp.Header.Set("Host", req.Host)

	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return fmt.Errorf("read request body failed: %w", err)
		}
		rp.Body = b
	}

	if strings.Contains(rp.Header.Get("Content-Type"), "form") {
		bodyBuf := bytes.NewBuffer(nil)
		bodyBuf.Write(rp.Body)
		req1 := &http.Request{
			Method: "POST",
			Header: http.Header{"Content-Type": {rp.Header.Get("Content-Type")}},
			Body:   io.NopCloser(bodyBuf),
		}
		contentType := rp.Header.Get("Content-Type")
		if strings.Contains(contentType, "multipart/form-data") {
			if err := req1.ParseMultipartForm(128); err != nil {
				return fmt.Errorf("parse multipart form failed: %w", err)
			}
		} else if err := req1.ParseForm(); err != nil {
			return fmt.Errorf("parse form failed: %w", err)
		}
		rp.PostForm = req1.PostForm
	}

	return nil
}

// TcpParse parses an HTTP request from a reader.
func (rp *RequestParser) TcpParse(read io.Reader) error {
	r := bufio.NewReader(read)
	req, err := http.ReadRequest(r)
	if err != nil {
		return err
	}
	return rp.read(req)
}

// FileParse parses an HTTP request from a file.
func (rp *RequestParser) FileParse(filename string) error {
	file, err := os.Open(filename)
	if err != nil {
		fmt.Println("Read file err, err =", err)
		return err
	}
	defer file.Close()

	r := bufio.NewReader(file)
	req, err := http.ReadRequest(r)
	if err != nil {
		fmt.Println("ReadRequest err, err =", err)
		return err
	}
	return rp.read(req)
}

// ContentParse parses an HTTP request from a string.
func (rp *RequestParser) ContentParse(httpString string) error {
	sr := strings.NewReader(httpString)
	r := bufio.NewReader(sr)

	req, err := http.ReadRequest(r)
	if err != nil {
		return err
	}

	return rp.read(req)
}

// ResponseParser stores parsed HTTP response fields.
type ResponseParser struct {
	Title        string      `json:"Title"`
	StatusCode   int         `json:"StatusCode"`
	Header       http.Header `json:"Header"`
	Body         []byte      `json:"Body"`
	HttpResponse http.Response
}

// FileParse parses an HTTP response from a file.
func (rp *ResponseParser) FileParse(filename string) error {
	file, err := os.Open(filename)
	if err != nil {
		fmt.Println("Read file err, err =", err)
		return err
	}
	defer file.Close()

	r := bufio.NewReader(file)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		fmt.Println(err.Error())
		return err
	}
	rp.Header = resp.Header
	rp.StatusCode = resp.StatusCode
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read response body failed: %w", err)
	}
	rp.Body = b

	if _, err := rp.parseBacklinks(); err != nil {
		return fmt.Errorf("parse response backlinks failed: %w", err)
	}
	return nil
}

// ContentParse parses an HTTP response from a string.
func (rp *ResponseParser) ContentParse(httpString string) error {
	sr := strings.NewReader(httpString)
	r := bufio.NewReader(sr)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		return err
	}
	rp.Header = resp.Header
	rp.StatusCode = resp.StatusCode
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read response body failed: %w", err)
	}
	rp.Body = b

	if err := rp.parseHtml(); err != nil {
		return fmt.Errorf("parse response html failed: %w", err)
	}
	return nil
}

func (rp *ResponseParser) parseHtml() error {
	sr := strings.NewReader(string(rp.Body))
	r := bufio.NewReader(sr)
	doc, err := goquery.NewDocumentFromReader(r)
	if err != nil {
		fmt.Println(err)
		return err
	}
	rp.Title = doc.Find("title").Text()

	return nil
}

func (rp *ResponseParser) parseBacklinks() ([]string, error) {
	var urls []string
	d, err := goquery.NewDocumentFromReader(strings.NewReader(string(rp.Body)))
	if err != nil {
		return nil, err
	}
	d.Find("link").
		Each(func(i int, s *goquery.Selection) {
			herf, _ := s.Attr("href")
			urls = append(urls, herf)
			log.Infof("detected static resource: %s", herf)
		})
	d.Find("script").
		Each(func(i int, s *goquery.Selection) {
			herf, _ := s.Attr("src")
			urls = append(urls, herf)
			log.Infof("detected static resource: %s", herf)
		})

	return urls, nil
}

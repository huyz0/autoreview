package main
import "net/http"

func Forward(url string) (*http.Response, error) {
	resp, err := http.Get(url)
	if err == nil {
		return resp, nil
	}
	return nil, err
}

func f() {
	resp, err := http.Get("http://example.com")
	if err != nil {
		return
	}
	defer resp.Body.Close()
}

func closure(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	return decode(resp.Body)
}

func probe(req *http.Request) {
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

// Do is also the name of non-HTTP calls; this result is never used as a response.
func search(call *SearchCall) int {
	res, err := call.Do()
	if err != nil {
		return 0
	}
	return len(res.Items)
}

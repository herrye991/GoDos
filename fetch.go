// fetch.go — pengumpul + validator proxy untuk mode -fetch
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type source struct {
	url  string
	kind string // "socks5" | "http" | "auto"
}

var builtinSources = []source{
	{"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt", "socks5"},
	{"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "http"},
	{"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt", "socks5"},
	{"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt", "http"},
	{"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=5000", "socks5"},
	{"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=5000", "http"},
	{"https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks5,http", "auto"},
}

func runFetch(out, extra string, workers int, checkURL string) error {
	if workers < 1 {
		workers = 100
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	chkHost, chkPort, chkPath, err := splitCheck(checkURL)
	if err != nil {
		return err
	}

	srcs := builtinSources
	for _, u := range strings.Split(extra, ",") {
		if u = strings.TrimSpace(u); u != "" {
			srcs = append(srcs, source{u, "auto"})
		}
	}

	var mu sync.Mutex
	seen := map[string]bool{}
	var cands []string
	add := func(kind, addr string) {
		key := kind + "://" + addr
		mu.Lock()
		if !seen[key] && len(cands) < 5000 {
			seen[key] = true
			cands = append(cands, key)
		}
		mu.Unlock()
	}

	fmt.Printf("mengambil %d sumber...\n", len(srcs))
	var fw sync.WaitGroup
	for _, s := range srcs {
		fw.Add(1)
		go func(s source) {
			defer fw.Done()
			body, err := httpGet(ctx, s.url)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  gagal %s: %v\n", s.url, err)
				return
			}
			before := len(cands)
			parseBody(body, s.kind, add)
			fmt.Printf("  %s -> %d kandidat\n", s.url, len(cands)-before)
		}(s)
	}
	fw.Wait()

	if len(cands) == 0 {
		return fmt.Errorf("tidak ada kandidat terkumpul")
	}
	fmt.Printf("%d kandidat unik, memvalidasi dengan %d worker terhadap %s\n",
		len(cands), workers, checkURL)

	var live []string
	var wg sync.WaitGroup
	var checked atomic.Uint64
	sem := make(chan struct{}, workers)
	for _, c := range cands {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(c string) {
			defer wg.Done()
			defer func() { <-sem }()
			n := checked.Add(1)
			if n%200 == 0 {
				fmt.Printf("\r  dicek %d/%d, hidup %d   ", n, len(cands), len(live))
			}
			if probe(ctx, c, chkHost, chkPort, chkPath) {
				mu.Lock()
				live = append(live, c)
				mu.Unlock()
			}
		}(c)
	}
	wg.Wait()

	sort.Strings(live)
	if len(live) == 0 {
		fmt.Print("\n")
		return fmt.Errorf("semua proxy gagal validasi")
	}

	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, l := range live {
		fmt.Fprintln(f, l)
	}

	fmt.Printf("\n%d hidup dari %d dicek (%.1f%%), ditulis ke %s\n",
		len(live), len(cands), float64(len(live))/float64(len(cands))*100, out)
	return nil
}

func splitCheck(raw string) (host, port, path string, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	host = u.Hostname()
	port = u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	path = u.Path
	if path == "" {
		path = "/"
	}
	return
}

func httpGet(ctx context.Context, u string) ([]byte, error) {
	d := &net.Dialer{Timeout: 20 * time.Second}
	c, err := d.DialContext(ctx, "tcp", mustHost(u))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(25 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: ddos-fetch\r\nConnection: close\r\n\r\n",
		mustPath(u), mustHost(u))
	return io.ReadAll(io.LimitReader(c, 8<<20))
}

func mustHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	h := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			h = u.Hostname() + ":443"
		} else {
			h = u.Hostname() + ":80"
		}
	}
	return h
}

func mustPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "/"
	}
	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery
	}
	if u.Path == "" {
		return "/"
	}
	return u.Path
}

func parseBody(body []byte, kind string, add func(string, string)) {
	t := strings.TrimSpace(string(body))
	if strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		var payload struct {
			Data []struct {
				IP        string   `json:"ip"`
				Port      string   `json:"port"`
				Protocols []string `json:"protocols"`
			} `json:"data"`
		}
		if json.Unmarshal(body, &payload) == nil {
			for _, d := range payload.Data {
				for _, p := range d.Protocols {
					if p == "socks5" || p == "http" {
						add(p, net.JoinHostPort(d.IP, d.Port))
					}
				}
			}
			return
		}
	}
	sc := bufio.NewScanner(strings.NewReader(t))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "socks5://")
		line = strings.TrimPrefix(line, "http://")
		host, port, err := net.SplitHostPort(line)
		if err != nil || net.ParseIP(host) == nil {
			continue
		}
		if _, err := strconv.Atoi(port); err != nil {
			continue
		}
		k := kind
		if k == "auto" {
			k = "socks5"
		}
		add(k, net.JoinHostPort(host, port))
	}
}

func probe(ctx context.Context, raw, host, port, path string) bool {
	i := strings.Index(raw, "://")
	if i < 0 {
		return false
	}
	p := &proxy{kind: raw[:i], addr: raw[i+3:]}
	c, err := p.dial(ctx, net.JoinHostPort(host, port))
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := c.Write([]byte("GET " + path + " HTTP/1.1\r\nHost: " + host +
		"\r\nUser-Agent: ddos-fetch\r\nConnection: close\r\n\r\n")); err != nil {
		return false
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return false
	}
	f := strings.Fields(line)
	if len(f) < 2 {
		return false
	}
	code, err := strconv.Atoi(f[1])
	return err == nil && code >= 200 && code < 400
}
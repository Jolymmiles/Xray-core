// Command splicebench measures the server CPU of downloads through a proxy: a
// TLS 1.3 target, clients behind a SOCKS inbound, and the medians of the rounds.
// run.sh starts everything around it.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func cert() tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "target.example"}, DNSNames: []string{"target.example"}, NotAfter: time.Now().Add(9999 * time.Hour)}
	d, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{d}, PrivateKey: k}
}

// target answers requests of 16 bytes: the size to send, 0 for a stream without
// end, and the bytes a second, 0 for no limit.
func target(addr string) {
	l, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{cert()}, MinVersion: tls.VersionTLS13, DynamicRecordSizingDisabled: true})
	if err != nil {
		panic(err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			panic(err)
		}
		go func() {
			defer c.Close()
			var q [16]byte
			for {
				if _, err := io.ReadFull(c, q[:]); err != nil {
					return
				}
				size, rate := binary.BigEndian.Uint64(q[:]), binary.BigEndian.Uint64(q[8:])
				p := make([]byte, 128<<10)
				if rate > 0 {
					p = p[:min(len(p), max(int(rate/50), 1000))]
				}
				start := time.Now()
				for sent := uint64(0); size == 0 || sent < size; {
					b := p
					if size > 0 {
						b = p[:min(uint64(len(p)), size-sent)]
					}
					if _, err := c.Write(b); err != nil {
						return
					}
					sent += uint64(len(b))
					if rate > 0 {
						time.Sleep(time.Until(start.Add(time.Duration(float64(sent) / float64(rate) * 1e9))))
					}
				}
			}
		}()
	}
}

func dial(socks, addr string) (_ *tls.Conn, err error) {
	c, err := net.DialTimeout("tcp", socks, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = c.Close()
		}
	}()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	h, p, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(p)
	c.Write([]byte{5, 1, 0})
	b := make([]byte, 262)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return nil, err
	}
	c.Write(append(append([]byte{5, 1, 0, 1}, net.ParseIP(h).To4()...), byte(port>>8), byte(port)))
	if _, err := io.ReadFull(c, b[:10]); err != nil || b[1] != 0 {
		return nil, fmt.Errorf("socks %v %v", b[1], err)
	}
	t := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "target.example"})
	if err := t.Handshake(); err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return t, nil
}

// cpu returns the CPU time of all threads of a process in milliseconds.
func cpu(pid int) (float64, error) {
	threads, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		return 0, err
	}
	total := 0.0
	for _, thread := range threads {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/schedstat", pid, thread.Name()))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue // the thread has ended since
		}
		if err != nil {
			return 0, err
		}
		var ns float64
		if _, err := fmt.Sscan(string(stat), &ns); err != nil {
			return 0, fmt.Errorf("schedstat %q: %w", stat, err)
		}
		total += ns / 1e6
	}
	return total, nil
}

// memory returns the open descriptors and the RSS in MiB of a process.
func memory(pid int) (files, rss int, err error) {
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return 0, 0, err
	}
	statm, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid))
	if err != nil {
		return 0, 0, err
	}
	pages := 0
	if _, err := fmt.Sscan(string(statm), new(int), &pages); err != nil {
		return 0, 0, fmt.Errorf("statm %q: %w", statm, err)
	}
	return len(entries), pages * os.Getpagesize() >> 20, nil
}

// pages asks for four small answers, as a page has. The last record of each
// ends a read, at which Vision turns to direct copy.
func pages(c net.Conn) error {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	defer c.SetDeadline(time.Time{})
	var q [16]byte
	binary.BigEndian.PutUint64(q[:], 3000)
	for range 4 {
		if _, err := c.Write(q[:]); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, make([]byte, 3000)); err != nil {
			return err
		}
		time.Sleep(2 * time.Millisecond)
	}
	return nil
}

type options struct {
	socks, target string
	connections   int
	seconds, mbit float64
	pages         bool
	pid           int
}

type loadState struct {
	got     atomic.Int64
	fails   atomic.Int32
	stopped atomic.Bool
}

// download reads a stream of rate bytes a second, 0 for no limit, until the
// load stops. One that ends before is a failure.
func (l *loadState) download(c net.Conn, rate uint64) {
	defer c.Close()
	var q [16]byte
	binary.BigEndian.PutUint64(q[8:], rate)
	_, err := c.Write(q[:])
	for p := make([]byte, 256<<10); err == nil; {
		var n int
		n, err = c.Read(p)
		l.got.Add(int64(n))
	}
	if !l.stopped.Load() {
		l.fails.Add(1)
	}
}

// load prints the CPU in ms/GiB, Mbit/s, failed connections, descriptors and
// RSS in MiB of the server.
func load(o options) error {
	if _, err := cpu(o.pid); err != nil {
		return fmt.Errorf("the server cannot be measured: %w", err)
	}
	var l loadState
	var ready sync.WaitGroup
	ready.Add(o.connections)
	for i := range o.connections {
		if i%20 == 19 {
			time.Sleep(20 * time.Millisecond)
		}
		go func() {
			c, err := dial(o.socks, o.target)
			if err == nil && o.pages {
				if err = pages(c); err != nil {
					_ = c.Close()
				}
			}
			ready.Done()
			if err != nil {
				l.fails.Add(1)
				return
			}
			ready.Wait() // all start together
			l.download(c, uint64(o.mbit*1e6/8/float64(o.connections)))
		}()
	}
	ready.Wait()
	time.Sleep(700 * time.Millisecond)
	bytes, start := l.got.Load(), time.Now()
	before, err := cpu(o.pid)
	if err != nil {
		return err
	}
	time.Sleep(time.Duration(o.seconds * float64(time.Second)))
	bytes = l.got.Load() - bytes
	after, err := cpu(o.pid)
	if err != nil {
		return err
	}
	elapsed := time.Since(start)
	l.stopped.Store(true)
	files, rss, err := memory(o.pid)
	if err != nil {
		return err
	}
	_, err = fmt.Printf("%.1f %.0f %d %d %d\n", (after-before)/(float64(bytes)/(1<<30)), float64(bytes)*8/1e6/elapsed.Seconds(),
		l.fails.Load(), files, rss)
	return err
}

// report prints the medians of lines with a name and the five values of load,
// the CPU with its range, and the most connections that failed in a round.
func report(in io.Reader, out io.Writer) error {
	rounds := map[string][5][]float64{}
	var names []string
	lines := bufio.NewScanner(in)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) != 6 {
			return fmt.Errorf("not a result: %q", lines.Text())
		}
		values, known := rounds[fields[0]]
		if !known {
			names = append(names, fields[0])
		}
		for i := range values {
			value, err := strconv.ParseFloat(fields[i+1], 64)
			if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
				return fmt.Errorf("not a result: %q", lines.Text())
			}
			values[i] = append(values[i], value)
		}
		rounds[fields[0]] = values
	}
	if err := lines.Err(); err != nil {
		return err
	}
	if len(names) == 0 {
		return errors.New("no results")
	}
	for _, name := range names {
		values := rounds[name]
		for i := range values {
			slices.Sort(values[i])
		}
		median := func(i int) float64 { return values[i][len(values[i])/2] }
		_, err := fmt.Fprintf(out, "%-10s %6.0f [%.0f-%.0f] ms/GiB %7.0f Mbit/s %4.0f descriptors %4.0f MiB RSS %3.0f failed, %d rounds\n",
			name, median(0), values[0][0], values[0][len(values[0])-1], median(1), median(3), median(4), values[2][len(values[2])-1], len(values[0]))
		if err != nil {
			return err
		}
	}
	return nil
}

func main() {
	mode := flag.String("mode", "load", "target, load or report")
	var o options
	flag.StringVar(&o.socks, "socks", "127.0.0.1:1080", "SOCKS inbound the load goes through")
	flag.StringVar(&o.target, "target", "10.9.0.2:4443", "address of the target")
	flag.IntVar(&o.connections, "n", 1, "connections")
	flag.Float64Var(&o.seconds, "secs", 2, "seconds to measure")
	flag.Float64Var(&o.mbit, "mbit", 0, "Mbit/s of all connections together, 0 for no limit")
	flag.BoolVar(&o.pages, "pages", false, "ask for small answers before the download")
	flag.IntVar(&o.pid, "pid", 0, "process id of the server")
	flag.Parse()
	var err error
	switch *mode {
	case "target":
		target(o.target)
	case "report":
		err = report(os.Stdin, os.Stdout)
	default:
		err = load(o)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
